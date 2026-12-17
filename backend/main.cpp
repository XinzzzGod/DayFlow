#define CPPHTTPLIB_THREAD_POOL_COUNT 8
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <winsock2.h>
#include <windows.h>
#else
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <csignal>
#include <filesystem>
#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <spawn.h>
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <climits>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <condition_variable>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "httplib.h"
#include "nlohmann/json.hpp"
#include "sqlite3.h"

using json = nlohmann::json;
using Statement = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;

#ifndef _WIN32
extern char** environ;
#endif

namespace {

const char* kAdminEmail = "admin@dayflow.com";
const char* kAdminPassword = "dayflowadmin404";
const char* kPreviousAdminPassword = "admin123";
const char* kSmtpEmail = "dayflowadmin@gmail.com";
const char* kBrevoApiKey = "isi_apikey_brevo_kamu";
const char* kPasswordScheme = "pbkdf2_sha256";
const uint32_t kPasswordIterations = 120000;
const uint32_t kSaltLength = 16;
const uint32_t kPasswordHashLength = 32;
const unsigned int kMaxLoginAttempts = 5;
const unsigned int kMaxOtpRequests = 5;
const std::chrono::seconds kRateLimitWindow(600);
const size_t kMaxAvatarBytes = 2 * 1024 * 1024;
const size_t kAvatarMultipartOverhead = 64 * 1024;
const long long kNameChangeCooldownSeconds = 7 * 24 * 60 * 60;

sqlite3* g_database = NULL;
std::string g_databasePath;
std::string g_avatarDirectory;
std::mutex g_databaseMutex;
std::mutex g_sessionsMutex;
std::mutex g_pendingOtpsMutex;
std::mutex g_rateLimitMutex;
std::mutex g_reminderMutex;
std::condition_variable g_reminderCondition;
bool g_reminderStopRequested = false;
std::thread g_reminderThread;
std::mutex g_activeServerMutex;
httplib::Server* g_activeServer = NULL;
#ifndef _WIN32
volatile std::sig_atomic_t g_terminationSignal = 0;
#endif

struct Session {
    sqlite3_int64 userId;
    std::string name;
    std::string email;
    std::string role;
};

std::map<std::string, Session> g_sessions;

struct PendingOtp {
    std::string name;
    std::string email;
    std::string passwordHash;
    std::string otpCode;
    unsigned int failedAttempts;
    std::chrono::steady_clock::time_point expiresAt;
};

std::map<std::string, PendingOtp> g_pendingOtps;
std::map<std::string, std::chrono::steady_clock::time_point> g_otpLastSent;

struct RateLimitWindow {
    unsigned int attempts;
    std::chrono::steady_clock::time_point startedAt;
};

std::map<std::string, RateLimitWindow> g_loginRateLimits;
std::map<std::string, RateLimitWindow> g_otpRateLimits;

#ifdef _WIN32
class WindowsCrypto {
public:
    typedef LONG(WINAPI* OpenAlgorithmFn)(void**, LPCWSTR, LPCWSTR, ULONG);
    typedef LONG(WINAPI* CloseAlgorithmFn)(void*, ULONG);
    typedef LONG(WINAPI* GenerateRandomFn)(void*, unsigned char*, ULONG, ULONG);
    typedef LONG(WINAPI* DerivePbkdf2Fn)(
        void*, unsigned char*, ULONG, unsigned char*, ULONG, ULONGLONG,
        unsigned char*, ULONG, ULONG);

    WindowsCrypto()
        : library_(LoadLibraryA("bcrypt.dll")),
          open_(NULL),
          close_(NULL),
          random_(NULL),
          derive_(NULL) {
        if (library_ != NULL) {
            open_ = loadFunction<OpenAlgorithmFn>(
                "BCryptOpenAlgorithmProvider");
            close_ = loadFunction<CloseAlgorithmFn>(
                "BCryptCloseAlgorithmProvider");
            random_ = loadFunction<GenerateRandomFn>("BCryptGenRandom");
            derive_ = loadFunction<DerivePbkdf2Fn>(
                "BCryptDeriveKeyPBKDF2");
        }
    }

    ~WindowsCrypto() {
        if (library_ != NULL) {
            FreeLibrary(library_);
        }
    }

    bool ready() const {
        return library_ != NULL && open_ != NULL && close_ != NULL &&
            random_ != NULL && derive_ != NULL;
    }

    bool randomBytes(unsigned char* output, uint32_t length) const {
        return ready() && random_(NULL, output, length, 0x00000002) >= 0;
    }

    bool derivePassword(
        const std::string& password,
        const unsigned char* salt,
        uint32_t saltLength,
        unsigned char* output,
        uint32_t outputLength) const {
        if (!ready() || password.size() > 4096) {
            return false;
        }

        void* algorithm = NULL;
        if (open_(&algorithm, L"SHA256", NULL, 0x00000008) < 0) {
            return false;
        }

        LONG status = derive_(
            algorithm,
            reinterpret_cast<unsigned char*>(
                const_cast<char*>(password.data())),
            static_cast<ULONG>(password.size()),
            const_cast<unsigned char*>(salt),
            saltLength,
            kPasswordIterations,
            output,
            outputLength,
            0);
        close_(algorithm, 0);
        return status >= 0;
    }

private:
    template <typename Function>
    Function loadFunction(const char* name) const {
        FARPROC address = GetProcAddress(library_, name);
        Function function = NULL;
        static_assert(
            sizeof(function) == sizeof(address),
            "Windows function pointers must have equal sizes");
        if (address != NULL) {
            std::memcpy(&function, &address, sizeof(function));
        }
        return function;
    }

    HMODULE library_;
    OpenAlgorithmFn open_;
    CloseAlgorithmFn close_;
    GenerateRandomFn random_;
    DerivePbkdf2Fn derive_;
};

WindowsCrypto g_crypto;
#else
class OpenSslCrypto {
public:
    bool ready() const {
        return true;
    }

    bool randomBytes(unsigned char* output, uint32_t length) const {
        return length <= static_cast<uint32_t>(INT_MAX) &&
            RAND_bytes(output, static_cast<int>(length)) == 1;
    }

    bool derivePassword(
        const std::string& password,
        const unsigned char* salt,
        uint32_t saltLength,
        unsigned char* output,
        uint32_t outputLength) const {
        return password.size() <= static_cast<size_t>(INT_MAX) &&
            saltLength <= static_cast<uint32_t>(INT_MAX) &&
            outputLength <= static_cast<uint32_t>(INT_MAX) &&
            PKCS5_PBKDF2_HMAC(
                password.data(), static_cast<int>(password.size()),
                salt, static_cast<int>(saltLength),
                static_cast<int>(kPasswordIterations), EVP_sha256(),
                static_cast<int>(outputLength), output) == 1;
    }
};

OpenSslCrypto g_crypto;
#endif

std::string trim(const std::string& value) {
    std::string::size_type begin = 0;
    while (begin < value.size() &&
           std::isspace(static_cast<unsigned char>(value[begin]))) {
        ++begin;
    }

    std::string::size_type end = value.size();
    while (end > begin &&
           std::isspace(static_cast<unsigned char>(value[end - 1]))) {
        --end;
    }
    return value.substr(begin, end - begin);
}

std::string normalizeEmail(const std::string& email) {
    std::string normalized = trim(email);
    std::transform(
        normalized.begin(), normalized.end(), normalized.begin(),
        [](unsigned char character) {
            return static_cast<char>(std::tolower(character));
        });
    return normalized;
}

bool validEmail(const std::string& email) {
    if (email.empty() || email.size() > 254) {
        return false;
    }
    for (size_t index = 0; index < email.size(); ++index) {
        unsigned char character =
            static_cast<unsigned char>(email[index]);
        if (std::isspace(character) || character < 32 || character == 127 ||
            email[index] == '"' || email[index] == '<' ||
            email[index] == '>' || email[index] == ',' ||
            email[index] == ';' || email[index] == '\\') {
            return false;
        }
    }
    std::string::size_type at = email.find('@');
    return at != std::string::npos && at > 0 &&
        at + 1 < email.size() &&
        email.find('@', at + 1) == std::string::npos &&
        email.find('.', at + 1) != std::string::npos;
}

std::string hexEncode(const unsigned char* bytes, size_t length) {
    static const char digits[] = "0123456789abcdef";
    std::string output;
    output.reserve(length * 2);
    for (size_t index = 0; index < length; ++index) {
        output.push_back(digits[(bytes[index] >> 4) & 0x0f]);
        output.push_back(digits[bytes[index] & 0x0f]);
    }
    return output;
}

int hexValue(char character) {
    if (character >= '0' && character <= '9') {
        return character - '0';
    }
    if (character >= 'a' && character <= 'f') {
        return character - 'a' + 10;
    }
    if (character >= 'A' && character <= 'F') {
        return character - 'A' + 10;
    }
    return -1;
}

bool hexDecode(const std::string& value, std::vector<unsigned char>& output) {
    if (value.empty() || value.size() % 2 != 0) {
        return false;
    }
    output.clear();
    output.reserve(value.size() / 2);
    for (size_t index = 0; index < value.size(); index += 2) {
        int high = hexValue(value[index]);
        int low = hexValue(value[index + 1]);
        if (high < 0 || low < 0) {
            return false;
        }
        output.push_back(static_cast<unsigned char>((high << 4) | low));
    }
    return true;
}

bool hashPassword(const std::string& password, std::string& encoded) {
    unsigned char salt[kSaltLength];
    unsigned char derived[kPasswordHashLength];
    if (!g_crypto.randomBytes(salt, kSaltLength) ||
        !g_crypto.derivePassword(
            password, salt, kSaltLength, derived, kPasswordHashLength)) {
        return false;
    }

    std::ostringstream value;
    value << kPasswordScheme << "$" << kPasswordIterations << "$"
          << hexEncode(salt, kSaltLength) << "$"
          << hexEncode(derived, kPasswordHashLength);
    encoded = value.str();
    return true;
}

bool verifyPassword(
    const std::string& password,
    const std::string& encoded) {
    std::vector<std::string> parts;
    std::stringstream stream(encoded);
    std::string part;
    while (std::getline(stream, part, '$')) {
        parts.push_back(part);
    }
    if (parts.size() != 4 || parts[0] != kPasswordScheme ||
        parts[1] != "120000") {
        return false;
    }

    std::vector<unsigned char> salt;
    std::vector<unsigned char> expected;
    if (!hexDecode(parts[2], salt) || salt.size() != kSaltLength ||
        !hexDecode(parts[3], expected) ||
        expected.size() != kPasswordHashLength) {
        return false;
    }

    unsigned char actual[kPasswordHashLength];
    if (!g_crypto.derivePassword(
            password, salt.data(), static_cast<uint32_t>(salt.size()),
            actual, kPasswordHashLength)) {
        return false;
    }

    unsigned char difference = 0;
    for (size_t index = 0; index < kPasswordHashLength; ++index) {
        difference |= actual[index] ^ expected[index];
    }
    return difference == 0;
}

std::string createToken() {
    unsigned char bytes[32];
    if (!g_crypto.randomBytes(bytes, sizeof(bytes))) {
        return "";
    }
    return hexEncode(bytes, sizeof(bytes));
}

bool createOtpCode(std::string& code) {
    const uint64_t range = static_cast<uint64_t>(1) << 32;
    const uint64_t acceptedRange = range - range % 1000000;
    for (int attempt = 0; attempt < 32; ++attempt) {
        unsigned char bytes[4];
        if (!g_crypto.randomBytes(bytes, sizeof(bytes))) {
            return false;
        }
        uint32_t value =
            (static_cast<uint32_t>(bytes[0]) << 24) |
            (static_cast<uint32_t>(bytes[1]) << 16) |
            (static_cast<uint32_t>(bytes[2]) << 8) |
            static_cast<uint32_t>(bytes[3]);
        if (static_cast<uint64_t>(value) >= acceptedRange) {
            continue;
        }

        std::string digits = std::to_string(value % 1000000);
        code.assign(6 - digits.size(), '0');
        code += digits;
        return true;
    }
    return false;
}

std::string brevoApiKey() {
    const char* configuredKey = std::getenv("BREVO_API_KEY");
    if (configuredKey != NULL && configuredKey[0] != '\0') {
        return configuredKey;
    }
    return kBrevoApiKey;
}

bool brevoConfigurationReady() {
    const std::string apiKey = brevoApiKey();
    return validEmail(kSmtpEmail) &&
        !apiKey.empty() &&
        apiKey != "ISI_API_KEY_BREVO_KAMU" &&
        apiKey != "isi_apikey_brevo_kamu";
}

std::string escapeCurlConfigValue(const std::string& value) {
    std::string escaped;
    escaped.reserve(value.size());
    for (size_t index = 0; index < value.size(); ++index) {
        if (value[index] == '\\' || value[index] == '"') {
            escaped.push_back('\\');
        }
        escaped.push_back(value[index]);
    }
    return escaped;
}

#ifdef _WIN32
std::string quoteWindowsArgument(const std::string& value) {
    std::string quoted = "\"";
    size_t backslashes = 0;
    for (size_t index = 0; index < value.size(); ++index) {
        if (value[index] == '\\') {
            ++backslashes;
        } else if (value[index] == '"') {
            quoted.append(backslashes * 2 + 1, '\\');
            quoted.push_back('"');
            backslashes = 0;
        } else {
            quoted.append(backslashes, '\\');
            backslashes = 0;
            quoted.push_back(value[index]);
        }
    }
    quoted.append(backslashes * 2, '\\');
    quoted.push_back('"');
    return quoted;
}
#endif

bool writeTemporaryBrevoJson(
    const std::string& name,
    const std::string& recipient,
    const std::string& subject,
    const std::string& htmlContent,
    std::string& path,
    std::string& error) {
    json payload;
    payload["sender"] = json{
        {"name", "DayFlow"},
        {"email", kSmtpEmail}
    };
    payload["to"] = json::array({
        json{
            {"email", recipient},
            {"name", name}
        }
    });
    payload["subject"] = subject;
    payload["htmlContent"] = htmlContent;

#ifdef _WIN32
    char temporaryDirectory[MAX_PATH];
    DWORD directoryLength =
        GetTempPathA(MAX_PATH, temporaryDirectory);
    if (directoryLength == 0 || directoryLength >= MAX_PATH) {
        error = "Tidak dapat menentukan folder sementara email.";
        return false;
    }

    char temporaryFile[MAX_PATH];
    if (GetTempFileNameA(
            temporaryDirectory, "dfo", 0, temporaryFile) == 0) {
        error = "Tidak dapat membuat file email sementara.";
        return false;
    }
    path = temporaryFile;
    std::ofstream payloadFile(
        path.c_str(), std::ios::out | std::ios::binary);
    if (!payloadFile) {
        DeleteFileA(path.c_str());
        error = "Tidak dapat menulis file JSON sementara untuk email.";
        return false;
    }
    payloadFile << payload.dump();
    payloadFile.close();
    if (!payloadFile) {
        DeleteFileA(path.c_str());
        error = "Gagal menyimpan JSON email verifikasi.";
        return false;
    }
#else
    char temporaryFile[] = "/tmp/dayflow-email-XXXXXX";
    int file = mkstemp(temporaryFile);
    if (file < 0) {
        error = "Tidak dapat membuat file email sementara.";
        return false;
    }
    path = temporaryFile;
    const std::string serialized = payload.dump();
    size_t offset = 0;
    while (offset < serialized.size()) {
        ssize_t written = write(
            file, serialized.data() + offset, serialized.size() - offset);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            close(file);
            unlink(path.c_str());
            error = "Gagal menyimpan JSON email verifikasi.";
            return false;
        }
        offset += static_cast<size_t>(written);
    }
    if (close(file) != 0) {
        unlink(path.c_str());
        error = "Gagal menyimpan JSON email verifikasi.";
        return false;
    }
#endif
    return true;
}

void printCurlErrorOutput(const std::string& path) {
    std::ifstream output(path.c_str(), std::ios::in | std::ios::binary);
    if (!output) {
        std::cerr << "Tidak dapat membaca output error curl." << std::endl;
        return;
    }

    std::ostringstream contents;
    contents << output.rdbuf();
    std::string text = contents.str();
    if (text.empty()) {
        std::cerr << "curl tidak memberikan detail error tambahan."
                  << std::endl;
        return;
    }
    std::cerr << "Output error curl:" << std::endl << text;
}

bool sendBrevoEmail(
    const std::string& name,
    const std::string& recipient,
    const std::string& subject,
    const std::string& htmlContent,
    std::string& error) {
    if (!brevoConfigurationReady()) {
        error = "Konfigurasi Brevo belum tersedia. Atur BREVO_API_KEY di environment.";
        return false;
    }

    std::string payloadPath;
    if (!writeTemporaryBrevoJson(
            name, recipient, subject, htmlContent, payloadPath, error)) {
        return false;
    }

    const std::string apiKey = brevoApiKey();
    const std::string curlConfig =
        "url = \"https://api.brevo.com/v3/smtp/email\"\n"
        "header = \"accept: application/json\"\n"
        "header = \"api-key: " +
        escapeCurlConfigValue(apiKey) +
        "\"\n"
        "header = \"content-type: application/json\"\n";
#ifdef _WIN32
    std::string command =
        "curl.exe -s -S -f --ssl-no-revoke --connect-timeout 15 "
        "--max-time 25 -X POST --config - --data-binary @" +
        quoteWindowsArgument(payloadPath);
    std::vector<char> commandLine(command.begin(), command.end());
    commandLine.push_back('\0');

    SECURITY_ATTRIBUTES security;
    security.nLength = sizeof(security);
    security.lpSecurityDescriptor = NULL;
    security.bInheritHandle = TRUE;
    char temporaryDirectory[MAX_PATH];
    DWORD directoryLength =
        GetTempPathA(MAX_PATH, temporaryDirectory);
    if (directoryLength == 0 || directoryLength >= MAX_PATH) {
        DeleteFileA(payloadPath.c_str());
        error = "Tidak dapat menentukan folder output sementara curl.exe.";
        return false;
    }
    char curlOutputPath[MAX_PATH];
    if (GetTempFileNameA(
            temporaryDirectory, "dfo", 0, curlOutputPath) == 0) {
        DeleteFileA(payloadPath.c_str());
        error = "Tidak dapat membuat file output sementara curl.exe.";
        return false;
    }
    HANDLE curlOutput = CreateFileA(
        curlOutputPath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        &security, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (curlOutput == INVALID_HANDLE_VALUE) {
        DWORD errorCode = GetLastError();
        DeleteFileA(curlOutputPath);
        DeleteFileA(payloadPath.c_str());
        error = "Tidak dapat membuka file output curl.exe (Windows error " +
            std::to_string(errorCode) + ").";
        return false;
    }

    HANDLE childInput = NULL;
    HANDLE parentInput = NULL;
    if (!CreatePipe(&childInput, &parentInput, &security, 0) ||
        !SetHandleInformation(parentInput, HANDLE_FLAG_INHERIT, 0)) {
        DWORD errorCode = GetLastError();
        CloseHandle(curlOutput);
        DeleteFileA(curlOutputPath);
        if (childInput != NULL) {
            CloseHandle(childInput);
        }
        if (parentInput != NULL) {
            CloseHandle(parentInput);
        }
        DeleteFileA(payloadPath.c_str());
        error = "Tidak dapat menyiapkan curl.exe (Windows error " +
            std::to_string(errorCode) + ").";
        return false;
    }

    STARTUPINFOA startup;
    ZeroMemory(&startup, sizeof(startup));
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = childInput;
    startup.hStdOutput = curlOutput;
    startup.hStdError = curlOutput;
    PROCESS_INFORMATION process;
    ZeroMemory(&process, sizeof(process));
    BOOL started = CreateProcessA(
        NULL, commandLine.data(), NULL, NULL, TRUE, CREATE_NO_WINDOW,
        NULL, NULL, &startup, &process);
    CloseHandle(childInput);
    childInput = NULL;
    CloseHandle(curlOutput);

    if (!started) {
        DWORD errorCode = GetLastError();
        CloseHandle(parentInput);
        DeleteFileA(curlOutputPath);
        DeleteFileA(payloadPath.c_str());
        error = "Tidak dapat menjalankan curl.exe (Windows error " +
            std::to_string(errorCode) + ").";
        return false;
    }

    size_t offset = 0;
    bool configWritten = true;
    while (offset < curlConfig.size()) {
        DWORD written = 0;
        DWORD remaining = static_cast<DWORD>(
            std::min<size_t>(
                curlConfig.size() - offset,
                static_cast<size_t>(MAXDWORD)));
        if (!WriteFile(
                parentInput, curlConfig.data() + offset,
                remaining, &written, NULL) ||
            written == 0) {
            configWritten = false;
            break;
        }
        offset += written;
    }
    CloseHandle(parentInput);

    DWORD waitResult = WaitForSingleObject(process.hProcess, 30000);
    if (waitResult == WAIT_TIMEOUT) {
        TerminateProcess(process.hProcess, ERROR_TIMEOUT);
        WaitForSingleObject(process.hProcess, INFINITE);
    }
    DWORD exitCode = 1;
    GetExitCodeProcess(process.hProcess, &exitCode);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    if (!configWritten || waitResult != WAIT_OBJECT_0 || exitCode != 0) {
        printCurlErrorOutput(curlOutputPath);
    }
    DeleteFileA(curlOutputPath);
    DeleteFileA(payloadPath.c_str());

    if (!configWritten) {
        error = "Gagal memberikan konfigurasi Brevo kepada curl.exe.";
        return false;
    }
    if (waitResult != WAIT_OBJECT_0) {
        error = "Waktu pengiriman email OTP habis.";
        return false;
    }
    if (exitCode != 0) {
        error = "curl.exe gagal mengirim email verifikasi melalui Brevo (exit code " +
            std::to_string(exitCode) + ").";
        return false;
    }
    return true;
#else
    char configTemplate[] = "/tmp/dayflow-curl-config-XXXXXX";
    int configFile = mkstemp(configTemplate);
    if (configFile < 0) {
        unlink(payloadPath.c_str());
        error = "Tidak dapat membuat konfigurasi sementara curl.";
        return false;
    }
    const std::string configPath = configTemplate;
    size_t configOffset = 0;
    bool configWritten = true;
    while (configOffset < curlConfig.size()) {
        ssize_t written = write(
            configFile, curlConfig.data() + configOffset,
            curlConfig.size() - configOffset);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            configWritten = false;
            break;
        }
        configOffset += static_cast<size_t>(written);
    }
    if (close(configFile) != 0) {
        configWritten = false;
    }
    if (!configWritten) {
        unlink(configPath.c_str());
        unlink(payloadPath.c_str());
        error = "Gagal menyimpan konfigurasi sementara curl.";
        return false;
    }

    char outputTemplate[] = "/tmp/dayflow-curl-output-XXXXXX";
    int outputFile = mkstemp(outputTemplate);
    if (outputFile < 0) {
        unlink(configPath.c_str());
        unlink(payloadPath.c_str());
        error = "Tidak dapat membuat file output sementara curl.";
        return false;
    }
    const std::string outputPath = outputTemplate;

    const std::string payloadArgument = "@" + payloadPath;
    char* arguments[] = {
        const_cast<char*>("curl"),
        const_cast<char*>("-s"),
        const_cast<char*>("-S"),
        const_cast<char*>("-f"),
        const_cast<char*>("--connect-timeout"),
        const_cast<char*>("15"),
        const_cast<char*>("--max-time"),
        const_cast<char*>("25"),
        const_cast<char*>("-X"),
        const_cast<char*>("POST"),
        const_cast<char*>("--config"),
        const_cast<char*>(configPath.c_str()),
        const_cast<char*>("--data-binary"),
        const_cast<char*>(payloadArgument.c_str()),
        NULL
    };
    posix_spawn_file_actions_t actions;
    int actionsResult = posix_spawn_file_actions_init(&actions);
    const bool actionsInitialized = actionsResult == 0;
    if (actionsResult == 0) {
        actionsResult = posix_spawn_file_actions_adddup2(
            &actions, outputFile, STDOUT_FILENO);
    }
    if (actionsResult == 0) {
        actionsResult = posix_spawn_file_actions_adddup2(
            &actions, outputFile, STDERR_FILENO);
    }
    if (actionsResult == 0) {
        actionsResult = posix_spawn_file_actions_addclose(&actions, outputFile);
    }
    pid_t child = -1;
    if (actionsResult == 0) {
        actionsResult = posix_spawnp(
            &child, "curl", &actions, NULL, arguments, environ);
    }
    if (actionsInitialized) {
        posix_spawn_file_actions_destroy(&actions);
    }
    close(outputFile);
    int exitStatus = -1;
    if (actionsResult != 0) {
        error = "Tidak dapat menjalankan curl.";
    } else {
        pid_t waited;
        do {
            waited = waitpid(child, &exitStatus, 0);
        } while (waited < 0 && errno == EINTR);
        if (waited < 0) {
            error = "Tidak dapat menunggu proses curl.";
        }
    }

    const bool requestSucceeded =
        actionsResult == 0 && WIFEXITED(exitStatus) &&
        WEXITSTATUS(exitStatus) == 0;
    if (!requestSucceeded) {
        printCurlErrorOutput(outputPath);
    }
    unlink(outputPath.c_str());
    unlink(configPath.c_str());
    unlink(payloadPath.c_str());

    if (actionsResult != 0 || (actionsResult == 0 && !WIFEXITED(exitStatus))) {
        if (error.empty()) {
            error = "Proses curl berhenti sebelum pengiriman email selesai.";
        }
        return false;
    }
    if (!requestSucceeded) {
        error = "curl gagal mengirim email verifikasi melalui Brevo.";
        return false;
    }
    return true;
#endif
}

bool sendOtpEmail(
    const std::string& name,
    const std::string& recipient,
    const std::string& code,
    std::string& error) {
    const std::string htmlContent =
        "<html><body><p>Kode verifikasi DayFlow Anda: <strong>" +
        code +
        "</strong></p><p>Kode ini berlaku selama 5 menit.</p></body></html>";
    return sendBrevoEmail(
        name, recipient, "Kode Verifikasi OTP DayFlow", htmlContent, error);
}

std::string joinPath(const std::string& left, const std::string& right) {
#ifdef _WIN32
    if (left.empty()) {
        return right;
    }
    char last = left[left.size() - 1];
    if (last == '\\' || last == '/') {
        return left + right;
    }
    return left + "\\" + right;
#else
    return (std::filesystem::path(left) / right).string();
#endif
}

std::string parentPath(const std::string& path) {
#ifdef _WIN32
    std::string::size_type separator = path.find_last_of("\\/");
    if (separator == std::string::npos) {
        return "";
    }
    if (separator == 0) {
        return path.substr(0, 1);
    }
    return path.substr(0, separator);
#else
    return std::filesystem::path(path).parent_path().string();
#endif
}

bool isDirectory(const std::string& path) {
#ifdef _WIN32
    DWORD attributes = GetFileAttributesA(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
        (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
#else
    std::error_code error;
    return std::filesystem::is_directory(path, error) && !error;
#endif
}

bool ensureDirectoryExists(const std::string& path) {
#ifdef _WIN32
    if (path.empty() || path == parentPath(path)) {
        return false;
    }
    if (isDirectory(path)) {
        return true;
    }

    const std::string parent = parentPath(path);
    if (!parent.empty() && !isDirectory(parent) &&
        !ensureDirectoryExists(parent)) {
        return false;
    }
    if (CreateDirectoryA(path.c_str(), NULL)) {
        return true;
    }
    return GetLastError() == ERROR_ALREADY_EXISTS && isDirectory(path);
#else
    if (path.empty()) {
        return false;
    }
    std::error_code error;
    if (std::filesystem::is_directory(path, error)) {
        return true;
    }
    error.clear();
    return std::filesystem::create_directories(path, error) ||
        (!error && isDirectory(path));
#endif
}

bool removeFile(const std::string& path) {
#ifdef _WIN32
    return DeleteFileA(path.c_str()) != 0;
#else
    return unlink(path.c_str()) == 0;
#endif
}

std::string currentDirectory() {
#ifdef _WIN32
    char path[MAX_PATH];
    DWORD length = GetCurrentDirectoryA(MAX_PATH, path);
    return length > 0 && length < MAX_PATH ? std::string(path, length) : ".";
#else
    std::error_code error;
    const std::filesystem::path path = std::filesystem::current_path(error);
    return error ? "." : path.string();
#endif
}

std::string executableDirectory() {
#ifdef _WIN32
    char path[MAX_PATH];
    DWORD length = GetModuleFileNameA(NULL, path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return "";
    }
    return parentPath(std::string(path, length));
#else
    return currentDirectory();
#endif
}

std::string findProjectRoot() {
    std::vector<std::string> candidates;
    candidates.push_back(currentDirectory());
    std::string executable = executableDirectory();
    if (!executable.empty()) {
        candidates.push_back(executable);
    }

    for (size_t candidateIndex = 0;
         candidateIndex < candidates.size();
         ++candidateIndex) {
        std::string candidate = candidates[candidateIndex];
        for (int depth = 0; depth < 8 && !candidate.empty(); ++depth) {
            if (isDirectory(joinPath(candidate, "database"))) {
                return candidate;
            }
            std::string parent = parentPath(candidate);
            if (parent == candidate) {
                break;
            }
            candidate = parent;
        }
    }
    return currentDirectory();
}

bool readFile(const std::string& path, std::string& contents) {
    std::ifstream file(path.c_str(), std::ios::in | std::ios::binary);
    if (!file) {
        return false;
    }
    std::ostringstream buffer;
    buffer << file.rdbuf();
    contents = buffer.str();
    return file.good() || file.eof();
}

Statement prepareStatement(
    sqlite3* database,
    const std::string& sql) {
    sqlite3_stmt* raw = NULL;
    int result = sqlite3_prepare_v2(
        database, sql.c_str(), -1, &raw, NULL);
    if (result != SQLITE_OK) {
        std::cerr << "SQLite prepare failed: "
                  << sqlite3_errmsg(database) << std::endl;
    }
    return Statement(raw, &sqlite3_finalize);
}

bool bindText(
    sqlite3_stmt* statement,
    int index,
    const std::string& value) {
    return sqlite3_bind_text(
        statement, index, value.c_str(),
        static_cast<int>(value.size()), SQLITE_TRANSIENT) == SQLITE_OK;
}

std::string columnText(sqlite3_stmt* statement, int column) {
    const unsigned char* value = sqlite3_column_text(statement, column);
    return value == NULL
        ? std::string()
        : std::string(reinterpret_cast<const char*>(value));
}

void sendJson(
    httplib::Response& response,
    int status,
    const json& body) {
    response.status = status;
    response.set_content(body.dump(), "application/json; charset=utf-8");
}

void sendError(
    httplib::Response& response,
    int status,
    const std::string& message) {
    sendJson(response, status, json{{"error", message}});
}

bool parseJsonBody(
    const httplib::Request& request,
    httplib::Response& response,
    json& body) {
    try {
        body = json::parse(request.body);
    } catch (const json::parse_error&) {
        sendError(response, 400, "Body harus berupa JSON yang valid.");
        return false;
    }
    if (!body.is_object()) {
        sendError(response, 400, "Body JSON harus berupa object.");
        return false;
    }
    return true;
}

bool stringField(
    const json& body,
    const char* key,
    std::string& value,
    bool required = true) {
    json::const_iterator field = body.find(key);
    if (field == body.end()) {
        return !required;
    }
    if (!field->is_string()) {
        return false;
    }
    value = field->get<std::string>();
    return true;
}

struct User {
    sqlite3_int64 id;
    std::string name;
    std::string email;
    std::string passwordHash;
    std::string role;
    std::string avatarUrl;
    std::string lastNameChangeAt;
};

json publicUser(const User& user) {
    return json{
        {"id", user.id},
        {"nama", user.name},
        {"email", user.email},
        {"role", user.role},
        {"avatar_url", user.avatarUrl},
        {"last_name_change_at", user.lastNameChangeAt}
    };
}

json sessionResponse(const User& user, const std::string& token) {
    return json{
        {"session_token", token},
        {"token", token},
        {"user", publicUser(user)}
    };
}

bool createSession(
    const User& user,
    std::string& token) {
    Session session = {user.id, user.name, user.email, user.role};
    for (int attempt = 0; attempt < 3; ++attempt) {
        token = createToken();
        if (token.empty()) {
            return false;
        }
        std::lock_guard<std::mutex> lock(g_sessionsMutex);
        if (g_sessions.find(token) == g_sessions.end()) {
            g_sessions[token] = session;
            return true;
        }
    }
    return false;
}

std::string bearerToken(const httplib::Request& request) {
    std::string header = request.get_header_value("Authorization");
    if (header.compare(0, 7, "Bearer ") != 0 ||
        header.size() <= 7 || header.size() > 256) {
        return "";
    }
    return header.substr(7);
}

bool requireSession(
    const httplib::Request& request,
    httplib::Response& response,
    Session& session,
    const std::string& requiredRole = "") {
    std::string token = bearerToken(request);
    if (token.empty()) {
        sendError(response, 401, "Sesi login diperlukan.");
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_sessionsMutex);
        std::map<std::string, Session>::const_iterator found =
            g_sessions.find(token);
        if (found == g_sessions.end()) {
            sendError(response, 401, "Sesi tidak valid atau telah berakhir.");
            return false;
        }
        session = found->second;
    }

    if (!requiredRole.empty() && session.role != requiredRole) {
        sendError(response, 403, "Akses tidak diizinkan untuk role ini.");
        return false;
    }
    return true;
}

void revokeUserSessions(sqlite3_int64 userId) {
    std::lock_guard<std::mutex> lock(g_sessionsMutex);
    for (std::map<std::string, Session>::iterator session = g_sessions.begin();
         session != g_sessions.end();) {
        if (session->second.userId == userId) {
            session = g_sessions.erase(session);
        } else {
            ++session;
        }
    }
}

bool ensureColumnExists(
    const std::string& table,
    const std::string& column,
    const std::string& definition) {
    Statement columns = prepareStatement(
        g_database, "PRAGMA table_info(" + table + ")");
    if (!columns) {
        return false;
    }

    bool found = false;
    int step = SQLITE_OK;
    while ((step = sqlite3_step(columns.get())) == SQLITE_ROW) {
        if (columnText(columns.get(), 1) == column) {
            found = true;
            break;
        }
    }
    if (step != SQLITE_ROW && step != SQLITE_DONE) {
        std::cerr << "Gagal memeriksa kolom " << table << "."
                  << column << ": " << sqlite3_errmsg(g_database)
                  << std::endl;
        return false;
    }
    if (found) {
        return true;
    }

    const std::string alter =
        "ALTER TABLE " + table + " ADD COLUMN " + column + " " + definition;
    char* error = NULL;
    if (sqlite3_exec(g_database, alter.c_str(), NULL, NULL, &error) !=
        SQLITE_OK) {
        std::cerr << "Gagal menambahkan kolom " << table << "." << column
                  << ": "
                  << (error == NULL ? sqlite3_errmsg(g_database) : error)
                  << std::endl;
        sqlite3_free(error);
        return false;
    }
    return true;
}

bool initializeDatabase(const std::string& root) {
    std::string databaseDirectory = joinPath(root, "database");
    if (!ensureDirectoryExists(databaseDirectory)) {
        std::cerr << "Tidak dapat membuat direktori database: "
                  << databaseDirectory << std::endl;
        return false;
    }

    g_avatarDirectory = joinPath(
        joinPath(databaseDirectory, "uploads"), "avatars");
    if (!ensureDirectoryExists(g_avatarDirectory)) {
        std::cerr << "Tidak dapat membuat direktori avatar: "
                  << g_avatarDirectory << std::endl;
        return false;
    }

    std::string databasePath = joinPath(databaseDirectory, "dayflow.db");
    g_databasePath = databasePath;
    if (sqlite3_open(databasePath.c_str(), &g_database) != SQLITE_OK) {
        std::cerr << "Tidak dapat membuka SQLite database: "
                  << (g_database == NULL ? "unknown error"
                                         : sqlite3_errmsg(g_database))
                  << std::endl;
        return false;
    }

    sqlite3_busy_timeout(g_database, 5000);
    char* error = NULL;
    int result = sqlite3_exec(
        g_database,
        "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;",
        NULL, NULL, &error);
    if (result != SQLITE_OK) {
        std::cerr << "SQLite initialization failed: "
                  << (error == NULL ? sqlite3_errmsg(g_database) : error)
                  << std::endl;
        sqlite3_free(error);
        return false;
    }

    std::string schema;
    std::string schemaPath = joinPath(databaseDirectory, "schema.sql");
    if (!readFile(schemaPath, schema)) {
        const std::string bundledSchemaPath = joinPath(root, "schema.sql");
        if (!readFile(bundledSchemaPath, schema)) {
            std::cerr << "Tidak dapat membaca schema SQLite dari "
                      << schemaPath << " atau " << bundledSchemaPath
                      << std::endl;
            return false;
        }
    }
    result = sqlite3_exec(g_database, schema.c_str(), NULL, NULL, &error);
    if (result != SQLITE_OK) {
        std::cerr << "Schema SQLite gagal dijalankan: "
                  << (error == NULL ? sqlite3_errmsg(g_database) : error)
                  << std::endl;
        sqlite3_free(error);
        return false;
    }

    if (!ensureColumnExists("users", "last_login_at", "TEXT DEFAULT ''") ||
        !ensureColumnExists("users", "avatar_url", "TEXT DEFAULT ''") ||
        !ensureColumnExists(
            "users", "last_name_change_at", "TEXT DEFAULT ''") ||
        !ensureColumnExists("tasks", "reminder_sent", "INTEGER DEFAULT 0") ||
        !ensureColumnExists(
            "activities", "reminder_sent", "INTEGER DEFAULT 0")) {
        return false;
    }

    std::string adminHash;
    if (!hashPassword(kAdminPassword, adminHash)) {
        std::cerr << "Windows CNG password hashing is unavailable." << std::endl;
        return false;
    }

    Statement seed = prepareStatement(
        g_database,
        "INSERT OR IGNORE INTO users (nama, email, password, role) "
        "VALUES (?, ?, ?, 'admin')");
    if (!seed ||
        !bindText(seed.get(), 1, "DayFlow Administrator") ||
        !bindText(seed.get(), 2, kAdminEmail) ||
        !bindText(seed.get(), 3, adminHash) ||
        sqlite3_step(seed.get()) != SQLITE_DONE) {
        std::cerr << "Gagal membuat akun admin awal: "
                  << sqlite3_errmsg(g_database) << std::endl;
        return false;
    }

    seed.reset();
    Statement existingAdmin = prepareStatement(
        g_database,
        "SELECT id, password, role FROM users WHERE email = ? LIMIT 1");
    if (!existingAdmin ||
        !bindText(existingAdmin.get(), 1, kAdminEmail)) {
        std::cerr << "Gagal memeriksa akun admin awal: "
                  << sqlite3_errmsg(g_database) << std::endl;
        return false;
    }

    int adminStep = sqlite3_step(existingAdmin.get());
    if (adminStep == SQLITE_ROW &&
        columnText(existingAdmin.get(), 2) == "admin" &&
        verifyPassword(
            kPreviousAdminPassword,
            columnText(existingAdmin.get(), 1))) {
        sqlite3_int64 adminId =
            sqlite3_column_int64(existingAdmin.get(), 0);
        existingAdmin.reset();
        Statement migrateAdmin = prepareStatement(
            g_database, "UPDATE users SET password = ? WHERE id = ?");
        if (!migrateAdmin ||
            !bindText(migrateAdmin.get(), 1, adminHash) ||
            sqlite3_bind_int64(migrateAdmin.get(), 2, adminId) != SQLITE_OK ||
            sqlite3_step(migrateAdmin.get()) != SQLITE_DONE) {
            std::cerr << "Gagal memperbarui password admin awal: "
                      << sqlite3_errmsg(g_database) << std::endl;
            return false;
        }
    } else if (adminStep != SQLITE_ROW && adminStep != SQLITE_DONE) {
        std::cerr << "Gagal membaca akun admin awal: "
                  << sqlite3_errmsg(g_database) << std::endl;
        return false;
    }

    std::cout << "SQLite database: " << databasePath << std::endl;
    return true;
}

bool readCredentials(
    const json& body,
    httplib::Response& response,
    std::string& email,
    std::string& password) {
    if (!stringField(body, "email", email) ||
        !stringField(body, "password", password)) {
        sendError(response, 400, "Email dan password wajib berupa teks.");
        return false;
    }

    email = normalizeEmail(email);
    if (!validEmail(email) || password.empty() || password.size() > 4096) {
        sendError(response, 400, "Email atau password tidak valid.");
        return false;
    }
    return true;
}

std::string rateLimitKey(
    const std::string& clientAddress,
    const std::string& email) {
    return clientAddress + '\n' + email;
}

bool reserveRateLimitAttempt(
    std::map<std::string, RateLimitWindow>& limits,
    const std::string& key,
    unsigned int maximumAttempts,
    int& waitSeconds) {
    std::chrono::steady_clock::time_point now =
        std::chrono::steady_clock::now();
    waitSeconds = 0;
    std::lock_guard<std::mutex> lock(g_rateLimitMutex);

    for (std::map<std::string, RateLimitWindow>::iterator entry =
             limits.begin();
         entry != limits.end();) {
        if (now - entry->second.startedAt >= kRateLimitWindow) {
            entry = limits.erase(entry);
        } else {
            ++entry;
        }
    }

    std::map<std::string, RateLimitWindow>::iterator entry =
        limits.find(key);
    if (entry == limits.end()) {
        limits[key] = RateLimitWindow{1, now};
        return true;
    }
    if (entry->second.attempts >= maximumAttempts) {
        long long remainingMilliseconds =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                kRateLimitWindow - (now - entry->second.startedAt)).count();
        waitSeconds = static_cast<int>(
            std::max<long long>(1, (remainingMilliseconds + 999) / 1000));
        return false;
    }

    ++entry->second.attempts;
    return true;
}

void resetRateLimitAttempt(
    std::map<std::string, RateLimitWindow>& limits,
    const std::string& key) {
    std::lock_guard<std::mutex> lock(g_rateLimitMutex);
    limits.erase(key);
}

std::string waitDurationMessage(int waitSeconds) {
    int minutes = waitSeconds / 60;
    int seconds = waitSeconds % 60;
    return std::to_string(minutes) + " menit " +
        std::to_string(seconds) + " detik";
}

void handleLogin(
    const httplib::Request& request,
    httplib::Response& response,
    bool adminPortal) {
    json body;
    std::string email;
    std::string password;
    if (!parseJsonBody(request, response, body) ||
        !readCredentials(body, response, email, password)) {
        return;
    }

    const std::string limitKey = rateLimitKey(request.remote_addr, email);
    int waitSeconds = 0;
    if (!reserveRateLimitAttempt(
            g_loginRateLimits, limitKey, kMaxLoginAttempts, waitSeconds)) {
        sendError(
            response, 429,
            "Terlalu banyak percobaan login. Coba lagi dalam " +
                waitDurationMessage(waitSeconds) + ".");
        return;
    }

    User user;
    bool foundUser = false;
    {
        std::lock_guard<std::mutex> lock(g_databaseMutex);
        Statement query = prepareStatement(
            g_database,
            "SELECT id, nama, email, password, role, avatar_url, "
            "last_name_change_at FROM users "
            "WHERE email = ? LIMIT 1");
        if (!query || !bindText(query.get(), 1, email)) {
            sendError(response, 500, "Tidak dapat memeriksa akun.");
            return;
        }
        int step = sqlite3_step(query.get());
        if (step == SQLITE_ROW) {
            user.id = sqlite3_column_int64(query.get(), 0);
            user.name = columnText(query.get(), 1);
            user.email = columnText(query.get(), 2);
            user.passwordHash = columnText(query.get(), 3);
            user.role = columnText(query.get(), 4);
            user.avatarUrl = columnText(query.get(), 5);
            user.lastNameChangeAt = columnText(query.get(), 6);
            foundUser = true;
        } else if (step != SQLITE_DONE) {
            std::cerr << "Login query failed: "
                      << sqlite3_errmsg(g_database) << std::endl;
            sendError(response, 500, "Tidak dapat memeriksa akun.");
            return;
        }
    }

    if (!foundUser || !verifyPassword(password, user.passwordHash)) {
        sendError(response, 401, "Email atau password salah.");
        return;
    }

    if (adminPortal && user.role != "admin") {
        sendError(response, 403, "Portal ini hanya untuk administrator.");
        return;
    }
    if (!adminPortal && user.role == "admin") {
        sendError(
            response, 403,
            "Akun admin harus masuk melalui portal administrator.");
        return;
    }

    {
        std::lock_guard<std::mutex> lock(g_databaseMutex);
        Statement update = prepareStatement(
            g_database,
            "UPDATE users SET last_login_at = datetime('now', 'localtime') "
            "WHERE id = ?");
        if (!update ||
            sqlite3_bind_int64(update.get(), 1, user.id) != SQLITE_OK ||
            sqlite3_step(update.get()) != SQLITE_DONE ||
            sqlite3_changes(g_database) != 1) {
            sendError(response, 500, "Tidak dapat mencatat login terakhir.");
            return;
        }
    }

    std::string token;
    if (!createSession(user, token)) {
        sendError(response, 500, "Tidak dapat membuat sesi login.");
        return;
    }
    resetRateLimitAttempt(g_loginRateLimits, limitKey);
    user.passwordHash.clear();
    sendJson(response, 200, sessionResponse(user, token));
}

bool validDate(const std::string& value) {
    if (value.size() != 10 || value[4] != '-' || value[7] != '-') {
        return false;
    }
    for (size_t index = 0; index < value.size(); ++index) {
        if (index != 4 && index != 7 &&
            !std::isdigit(static_cast<unsigned char>(value[index]))) {
            return false;
        }
    }

    int year = std::atoi(value.substr(0, 4).c_str());
    int month = std::atoi(value.substr(5, 2).c_str());
    int day = std::atoi(value.substr(8, 2).c_str());
    if (year < 1900 || month < 1 || month > 12 || day < 1) {
        return false;
    }
    static const int monthDays[] =
        {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int maximumDay = monthDays[month - 1];
    bool leapYear = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    if (month == 2 && leapYear) {
        maximumDay = 29;
    }
    return day <= maximumDay;
}

bool validTime(const std::string& value) {
    if (value.size() != 5 || value[2] != ':') {
        return false;
    }
    if (!std::isdigit(static_cast<unsigned char>(value[0])) ||
        !std::isdigit(static_cast<unsigned char>(value[1])) ||
        !std::isdigit(static_cast<unsigned char>(value[3])) ||
        !std::isdigit(static_cast<unsigned char>(value[4]))) {
        return false;
    }
    int hour = std::atoi(value.substr(0, 2).c_str());
    int minute = std::atoi(value.substr(3, 2).c_str());
    return hour >= 0 && hour <= 23 && minute >= 0 && minute <= 59;
}

bool readStatus(
    const json& body,
    httplib::Response& response,
    int& status) {
    status = 0;
    json::const_iterator field = body.find("status");
    if (field == body.end()) {
        return true;
    }
    if (field->is_boolean()) {
        status = field->get<bool>() ? 1 : 0;
    } else if (field->is_number_unsigned()) {
        unsigned long long value = field->get<unsigned long long>();
        if (value > 1) {
            sendError(response, 400, "Status harus 0 atau 1.");
            return false;
        }
        status = static_cast<int>(value);
    } else if (field->is_number_integer()) {
        long long value = field->get<long long>();
        if (value < 0 || value > 1) {
            sendError(response, 400, "Status harus 0 atau 1.");
            return false;
        }
        status = static_cast<int>(value);
    } else {
        sendError(response, 400, "Status harus 0 atau 1.");
        return false;
    }
    return true;
}

struct ActivityInput {
    std::string title;
    std::string description;
    std::string date;
    std::string start;
    std::string end;
    int status;
};

bool readActivityInput(
    const json& body,
    httplib::Response& response,
    ActivityInput& activity) {
    if (!stringField(body, "title", activity.title) ||
        !stringField(body, "description", activity.description, false) ||
        !stringField(body, "date", activity.date) ||
        !stringField(body, "start", activity.start) ||
        !stringField(body, "end", activity.end)) {
        sendError(response, 400, "Data aktivitas tidak lengkap atau tidak valid.");
        return false;
    }

    activity.title = trim(activity.title);
    activity.description = trim(activity.description);
    if (activity.title.empty() || activity.title.size() > 200 ||
        activity.description.size() > 2000 ||
        !validDate(activity.date) ||
        !validTime(activity.start) ||
        !validTime(activity.end) ||
        activity.start >= activity.end) {
        sendError(response, 400, "Periksa nama, tanggal, dan waktu aktivitas.");
        return false;
    }

    return readStatus(body, response, activity.status);
}

bool validDeadline(const std::string& value) {
    return value.size() == 16 && value[10] == 'T' &&
        validDate(value.substr(0, 10)) &&
        validTime(value.substr(11, 5));
}

struct TaskInput {
    std::string title;
    std::string description;
    std::string priority;
    std::string deadline;
    int status;
};

bool readTaskInput(
    const json& body,
    httplib::Response& response,
    TaskInput& task) {
    if (!stringField(body, "title", task.title) ||
        !stringField(body, "description", task.description, false) ||
        !stringField(body, "priority", task.priority) ||
        !stringField(body, "deadline", task.deadline)) {
        sendError(response, 400, "Data tugas tidak lengkap atau tidak valid.");
        return false;
    }

    task.title = trim(task.title);
    task.description = trim(task.description);
    if (task.title.empty() || task.title.size() > 200 ||
        task.description.size() > 2000 ||
        (task.priority != "Tinggi" &&
         task.priority != "Sedang" &&
         task.priority != "Rendah") ||
        !validDeadline(task.deadline)) {
        sendError(response, 400, "Periksa nama, prioritas, dan deadline tugas.");
        return false;
    }
    return readStatus(body, response, task.status);
}

int checkOverlap(
    sqlite3_int64 userId,
    const ActivityInput& activity,
    sqlite3_int64 exceptId) {
    std::string sql =
        "SELECT id FROM activities WHERE user_id = ? AND activity_date = ? "
        "AND start_time < ? AND end_time > ?";
    if (exceptId > 0) {
        sql += " AND id <> ?";
    }
    sql += " LIMIT 1";

    Statement query = prepareStatement(g_database, sql);
    if (!query ||
        sqlite3_bind_int64(query.get(), 1, userId) != SQLITE_OK ||
        !bindText(query.get(), 2, activity.date) ||
        !bindText(query.get(), 3, activity.end) ||
        !bindText(query.get(), 4, activity.start) ||
        (exceptId > 0 &&
         sqlite3_bind_int64(query.get(), 5, exceptId) != SQLITE_OK)) {
        return -1;
    }
    int step = sqlite3_step(query.get());
    if (step == SQLITE_ROW) {
        return 1;
    }
    return step == SQLITE_DONE ? 0 : -1;
}

json activityFromRow(sqlite3_stmt* statement) {
    return json{
        {"id", sqlite3_column_int64(statement, 0)},
        {"user_id", sqlite3_column_int64(statement, 1)},
        {"title", columnText(statement, 2)},
        {"description", columnText(statement, 3)},
        {"date", columnText(statement, 4)},
        {"start", columnText(statement, 5)},
        {"end", columnText(statement, 6)},
        {"status", sqlite3_column_int(statement, 7)},
        {"created_at", columnText(statement, 8)}
    };
}

json taskFromRow(sqlite3_stmt* statement) {
    return json{
        {"id", sqlite3_column_int64(statement, 0)},
        {"user_id", sqlite3_column_int64(statement, 1)},
        {"title", columnText(statement, 2)},
        {"description", columnText(statement, 3)},
        {"priority", columnText(statement, 4)},
        {"deadline", columnText(statement, 5)},
        {"status", sqlite3_column_int(statement, 6)},
        {"created_at", columnText(statement, 7)}
    };
}

std::string escapeHtml(const std::string& value) {
    std::string escaped;
    escaped.reserve(value.size());
    for (size_t index = 0; index < value.size(); ++index) {
        switch (value[index]) {
        case '&':
            escaped += "&amp;";
            break;
        case '<':
            escaped += "&lt;";
            break;
        case '>':
            escaped += "&gt;";
            break;
        case '"':
            escaped += "&quot;";
            break;
        case '\'':
            escaped += "&#39;";
            break;
        default:
            escaped.push_back(value[index]);
            break;
        }
    }
    return escaped;
}

struct DueReminder {
    bool isTask;
    sqlite3_int64 id;
    std::string name;
    std::string email;
    std::string title;
    std::string dueAt;
};

bool loadDueReminders(std::vector<DueReminder>& reminders) {
    std::lock_guard<std::mutex> lock(g_databaseMutex);
    Statement query = prepareStatement(
        g_database,
        "SELECT reminder_type, id, nama, email, title, due_at FROM ("
        "SELECT 'task' AS reminder_type, t.id, u.nama, u.email, t.title, "
        "replace(t.deadline, 'T', ' ') AS due_at "
        "FROM tasks t JOIN users u ON u.id = t.user_id "
        "WHERE t.status = 0 AND t.reminder_sent = 0 "
        "UNION ALL "
        "SELECT 'activity' AS reminder_type, a.id, u.nama, u.email, a.title, "
        "a.activity_date || ' ' || a.start_time AS due_at "
        "FROM activities a JOIN users u ON u.id = a.user_id "
        "WHERE a.status = 0 AND a.reminder_sent = 0"
        ") AS due_items "
        "WHERE datetime(due_at) >= datetime('now', 'localtime') "
        "AND datetime(due_at) <= datetime('now', 'localtime', '+60 minutes') "
        "ORDER BY datetime(due_at)");
    if (!query) {
        return false;
    }

    int step = SQLITE_OK;
    while ((step = sqlite3_step(query.get())) == SQLITE_ROW) {
        DueReminder reminder;
        reminder.isTask = columnText(query.get(), 0) == "task";
        reminder.id = sqlite3_column_int64(query.get(), 1);
        reminder.name = columnText(query.get(), 2);
        reminder.email = columnText(query.get(), 3);
        reminder.title = columnText(query.get(), 4);
        reminder.dueAt = columnText(query.get(), 5);
        reminders.push_back(reminder);
    }
    if (step != SQLITE_DONE) {
        std::cerr << "Gagal memeriksa deadline pengingat: "
                  << sqlite3_errmsg(g_database) << std::endl;
        return false;
    }
    return true;
}

bool markReminderSent(const DueReminder& reminder) {
    std::lock_guard<std::mutex> lock(g_databaseMutex);
    const std::string sql = reminder.isTask
        ? "UPDATE tasks SET reminder_sent = 1 "
          "WHERE id = ? AND status = 0 AND reminder_sent = 0 "
          "AND replace(deadline, 'T', ' ') = ?"
        : "UPDATE activities SET reminder_sent = 1 "
          "WHERE id = ? AND status = 0 AND reminder_sent = 0 "
          "AND (activity_date || ' ' || start_time) = ?";
    Statement update = prepareStatement(g_database, sql);
    return update &&
        sqlite3_bind_int64(update.get(), 1, reminder.id) == SQLITE_OK &&
        bindText(update.get(), 2, reminder.dueAt) &&
        sqlite3_step(update.get()) == SQLITE_DONE;
}

bool reminderStopRequested() {
    std::lock_guard<std::mutex> lock(g_reminderMutex);
    return g_reminderStopRequested;
}

void sendDueReminders() {
    std::vector<DueReminder> reminders;
    if (!loadDueReminders(reminders)) {
        return;
    }

    for (size_t index = 0; index < reminders.size(); ++index) {
        if (reminderStopRequested()) {
            return;
        }
        const DueReminder& reminder = reminders[index];
        const std::string itemType =
            reminder.isTask ? "tugas" : "aktivitas";
        const std::string subject =
            "Pengingat DayFlow: " + reminder.title;
        const std::string htmlContent =
            "<html><body><p>Halo " + escapeHtml(reminder.name) +
            ",</p><p>" + (reminder.isTask ? "Tugas" : "Aktivitas") +
            " <strong>" + escapeHtml(reminder.title) +
            "</strong> akan segera tiba pada " +
            escapeHtml(reminder.dueAt) +
            ".</p></body></html>";
        std::string error;
        if (!sendBrevoEmail(
                reminder.name, reminder.email, subject, htmlContent, error)) {
            std::cerr << "Pengiriman pengingat " << itemType << " "
                      << reminder.id << " gagal: " << error << std::endl;
            continue;
        }
        if (!markReminderSent(reminder)) {
            std::cerr << "Pengingat " << itemType << " " << reminder.id
                      << " terkirim tetapi statusnya gagal diperbarui."
                      << std::endl;
        }
    }
}

void reminderWorker() {
    while (true) {
        sendDueReminders();

        std::unique_lock<std::mutex> lock(g_reminderMutex);
        if (g_reminderCondition.wait_for(
                lock, std::chrono::seconds(60),
                []() { return g_reminderStopRequested; })) {
            return;
        }
    }
}

void startReminderWorker() {
    {
        std::lock_guard<std::mutex> lock(g_reminderMutex);
        g_reminderStopRequested = false;
    }
    g_reminderThread = std::thread(reminderWorker);
}

void requestReminderWorkerStop() {
    {
        std::lock_guard<std::mutex> lock(g_reminderMutex);
        g_reminderStopRequested = true;
    }
    g_reminderCondition.notify_all();
}

void stopReminderWorker() {
    requestReminderWorkerStop();
    if (g_reminderThread.joinable()) {
        g_reminderThread.join();
    }
}

#ifdef _WIN32
BOOL WINAPI handleServerConsoleControl(DWORD controlType) {
    if (controlType != CTRL_C_EVENT &&
        controlType != CTRL_BREAK_EVENT &&
        controlType != CTRL_CLOSE_EVENT &&
        controlType != CTRL_SHUTDOWN_EVENT) {
        return FALSE;
    }

    requestReminderWorkerStop();
    std::lock_guard<std::mutex> lock(g_activeServerMutex);
    if (g_activeServer != NULL) {
        g_activeServer->stop();
    }
    return TRUE;
}
#else
void handleServerTerminationSignal(int) {
    g_terminationSignal = 1;
}
#endif

bool reserveOtpRequest(
    const std::string& email,
    httplib::Response& response,
    std::chrono::steady_clock::time_point& requestedAt) {
    requestedAt = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(g_pendingOtpsMutex);

    for (std::map<std::string, PendingOtp>::iterator pending =
             g_pendingOtps.begin();
         pending != g_pendingOtps.end();) {
        if (pending->second.expiresAt <= requestedAt) {
            pending = g_pendingOtps.erase(pending);
        } else {
            ++pending;
        }
    }
    for (std::map<std::string, std::chrono::steady_clock::time_point>::iterator
             sent = g_otpLastSent.begin();
         sent != g_otpLastSent.end();) {
        if (requestedAt - sent->second >= std::chrono::minutes(10)) {
            sent = g_otpLastSent.erase(sent);
        } else {
            ++sent;
        }
    }

    std::map<std::string, std::chrono::steady_clock::time_point>::const_iterator
        previous = g_otpLastSent.find(email);
    if (previous != g_otpLastSent.end() &&
        requestedAt - previous->second < std::chrono::seconds(60)) {
        long long remainingMilliseconds =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::seconds(60) -
                (requestedAt - previous->second)).count();
        int waitSeconds = static_cast<int>(
            std::max<long long>(1, (remainingMilliseconds + 999) / 1000));
        sendError(
            response, 429,
            "Tunggu " + waitDurationMessage(waitSeconds) +
                " sebelum meminta kode OTP berikutnya.");
        return false;
    }
    g_otpLastSent[email] = requestedAt;
    return true;
}

void releaseOtpRequest(
    const std::string& email,
    const std::chrono::steady_clock::time_point& requestedAt) {
    std::lock_guard<std::mutex> lock(g_pendingOtpsMutex);
    std::map<std::string, std::chrono::steady_clock::time_point>::iterator
        sent = g_otpLastSent.find(email);
    if (sent != g_otpLastSent.end() && sent->second == requestedAt) {
        g_otpLastSent.erase(sent);
    }
}

size_t utf8CharacterCount(const std::string& value) {
    size_t count = 0;
    for (size_t index = 0; index < value.size(); ++index) {
        if ((static_cast<unsigned char>(value[index]) & 0xc0) != 0x80) {
            ++count;
        }
    }
    return count;
}

bool detectAvatarExtension(
    const std::string& content,
    std::string& extension) {
    const unsigned char* bytes =
        reinterpret_cast<const unsigned char*>(content.data());
    if (content.size() >= 3 &&
        bytes[0] == 0xff && bytes[1] == 0xd8 && bytes[2] == 0xff) {
        extension = ".jpg";
        return true;
    }

    static const unsigned char pngSignature[] = {
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a
    };
    if (content.size() >= sizeof(pngSignature) &&
        std::memcmp(bytes, pngSignature, sizeof(pngSignature)) == 0) {
        extension = ".png";
        return true;
    }

    if (content.size() >= 12 &&
        std::memcmp(bytes, "RIFF", 4) == 0 &&
        std::memcmp(bytes + 8, "WEBP", 4) == 0) {
        extension = ".webp";
        return true;
    }
    return false;
}

bool saveAvatarFile(
    const std::string& content,
    const std::string& extension,
    std::string& filename) {
    for (int attempt = 0; attempt < 4; ++attempt) {
        unsigned char random[16];
        if (!g_crypto.randomBytes(random, sizeof(random))) {
            return false;
        }
        filename = hexEncode(random, sizeof(random)) + extension;
        const std::string path = joinPath(g_avatarDirectory, filename);
#ifdef _WIN32
        HANDLE file = CreateFileA(
            path.c_str(), GENERIC_WRITE, 0, NULL, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL, NULL);
        if (file == INVALID_HANDLE_VALUE) {
            DWORD error = GetLastError();
            if (error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS) {
                continue;
            }
            filename.clear();
            return false;
        }

        DWORD written = 0;
        BOOL writeSucceeded = WriteFile(
            file, content.data(), static_cast<DWORD>(content.size()),
            &written, NULL);
        BOOL closeSucceeded = CloseHandle(file);
        if (!writeSucceeded || !closeSucceeded ||
            written != content.size()) {
            DeleteFileA(path.c_str());
            filename.clear();
            return false;
        }
        return true;
#else
        int file = open(
            path.c_str(), O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
        if (file < 0) {
            if (errno == EEXIST) {
                continue;
            }
            filename.clear();
            return false;
        }

        size_t offset = 0;
        bool writeSucceeded = true;
        while (offset < content.size()) {
            ssize_t written = write(
                file, content.data() + offset, content.size() - offset);
            if (written < 0 && errno == EINTR) {
                continue;
            }
            if (written <= 0) {
                writeSucceeded = false;
                break;
            }
            offset += static_cast<size_t>(written);
        }
        bool closeSucceeded = close(file) == 0;
        if (!writeSucceeded || !closeSucceeded) {
            unlink(path.c_str());
            filename.clear();
            return false;
        }
        return true;
#endif
    }
    filename.clear();
    return false;
}

bool isGeneratedAvatarUrl(const std::string& avatarUrl) {
    const std::string prefix = "/uploads/avatars/";
    if (avatarUrl.compare(0, prefix.size(), prefix) != 0) {
        return false;
    }
    const std::string filename = avatarUrl.substr(prefix.size());
    std::string::size_type dot = filename.find('.');
    if (dot != 32 || (filename.substr(dot) != ".jpg" &&
                      filename.substr(dot) != ".png" &&
                      filename.substr(dot) != ".webp")) {
        return false;
    }
    for (size_t index = 0; index < dot; ++index) {
        const char character = filename[index];
        if (!((character >= '0' && character <= '9') ||
              (character >= 'a' && character <= 'f'))) {
            return false;
        }
    }
    return true;
}

void removeAvatarFile(const std::string& avatarUrl) {
    if (!isGeneratedAvatarUrl(avatarUrl)) {
        return;
    }
    const std::string path = joinPath(
        g_avatarDirectory, avatarUrl.substr(std::string(
            "/uploads/avatars/").size()));
    if (!removeFile(path)) {
#ifdef _WIN32
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) {
#else
        if (errno != ENOENT) {
#endif
            std::cerr << "Tidak dapat menghapus foto profil lama: "
                      << path << std::endl;
        }
    }
}

void updateSessionName(sqlite3_int64 userId, const std::string& name) {
    std::lock_guard<std::mutex> lock(g_sessionsMutex);
    for (std::map<std::string, Session>::iterator session = g_sessions.begin();
         session != g_sessions.end();
         ++session) {
        if (session->second.userId == userId) {
            session->second.name = name;
        }
    }
}

void registerRoutes(httplib::Server& server) {
    server.set_default_headers(httplib::Headers{
        {"Access-Control-Allow-Origin", "*"},
        {"Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS"},
        {"Access-Control-Allow-Headers", "Content-Type, Authorization"},
        {"Access-Control-Max-Age", "600"}
    });
    server.set_payload_max_length(
        kMaxAvatarBytes + kAvatarMultipartOverhead);
    server.Options(R"(/.*)", [](const httplib::Request&, httplib::Response& response) {
        response.status = 204;
    });

    server.Get("/api/health", [](const httplib::Request&, httplib::Response& response) {
        sendJson(response, 200, json{{"status", "ok"}});
    });

    server.Post("/api/register/request-otp",
        [](const httplib::Request& request, httplib::Response& response) {
            json body;
            std::string name;
            std::string email;
            std::string password;
            if (!parseJsonBody(request, response, body) ||
                !stringField(body, "nama", name) ||
                !stringField(body, "email", email) ||
                !stringField(body, "password", password)) {
                if (response.status == 200) {
                    sendError(
                        response, 400,
                        "Nama, email, dan password wajib diisi.");
                }
                return;
            }

            name = trim(name);
            email = normalizeEmail(email);
            if (name.empty() || name.size() > 120 || !validEmail(email) ||
                password.size() < 8 || password.size() > 4096) {
                sendError(
                    response, 400,
                    "Nama atau email tidak valid; password harus 8-4096 karakter.");
                return;
            }
            const std::string limitKey =
                rateLimitKey(request.remote_addr, email);
            int waitSeconds = 0;
            if (!reserveRateLimitAttempt(
                    g_otpRateLimits, limitKey, kMaxOtpRequests, waitSeconds)) {
                sendError(
                    response, 429,
                    "Terlalu banyak permintaan OTP. Coba lagi dalam " +
                        waitDurationMessage(waitSeconds) + ".");
                return;
            }

            {
                std::lock_guard<std::mutex> lock(g_databaseMutex);
                Statement existing = prepareStatement(
                    g_database,
                    "SELECT 1 FROM users WHERE email = ? LIMIT 1");
                if (!existing || !bindText(existing.get(), 1, email)) {
                    sendError(response, 500, "Tidak dapat memeriksa email.");
                    return;
                }
                int step = sqlite3_step(existing.get());
                if (step == SQLITE_ROW) {
                    sendError(response, 409, "Alamat email sudah terdaftar.");
                    return;
                }
                if (step != SQLITE_DONE) {
                    std::cerr << "OTP email lookup failed: "
                              << sqlite3_errmsg(g_database) << std::endl;
                    sendError(response, 500, "Tidak dapat memeriksa email.");
                    return;
                }
            }

            if (!brevoConfigurationReady()) {
                sendError(
                    response, 503,
                    "Konfigurasi Brevo API belum diisi di backend/main.cpp.");
                return;
            }

            std::chrono::steady_clock::time_point requestedAt;
            if (!reserveOtpRequest(email, response, requestedAt)) {
                return;
            }
            std::string passwordHash;
            if (!hashPassword(password, passwordHash)) {
                releaseOtpRequest(email, requestedAt);
                sendError(response, 500, "Layanan hash password tidak tersedia.");
                return;
            }
            std::string otpCode;
            if (!createOtpCode(otpCode)) {
                releaseOtpRequest(email, requestedAt);
                sendError(response, 500, "Tidak dapat membuat kode OTP.");
                return;
            }

            std::string deliveryError;
            if (!sendOtpEmail(name, email, otpCode, deliveryError)) {
                releaseOtpRequest(email, requestedAt);
                std::cerr << "OTP email delivery failed: "
                          << deliveryError << std::endl;
                sendError(
                    response, 502,
                    "Kode OTP gagal dikirim. Periksa konfigurasi email lalu coba lagi.");
                return;
            }

            PendingOtp pending = {
                name,
                email,
                passwordHash,
                otpCode,
                0,
                std::chrono::steady_clock::now() +
                    std::chrono::minutes(5)
            };
            {
                std::lock_guard<std::mutex> lock(g_pendingOtpsMutex);
                g_pendingOtps[email] = pending;
            }
            sendJson(response, 200, json{
                {"message", "Kode OTP telah dikirim ke alamat email Anda."}
            });
        });

    server.Post("/api/register/verify-otp",
        [](const httplib::Request& request, httplib::Response& response) {
            json body;
            std::string email;
            std::string otpCode;
            if (!parseJsonBody(request, response, body) ||
                !stringField(body, "email", email) ||
                !stringField(body, "otp", otpCode)) {
                if (response.status == 200) {
                    sendError(response, 400, "Email dan kode OTP wajib diisi.");
                }
                return;
            }

            email = normalizeEmail(email);
            if (!validEmail(email) || otpCode.size() != 6 ||
                !std::all_of(
                    otpCode.begin(), otpCode.end(),
                    [](unsigned char digit) {
                        return std::isdigit(digit) != 0;
                    })) {
                sendError(response, 400, "Email atau kode OTP tidak valid.");
                return;
            }

            std::unique_lock<std::mutex> pendingLock(g_pendingOtpsMutex);
            std::map<std::string, PendingOtp>::iterator pending =
                g_pendingOtps.find(email);
            if (pending == g_pendingOtps.end()) {
                sendError(
                    response, 401,
                    "Kode OTP tidak ditemukan. Minta kode baru.");
                return;
            }
            if (pending->second.expiresAt <=
                std::chrono::steady_clock::now()) {
                g_pendingOtps.erase(pending);
                sendError(
                    response, 410,
                    "Kode OTP kedaluwarsa. Minta kode baru.");
                return;
            }
            if (pending->second.otpCode != otpCode) {
                ++pending->second.failedAttempts;
                if (pending->second.failedAttempts >= 5) {
                    g_pendingOtps.erase(pending);
                    sendError(
                        response, 429,
                        "Terlalu banyak percobaan. Tunggu 60 detik sebelum meminta kode baru.");
                    return;
                }
                sendError(response, 401, "Kode OTP salah.");
                return;
            }

            PendingOtp verified = pending->second;
            User user;
            {
                std::lock_guard<std::mutex> lock(g_databaseMutex);
                Statement insert = prepareStatement(
                    g_database,
                    "INSERT INTO users "
                    "(nama, email, password, role, last_login_at) "
                    "VALUES (?, ?, ?, 'user', datetime('now', 'localtime'))");
                if (!insert ||
                    !bindText(insert.get(), 1, verified.name) ||
                    !bindText(insert.get(), 2, verified.email) ||
                    !bindText(insert.get(), 3, verified.passwordHash)) {
                    sendError(
                        response, 500,
                        "Tidak dapat menyiapkan pendaftaran.");
                    return;
                }

                int step = sqlite3_step(insert.get());
                if ((step & 0xff) == SQLITE_CONSTRAINT) {
                    g_pendingOtps.erase(pending);
                    sendError(
                        response, 409,
                        "Alamat email sudah terdaftar. Silakan masuk.");
                    return;
                }
                if (step != SQLITE_DONE) {
                    std::cerr << "Verified registration insert failed: "
                              << sqlite3_errmsg(g_database) << std::endl;
                    sendError(response, 500, "Pendaftaran gagal disimpan.");
                    return;
                }
                user.id = sqlite3_last_insert_rowid(g_database);
                user.name = verified.name;
                user.email = verified.email;
                user.passwordHash = verified.passwordHash;
                user.role = "user";
            }

            g_pendingOtps.erase(pending);
            pendingLock.unlock();
            std::string token;
            if (!createSession(user, token)) {
                sendError(response, 500, "Tidak dapat membuat sesi login.");
                return;
            }
            response.set_header("Location", "/api/me");
            sendJson(response, 201, sessionResponse(user, token));
        });

    server.Post("/api/register",
        [](const httplib::Request&, httplib::Response& response) {
            sendError(
                response, 410,
                "Pendaftaran memerlukan verifikasi email. Gunakan endpoint OTP.");
        });

    server.Post("/api/login", [](const httplib::Request& request, httplib::Response& response) {
        handleLogin(request, response, false);
    });

    server.Post("/api/admin/login", [](const httplib::Request& request, httplib::Response& response) {
        handleLogin(request, response, true);
    });

    server.Get("/api/me", [](const httplib::Request& request, httplib::Response& response) {
        Session session;
        if (!requireSession(request, response, session)) {
            return;
        }
        sendJson(response, 200, json{
            {"user", {
                {"id", session.userId},
                {"nama", session.name},
                {"email", session.email},
                {"role", session.role}
            }}
        });
    });

    server.Post(
        "/api/profile/avatar",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session)) {
                return;
            }
            if (session.role != "user" && session.role != "admin") {
                sendError(
                    response, 403,
                    "Hanya akun user atau administrator yang dapat mengubah foto profil.");
                return;
            }

            if (request.body.size() >
                kMaxAvatarBytes + kAvatarMultipartOverhead) {
                sendError(response, 413, "Ukuran foto maksimal 2 MB.");
                return;
            }
            std::vector<httplib::MultipartFormData> files =
                request.get_file_values("avatar");
            if (files.size() != 1) {
                sendError(
                    response, 400,
                    "Pilih satu file foto profil untuk diunggah.");
                return;
            }

            const std::string& content = files[0].content;
            if (content.size() > kMaxAvatarBytes) {
                sendError(response, 413, "Ukuran foto maksimal 2 MB.");
                return;
            }
            std::string extension;
            if (!detectAvatarExtension(content, extension)) {
                sendError(
                    response, 415,
                    "Format foto harus JPEG, PNG, atau WEBP yang valid.");
                return;
            }

            std::string previousAvatarUrl;
            std::string filename;
            std::string newAvatarUrl;
            {
                std::lock_guard<std::mutex> lock(g_databaseMutex);
                Statement current = prepareStatement(
                    g_database,
                    "SELECT avatar_url FROM users WHERE id = ? LIMIT 1");
                if (!current ||
                    sqlite3_bind_int64(
                        current.get(), 1, session.userId) != SQLITE_OK) {
                    sendError(
                        response, 500,
                        "Tidak dapat memeriksa foto profil saat ini.");
                    return;
                }
                int step = sqlite3_step(current.get());
                if (step != SQLITE_ROW) {
                    sendError(response, 404, "Akun pengguna tidak ditemukan.");
                    return;
                }
                previousAvatarUrl = columnText(current.get(), 0);
                current.reset();

                if (!saveAvatarFile(content, extension, filename)) {
                    std::cerr << "Gagal menyimpan file foto profil."
                              << std::endl;
                    sendError(response, 500, "Foto profil gagal disimpan.");
                    return;
                }
                newAvatarUrl = "/uploads/avatars/" + filename;

                Statement update = prepareStatement(
                    g_database,
                    "UPDATE users SET avatar_url = ? WHERE id = ?");
                if (!update ||
                    !bindText(update.get(), 1, newAvatarUrl) ||
                    sqlite3_bind_int64(
                        update.get(), 2, session.userId) != SQLITE_OK ||
                    sqlite3_step(update.get()) != SQLITE_DONE ||
                    sqlite3_changes(g_database) != 1) {
                    removeFile(joinPath(g_avatarDirectory, filename));
                    sendError(response, 500, "Foto profil gagal diperbarui.");
                    return;
                }
            }

            if (previousAvatarUrl != newAvatarUrl) {
                removeAvatarFile(previousAvatarUrl);
            }
            sendJson(response, 200, json{
                {"message", "Foto profil berhasil diperbarui."},
                {"avatar_url", newAvatarUrl}
            });
        });

    server.Put(
        "/api/profile/name",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session, "user")) {
                return;
            }

            json body;
            std::string name;
            if (!parseJsonBody(request, response, body) ||
                !stringField(body, "nama", name)) {
                if (response.status == 200) {
                    sendError(response, 400, "Nama pengguna wajib diisi.");
                }
                return;
            }
            name = trim(name);
            const size_t nameLength = utf8CharacterCount(name);
            if (nameLength < 2 || nameLength > 120) {
                sendError(
                    response, 400,
                    "Nama pengguna harus terdiri dari 2 sampai 120 karakter.");
                return;
            }

            std::string lastNameChangeAt;
            {
                std::lock_guard<std::mutex> lock(g_databaseMutex);
                Statement cooldown = prepareStatement(
                    g_database,
                    "SELECT last_name_change_at, "
                    "CAST(strftime('%s', 'now', 'localtime') - "
                    "strftime('%s', last_name_change_at) AS INTEGER) "
                    "FROM users WHERE id = ? LIMIT 1");
                if (!cooldown ||
                    sqlite3_bind_int64(
                        cooldown.get(), 1, session.userId) != SQLITE_OK) {
                    sendError(
                        response, 500,
                        "Tidak dapat memeriksa batas perubahan nama.");
                    return;
                }
                int step = sqlite3_step(cooldown.get());
                if (step == SQLITE_DONE) {
                    sendError(response, 404, "Akun pengguna tidak ditemukan.");
                    return;
                }
                if (step != SQLITE_ROW) {
                    std::cerr << "Name cooldown query failed: "
                              << sqlite3_errmsg(g_database) << std::endl;
                    sendError(
                        response, 500,
                        "Tidak dapat memeriksa batas perubahan nama.");
                    return;
                }

                const std::string previousChange =
                    columnText(cooldown.get(), 0);
                if (!previousChange.empty()) {
                    if (sqlite3_column_type(cooldown.get(), 1) == SQLITE_NULL) {
                        std::cerr << "Invalid last_name_change_at for user "
                                  << session.userId << std::endl;
                        sendError(
                            response, 500,
                            "Data batas perubahan nama tidak valid.");
                        return;
                    }
                    const sqlite3_int64 elapsed =
                        sqlite3_column_int64(cooldown.get(), 1);
                    if (elapsed < kNameChangeCooldownSeconds) {
                        const long long remainingMinutes =
                            (kNameChangeCooldownSeconds - elapsed + 59) / 60;
                        const long long days = remainingMinutes / (24 * 60);
                        const long long hours =
                            (remainingMinutes % (24 * 60)) / 60;
                        const long long minutes = remainingMinutes % 60;
                        sendError(
                            response, 429,
                            "Nama hanya dapat diubah setiap 7 hari sekali. "
                            "Sisa waktu tunggu: " +
                                std::to_string(days) + " hari " +
                                std::to_string(hours) + " jam " +
                                std::to_string(minutes) + " menit.");
                        return;
                    }
                }
                cooldown.reset();

                Statement update = prepareStatement(
                    g_database,
                    "UPDATE users SET nama = ?, "
                    "last_name_change_at = datetime('now', 'localtime') "
                    "WHERE id = ?");
                if (!update ||
                    !bindText(update.get(), 1, name) ||
                    sqlite3_bind_int64(
                        update.get(), 2, session.userId) != SQLITE_OK ||
                    sqlite3_step(update.get()) != SQLITE_DONE ||
                    sqlite3_changes(g_database) != 1) {
                    sendError(response, 500, "Nama pengguna gagal diperbarui.");
                    return;
                }

                Statement changedAt = prepareStatement(
                    g_database,
                    "SELECT last_name_change_at FROM users WHERE id = ?");
                if (!changedAt ||
                    sqlite3_bind_int64(
                        changedAt.get(), 1, session.userId) != SQLITE_OK ||
                    sqlite3_step(changedAt.get()) != SQLITE_ROW) {
                    sendError(
                        response, 500,
                        "Nama berubah, tetapi waktu perubahan gagal dibaca.");
                    return;
                }
                lastNameChangeAt = columnText(changedAt.get(), 0);
            }

            updateSessionName(session.userId, name);
            sendJson(response, 200, json{
                {"message", "Nama pengguna berhasil diperbarui."},
                {"user", {
                    {"nama", name},
                    {"last_name_change_at", lastNameChangeAt}
                }}
            });
        });

    server.Post("/api/logout", [](const httplib::Request& request, httplib::Response& response) {
        std::string token = bearerToken(request);
        if (token.empty()) {
            sendError(response, 401, "Sesi login diperlukan.");
            return;
        }
        {
            std::lock_guard<std::mutex> lock(g_sessionsMutex);
            g_sessions.erase(token);
        }
        sendJson(response, 200, json{{"message", "Logout berhasil."}});
    });

    server.Get("/api/activities", [](const httplib::Request& request, httplib::Response& response) {
        Session session;
        if (!requireSession(request, response, session, "user")) {
            return;
        }

        json activities = json::array();
        std::lock_guard<std::mutex> lock(g_databaseMutex);
        Statement query = prepareStatement(
            g_database,
            "SELECT id, user_id, title, description, activity_date, "
            "start_time, end_time, status, created_at "
            "FROM activities WHERE user_id = ? "
            "ORDER BY activity_date DESC, start_time DESC");
        if (!query ||
            sqlite3_bind_int64(query.get(), 1, session.userId) != SQLITE_OK) {
            sendError(response, 500, "Tidak dapat memuat aktivitas.");
            return;
        }
        int step = SQLITE_OK;
        while ((step = sqlite3_step(query.get())) == SQLITE_ROW) {
            activities.push_back(activityFromRow(query.get()));
        }
        if (step != SQLITE_DONE) {
            std::cerr << "Activity query failed: "
                      << sqlite3_errmsg(g_database) << std::endl;
            sendError(response, 500, "Tidak dapat memuat aktivitas.");
            return;
        }
        sendJson(response, 200, json{{"activities", activities}});
    });

    server.Post("/api/activities", [](const httplib::Request& request, httplib::Response& response) {
        Session session;
        if (!requireSession(request, response, session, "user")) {
            return;
        }
        json body;
        ActivityInput activity;
        if (!parseJsonBody(request, response, body) ||
            !readActivityInput(body, response, activity)) {
            return;
        }

        sqlite3_int64 id = 0;
        {
            std::lock_guard<std::mutex> lock(g_databaseMutex);
            int overlap = checkOverlap(session.userId, activity, 0);
            if (overlap == 1) {
                sendError(response, 409, "Jadwal aktivitas bertabrakan.");
                return;
            }
            if (overlap < 0) {
                sendError(response, 500, "Tidak dapat memeriksa jadwal.");
                return;
            }

            Statement insert = prepareStatement(
                g_database,
                "INSERT INTO activities "
                "(user_id, title, description, activity_date, start_time, "
                "end_time, status) VALUES (?, ?, ?, ?, ?, ?, ?)");
            if (!insert ||
                sqlite3_bind_int64(insert.get(), 1, session.userId) != SQLITE_OK ||
                !bindText(insert.get(), 2, activity.title) ||
                !bindText(insert.get(), 3, activity.description) ||
                !bindText(insert.get(), 4, activity.date) ||
                !bindText(insert.get(), 5, activity.start) ||
                !bindText(insert.get(), 6, activity.end) ||
                sqlite3_bind_int(insert.get(), 7, activity.status) != SQLITE_OK ||
                sqlite3_step(insert.get()) != SQLITE_DONE) {
                std::cerr << "Activity insert failed: "
                          << sqlite3_errmsg(g_database) << std::endl;
                sendError(response, 500, "Aktivitas gagal disimpan.");
                return;
            }
            id = sqlite3_last_insert_rowid(g_database);
        }

        sendJson(response, 201, json{{"activity", {
            {"id", id},
            {"user_id", session.userId},
            {"title", activity.title},
            {"description", activity.description},
            {"date", activity.date},
            {"start", activity.start},
            {"end", activity.end},
            {"status", activity.status}
        }}});
    });

    server.Put(R"(/api/activities/([0-9]+))",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session, "user")) {
                return;
            }
            sqlite3_int64 id = std::strtoll(
                request.matches[1].str().c_str(), NULL, 10);
            json body;
            ActivityInput activity;
            if (id <= 0 || !parseJsonBody(request, response, body) ||
                !readActivityInput(body, response, activity)) {
                return;
            }

            std::lock_guard<std::mutex> lock(g_databaseMutex);
            Statement owner = prepareStatement(
                g_database,
                "SELECT id FROM activities WHERE id = ? AND user_id = ?");
            if (!owner ||
                sqlite3_bind_int64(owner.get(), 1, id) != SQLITE_OK ||
                sqlite3_bind_int64(owner.get(), 2, session.userId) != SQLITE_OK) {
                sendError(response, 500, "Tidak dapat memeriksa aktivitas.");
                return;
            }
            if (sqlite3_step(owner.get()) != SQLITE_ROW) {
                sendError(response, 404, "Aktivitas tidak ditemukan.");
                return;
            }
            owner.reset();

            int overlap = checkOverlap(session.userId, activity, id);
            if (overlap == 1) {
                sendError(response, 409, "Jadwal aktivitas bertabrakan.");
                return;
            }
            if (overlap < 0) {
                sendError(response, 500, "Tidak dapat memeriksa jadwal.");
                return;
            }

            Statement update = prepareStatement(
                g_database,
                "UPDATE activities SET title = ?, description = ?, "
                "activity_date = ?, start_time = ?, end_time = ?, status = ?, "
                "reminder_sent = 0 "
                "WHERE id = ? AND user_id = ?");
            if (!update ||
                !bindText(update.get(), 1, activity.title) ||
                !bindText(update.get(), 2, activity.description) ||
                !bindText(update.get(), 3, activity.date) ||
                !bindText(update.get(), 4, activity.start) ||
                !bindText(update.get(), 5, activity.end) ||
                sqlite3_bind_int(update.get(), 6, activity.status) != SQLITE_OK ||
                sqlite3_bind_int64(update.get(), 7, id) != SQLITE_OK ||
                sqlite3_bind_int64(update.get(), 8, session.userId) != SQLITE_OK ||
                sqlite3_step(update.get()) != SQLITE_DONE) {
                sendError(response, 500, "Aktivitas gagal diperbarui.");
                return;
            }
            sendJson(response, 200, json{{"message", "Aktivitas diperbarui."}});
        });

    server.Delete(R"(/api/activities/([0-9]+))",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session, "user")) {
                return;
            }
            sqlite3_int64 id = std::strtoll(
                request.matches[1].str().c_str(), NULL, 10);
            if (id <= 0) {
                sendError(response, 400, "ID aktivitas tidak valid.");
                return;
            }

            std::lock_guard<std::mutex> lock(g_databaseMutex);
            Statement remove = prepareStatement(
                g_database,
                "DELETE FROM activities WHERE id = ? AND user_id = ?");
            if (!remove ||
                sqlite3_bind_int64(remove.get(), 1, id) != SQLITE_OK ||
                sqlite3_bind_int64(remove.get(), 2, session.userId) != SQLITE_OK ||
                sqlite3_step(remove.get()) != SQLITE_DONE) {
                sendError(response, 500, "Aktivitas gagal dihapus.");
                return;
            }
            if (sqlite3_changes(g_database) == 0) {
                sendError(response, 404, "Aktivitas tidak ditemukan.");
                return;
            }
            sendJson(response, 200, json{{"message", "Aktivitas dihapus."}});
        });

    server.Get("/api/tasks",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session, "user")) {
                return;
            }

            json tasks = json::array();
            std::lock_guard<std::mutex> lock(g_databaseMutex);
            Statement query = prepareStatement(
                g_database,
                "SELECT id, user_id, title, description, priority, deadline, "
                "status, created_at FROM tasks WHERE user_id = ? "
                "ORDER BY deadline ASC, id ASC");
            if (!query ||
                sqlite3_bind_int64(query.get(), 1, session.userId) != SQLITE_OK) {
                sendError(response, 500, "Tidak dapat memuat tugas.");
                return;
            }
            int step = SQLITE_OK;
            while ((step = sqlite3_step(query.get())) == SQLITE_ROW) {
                tasks.push_back(taskFromRow(query.get()));
            }
            if (step != SQLITE_DONE) {
                std::cerr << "Task query failed: "
                          << sqlite3_errmsg(g_database) << std::endl;
                sendError(response, 500, "Tidak dapat memuat tugas.");
                return;
            }
            sendJson(response, 200, json{{"tasks", tasks}});
        });

    server.Post("/api/tasks",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session, "user")) {
                return;
            }
            json body;
            TaskInput task;
            if (!parseJsonBody(request, response, body) ||
                !readTaskInput(body, response, task)) {
                return;
            }

            sqlite3_int64 id = 0;
            {
                std::lock_guard<std::mutex> lock(g_databaseMutex);
                Statement insert = prepareStatement(
                    g_database,
                    "INSERT INTO tasks "
                    "(user_id, title, description, priority, deadline, status) "
                    "VALUES (?, ?, ?, ?, ?, ?)");
                if (!insert ||
                    sqlite3_bind_int64(insert.get(), 1, session.userId) != SQLITE_OK ||
                    !bindText(insert.get(), 2, task.title) ||
                    !bindText(insert.get(), 3, task.description) ||
                    !bindText(insert.get(), 4, task.priority) ||
                    !bindText(insert.get(), 5, task.deadline) ||
                    sqlite3_bind_int(insert.get(), 6, task.status) != SQLITE_OK ||
                    sqlite3_step(insert.get()) != SQLITE_DONE) {
                    std::cerr << "Task insert failed: "
                              << sqlite3_errmsg(g_database) << std::endl;
                    sendError(response, 500, "Tugas gagal disimpan.");
                    return;
                }
                id = sqlite3_last_insert_rowid(g_database);
            }

            sendJson(response, 201, json{{"task", {
                {"id", id},
                {"user_id", session.userId},
                {"title", task.title},
                {"description", task.description},
                {"priority", task.priority},
                {"deadline", task.deadline},
                {"status", task.status}
            }}});
        });

    server.Put(R"(/api/tasks/([0-9]+))",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session, "user")) {
                return;
            }
            sqlite3_int64 id = std::strtoll(
                request.matches[1].str().c_str(), NULL, 10);
            if (id <= 0) {
                sendError(response, 400, "ID tugas tidak valid.");
                return;
            }
            json body;
            TaskInput task;
            if (!parseJsonBody(request, response, body) ||
                !readTaskInput(body, response, task)) {
                return;
            }

            std::lock_guard<std::mutex> lock(g_databaseMutex);
            Statement update = prepareStatement(
                g_database,
                "UPDATE tasks SET title = ?, description = ?, priority = ?, "
                "deadline = ?, status = ?, reminder_sent = 0 "
                "WHERE id = ? AND user_id = ?");
            if (!update ||
                !bindText(update.get(), 1, task.title) ||
                !bindText(update.get(), 2, task.description) ||
                !bindText(update.get(), 3, task.priority) ||
                !bindText(update.get(), 4, task.deadline) ||
                sqlite3_bind_int(update.get(), 5, task.status) != SQLITE_OK ||
                sqlite3_bind_int64(update.get(), 6, id) != SQLITE_OK ||
                sqlite3_bind_int64(update.get(), 7, session.userId) != SQLITE_OK ||
                sqlite3_step(update.get()) != SQLITE_DONE) {
                sendError(response, 500, "Tugas gagal diperbarui.");
                return;
            }
            if (sqlite3_changes(g_database) == 0) {
                sendError(response, 404, "Tugas tidak ditemukan.");
                return;
            }
            sendJson(response, 200, json{{"message", "Tugas diperbarui."}});
        });

    server.Delete(R"(/api/tasks/([0-9]+))",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session, "user")) {
                return;
            }
            sqlite3_int64 id = std::strtoll(
                request.matches[1].str().c_str(), NULL, 10);
            if (id <= 0) {
                sendError(response, 400, "ID tugas tidak valid.");
                return;
            }

            std::lock_guard<std::mutex> lock(g_databaseMutex);
            Statement remove = prepareStatement(
                g_database,
                "DELETE FROM tasks WHERE id = ? AND user_id = ?");
            if (!remove ||
                sqlite3_bind_int64(remove.get(), 1, id) != SQLITE_OK ||
                sqlite3_bind_int64(remove.get(), 2, session.userId) != SQLITE_OK ||
                sqlite3_step(remove.get()) != SQLITE_DONE) {
                sendError(response, 500, "Tugas gagal dihapus.");
                return;
            }
            if (sqlite3_changes(g_database) == 0) {
                sendError(response, 404, "Tugas tidak ditemukan.");
                return;
            }
            sendJson(response, 200, json{{"message", "Tugas dihapus."}});
        });

    server.Get("/api/admin/backup",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session, "admin")) {
                return;
            }

            std::lock_guard<std::mutex> lock(g_databaseMutex);
            char* error = NULL;
            int checkpoint = sqlite3_exec(
                g_database, "PRAGMA wal_checkpoint(TRUNCATE);",
                NULL, NULL, &error);
            if (checkpoint != SQLITE_OK) {
                std::cerr << "SQLite WAL checkpoint failed: "
                          << (error == NULL
                                  ? sqlite3_errmsg(g_database)
                                  : error)
                          << std::endl;
                sqlite3_free(error);
                sendError(response, 500, "Tidak dapat menyiapkan backup database.");
                return;
            }
            sqlite3_free(error);

            std::string backup;
            if (!readFile(g_databasePath, backup)) {
                sendError(response, 500, "Tidak dapat membaca file database.");
                return;
            }
            response.set_header(
                "Content-Disposition",
                "attachment; filename=\"dayflow-backup.db\"");
            response.set_content(
                backup, "application/octet-stream");
        });

    server.Get("/api/admin/stats",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session, "admin")) {
                return;
            }

            std::lock_guard<std::mutex> lock(g_databaseMutex);
            Statement query = prepareStatement(
                g_database,
                "SELECT COUNT(*), "
                "COALESCE(SUM(CASE WHEN role = 'admin' THEN 1 ELSE 0 END), 0), "
                "(SELECT COUNT(*) FROM activities) + "
                "(SELECT COUNT(*) FROM tasks) FROM users");
            if (!query || sqlite3_step(query.get()) != SQLITE_ROW) {
                sendError(response, 500, "Tidak dapat memuat statistik.");
                return;
            }
            sendJson(response, 200, json{
                {"users", sqlite3_column_int64(query.get(), 0)},
                {"admins", sqlite3_column_int64(query.get(), 1)},
                {"activities", sqlite3_column_int64(query.get(), 2)}
            });
        });

    server.Get("/api/admin/users",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session, "admin")) {
                return;
            }

            json users = json::array();
            std::lock_guard<std::mutex> lock(g_databaseMutex);
            Statement query = prepareStatement(
                g_database,
                "SELECT id, nama, email, role, created_at, last_login_at, "
                "avatar_url "
                "FROM users "
                "ORDER BY id ASC");
            if (!query) {
                sendError(response, 500, "Tidak dapat memuat pengguna.");
                return;
            }
            int step = SQLITE_OK;
            while ((step = sqlite3_step(query.get())) == SQLITE_ROW) {
                users.push_back(json{
                    {"id", sqlite3_column_int64(query.get(), 0)},
                    {"nama", columnText(query.get(), 1)},
                    {"email", columnText(query.get(), 2)},
                    {"role", columnText(query.get(), 3)},
                    {"created_at", columnText(query.get(), 4)},
                    {"last_login_at", columnText(query.get(), 5)},
                    {"avatar_url", columnText(query.get(), 6)}
                });
            }
            if (step != SQLITE_DONE) {
                sendError(response, 500, "Tidak dapat memuat pengguna.");
                return;
            }
            sendJson(response, 200, json{{"users", users}});
        });

    server.Get("/api/admin/activities",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session, "admin")) {
                return;
            }

            json activities = json::array();
            std::lock_guard<std::mutex> lock(g_databaseMutex);
            Statement query = prepareStatement(
                g_database,
                "SELECT a.id, a.user_id, a.title, a.description, "
                "a.activity_date, a.start_time, a.end_time, NULL, NULL, "
                "a.status, a.created_at, u.nama, u.email, 'Daily Activity' "
                "FROM activities a JOIN users u ON u.id = a.user_id "
                "UNION ALL "
                "SELECT t.id, t.user_id, t.title, t.description, "
                "NULL, NULL, NULL, t.deadline, t.priority, t.status, "
                "t.created_at, u.nama, u.email, 'Task Management' "
                "FROM tasks t JOIN users u ON u.id = t.user_id "
                "ORDER BY 11 DESC, 1 DESC");
            if (!query) {
                sendError(response, 500, "Tidak dapat memuat log aktivitas.");
                return;
            }
            int step = SQLITE_OK;
            while ((step = sqlite3_step(query.get())) == SQLITE_ROW) {
                activities.push_back(json{
                    {"id", sqlite3_column_int64(query.get(), 0)},
                    {"user_id", sqlite3_column_int64(query.get(), 1)},
                    {"title", columnText(query.get(), 2)},
                    {"description", columnText(query.get(), 3)},
                    {"date", columnText(query.get(), 4)},
                    {"start", columnText(query.get(), 5)},
                    {"end", columnText(query.get(), 6)},
                    {"deadline", columnText(query.get(), 7)},
                    {"priority", columnText(query.get(), 8)},
                    {"status", sqlite3_column_int(query.get(), 9)},
                    {"created_at", columnText(query.get(), 10)},
                    {"nama", columnText(query.get(), 11)},
                    {"email", columnText(query.get(), 12)},
                    {"type", columnText(query.get(), 13)}
                });
            }
            if (step != SQLITE_DONE) {
                sendError(response, 500, "Tidak dapat memuat log aktivitas.");
                return;
            }
            sendJson(response, 200, json{{"activities", activities}});
        });

    server.Put(R"(/api/admin/users/([0-9]+))",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session, "admin")) {
                return;
            }
            sqlite3_int64 userId = std::strtoll(
                request.matches[1].str().c_str(), NULL, 10);
            json body;
            std::string role;
            if (userId <= 0 || !parseJsonBody(request, response, body) ||
                !stringField(body, "role", role) ||
                (role != "user" && role != "admin")) {
                if (response.status == 200) {
                    sendError(response, 400, "Role harus berupa user atau admin.");
                }
                return;
            }

            std::lock_guard<std::mutex> lock(g_databaseMutex);
            Statement current = prepareStatement(
                g_database, "SELECT role FROM users WHERE id = ?");
            if (!current ||
                sqlite3_bind_int64(current.get(), 1, userId) != SQLITE_OK) {
                sendError(response, 500, "Tidak dapat memeriksa pengguna.");
                return;
            }
            if (sqlite3_step(current.get()) != SQLITE_ROW) {
                sendError(response, 404, "Pengguna tidak ditemukan.");
                return;
            }
            std::string currentRole = columnText(current.get(), 0);
            current.reset();
            if (session.userId == userId && role != "admin") {
                sendError(response, 409, "Admin tidak dapat menurunkan rolenya sendiri.");
                return;
            }
            if (currentRole == "admin" && role != "admin") {
                Statement count = prepareStatement(
                    g_database,
                    "SELECT COUNT(*) FROM users WHERE role = 'admin'");
                if (!count || sqlite3_step(count.get()) != SQLITE_ROW) {
                    sendError(response, 500, "Tidak dapat memeriksa jumlah admin.");
                    return;
                }
                if (sqlite3_column_int(count.get(), 0) <= 1) {
                    sendError(response, 409, "Admin terakhir tidak dapat diturunkan rolenya.");
                    return;
                }
            }

            Statement update = prepareStatement(
                g_database, "UPDATE users SET role = ? WHERE id = ?");
            if (!update || !bindText(update.get(), 1, role) ||
                sqlite3_bind_int64(update.get(), 2, userId) != SQLITE_OK ||
                sqlite3_step(update.get()) != SQLITE_DONE) {
                sendError(response, 500, "Role pengguna gagal diperbarui.");
                return;
            }
            if (currentRole != role) {
                revokeUserSessions(userId);
            }
            sendJson(response, 200, json{{"message", "Role pengguna diperbarui."}});
        });

    server.Delete(R"(/api/admin/users/([0-9]+))",
        [](const httplib::Request& request, httplib::Response& response) {
            Session session;
            if (!requireSession(request, response, session, "admin")) {
                return;
            }
            sqlite3_int64 userId = std::strtoll(
                request.matches[1].str().c_str(), NULL, 10);
            if (userId <= 0) {
                sendError(response, 400, "ID pengguna tidak valid.");
                return;
            }
            if (session.userId == userId) {
                sendError(response, 409, "Admin tidak dapat menghapus akunnya sendiri.");
                return;
            }

            std::lock_guard<std::mutex> lock(g_databaseMutex);
            Statement user = prepareStatement(
                g_database, "SELECT role FROM users WHERE id = ?");
            if (!user || sqlite3_bind_int64(user.get(), 1, userId) != SQLITE_OK) {
                sendError(response, 500, "Tidak dapat memeriksa pengguna.");
                return;
            }
            if (sqlite3_step(user.get()) != SQLITE_ROW) {
                sendError(response, 404, "Pengguna tidak ditemukan.");
                return;
            }
            std::string userRole = columnText(user.get(), 0);
            user.reset();
            if (userRole == "admin") {
                Statement count = prepareStatement(
                    g_database,
                    "SELECT COUNT(*) FROM users WHERE role = 'admin'");
                if (!count || sqlite3_step(count.get()) != SQLITE_ROW) {
                    sendError(response, 500, "Tidak dapat memeriksa jumlah admin.");
                    return;
                }
                if (sqlite3_column_int(count.get(), 0) <= 1) {
                    sendError(response, 409, "Admin terakhir tidak dapat dihapus.");
                    return;
                }
            }

            Statement remove = prepareStatement(
                g_database, "DELETE FROM users WHERE id = ?");
            if (!remove ||
                sqlite3_bind_int64(remove.get(), 1, userId) != SQLITE_OK ||
                sqlite3_step(remove.get()) != SQLITE_DONE) {
                sendError(response, 500, "Pengguna gagal dihapus.");
                return;
            }
            revokeUserSessions(userId);
            sendJson(response, 200, json{{"message", "Pengguna dihapus."}});
        });
}

}  // namespace

int main() {
    if (!g_crypto.ready()) {
        std::cerr << "Secure cryptographic support is required for password security."
                  << std::endl;
        return 1;
    }

    int port = 8080;
    const char* portValue = std::getenv("PORT");
    if (portValue != NULL && portValue[0] != '\0') {
        errno = 0;
        char* end = NULL;
        long parsedPort = std::strtol(portValue, &end, 10);
        if (errno == ERANGE || end == portValue || *end != '\0' ||
            parsedPort < 1 || parsedPort > 65535) {
            std::cerr << "Variabel PORT harus berupa angka antara 1 dan 65535."
                      << std::endl;
            return 1;
        }
        port = static_cast<int>(parsedPort);
    }

    std::string root = findProjectRoot();
    if (!initializeDatabase(root)) {
        if (g_database != NULL) {
            sqlite3_close(g_database);
            g_database = NULL;
        }
        return 1;
    }

    httplib::Server server;
    registerRoutes(server);
    if (!server.set_mount_point(
            "/uploads/avatars", g_avatarDirectory,
            httplib::Headers{{
                "Cache-Control",
                "public, max-age=31536000, immutable"
            }})) {
        std::cerr << "Tidak dapat menyajikan foto profil dari: "
                  << g_avatarDirectory << std::endl;
        sqlite3_close(g_database);
        g_database = NULL;
        return 1;
    }
    const std::string frontendDirectory = joinPath(root, "frontend");
    if (!server.set_mount_point("/", frontendDirectory)) {
        std::cerr << "Tidak dapat menyajikan frontend dari: "
                  << frontendDirectory << std::endl;
        sqlite3_close(g_database);
        g_database = NULL;
        return 1;
    }
    server.Get("/", [](const httplib::Request&, httplib::Response& response) {
        response.set_redirect("/auth.html");
    });
    server.set_pre_routing_handler(
        [](const httplib::Request& request, httplib::Response& response) {
            if (request.path == "/" &&
                (request.method == "GET" || request.method == "HEAD")) {
                response.set_redirect("/auth.html");
                return httplib::Server::HandlerResponse::Handled;
            }
            return httplib::Server::HandlerResponse::Unhandled;
        });

    startReminderWorker();
    {
        std::lock_guard<std::mutex> lock(g_activeServerMutex);
        g_activeServer = &server;
    }
#ifdef _WIN32
    BOOL consoleHandlerRegistered =
        SetConsoleCtrlHandler(handleServerConsoleControl, TRUE);
    if (!consoleHandlerRegistered) {
        std::cerr << "Tidak dapat mendaftarkan handler penghentian server."
                  << std::endl;
    }
#else
    std::signal(SIGINT, handleServerTerminationSignal);
    std::signal(SIGTERM, handleServerTerminationSignal);
    std::atomic<bool> stopShutdownMonitor(false);
    std::thread shutdownMonitor([&server, &stopShutdownMonitor]() {
        while (!g_terminationSignal && !stopShutdownMonitor.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        if (g_terminationSignal) {
            server.stop();
        }
    });
#endif

    std::cout << "DayFlow API berjalan di http://0.0.0.0:" << port << std::endl;
    bool listening = server.listen("0.0.0.0", port);
#ifdef _WIN32
    if (consoleHandlerRegistered) {
        SetConsoleCtrlHandler(handleServerConsoleControl, FALSE);
    }
#else
    stopShutdownMonitor.store(true);
    if (shutdownMonitor.joinable()) {
        shutdownMonitor.join();
    }
#endif
    {
        std::lock_guard<std::mutex> lock(g_activeServerMutex);
        g_activeServer = NULL;
    }
    stopReminderWorker();

    if (!listening) {
        std::cerr << "Gagal menjalankan server di port " << port << "."
                  << std::endl;
        sqlite3_close(g_database);
        g_database = NULL;
        return 1;
    }

    sqlite3_close(g_database);
    g_database = NULL;
    return 0;
}