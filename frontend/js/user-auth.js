const loginMode = document.getElementById("login-mode");
const registerMode = document.getElementById("register-mode");
const loginForm = document.getElementById("login-form");
const registerForm = document.getElementById("register-form");
const authTitle = document.getElementById("auth-title");
const authDescription = document.getElementById("auth-description");
const authNotice = document.getElementById("auth-notice");
const authThemeToggle = document.getElementById("auth-theme-toggle");
const authThemeColor = document.querySelector('meta[name="theme-color"]');
const userSessionKey = "dayflow-user-session";
const sessionTokenKey = "session_token";
const apiBaseUrl = window.DAYFLOW_API_BASE_URL;

if (localStorage.getItem("dayflow-theme") === "dark") {
    document.body.classList.add("dark-mode");
}

function updateAuthThemeToggle() {
    const isDarkMode = document.body.classList.contains("dark-mode");
    authThemeToggle.setAttribute("aria-pressed", String(isDarkMode));
    authThemeToggle.setAttribute(
        "aria-label",
        isDarkMode ? "Aktifkan mode terang" : "Aktifkan mode gelap"
    );
    authThemeToggle.querySelector(".auth-theme-icon").textContent =
        isDarkMode ? "☀" : "☾";
    authThemeColor.setAttribute("content", isDarkMode ? "#0b1220" : "#eef6ff");
}

updateAuthThemeToggle();

authThemeToggle.addEventListener("click", function() {
    document.body.classList.toggle("dark-mode");
    const isDarkMode = document.body.classList.contains("dark-mode");
    localStorage.setItem("dayflow-theme", isDarkMode ? "dark" : "light");
    updateAuthThemeToggle();
});

function setAuthMode(mode) {
    const isRegisterMode = mode === "register";

    loginForm.hidden = isRegisterMode;
    registerForm.hidden = !isRegisterMode;
    loginMode.classList.toggle("active", !isRegisterMode);
    registerMode.classList.toggle("active", isRegisterMode);
    loginMode.setAttribute("aria-pressed", String(!isRegisterMode));
    registerMode.setAttribute("aria-pressed", String(isRegisterMode));
    authTitle.textContent = isRegisterMode
        ? "Mulai atur harimu"
        : "Selamat datang kembali";
    authDescription.textContent = isRegisterMode
        ? "Buat akun untuk merencanakan hari dengan lebih mudah."
        : "Masuk untuk melanjutkan perjalanan harianmu.";
    authNotice.hidden = true;
    authNotice.textContent = "";
}

loginMode.addEventListener("click", function() {
    setAuthMode("login");
});

registerMode.addEventListener("click", function() {
    setAuthMode("register");
});

document.querySelectorAll(".auth-password-toggle").forEach(button => {
    button.addEventListener("click", function() {
        const passwordInput = document.getElementById(
            this.dataset.passwordTarget
        );
        const isVisible = passwordInput.type === "text";

        passwordInput.type = isVisible ? "password" : "text";
        this.textContent = isVisible ? "Tampilkan" : "Sembunyikan";
        this.setAttribute("aria-pressed", String(!isVisible));
    });
});

const registerPassword = document.getElementById("register-password");
const registerPasswordConfirm =
    document.getElementById("register-password-confirm");
const registerOtpField = document.getElementById("register-otp-field");
const registerOtpInput = document.getElementById("register-otp");
const registerSubmitButton = document.getElementById("register-submit");
const registerResendButton = document.getElementById("register-resend-otp");
const registerDetails = [
    document.getElementById("register-name"),
    document.getElementById("register-email"),
    registerPassword,
    registerPasswordConfirm
];
let registerOtpRequested = false;

function validatePasswordConfirmation() {
    const doesNotMatch = registerPasswordConfirm.value &&
        registerPasswordConfirm.value !== registerPassword.value;
    registerPasswordConfirm.setCustomValidity(
        doesNotMatch ? "Kata sandi tidak sama." : ""
    );
}

registerPassword.addEventListener("input", validatePasswordConfirmation);
registerPasswordConfirm.addEventListener("input", validatePasswordConfirmation);

function showAuthMessage(message) {
    authNotice.textContent = message;
    authNotice.hidden = false;
}

async function submitAuthRequest(path, payload) {
    let response;
    try {
        response = await fetch(apiBaseUrl + path, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
        });
    } catch (error) {
        throw new Error("Tidak dapat menghubungi backend DayFlow.");
    }

    let result;
    try {
        result = await response.json();
    } catch (error) {
        throw new Error("Backend mengirim respons yang tidak valid.");
    }

    if (!response.ok) {
        throw new Error(result.error || "Autentikasi gagal.");
    }
    return result;
}

function saveUserSession(result) {
    const sessionToken = result.session_token || result.token;
    if (!sessionToken || !result.user || result.user.role !== "user") {
        throw new Error("Akun ini tidak diizinkan masuk sebagai pengguna.");
    }

    localStorage.setItem(sessionTokenKey, sessionToken);
    localStorage.setItem(userSessionKey, JSON.stringify({
        session_token: sessionToken,
        token: sessionToken,
        user: result.user
    }));
    window.location.replace("index.html");
}

function registrationPayload() {
    return {
        nama: document.getElementById("register-name").value.trim(),
        email: document.getElementById("register-email").value.trim(),
        password: registerPassword.value
    };
}

function setOtpRequested(isRequested) {
    registerOtpRequested = isRequested;
    registerOtpField.hidden = !isRequested;
    registerOtpInput.required = isRequested;
    registerDetails.forEach(input => {
        input.disabled = isRequested;
    });
    registerSubmitButton.textContent = isRequested
        ? "Verifikasi & Buat Akun"
        : "Kirim Kode OTP";
}

async function requestRegistrationOtp() {
    registerSubmitButton.disabled = true;
    registerResendButton.disabled = true;
    authNotice.hidden = true;
    try {
        const result = await submitAuthRequest(
            "/api/register/request-otp",
            registrationPayload()
        );
        setOtpRequested(true);
        registerOtpInput.value = "";
        showAuthMessage(
            result.message || "Kode OTP telah dikirim ke alamat email Anda."
        );
    } catch (error) {
        showAuthMessage(error.message);
    } finally {
        registerSubmitButton.disabled = false;
        registerResendButton.disabled = false;
    }
}

async function handleLoginSubmit(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const submitButton = form.querySelector('button[type="submit"]');
    submitButton.disabled = true;
    authNotice.hidden = true;

    const payload = {
        email: document.getElementById("login-email").value.trim(),
        password: document.getElementById("login-password").value
    };

    try {
        const result = await submitAuthRequest("/api/login", payload);
        saveUserSession(result);
    } catch (error) {
        showAuthMessage(error.message);
    } finally {
        submitButton.disabled = false;
    }
}

async function handleRegisterSubmit(event) {
    event.preventDefault();
    if (!registerOtpRequested) {
        await requestRegistrationOtp();
        return;
    }

    registerSubmitButton.disabled = true;
    authNotice.hidden = true;
    try {
        const result = await submitAuthRequest(
            "/api/register/verify-otp",
            {
                email: document.getElementById("register-email").value.trim(),
                otp: registerOtpInput.value.trim()
            }
        );
        saveUserSession(result);
    } catch (error) {
        showAuthMessage(error.message);
    } finally {
        registerSubmitButton.disabled = false;
    }
}

registerOtpInput.addEventListener("input", function() {
    this.value = this.value.replace(/\D/g, "").slice(0, 6);
});

registerResendButton.addEventListener("click", requestRegistrationOtp);

loginForm.addEventListener("submit", function(event) {
    handleLoginSubmit(event);
});

registerForm.addEventListener("submit", function(event) {
    handleRegisterSubmit(event);
});
