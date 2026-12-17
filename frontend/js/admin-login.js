const adminSessionKey = "dayflow-admin-session";
const adminApiBaseUrl = window.DAYFLOW_API_BASE_URL;
const adminLoginEndpoint = adminApiBaseUrl + "/api/admin/login";
const adminLoginForm = document.getElementById("admin-login-form");
const adminLoginNotice = document.getElementById("admin-login-notice");
const adminLoginTheme = document.getElementById("admin-login-theme");

if (localStorage.getItem("dayflow-theme") === "dark") {
    document.body.classList.add("dark-mode");
}

function updateAdminLoginTheme() {
    const isDark = document.body.classList.contains("dark-mode");
    adminLoginTheme.setAttribute("aria-pressed", String(isDark));
    adminLoginTheme.setAttribute(
        "aria-label",
        isDark ? "Aktifkan mode terang" : "Aktifkan mode gelap"
    );
    adminLoginTheme.querySelector("span").textContent = isDark ? "☀" : "☾";
}

adminLoginTheme.addEventListener("click", function() {
    document.body.classList.toggle("dark-mode");
    const isDark = document.body.classList.contains("dark-mode");
    localStorage.setItem("dayflow-theme", isDark ? "dark" : "light");
    updateAdminLoginTheme();
});
updateAdminLoginTheme();

document.querySelectorAll("[data-password-target]").forEach(button => {
    button.addEventListener("click", function() {
        const input = document.getElementById(this.dataset.passwordTarget);
        const visible = input.type === "password";
        input.type = visible ? "text" : "password";
        this.textContent = visible ? "Sembunyikan" : "Tampilkan";
        this.setAttribute("aria-pressed", String(visible));
    });
});

adminLoginForm.addEventListener("submit", async function(event) {
    event.preventDefault();
    const submitButton = adminLoginForm.querySelector('button[type="submit"]');
    submitButton.disabled = true;
    adminLoginNotice.hidden = true;

    let response;
    try {
        response = await fetch(adminLoginEndpoint, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                email: document.getElementById("admin-email").value.trim(),
                password: document.getElementById("admin-password").value
            })
        });
    } catch (error) {
        console.error("Gagal menghubungi backend:", adminLoginEndpoint, error);
        adminLoginNotice.textContent =
            "Tidak dapat menghubungi backend DayFlow di " + adminLoginEndpoint;
        adminLoginNotice.hidden = false;
        submitButton.disabled = false;
        return;
    }

    let result;
    try {
        result = await response.json();
    } catch (error) {
        adminLoginNotice.textContent = "Backend mengirim respons yang tidak valid.";
        adminLoginNotice.hidden = false;
        submitButton.disabled = false;
        return;
    }

    if (!response.ok) {
        adminLoginNotice.textContent =
            result.error || "Login administrator gagal.";
        adminLoginNotice.hidden = false;
        submitButton.disabled = false;
        return;
    }

    if (!result.token || !result.user || result.user.role !== "admin") {
        adminLoginNotice.textContent =
            "Akun ini tidak memiliki akses administrator.";
        adminLoginNotice.hidden = false;
        submitButton.disabled = false;
        return;
    }

    localStorage.setItem(adminSessionKey, JSON.stringify({
        token: result.token,
        user: result.user
    }));
    window.location.replace("admin.html");
});
