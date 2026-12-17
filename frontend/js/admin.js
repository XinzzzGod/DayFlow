const adminSessionKey = "dayflow-admin-session";
const adminApiBaseUrl = window.DAYFLOW_API_BASE_URL;
const adminNotice = document.getElementById("admin-notice");
const adminSidebar = document.getElementById("admin-sidebar");
const adminMenuToggle = document.getElementById("admin-menu-toggle");
const adminThemeToggle = document.getElementById("admin-theme-toggle");
let adminSession = null;
let adminActivityRecords = [];
let adminUsers = [];
let localAdminAvatarPreviewUrl = "";
let optimisticAdminAvatarUrl = "";

try {
    adminSession = JSON.parse(localStorage.getItem(adminSessionKey));
} catch (error) {
    localStorage.removeItem(adminSessionKey);
}

function redirectToAdminLogin() {
    localStorage.removeItem(adminSessionKey);
    window.location.replace("admin-login.html");
}

function showAdminNotice(message) {
    adminNotice.textContent = message;
    adminNotice.hidden = false;
}

function safeAdminAvatarUrl(value) {
    return typeof value === "string" &&
        /^\/uploads\/avatars\/[a-f0-9]{32}\.(jpg|png|webp)$/.test(value)
        ? value
        : "";
}

function adminInitial(name) {
    const trimmedName = String(name || "").trim();
    return trimmedName ? Array.from(trimmedName)[0].toUpperCase() : "A";
}

function renderAdminAvatar(element, avatarUrl, name, allowBlobUrl) {
    element.replaceChildren();
    const isBlobUrl = allowBlobUrl &&
        typeof avatarUrl === "string" &&
        avatarUrl.indexOf("blob:") === 0;
    const safeUrl = safeAdminAvatarUrl(avatarUrl);
    if (!isBlobUrl && !safeUrl) {
        element.textContent = adminInitial(name);
        return;
    }

    const image = document.createElement("img");
    image.src = isBlobUrl ? avatarUrl : adminApiBaseUrl + safeUrl;
    image.alt = "";
    image.draggable = false;
    image.decoding = "async";
    if (element.classList.contains("admin-user-avatar")) {
        image.loading = "lazy";
    } else {
        image.fetchPriority = "high";
    }
    image.onerror = function() {
        element.replaceChildren();
        element.textContent = adminInitial(name);
    };
    element.appendChild(image);
}

function updateAdminProfileDisplay() {
    if (!adminSession || !adminSession.user) {
        return;
    }
    const name = adminSession.user.nama || "Administrator";
    document.getElementById("admin-account-name").textContent = name;
    document.getElementById("admin-profile-preview-name").textContent = name;
    renderAdminAvatar(
        document.getElementById("admin-profile-avatar"),
        optimisticAdminAvatarUrl || adminSession.user.avatar_url,
        name,
        Boolean(optimisticAdminAvatarUrl)
    );
    renderAdminAvatar(
        document.getElementById("admin-profile-preview"),
        localAdminAvatarPreviewUrl || optimisticAdminAvatarUrl ||
            adminSession.user.avatar_url,
        name,
        Boolean(localAdminAvatarPreviewUrl || optimisticAdminAvatarUrl)
    );
}

function preloadRemoteAdminAvatar(avatarUrl, localUrl) {
    const image = new Image();
    image.decoding = "async";
    image.fetchPriority = "high";
    image.onload = function() {
        if (optimisticAdminAvatarUrl !== localUrl) {
            return;
        }
        optimisticAdminAvatarUrl = "";
        if (localAdminAvatarPreviewUrl === localUrl) {
            localAdminAvatarPreviewUrl = "";
        }
        updateAdminProfileDisplay();
        if (adminUsers.length) {
            renderAdminUsers(adminUsers);
        }
        URL.revokeObjectURL(localUrl);
    };
    image.onerror = function(error) {
        console.error("Foto profil admin belum dapat dimuat dari server.", error);
    };
    image.src = adminApiBaseUrl + avatarUrl;
}

function setAdminProfileStatus(message, isError) {
    const status = document.getElementById("admin-profile-status");
    status.textContent = message;
    status.classList.toggle("is-error", Boolean(isError));
    status.classList.toggle("is-success", Boolean(message) && !isError);
}

function persistAdminSession() {
    try {
        localStorage.setItem(adminSessionKey, JSON.stringify(adminSession));
        return true;
    } catch (error) {
        console.error(
            "Foto profil administrator berubah di server tetapi gagal disimpan lokal.",
            error
        );
        return false;
    }
}

function closeAdminProfileModal() {
    const modal = document.getElementById("admin-profile-modal");
    modal.hidden = true;
    document.body.classList.remove("admin-profile-modal-open");
    if (localAdminAvatarPreviewUrl &&
        localAdminAvatarPreviewUrl !== optimisticAdminAvatarUrl) {
        URL.revokeObjectURL(localAdminAvatarPreviewUrl);
    }
    localAdminAvatarPreviewUrl = "";
    document.getElementById("admin-avatar-file").value = "";
    updateAdminProfileDisplay();
    document.getElementById("admin-profile-open").focus();
}

async function adminApiRequest(path, options) {
    let response;
    try {
        response = await fetch(adminApiBaseUrl + path, {
            ...options,
            headers: {
                ...(options && options.headers ? options.headers : {}),
                Authorization: "Bearer " + adminSession.token
            }
        });
    } catch (error) {
        throw new Error("Tidak dapat menghubungi backend DayFlow.");
    }

    if (response.status === 413) {
        const error = new Error("Ukuran foto profil maksimal 2 MB.");
        error.status = 413;
        throw error;
    }

    let result;
    try {
        result = await response.json();
    } catch (error) {
        throw new Error("Backend mengirim respons yang tidak valid.");
    }

    if (response.status === 401) {
        redirectToAdminLogin();
        const error = new Error("Sesi admin berakhir. Silakan login kembali.");
        error.status = 401;
        throw error;
    }
    if (!response.ok) {
        throw new Error(result.error || "Permintaan admin gagal.");
    }
    return result;
}

function reportAdminError(error) {
    console.error(error);
    if (error.status !== 401) {
        showAdminNotice(error.message);
    }
}

function updateAdminThemeToggle() {
    const isDark = document.body.classList.contains("dark-mode");
    adminThemeToggle.setAttribute("aria-pressed", String(isDark));
    adminThemeToggle.setAttribute(
        "aria-label",
        isDark ? "Aktifkan mode terang" : "Aktifkan mode gelap"
    );
    adminThemeToggle.querySelector(".theme-icon").textContent =
        isDark ? "☀" : "☾";
}

function setAdminMenuOpen(isOpen) {
    adminSidebar.classList.toggle("menu-open", isOpen);
    adminMenuToggle.setAttribute("aria-expanded", String(isOpen));
    adminMenuToggle.setAttribute(
        "aria-label",
        isOpen ? "Tutup navigasi admin" : "Buka navigasi admin"
    );
}

function showAdminPage(pageId, title, button) {
    document.querySelectorAll(".admin-panel").forEach(panel => {
        panel.classList.toggle("active", panel.id === pageId);
    });
    document.querySelectorAll(".admin-nav-link").forEach(link => {
        link.classList.toggle("active", link === button);
    });
    document.getElementById("admin-page-title").textContent = title;
    setAdminMenuOpen(false);

    if (pageId === "admin-users") {
        loadAdminUsers();
    } else if (pageId === "admin-activities") {
        loadAdminActivities();
    }
}

async function loadAdminStats() {
    try {
        const stats = await adminApiRequest("/api/admin/stats", { method: "GET" });
        document.getElementById("stat-users").textContent = stats.users;
        document.getElementById("stat-admins").textContent = stats.admins;
        document.getElementById("stat-activities").textContent = stats.activities;
    } catch (error) {
        reportAdminError(error);
    }
}

function appendEmptyRow(body, columns, message) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = columns;
    cell.className = "admin-empty";
    cell.textContent = message;
    row.appendChild(cell);
    body.replaceChildren(row);
}

function createTextCell(value) {
    const cell = document.createElement("td");
    cell.textContent = value == null || value === "" ? "-" : String(value);
    return cell;
}

function renderAdminUsers(users) {
    adminUsers = users;
    const body = document.getElementById("admin-users-list");
    body.replaceChildren();
    if (!users.length) {
        appendEmptyRow(body, 6, "Belum ada pengguna.");
        return;
    }

    users.forEach(user => {
        const row = document.createElement("tr");
        const nameCell = document.createElement("td");
        nameCell.className = "admin-user-name-cell";
        const avatar = document.createElement("span");
        avatar.className = "admin-user-avatar";
        const isCurrentAdmin =
            Number(user.id) === Number(adminSession.user.id);
        renderAdminAvatar(
            avatar,
            isCurrentAdmin && optimisticAdminAvatarUrl
                ? optimisticAdminAvatarUrl
                : user.avatar_url,
            user.nama,
            isCurrentAdmin && Boolean(optimisticAdminAvatarUrl)
        );
        const name = document.createElement("span");
        name.textContent = user.nama == null || user.nama === ""
            ? "-"
            : String(user.nama);
        nameCell.append(avatar, name);
        row.appendChild(nameCell);
        row.appendChild(createTextCell(user.email));

        const roleCell = document.createElement("td");
        const roleSelect = document.createElement("select");
        roleSelect.setAttribute("aria-label", "Role " + user.nama);
        ["user", "admin"].forEach(role => {
            const option = document.createElement("option");
            option.value = role;
            option.textContent = role === "admin" ? "Admin" : "User";
            option.selected = user.role === role;
            roleSelect.appendChild(option);
        });
        if (Number(user.id) === Number(adminSession.user.id)) {
            roleSelect.disabled = true;
        }
        roleCell.appendChild(roleSelect);
        row.appendChild(roleCell);
        row.appendChild(createTextCell(user.created_at));
        row.appendChild(createTextCell(
            user.last_login_at || "Belum pernah login"
        ));

        const actionsCell = document.createElement("td");
        const actions = document.createElement("div");
        actions.className = "admin-row-actions";
        const saveButton = document.createElement("button");
        saveButton.type = "button";
        saveButton.className = "admin-save-role";
        saveButton.textContent = "Simpan";
        saveButton.dataset.userId = user.id;
        saveButton.disabled = roleSelect.disabled;
        const deleteButton = document.createElement("button");
        deleteButton.type = "button";
        deleteButton.className = "admin-delete-user";
        deleteButton.textContent = "Hapus";
        deleteButton.dataset.userId = user.id;
        deleteButton.disabled = Number(user.id) === Number(adminSession.user.id);
        actions.append(saveButton, deleteButton);
        actionsCell.appendChild(actions);
        row.appendChild(actionsCell);
        body.appendChild(row);
    });
}

async function loadAdminUsers() {
    try {
        const result = await adminApiRequest("/api/admin/users", { method: "GET" });
        renderAdminUsers(result.users);
    } catch (error) {
        reportAdminError(error);
    }
}

function renderAdminActivities() {
    const body = document.getElementById("admin-activities-list");
    body.replaceChildren();
    const query = document.getElementById("admin-activity-search")
        .value.trim().toLocaleLowerCase();
    const type = document.getElementById("admin-activity-type-filter").value;
    const activities = adminActivityRecords.filter(activity => {
        const searchable = [
            activity.nama,
            activity.email,
            activity.title
        ].join(" ").toLocaleLowerCase();
        return (!query || searchable.includes(query)) &&
            (type === "all" || activity.type === type);
    });

    if (!activities.length) {
        appendEmptyRow(
            body,
            6,
            adminActivityRecords.length
                ? "Tidak ada aktivitas yang cocok dengan filter."
                : "Belum ada aktivitas atau tugas pengguna."
        );
        return;
    }

    activities.forEach(activity => {
        const row = document.createElement("tr");
        const typeCell = document.createElement("td");
        const typeBadge = document.createElement("span");
        typeBadge.className = "admin-type-badge " +
            (activity.type === "Task Management"
                ? "admin-type-task"
                : "admin-type-activity");
        typeBadge.textContent = activity.type;
        typeCell.appendChild(typeBadge);
        row.appendChild(typeCell);
        row.appendChild(createTextCell(activity.nama));
        row.appendChild(createTextCell(activity.email));
        row.appendChild(createTextCell(activity.title));
        const schedule = activity.type === "Task Management"
            ? "Deadline: " + activity.deadline.replace("T", " ") +
                " | Prioritas: " + activity.priority
            : activity.date + " | " + activity.start + " - " + activity.end;
        row.appendChild(createTextCell(schedule));
        row.appendChild(createTextCell(
            Number(activity.status) === 1 ? "Selesai" : "Belum selesai"
        ));
        body.appendChild(row);
    });
}

async function loadAdminActivities() {
    try {
        const result = await adminApiRequest(
            "/api/admin/activities",
            { method: "GET" }
        );
        adminActivityRecords = result.activities;
        renderAdminActivities();
    } catch (error) {
        reportAdminError(error);
    }
}

async function downloadAdminBackup() {
    try {
        const response = await fetch(adminApiBaseUrl + "/api/admin/backup", {
            headers: {
                Authorization: "Bearer " + adminSession.token
            }
        });
        if (response.status === 401) {
            redirectToAdminLogin();
            return;
        }
        if (!response.ok) {
            let message = "Backup database gagal diunduh.";
            try {
                const result = await response.json();
                message = result.error || message;
            } catch (error) {
                // Keep the explicit download failure when the response is not JSON.
            }
            throw new Error(message);
        }

        const objectUrl = URL.createObjectURL(await response.blob());
        const link = document.createElement("a");
        link.href = objectUrl;
        link.download = "dayflow-backup.db";
        document.body.appendChild(link);
        link.click();
        link.remove();
        window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
        showAdminNotice("Backup database berhasil diunduh.");
    } catch (error) {
        reportAdminError(error);
    }
}

document.getElementById("admin-backup").addEventListener(
    "click",
    downloadAdminBackup
);
document.getElementById("admin-activity-search").addEventListener(
    "input",
    renderAdminActivities
);
document.getElementById("admin-activity-type-filter").addEventListener(
    "change",
    renderAdminActivities
);

document.querySelectorAll(".admin-nav-link").forEach(button => {
    button.addEventListener("click", function() {
        const title = this.textContent.trim();
        showAdminPage(this.dataset.adminPage, title, this);
    });
});

document.querySelectorAll("[data-refresh]").forEach(button => {
    button.addEventListener("click", function() {
        if (this.dataset.refresh === "users") {
            loadAdminUsers();
            loadAdminStats();
        } else {
            loadAdminActivities();
        }
    });
});

document.getElementById("admin-users-list").addEventListener("click", async function(event) {
    const button = event.target.closest("button[data-user-id]");
    if (!button) {
        return;
    }
    const userId = encodeURIComponent(button.dataset.userId);
    adminNotice.hidden = true;

    if (button.classList.contains("admin-save-role")) {
        const row = button.closest("tr");
        const role = row.querySelector("select").value;
        try {
            const result = await adminApiRequest("/api/admin/users/" + userId, {
                method: "PUT",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ role: role })
            });
            showAdminNotice(result.message || "Role pengguna diperbarui.");
            await Promise.all([loadAdminUsers(), loadAdminStats()]);
        } catch (error) {
            reportAdminError(error);
        }
        return;
    }

    if (!window.confirm(
        "Hapus akun pengguna ini? Aktivitas dan tugasnya juga akan dihapus."
    )) {
        return;
    }
    try {
        const result = await adminApiRequest("/api/admin/users/" + userId, {
            method: "DELETE"
        });
        showAdminNotice(result.message || "Pengguna dihapus.");
        await Promise.all([loadAdminUsers(), loadAdminStats()]);
        loadAdminActivities();
    } catch (error) {
        reportAdminError(error);
    }
});

adminMenuToggle.addEventListener("click", function() {
    setAdminMenuOpen(adminMenuToggle.getAttribute("aria-expanded") !== "true");
});

document.addEventListener("click", function(event) {
    if (!adminSidebar.contains(event.target) &&
        !adminMenuToggle.contains(event.target)) {
        setAdminMenuOpen(false);
    }
});

document.addEventListener("keydown", function(event) {
    if (event.key === "Escape" && adminSidebar.classList.contains("menu-open")) {
        setAdminMenuOpen(false);
        adminMenuToggle.focus();
    }
});

window.addEventListener("resize", function() {
    if (window.innerWidth > 800) {
        setAdminMenuOpen(false);
    }
});

adminThemeToggle.addEventListener("click", function() {
    document.body.classList.toggle("dark-mode");
    const isDark = document.body.classList.contains("dark-mode");
    localStorage.setItem("dayflow-theme", isDark ? "dark" : "light");
    updateAdminThemeToggle();
});

const adminProfileModal = document.getElementById("admin-profile-modal");
const adminProfileOpenButton = document.getElementById("admin-profile-open");
const adminAvatarInput = document.getElementById("admin-avatar-file");
const adminAvatarForm = document.getElementById("admin-avatar-form");
const adminProfileSaveButton = adminAvatarForm.querySelector(
    'button[type="submit"]'
);

adminProfileOpenButton.addEventListener("click", function() {
    adminAvatarInput.value = "";
    setAdminProfileStatus("", false);
    updateAdminProfileDisplay();
    adminProfileModal.hidden = false;
    document.body.classList.add("admin-profile-modal-open");
    adminAvatarInput.focus();
});

document.getElementById("admin-profile-close").addEventListener(
    "click",
    closeAdminProfileModal
);
document.getElementById("admin-profile-cancel").addEventListener(
    "click",
    closeAdminProfileModal
);
adminProfileModal.addEventListener("click", function(event) {
    if (event.target === adminProfileModal) {
        closeAdminProfileModal();
    }
});
document.addEventListener("keydown", function(event) {
    if (event.key === "Escape" && !adminProfileModal.hidden) {
        closeAdminProfileModal();
    }
});

adminAvatarInput.addEventListener("change", function() {
    if (localAdminAvatarPreviewUrl &&
        localAdminAvatarPreviewUrl !== optimisticAdminAvatarUrl) {
        URL.revokeObjectURL(localAdminAvatarPreviewUrl);
    }
    localAdminAvatarPreviewUrl = "";
    const file = adminAvatarInput.files[0];
    if (!file) {
        updateAdminProfileDisplay();
        return;
    }
    if (file.size > 2 * 1024 * 1024) {
        updateAdminProfileDisplay();
        setAdminProfileStatus("Ukuran foto profil maksimal 2 MB.", true);
        return;
    }

    localAdminAvatarPreviewUrl = URL.createObjectURL(file);
    renderAdminAvatar(
        document.getElementById("admin-profile-preview"),
        localAdminAvatarPreviewUrl,
        adminSession.user.nama,
        true
    );
    setAdminProfileStatus("", false);
});

adminAvatarForm.addEventListener("submit", async function(event) {
    event.preventDefault();
    const file = adminAvatarInput.files[0];
    if (!file) {
        setAdminProfileStatus("Pilih foto profil terlebih dahulu.", true);
        return;
    }
    if (file.size > 2 * 1024 * 1024) {
        setAdminProfileStatus("Ukuran foto profil maksimal 2 MB.", true);
        return;
    }

    adminProfileSaveButton.disabled = true;
    setAdminProfileStatus("Mengoptimalkan foto profil...", false);
    let localUrl = "";
    try {
        const compressedFile = await window.DayFlowAvatar.compress(file);
        const previousPreviewUrl = localAdminAvatarPreviewUrl;
        const previousOptimisticUrl = optimisticAdminAvatarUrl;
        localUrl = URL.createObjectURL(compressedFile);
        localAdminAvatarPreviewUrl = localUrl;
        optimisticAdminAvatarUrl = localUrl;
        if (previousPreviewUrl && previousPreviewUrl !== previousOptimisticUrl) {
            URL.revokeObjectURL(previousPreviewUrl);
        }
        if (previousOptimisticUrl && previousOptimisticUrl !== localUrl) {
            URL.revokeObjectURL(previousOptimisticUrl);
        }
        updateAdminProfileDisplay();
        if (adminUsers.length) {
            renderAdminUsers(adminUsers);
        }
        setAdminProfileStatus("Mengunggah foto profil...", false);

        const formData = new FormData();
        formData.append(
            "avatar",
            compressedFile,
            compressedFile.name
        );
        const result = await adminApiRequest(
            "/api/profile/avatar",
            { method: "POST", body: formData }
        );
        const avatarUrl = safeAdminAvatarUrl(result.avatar_url);
        if (!avatarUrl) {
            throw new Error(
                "Backend mengirim alamat foto profil yang tidak valid."
            );
        }

        adminSession.user.avatar_url = avatarUrl;
        const savedLocally = persistAdminSession();
        updateAdminProfileDisplay();
        const adminRecord = adminUsers.find(user =>
            Number(user.id) === Number(adminSession.user.id)
        );
        if (adminRecord) {
            adminRecord.avatar_url = avatarUrl;
            renderAdminUsers(adminUsers);
        }
        preloadRemoteAdminAvatar(avatarUrl, localUrl);
        adminAvatarInput.value = "";
        setAdminProfileStatus(
            savedLocally
                ? "Foto profil berhasil diperbarui."
                : "Foto tersimpan di server, tetapi sesi lokal gagal diperbarui.",
            !savedLocally
        );
    } catch (error) {
        console.error(error);
        if (localUrl && optimisticAdminAvatarUrl === localUrl) {
            optimisticAdminAvatarUrl = "";
            updateAdminProfileDisplay();
            if (adminUsers.length) {
                renderAdminUsers(adminUsers);
            }
        }
        setAdminProfileStatus(error.message, true);
    } finally {
        adminProfileSaveButton.disabled = false;
    }
});

document.getElementById("admin-logout").addEventListener("click", async function() {
    try {
        await adminApiRequest("/api/logout", { method: "POST" });
    } catch (error) {
        if (error.status !== 401) {
            console.error(error);
        }
    }
    localStorage.removeItem(adminSessionKey);
    window.location.replace("admin-login.html");
});

if (!adminSession || !adminSession.token || !adminSession.user ||
    adminSession.user.role !== "admin") {
    redirectToAdminLogin();
} else {
    if (localStorage.getItem("dayflow-theme") === "dark") {
        document.body.classList.add("dark-mode");
    }
    updateAdminProfileDisplay();
    updateAdminThemeToggle();
    loadAdminStats();
}
