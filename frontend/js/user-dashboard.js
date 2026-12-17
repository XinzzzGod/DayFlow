
// =====================================
// DATA AKTIVITAS DAN TUGAS
// =====================================

let activities = [];
let tasks = [];
const apiBaseUrl = window.DAYFLOW_API_BASE_URL;
const userSessionKey = "dayflow-user-session";
const sessionTokenKey = "session_token";
let userSession = null;
let sessionToken = localStorage.getItem(sessionTokenKey);

try {
    userSession = JSON.parse(localStorage.getItem(userSessionKey));
} catch (error) {
    localStorage.removeItem(userSessionKey);
    localStorage.removeItem(sessionTokenKey);
}

sessionToken = sessionToken ||
    (userSession && (userSession.session_token || userSession.token));

if (!userSession || !sessionToken || !userSession.user ||
    userSession.user.role !== "user") {
    localStorage.removeItem(userSessionKey);
    localStorage.removeItem(sessionTokenKey);
    window.location.replace("auth.html");
}

async function userApiRequest(path, options) {
    let response;
    try {
        response = await fetch(apiBaseUrl + path, {
            ...options,
            headers: {
                ...(options && options.headers ? options.headers : {}),
                Authorization: "Bearer " + sessionToken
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
        localStorage.removeItem(userSessionKey);
        localStorage.removeItem(sessionTokenKey);
        window.location.replace("auth.html");
        const error = new Error("Sesi berakhir. Silakan masuk kembali.");
        error.status = 401;
        throw error;
    }
    if (!response.ok) {
        const error = new Error(result.error || "Permintaan gagal.");
        error.status = response.status;
        throw error;
    }
    return result;
}

function showApiError(error) {
    console.error(error);
    if (error.status !== 401) {
        alert(error.message);
    }
}

function safeAvatarUrl(value) {
    return typeof value === "string" &&
        /^\/uploads\/avatars\/[a-f0-9]{32}\.(jpg|png|webp)$/.test(value)
        ? value
        : "";
}

function profileInitial(name) {
    const trimmedName = String(name || "").trim();
    return trimmedName ? Array.from(trimmedName)[0].toUpperCase() : "U";
}

function renderProfileAvatar(element, avatarUrl, name, allowBlobUrl) {
    element.replaceChildren();
    const isBlobUrl = allowBlobUrl &&
        typeof avatarUrl === "string" &&
        avatarUrl.indexOf("blob:") === 0;
    const safeUrl = safeAvatarUrl(avatarUrl);
    if (isBlobUrl || safeUrl) {
        const image = document.createElement("img");
        image.src = isBlobUrl ? avatarUrl : apiBaseUrl + safeUrl;
        image.alt = "";
        image.decoding = "async";
        image.fetchPriority = "high";
        image.draggable = false;
        image.onerror = function() {
            element.replaceChildren();
            element.textContent = profileInitial(name);
        };
        element.appendChild(image);
        return;
    }
    element.textContent = profileInitial(name);
}

function persistUserProfile() {
    try {
        localStorage.setItem(userSessionKey, JSON.stringify(userSession));
        return true;
    } catch (error) {
        console.error("Profil berubah di server tetapi gagal disimpan lokal.", error);
        return false;
    }
}


// =====================================
// NAVIGASI ANTAR HALAMAN
// =====================================

const navLinks = document.querySelectorAll(".nav-link");
const pages = document.querySelectorAll(".page");

const sidebar = document.querySelector(".sidebar");
const mobileMenuToggle = document.getElementById("mobile-menu-toggle");

function setMobileMenuOpen(isOpen) {
    sidebar.classList.toggle("menu-open", isOpen);
    mobileMenuToggle.setAttribute("aria-expanded", String(isOpen));
    mobileMenuToggle.setAttribute(
        "aria-label",
        isOpen ? "Tutup menu navigasi" : "Buka menu navigasi"
    );
}

mobileMenuToggle.addEventListener("click", function() {
    setMobileMenuOpen(mobileMenuToggle.getAttribute("aria-expanded") !== "true");
});

document.addEventListener("click", function(event) {
    if (!sidebar.contains(event.target)) {
        setMobileMenuOpen(false);
    }
});

document.addEventListener("keydown", function(event) {
    if (event.key === "Escape" && sidebar.classList.contains("menu-open")) {
        setMobileMenuOpen(false);
        mobileMenuToggle.focus();
    }
});

window.addEventListener("resize", function() {
    if (window.innerWidth > 800 && sidebar.classList.contains("menu-open")) {
        setMobileMenuOpen(false);
    }
});

const themeToggle = document.getElementById("theme-toggle");

if (localStorage.getItem("dayflow-theme") === "dark") {
    document.body.classList.add("dark-mode");
}

function updateThemeToggle() {
    const isDarkMode = document.body.classList.contains("dark-mode");
    themeToggle.setAttribute("aria-pressed", String(isDarkMode));
    themeToggle.setAttribute(
        "aria-label",
        isDarkMode ? "Aktifkan mode terang" : "Aktifkan mode gelap"
    );
    themeToggle.querySelector(".theme-icon").textContent =
        isDarkMode ? "☀" : "☾";
}

updateThemeToggle();

themeToggle.addEventListener("click", function() {
    document.body.classList.toggle("dark-mode");
    const isDarkMode = document.body.classList.contains("dark-mode");
    localStorage.setItem("dayflow-theme", isDarkMode ? "dark" : "light");
    updateThemeToggle();
});

navLinks.forEach(link => {
    link.addEventListener("click", function(event) {
        event.preventDefault();

        const targetPage = this.dataset.page;

        pages.forEach(page => {
            page.classList.remove("active");
        });

        document.getElementById(targetPage).classList.add("active");

        navLinks.forEach(nav => {
            nav.classList.remove("active");
        });

        this.classList.add("active");

        if (targetPage === "profile") {
            updateProfileDisplay();
            profileNameInput.value = userSession.user.nama || "";
        }

        if (sidebar.classList.contains("menu-open")) {
            setMobileMenuOpen(false);
            if (window.innerWidth <= 800) {
                mobileMenuToggle.focus();
            }
        }
    });
});

function dateAfterDays(days) {
    const date = new Date();
    date.setDate(date.getDate() + days);
    return [
        date.getFullYear(),
        String(date.getMonth() + 1).padStart(2, "0"),
        String(date.getDate()).padStart(2, "0")
    ].join("-");
}

function parseQuickAdd(value) {
    const source = value.trim();
    if (!source) {
        return null;
    }

    const range = source.match(
        /\b([01]\d|2[0-3])[:.]([0-5]\d)\s*[-–—]\s*([01]\d|2[0-3])[:.]([0-5]\d)\b/
    );
    const singleTime = range ? null : source.match(
        /\b([01]\d|2[0-3])[:.]([0-5]\d)\b/
    );
    if (!range && !singleTime) {
        return null;
    }

    const dateMatch = source.match(/\b(hari\s+ini|besok|lusa)\b/i);
    const dateOffset = !dateMatch || /^hari\s+ini$/i.test(dateMatch[0])
        ? 0
        : /^besok$/i.test(dateMatch[0]) ? 1 : 2;
    const date = dateAfterDays(dateOffset);
    const times = range
        ? [
            range[1] + ":" + range[2],
            range[3] + ":" + range[4]
        ]
        : [singleTime[1] + ":" + singleTime[2]];

    let title = source
        .replace(/\b(hari\s+ini|besok|lusa)\b/ig, " ")
        .replace(range ? range[0] : singleTime[0], " ")
        .replace(/^[\s,;:-]+|[\s,;:-]+$/g, "")
        .replace(/\s+/g, " ");
    if (!title) {
        return null;
    }

    const isTask = !range &&
        /\b(tugas|task|deadline|kumpul)\b/i.test(source);
    if (isTask) {
        return {
            type: "task",
            title: title,
            date: date,
            start: times[0]
        };
    }

    let end = times[1];
    if (!end) {
        const parts = times[0].split(":").map(Number);
        const endMinutes = parts[0] * 60 + parts[1] + 60;
        if (endMinutes >= 24 * 60) {
            end = "23:59";
        } else {
            end = String(Math.floor(endMinutes / 60)).padStart(2, "0") +
                ":" + String(endMinutes % 60).padStart(2, "0");
        }
        if (times[0] >= end) {
            return null;
        }
    } else if (times[0] >= end) {
        return null;
    }

    return {
        type: "activity",
        title: title,
        date: date,
        start: times[0],
        end: end
    };
}

document.getElementById("quick-add-form").addEventListener(
    "submit",
    function(event) {
        event.preventDefault();
        const parsed = parseQuickAdd(
            document.getElementById("quick-add-input").value
        );
        const message = document.getElementById("quick-add-message");
        if (!parsed) {
            message.textContent =
                "Masukkan judul, tanggal relatif, dan waktu yang valid.";
            return;
        }

        if (parsed.type === "task") {
            document.getElementById("task-title").value = parsed.title;
            document.getElementById("task-deadline").value =
                parsed.date + "T" + parsed.start;
            document.querySelector('.nav-link[data-page="tasks"]').click();
        } else {
            document.getElementById("activity-title").value = parsed.title;
            document.getElementById("activity-date").value = parsed.date;
            document.getElementById("activity-start").value = parsed.start;
            document.getElementById("activity-end").value = parsed.end;
            document.querySelector('.nav-link[data-page="activities"]').click();
        }
        message.textContent = "Form berhasil diisi. Periksa lalu simpan.";
    }
);


// =====================================
// FORM TAMBAH AKTIVITAS
// =====================================

const activityForm = document.getElementById("activity-form");

activityForm.addEventListener("submit", async function(event) {
    event.preventDefault();

    const activity = {
        title: document.getElementById("activity-title").value.trim(),
        description: document.getElementById("activity-description").value.trim(),
        date: document.getElementById("activity-date").value,
        start: document.getElementById("activity-start").value,
        end: document.getElementById("activity-end").value
    };

    if (activity.start >= activity.end) {
        alert("Waktu selesai harus setelah waktu mulai!");
        return;
    }

    const overlap = activities.some(item => {
        return item.date === activity.date &&
            activity.start < item.end &&
            activity.end > item.start;
    });

    if (overlap) {
        alert("Jadwal aktivitas bertabrakan dengan aktivitas lain!");
        return;
    }

    try {
        const result = await userApiRequest("/api/activities", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(activity)
        });
        activities.push(result.activity);
        activityForm.reset();
        renderActivities();
        updateDashboard();
    } catch (error) {
        showApiError(error);
    }
});


// =====================================
// MENAMPILKAN AKTIVITAS
// =====================================

function getFilteredActivities() {
    const query = document.getElementById("activity-search")
        .value.trim().toLocaleLowerCase();
    const status = document.getElementById("activity-status-filter").value;
    const date = document.getElementById("activity-date-filter").value;

    return activities.filter(activity => {
        const content = [
            activity.title,
            activity.description,
            activity.date,
            activity.start,
            activity.end
        ].join(" ").toLocaleLowerCase();
        return (!query || content.includes(query)) &&
            (status === "all" || String(activity.status) === status) &&
            (!date || activity.date === date);
    });
}

function renderActivities() {
    const container = document.getElementById("activity-list");
    const filteredActivities = getFilteredActivities();

    if (activities.length === 0) {
        container.innerHTML = '<p class="empty-message">Belum ada aktivitas.</p>';
        return;
    }
    if (filteredActivities.length === 0) {
        container.innerHTML =
            '<p class="empty-message">Tidak ada aktivitas yang cocok dengan filter.</p>';
        return;
    }

    container.innerHTML = filteredActivities.map(activity => `
        <div class="data-item ${activity.status ? "completed" : ""}">
            <div>
                <h4>${escapeHTML(activity.title)}</h4>
                <p>${escapeHTML(activity.description)}</p>
                <p>${activity.date} | ${activity.start} - ${activity.end}</p>
                <p>Status: ${activity.status ? "Selesai" : "Belum Selesai"}</p>
            </div>

            <div class="item-actions">
                <button class="small-btn complete-btn"
                    onclick="toggleActivity(${activity.id})">
                    ${activity.status ? "Batalkan" : "Selesaikan"}
                </button>

                <button class="small-btn delete-btn"
                    onclick="deleteActivity(${activity.id})">
                    Hapus
                </button>
            </div>
        </div>
    `).join("");
}


// =====================================
// SELESAIKAN DAN HAPUS AKTIVITAS
// =====================================

async function toggleActivity(id) {
    const activity = activities.find(item => item.id === id);

    if (activity) {
        const status = activity.status ? 0 : 1;
        try {
            const result = await userApiRequest(
                "/api/activities/" + encodeURIComponent(id),
                {
                    method: "PUT",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        title: activity.title,
                        description: activity.description,
                        date: activity.date,
                        start: activity.start,
                        end: activity.end,
                        status: status
                    })
                }
            );
            if (!result.message) {
                throw new Error("Backend tidak mengonfirmasi perubahan aktivitas.");
            }
            activity.status = status;
        } catch (error) {
            showApiError(error);
            return;
        }
    }

    renderActivities();
    updateDashboard();
}

async function deleteActivity(id) {
    try {
        await userApiRequest(
            "/api/activities/" + encodeURIComponent(id),
            { method: "DELETE" }
        );
        activities = activities.filter(item => item.id !== id);
    } catch (error) {
        showApiError(error);
        return;
    }

    renderActivities();
    updateDashboard();
}


// =====================================
// FORM TAMBAH TUGAS
// =====================================

const taskForm = document.getElementById("task-form");

taskForm.addEventListener("submit", async function(event) {
    event.preventDefault();

    const task = {
        title: document.getElementById("task-title").value.trim(),
        description: document.getElementById("task-description").value.trim(),
        deadline: document.getElementById("task-deadline").value,
        priority: document.getElementById("task-priority").value,
        status: 0
    };

    try {
        const result = await userApiRequest("/api/tasks", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(task)
        });
        tasks.push(result.task);
        taskForm.reset();
        renderTasks();
        updateDashboard();
    } catch (error) {
        showApiError(error);
    }
});


// =====================================
// MENAMPILKAN TUGAS
// =====================================

function getFilteredTasks() {
    const query = document.getElementById("task-search")
        .value.trim().toLocaleLowerCase();
    const status = document.getElementById("task-status-filter").value;
    const priority = document.getElementById("task-priority-filter").value;
    const date = document.getElementById("task-date-filter").value;

    return tasks.filter(task => {
        const content = [
            task.title,
            task.description,
            task.deadline,
            task.priority
        ].join(" ").toLocaleLowerCase();
        return (!query || content.includes(query)) &&
            (status === "all" || String(task.status) === status) &&
            (priority === "all" || task.priority === priority) &&
            (!date || task.deadline.slice(0, 10) === date);
    });
}

function renderTasks() {
    const container = document.getElementById("task-list");
    const filteredTasks = getFilteredTasks();

    if (tasks.length === 0) {
        container.innerHTML = '<p class="empty-message">Belum ada tugas.</p>';
        return;
    }
    if (filteredTasks.length === 0) {
        container.innerHTML =
            '<p class="empty-message">Tidak ada tugas yang cocok dengan filter.</p>';
        return;
    }

    container.innerHTML = filteredTasks.map(task => `
        <div class="data-item ${task.status ? "completed" : ""}">
            <div>
                <h4>${escapeHTML(task.title)}</h4>
                <p>${escapeHTML(task.description)}</p>
                <p>Deadline: ${task.deadline.replace("T", " ")}</p>
                <span class="priority ${task.priority}">
                    ${task.priority}
                </span>
                <p>Status: ${task.status ? "Selesai" : "Belum Selesai"}</p>
            </div>

            <div class="item-actions">
                <button class="small-btn complete-btn"
                    onclick="toggleTask(${task.id})">
                    ${task.status ? "Batalkan" : "Selesaikan"}
                </button>

                <button class="small-btn delete-btn"
                    onclick="deleteTask(${task.id})">
                    Hapus
                </button>
            </div>
        </div>
    `).join("");
}


// =====================================
// SELESAIKAN DAN HAPUS TUGAS
// =====================================

async function toggleTask(id) {
    const task = tasks.find(item => item.id === id);

    if (task) {
        const status = task.status ? 0 : 1;
        try {
            const result = await userApiRequest(
                "/api/tasks/" + encodeURIComponent(id),
                {
                    method: "PUT",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        title: task.title,
                        description: task.description,
                        priority: task.priority,
                        deadline: task.deadline,
                        status: status
                    })
                }
            );
            if (!result.message) {
                throw new Error("Backend tidak mengonfirmasi perubahan tugas.");
            }
            task.status = status;
        } catch (error) {
            showApiError(error);
            return;
        }
    }

    renderTasks();
    updateDashboard();
}

async function deleteTask(id) {
    try {
        await userApiRequest(
            "/api/tasks/" + encodeURIComponent(id),
            { method: "DELETE" }
        );
        tasks = tasks.filter(item => item.id !== id);
    } catch (error) {
        showApiError(error);
        return;
    }

    renderTasks();
    updateDashboard();
}


// =====================================
// UPDATE DASHBOARD
// =====================================

function renderProductivityChart() {
    const svg = document.getElementById("productivity-chart");
    const svgNamespace = "http://www.w3.org/2000/svg";
    const chartWidth = Math.round(svg.clientWidth || 700);
    svg.setAttribute("viewBox", "0 0 " + chartWidth + " 230");
    svg.replaceChildren();

    const days = [];
    for (let offset = 6; offset >= 0; offset--) {
        const date = new Date();
        date.setHours(0, 0, 0, 0);
        date.setDate(date.getDate() - offset);
        const dateKey = [
            date.getFullYear(),
            String(date.getMonth() + 1).padStart(2, "0"),
            String(date.getDate()).padStart(2, "0")
        ].join("-");
        const activityItems = activities.filter(
            item => (item.date || item.activity_date || "") === dateKey
        );
        const taskItems = tasks.filter(
            item => (item.deadline || "").slice(0, 10) === dateKey
        );
        days.push({
            date: date,
            activityDone: activityItems.filter(item => item.status === 1).length,
            activityPending: activityItems.filter(item => item.status === 0).length,
            taskDone: taskItems.filter(item => item.status === 1).length,
            taskPending: taskItems.filter(item => item.status === 0).length
        });
    }

    const maximum = Math.max(
        1,
        ...days.flatMap(day => [
            day.activityDone,
            day.activityPending,
            day.taskDone,
            day.taskPending
        ])
    );
    const plotTop = 18;
    const plotHeight = 142;
    const plotBottom = plotTop + plotHeight;
    const plotLeft = Math.min(38, chartWidth * 0.1);
    const slotWidth = (chartWidth - plotLeft - 8) / 7;
    const barGap = Math.min(4, slotWidth * 0.08);
    const barWidth = Math.max(
        3,
        Math.min(14, (slotWidth - 3 * barGap) / 4)
    );
    const series = [
        ["activityDone", "productivity-chart-activity-done"],
        ["activityPending", "productivity-chart-activity-pending"],
        ["taskDone", "productivity-chart-task-done"],
        ["taskPending", "productivity-chart-task-pending"]
    ];

    [0, 0.33, 0.66, 1].forEach(fraction => {
        const y = plotBottom - fraction * plotHeight;
        const line = document.createElementNS(svgNamespace, "line");
        line.setAttribute("x1", String(plotLeft));
        line.setAttribute("x2", String(chartWidth - 4));
        line.setAttribute("y1", String(y));
        line.setAttribute("y2", String(y));
        line.setAttribute("class", "productivity-chart-grid");
        svg.appendChild(line);
    });

    days.forEach((day, dayIndex) => {
        const center = plotLeft + slotWidth * (dayIndex + 0.5);
        const firstBarX = center - (series.length * barWidth +
            (series.length - 1) * barGap) / 2;

        series.forEach((item, seriesIndex) => {
            const count = day[item[0]];
            if (count === 0) {
                return;
            }
            const height = Math.max(3, count / maximum * plotHeight);
            const rect = document.createElementNS(svgNamespace, "rect");
            rect.setAttribute(
                "x",
                String(firstBarX + seriesIndex * (barWidth + barGap))
            );
            rect.setAttribute("y", String(plotBottom - height));
            rect.setAttribute("width", String(barWidth));
            rect.setAttribute("height", String(height));
            rect.setAttribute("rx", "2");
            rect.setAttribute("class", item[1]);
            const title = document.createElementNS(svgNamespace, "title");
            const label = item[0]
                .replace("activity", "Aktivitas ")
                .replace("task", "Tugas ")
                .replace("Done", "selesai")
                .replace("Pending", "tertunda");
            title.textContent = label + ": " + count;
            rect.appendChild(title);
            svg.appendChild(rect);
        });

        const label = document.createElementNS(svgNamespace, "text");
        label.setAttribute("x", String(center));
        label.setAttribute("y", "187");
        label.setAttribute("text-anchor", "middle");
        label.setAttribute("class", "productivity-chart-label");
        label.textContent = day.date.toLocaleDateString("id-ID", {
            weekday: "short"
        });
        svg.appendChild(label);
    });
}

const productivityChart = document.getElementById("productivity-chart");
if (typeof ResizeObserver !== "undefined") {
    const productivityChartObserver = new ResizeObserver(
        renderProductivityChart
    );
    productivityChartObserver.observe(productivityChart);
} else {
    window.addEventListener("resize", function() {
        window.requestAnimationFrame(renderProductivityChart);
    });
}

function updateDashboard() {
    const completedTasks = tasks.filter(task => task.status === 1).length;

    const completedActivities =
        activities.filter(activity => activity.status === 1).length;

    const progress = activities.length === 0
        ? 0
        : Math.round((completedActivities / activities.length) * 100);

    document.getElementById("total-activities").textContent =
        activities.length;

    document.getElementById("total-tasks").textContent =
        tasks.length;

    document.getElementById("completed-tasks").textContent =
        completedTasks;

    document.getElementById("activity-progress").textContent =
        progress + "%";
    document.getElementById("completion-rate").textContent =
        (tasks.length === 0
            ? 0
            : Math.round(completedTasks / tasks.length * 100)) + "%";
    renderProductivityChart();

    document.getElementById("recent-activities").innerHTML =
        activities.length
            ? activities.slice(-3).map(item => {
                const activityDate = item.date || item.activity_date || "";
                const startTime = item.start || item.start_time || "";
                const endTime = item.end || item.end_time || "";
                const timeRange = [startTime, endTime]
                    .filter(Boolean)
                    .join(" - ");
                const schedule = [activityDate, timeRange]
                    .filter(Boolean)
                    .join(" • ");
                return `<p class="recent-activity-item"><strong>${
                    escapeHTML(item.title || "Aktivitas")
                }</strong><span>${escapeHTML(schedule)}</span></p>`;
              }).join("")
            : '<p class="empty-message">Belum ada aktivitas.</p>';

    document.getElementById("upcoming-tasks").innerHTML =
        tasks.length
            ? tasks.slice(-3).map(item =>
                `<p>${escapeHTML(item.title)} - ${item.deadline.replace("T", " ")}</p>`
              ).join("")
            : '<p class="empty-message">Belum ada tugas.</p>';
}

[
    ["activity-search", renderActivities],
    ["activity-status-filter", renderActivities],
    ["activity-date-filter", renderActivities],
    ["task-search", renderTasks],
    ["task-status-filter", renderTasks],
    ["task-priority-filter", renderTasks],
    ["task-date-filter", renderTasks]
].forEach(([id, render]) => {
    const filter = document.getElementById(id);
    filter.addEventListener("input", render);
    filter.addEventListener("change", render);
});


// =====================================
// MENCEGAH HTML DARI INPUT PENGGUNA
// =====================================

function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
    })[character]);
}

async function loadActivities() {
    if (!userSession || userSession.user.role !== "user") {
        return;
    }
    try {
        const result = await userApiRequest("/api/activities", { method: "GET" });
        activities = result.activities;
        renderActivities();
        updateDashboard();
    } catch (error) {
        showApiError(error);
    }
}

async function loadTasks() {
    if (!userSession || userSession.user.role !== "user") {
        return;
    }
    try {
        const result = await userApiRequest("/api/tasks", { method: "GET" });
        tasks = result.tasks;
        renderTasks();
        updateDashboard();
    } catch (error) {
        showApiError(error);
    }
}

const profileNameForm = document.getElementById("profile-name-form");
const profileNameInput = document.getElementById("profile-name-input");
const profileNameStatus = document.getElementById("profile-name-status");
const profileAvatarForm = document.getElementById("profile-avatar-form");
const profileAvatarInput = document.getElementById("profile-avatar-file");
const profileAvatarStatus = document.getElementById("profile-avatar-status");
let localAvatarPreviewUrl = "";
let optimisticAvatarUrl = "";

function updateProfileDisplay() {
    if (!userSession || !userSession.user) {
        return;
    }

    const displayName = userSession.user.nama || "Pengguna DayFlow";
    const email = userSession.user.email || "";
    document.getElementById("user-name").textContent = displayName;
    document.getElementById("profile-name").textContent = displayName;
    const profileEmail = document.getElementById("profile-email");
    profileEmail.textContent = email;
    profileEmail.title = email;
    document.getElementById("profile-preview-name").textContent = displayName;
    renderProfileAvatar(
        document.getElementById("user-avatar"),
        optimisticAvatarUrl || userSession.user.avatar_url,
        displayName,
        Boolean(optimisticAvatarUrl)
    );
    renderProfileAvatar(
        document.getElementById("profile-avatar-preview"),
        localAvatarPreviewUrl || optimisticAvatarUrl ||
            userSession.user.avatar_url,
        displayName,
        Boolean(localAvatarPreviewUrl || optimisticAvatarUrl)
    );
}

function preloadRemoteAvatar(avatarUrl, localUrl) {
    const image = new Image();
    image.decoding = "async";
    image.fetchPriority = "high";
    image.onload = function() {
        if (optimisticAvatarUrl !== localUrl) {
            return;
        }
        optimisticAvatarUrl = "";
        if (localAvatarPreviewUrl === localUrl) {
            localAvatarPreviewUrl = "";
        }
        updateProfileDisplay();
        URL.revokeObjectURL(localUrl);
    };
    image.onerror = function(error) {
        console.error("Foto profil baru belum dapat dimuat dari server.", error);
    };
    image.src = apiBaseUrl + avatarUrl;
}

function setProfileStatus(element, message, isError) {
    element.textContent = message;
    element.classList.toggle("is-error", Boolean(isError));
    element.classList.toggle("is-success", Boolean(message) && !isError);
}

profileAvatarInput.addEventListener("change", function() {
    if (localAvatarPreviewUrl &&
        localAvatarPreviewUrl !== optimisticAvatarUrl) {
        URL.revokeObjectURL(localAvatarPreviewUrl);
    }
    localAvatarPreviewUrl = "";

    const file = profileAvatarInput.files[0];
    if (!file) {
        updateProfileDisplay();
        return;
    }
    if (file.size > 2 * 1024 * 1024) {
        updateProfileDisplay();
        setProfileStatus(
            profileAvatarStatus,
            "Ukuran foto profil maksimal 2 MB.",
            true
        );
        return;
    }

    localAvatarPreviewUrl = URL.createObjectURL(file);
    renderProfileAvatar(
        document.getElementById("profile-avatar-preview"),
        localAvatarPreviewUrl,
        userSession.user.nama,
        true
    );
    setProfileStatus(profileAvatarStatus, "", false);
});

profileAvatarForm.addEventListener("submit", async function(event) {
    event.preventDefault();
    const file = profileAvatarInput.files[0];
    if (!file) {
        setProfileStatus(
            profileAvatarStatus,
            "Pilih file foto profil terlebih dahulu.",
            true
        );
        return;
    }
    if (file.size > 2 * 1024 * 1024) {
        setProfileStatus(
            profileAvatarStatus,
            "Ukuran foto profil maksimal 2 MB.",
            true
        );
        return;
    }

    const submitButton = profileAvatarForm.querySelector(
        'button[type="submit"]'
    );
    submitButton.disabled = true;
    setProfileStatus(profileAvatarStatus, "Mengoptimalkan foto profil...", false);
    try {
        const compressedFile = await window.DayFlowAvatar.compress(file);
        const previousPreviewUrl = localAvatarPreviewUrl;
        const previousOptimisticUrl = optimisticAvatarUrl;
        const localUrl = URL.createObjectURL(compressedFile);
        localAvatarPreviewUrl = localUrl;
        optimisticAvatarUrl = localUrl;
        if (previousPreviewUrl && previousPreviewUrl !== previousOptimisticUrl) {
            URL.revokeObjectURL(previousPreviewUrl);
        }
        if (previousOptimisticUrl && previousOptimisticUrl !== localUrl) {
            URL.revokeObjectURL(previousOptimisticUrl);
        }
        updateProfileDisplay();
        setProfileStatus(profileAvatarStatus, "Mengunggah foto profil...", false);

        const formData = new FormData();
        formData.append(
            "avatar",
            compressedFile,
            compressedFile.name
        );
        const result = await userApiRequest(
            "/api/profile/avatar",
            { method: "POST", body: formData }
        );
        const avatarUrl = safeAvatarUrl(result.avatar_url);
        if (!avatarUrl) {
            throw new Error("Backend mengirim alamat foto profil yang tidak valid.");
        }

        userSession.user.avatar_url = avatarUrl;
        const savedLocally = persistUserProfile();
        updateProfileDisplay();
        preloadRemoteAvatar(avatarUrl, localUrl);
        profileAvatarInput.value = "";
        setProfileStatus(
            profileAvatarStatus,
            savedLocally
                ? "Foto profil berhasil diperbarui."
                : "Foto tersimpan di server, tetapi sesi lokal gagal diperbarui.",
            !savedLocally
        );
    } catch (error) {
        console.error(error);
        optimisticAvatarUrl = "";
        updateProfileDisplay();
        setProfileStatus(profileAvatarStatus, error.message, true);
    } finally {
        submitButton.disabled = false;
    }
});

profileNameForm.addEventListener("submit", async function(event) {
    event.preventDefault();
    const name = profileNameInput.value.trim();
    const nameLength = Array.from(name).length;
    if (nameLength < 2 || nameLength > 120) {
        setProfileStatus(
            profileNameStatus,
            "Nama pengguna harus terdiri dari 2 sampai 120 karakter.",
            true
        );
        return;
    }

    const submitButton = profileNameForm.querySelector(
        'button[type="submit"]'
    );
    submitButton.disabled = true;
    setProfileStatus(profileNameStatus, "Menyimpan nama...", false);
    try {
        const result = await userApiRequest(
            "/api/profile/name",
            {
                method: "PUT",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ nama: name })
            }
        );
        if (!result.user || typeof result.user.nama !== "string") {
            throw new Error("Backend mengirim data nama yang tidak valid.");
        }

        userSession.user.nama = result.user.nama;
        userSession.user.last_name_change_at =
            result.user.last_name_change_at || "";
        const savedLocally = persistUserProfile();
        updateProfileDisplay();
        profileNameInput.value = result.user.nama;
        setProfileStatus(
            profileNameStatus,
            savedLocally
                ? result.message || "Nama pengguna berhasil diperbarui."
                : "Nama tersimpan di server, tetapi sesi lokal gagal diperbarui.",
            !savedLocally
        );
    } catch (error) {
        console.error(error);
        setProfileStatus(profileNameStatus, error.message, true);
    } finally {
        submitButton.disabled = false;
    }
});

updateProfileDisplay();

document.getElementById("logout-btn").addEventListener("click", async function(event) {
    event.preventDefault();
    try {
        await userApiRequest("/api/logout", { method: "POST" });
    } catch (error) {
        if (error.status !== 401) {
            console.error(error);
        }
    }
    localStorage.removeItem(userSessionKey);
    localStorage.removeItem(sessionTokenKey);
    window.location.replace("auth.html");
});

loadActivities();
loadTasks();
