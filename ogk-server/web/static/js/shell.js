function _syncThemeIcons() {
    const next = document.documentElement.dataset.theme === "dark" ? "sáng" : "tối";
    document.querySelectorAll(".js-theme-toggle").forEach(btn => {
        btn.title = "Chuyển sang giao diện " + next;
        btn.setAttribute("aria-label", btn.title);
    });
}

function ogkToggleTheme() {
    const root = document.documentElement;
    const theme = root.dataset.theme === "dark" ? "light" : "dark";
    root.dataset.theme = theme;
    try { localStorage.setItem("ogk_theme", theme); } catch {}
    _syncThemeIcons();
    window.dispatchEvent(new CustomEvent("ogk:themechange", { detail: { theme } }));
}

async function ogkLogout() {
    try {
        const res = await fetch("/auth/logout", {
            method: "POST", credentials: "same-origin", headers: getAuthHeaders()
        });
        if (!res.ok && res.status !== 401) throw new Error();
        try { localStorage.removeItem("access_token"); } catch {}
        window.location.replace("/login");
    } catch {
        showBanner("error", "Chưa đăng xuất được. Hãy kiểm tra kết nối và thử lại.");
    }
}

let bannerTimeout;
function showBanner(type, message) {
    const el = document.getElementById("statusBanner");
    clearTimeout(bannerTimeout);
    el.className = "status-banner show " + type;
    el.textContent = Array.isArray(message) ? message.map(e => e.msg).join(" · ") : message;
    if (type === "success") bannerTimeout = setTimeout(() => el.classList.remove("show"), 4500);
    else window.scrollTo({ top: 0 });
}

function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}


function formatDateTime(isoStr) {
    if (!isoStr) return "";
    const date = new Date(/[Z+-]\d*:?\d*$/.test(isoStr.slice(10)) ? isoStr : isoStr + "Z");
    if (Number.isNaN(date.getTime())) return "";
    return date.toLocaleString("vi-VN", {timeStyle: "short", dateStyle: "short"});
}

function selectSegment(button) {
    button.parentElement.querySelectorAll(".segmented-btn").forEach(el => {
        el.classList.toggle("active", el === button);
        el.setAttribute("aria-pressed", String(el === button));
    });
}
