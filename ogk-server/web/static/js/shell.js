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
    if (!el) return;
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

/* ==========================================================================
   REAL-TIME PENDING REQUEST RED BADGE + LIVE TOAST NOTIFICATION (MÁY CHA)
   ========================================================================== */
(function initLiveRequestAlerts() {
    const BASE_TITLE = document.title.replace(/^\(\d+\)\s*/, "");
    const SEEN_STORAGE_KEY = "ogk_seen_pending_req_ids";
    let _initialized = false;
    let _seenIds = new Set();

    try {
        const saved = JSON.parse(sessionStorage.getItem(SEEN_STORAGE_KEY) || "[]");
        if (Array.isArray(saved)) saved.forEach(id => _seenIds.add(Number(id)));
    } catch {}

    function _saveSeenIds() {
        try {
            sessionStorage.setItem(SEEN_STORAGE_KEY, JSON.stringify(Array.from(_seenIds).slice(-60)));
        } catch {}
    }

    function _applyPendingCount(count) {
        const safeCount = Math.max(0, Number(count || 0));
        const label = safeCount > 99 ? "99+" : String(safeCount);

        document.querySelectorAll("[data-pending-badge]").forEach(el => {
            el.hidden = safeCount <= 0;
            const numNode = el.querySelector("[data-pending-num]");
            if (numNode) {
                numNode.textContent = label;
            } else if (!el.classList.contains("kpi-red-dot")) {
                el.textContent = label;
            }
        });

        const kpiCard = document.querySelector("[data-pending-kpi-card]");
        if (kpiCard) kpiCard.classList.toggle("has-pending-alert", safeCount > 0);
        const kpiVal = document.querySelector("[data-pending-kpi-value]");
        if (kpiVal) kpiVal.textContent = String(safeCount);

        const strip = document.getElementById("dashboardPendingStrip");
        if (strip) {
            strip.hidden = safeCount <= 0;
            const stripCount = strip.querySelector("[data-pending-strip-count]");
            if (stripCount) stripCount.textContent = `${safeCount} yêu cầu`;
        }

        document.title = safeCount > 0 ? `(${label}) ${BASE_TITLE}` : BASE_TITLE;
    }

    function _showIncomingRequestToast(item) {
        const stack = document.getElementById("ogkLiveToastStack");
        if (!stack) return;

        const isTime = item.request_type === "MORE_TIME";
        const headline = isTime
            ? `${item.child_name || "Con"} xin thêm +${item.requested_minutes || 15} phút`
            : `${item.child_name || "Con"} báo chặn nhầm ${item.target_name || ""}`;
        const reason = item.child_reason ? `“${item.child_reason}”` : "Đang chờ bố mẹ phản hồi.";

        const toast = document.createElement("div");
        toast.className = "live-toast";
        toast.setAttribute("role", "alert");
        toast.innerHTML = `
            <div class="live-toast-head">
                <span class="live-toast-title"><span class="red-pulse-dot" aria-hidden="true"></span>${escapeHtml(headline)}</span>
                <button type="button" class="live-toast-close" aria-label="Đóng thông báo">&times;</button>
            </div>
            <div class="live-toast-body">${escapeHtml(reason)}</div>
            <div class="live-toast-actions">
                <a class="btn btn-primary" style="min-height: 32px; padding: 0 12px; font-size: 12px;" href="/requests-view?status=PENDING">Xem &amp; duyệt →</a>
            </div>
        `;
        toast.querySelector(".live-toast-close")?.addEventListener("click", () => toast.remove());
        stack.prepend(toast);

        // Giữ tối đa 3 thông báo nổi cùng lúc và tự ẩn sau 12 giây
        while (stack.children.length > 3) stack.lastElementChild?.remove();
        setTimeout(() => { toast.remove(); }, 12000);
    }

    async function ogkRefreshPendingRequests() {
        if (document.body.classList.contains("auth-page")) return;
        try {
            const res = await fetch("/commands/requests?status=PENDING", {
                method: "GET",
                credentials: "same-origin",
                headers: getAuthHeaders(),
            });
            if (!res.ok) return;
            const data = await res.json();
            const items = Array.isArray(data.items) ? data.items : [];
            _applyPendingCount(items.length);

            const newlyArrived = [];
            for (const it of items) {
                const rid = Number(it.id);
                if (!Number.isNaN(rid) && !_seenIds.has(rid)) {
                    _seenIds.add(rid);
                    if (_initialized) newlyArrived.push(it);
                }
            }
            _initialized = true;
            _saveSeenIds();

            if (newlyArrived.length > 0) {
                newlyArrived.slice(0, 2).forEach(_showIncomingRequestToast);
                // Nếu phụ huynh đang mở sẵn trang Yêu cầu từ con, tự nạp lại danh sách (giữ nguyên nháp)
                if (location.pathname === "/requests-view" && typeof window.loadRequests === "function") {
                    const activeEl = document.activeElement;
                    const isTyping = activeEl && (activeEl.tagName === "INPUT" || activeEl.tagName === "TEXTAREA");
                    if (!isTyping) window.loadRequests();
                }
            }
        } catch {}
    }

    window.ogkRefreshPendingRequests = ogkRefreshPendingRequests;

    document.addEventListener("DOMContentLoaded", () => {
        if (document.body.classList.contains("auth-page")) return;
        ogkRefreshPendingRequests();
        setInterval(() => {
            if (!document.hidden) ogkRefreshPendingRequests();
        }, 4000);
        document.addEventListener("visibilitychange", () => {
            if (!document.hidden) ogkRefreshPendingRequests();
        });
    });
})();
