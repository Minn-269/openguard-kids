/**
 * FILE: ogk-server/web/static/js/charts.js
 * PHỤ TRÁCH: Văn Quân - Giai đoạn 5
 * MỤC TIÊU: Tải dữ liệu từ `GET /reports/{device_id}/summary` và hiển thị:
 *   1. Biểu đồ thời lượng sử dụng & số lần chặn theo từng ngày (Chart.js + fallback Canvas thuần khi Offline).
 *   2. Biểu đồ tổng hợp thời lượng theo tuần (4 tuần gần nhất — F3 Trang 8 PDF).
 *   3. Bảng xếp hạng trực quan Top 10 ứng dụng (.exe) và Top 10 tên miền (website).
 *   4. Bảng tóm tắt các yêu cầu Xin thêm giờ / Báo chặn nhầm gần đây của trẻ.
 */

let _dailyChartInstance = null;
let _weeklyChartInstance = null;

function _ogkGetAuthHeaders() {
    const headers = { "X-Requested-With": "XMLHttpRequest" };
    const token = localStorage.getItem("access_token");
    if (token) {
        headers["Authorization"] = `Bearer ${token}`;
    }
    return headers;
}

function _ogkEscapeHtml(val) {
    if (val === null || val === undefined) return "";
    return String(val)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function _ogkShowBanner(type, message) {
    const banner = document.getElementById("statusBanner");
    if (!banner) return;
    banner.className = `status-banner show ${type}`;
    banner.textContent = message;
}

/**
 * Bộ vẽ biểu đồ cột thuần HTML5 Canvas (tự động kích hoạt khi phòng lab không có Internet tải CDN Chart.js).
 */
function _drawFallbackBarChart(canvas, labels, values, barColor, unitLabel) {
    if (!canvas || !canvas.getContext) return;
    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    const cssWidth = canvas.clientWidth || 640;
    const cssHeight = canvas.clientHeight || 220;
    canvas.width = Math.floor(cssWidth * dpr);
    canvas.height = Math.floor(cssHeight * dpr);
    ctx.scale(dpr, dpr);

    ctx.clearRect(0, 0, cssWidth, cssHeight);
    const padLeft = 44;
    const padRight = 16;
    const padTop = 24;
    const padBottom = 38;
    const plotW = Math.max(100, cssWidth - padLeft - padRight);
    const plotH = Math.max(80, cssHeight - padTop - padBottom);

    const maxVal = Math.max(10, ...values, 1);

    // Đường lưới ngang
    ctx.strokeStyle = "#e2e8f0";
    ctx.fillStyle = "#64748b";
    ctx.font = "11px sans-serif";
    ctx.lineWidth = 1;
    for (let step = 0; step <= 4; step++) {
        const y = padTop + plotH - (plotH * step) / 4;
        const v = Math.round((maxVal * step) / 4);
        ctx.beginPath();
        ctx.moveTo(padLeft, y);
        ctx.lineTo(padLeft + plotW, y);
        ctx.stroke();
        ctx.fillText(`${v}`, 6, y + 4);
    }

    if (!labels.length) return;
    const slotW = plotW / labels.length;
    const barW = Math.max(10, Math.min(42, slotW * 0.58));

    labels.forEach((lbl, idx) => {
        const val = values[idx] || 0;
        const barH = Math.max(2, (val / maxVal) * plotH);
        const x = padLeft + idx * slotW + (slotW - barW) / 2;
        const y = padTop + plotH - barH;

        ctx.fillStyle = barColor;
        ctx.fillRect(x, y, barW, barH);

        ctx.fillStyle = "#0f172a";
        ctx.font = "bold 11px sans-serif";
        ctx.textAlign = "center";
        ctx.fillText(`${val}${unitLabel}`, x + barW / 2, Math.max(12, y - 5));

        ctx.fillStyle = "#475569";
        ctx.font = "11px sans-serif";
        ctx.fillText(String(lbl).slice(0, 11), x + barW / 2, padTop + plotH + 18);
    });
    ctx.textAlign = "start";
}

function _renderDailyChart(dailyRows) {
    const canvas = document.getElementById("dailyUsageChart");
    if (!canvas) return;

    const labels = dailyRows.map((r) => r.label || r.date);
    const usedMins = dailyRows.map((r) => r.used_minutes || 0);
    const blockedCounts = dailyRows.map((r) => r.blocked_count || 0);

    if (typeof window.Chart !== "undefined" && !window.__chartJsOffline) {
        if (_dailyChartInstance) {
            _dailyChartInstance.destroy();
        }
        _dailyChartInstance = new window.Chart(canvas, {
            type: "bar",
            data: {
                labels: labels,
                datasets: [
                    {
                        label: "Số phút sử dụng",
                        data: usedMins,
                        backgroundColor: "rgba(37, 99, 235, 0.82)",
                        borderRadius: 6,
                        yAxisID: "y",
                    },
                    {
                        label: "Số lần tạm chặn",
                        data: blockedCounts,
                        type: "line",
                        borderColor: "#dc2626",
                        backgroundColor: "#dc2626",
                        tension: 0.25,
                        yAxisID: "y1",
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: { beginAtZero: true, title: { display: true, text: "Phút" } },
                    y1: {
                        beginAtZero: true,
                        position: "right",
                        grid: { drawOnChartArea: false },
                        title: { display: true, text: "Lần chặn" },
                    },
                },
            },
        });
    } else {
        _drawFallbackBarChart(canvas, labels, usedMins, "#2563eb", "p");
    }
}

function _renderWeeklyChart(weeklyRows) {
    const canvas = document.getElementById("weeklyUsageChart");
    if (!canvas) return;

    const labels = weeklyRows.map((w) => w.week_label);
    const usedMins = weeklyRows.map((w) => w.used_minutes || 0);

    if (typeof window.Chart !== "undefined" && !window.__chartJsOffline) {
        if (_weeklyChartInstance) {
            _weeklyChartInstance.destroy();
        }
        _weeklyChartInstance = new window.Chart(canvas, {
            type: "bar",
            data: {
                labels: labels,
                datasets: [
                    {
                        label: "Tổng phút theo tuần",
                        data: usedMins,
                        backgroundColor: "rgba(22, 163, 74, 0.80)",
                        borderRadius: 6,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: { beginAtZero: true, title: { display: true, text: "Phút / tuần" } },
                },
            },
        });
    } else {
        _drawFallbackBarChart(canvas, labels, usedMins, "#16a34a", "p");
    }
}

function _renderTopRankedBars(containerId, items, emptyMessage, isAppList) {
    const el = document.getElementById(containerId);
    if (!el) return;

    if (!items || items.length === 0) {
        el.innerHTML = `<div style="padding: 12px; color: #64748b; text-align: center;">${_ogkEscapeHtml(emptyMessage)}</div>`;
        return;
    }

    const maxMetric = Math.max(
        1,
        ...items.map((it) => (isAppList ? (it.duration_minutes || it.count || 1) : (it.count || 1)))
    );

    el.innerHTML = items.map((it, idx) => {
        const primaryMetric = isAppList ? (it.duration_minutes || it.count || 0) : (it.count || 0);
        const pct = Math.min(100, Math.max(6, Math.round((primaryMetric * 100) / maxMetric)));
        const rightBadge = isAppList
            ? `${it.duration_minutes || 0} phút · ${it.blocked_count || 0} lần chặn`
            : `${it.count || 0} lượt (${it.blocked_count || 0} chặn)`;

        return `
            <div style="margin-bottom: 10px;">
                <div style="display: flex; justify-content: space-between; gap: 8px; margin-bottom: 3px;">
                    <span><strong>#${idx + 1}</strong> <code>${_ogkEscapeHtml(it.name)}</code></span>
                    <span style="font-size: 12px; color: #475569; font-weight: 600;">${_ogkEscapeHtml(rightBadge)}</span>
                </div>
                <div style="width: 100%; height: 8px; background: #e2e8f0; border-radius: 999px; overflow: hidden;">
                    <div style="height: 100%; width: ${pct}%; background: ${it.blocked_count > 0 ? '#dc2626' : '#2563eb'};"></div>
                </div>
            </div>
        `;
    }).join("");
}

function _renderRecentRequests(items) {
    const el = document.getElementById("reportRequestsList");
    if (!el) return;

    if (!items || items.length === 0) {
        el.innerHTML = '<div style="padding: 10px; color: #64748b;">Chưa có yêu cầu nào từ trẻ trên thiết bị này.</div>';
        return;
    }

    el.innerHTML = items.slice(0, 8).map((r) => {
        const badge = r.status === "APPROVED"
            ? '<span class="badge badge-online">Đã đồng ý</span>'
            : (r.status === "REJECTED"
                ? '<span class="badge badge-danger">Đã từ chối</span>'
                : '<span class="badge" style="background:#fffbeb;color:#b45309;">Chờ duyệt</span>');
        const label = r.request_type === "MORE_TIME"
            ? `Xin thêm +${r.requested_minutes || 15} phút`
            : `Báo chặn nhầm: ${_ogkEscapeHtml(r.target_name || "")}`;
        return `
            <div style="padding: 8px 10px; border-bottom: 1px solid #e2e8f0; display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap;">
                <div>
                    <strong>${label}</strong> — "${_ogkEscapeHtml(r.child_reason)}"
                    ${r.parent_note ? `<div style="font-size:12px;color:#475569;">💬 Phản hồi: "${_ogkEscapeHtml(r.parent_note)}"</div>` : ""}
                </div>
                ${badge}
            </div>
        `;
    }).join("");
}

async function loadUsageCharts(deviceId, days = 7) {
    try {
        const res = await fetch(`/reports/${deviceId}/summary?days=${days}`, {
            method: "GET",
            credentials: "same-origin",
            headers: _ogkGetAuthHeaders(),
        });
        if (res.status === 401) {
            window.location.href = "/login";
            return;
        }
        const data = await res.json();
        if (!res.ok) {
            _ogkShowBanner("error", data.detail || "Không thể tải báo cáo sử dụng.");
            return;
        }

        const setTxt = (id, val) => {
            const node = document.getElementById(id);
            if (node) node.textContent = String(val);
        };
        setTxt("kpiTodayUsed", data.used_minutes_today ?? 0);
        setTxt("kpiTodayQuota", data.quota_minutes_today ?? 0);
        setTxt("kpiWeeklyTotal", data.weekly_total_minutes ?? 0);
        setTxt("kpiDailyAvg", data.daily_average_minutes ?? 0);
        setTxt("kpiBlockedWeek", data.total_blocked_week ?? 0);
        setTxt("kpiBlockedToday", data.total_blocked_today ?? 0);
        setTxt("kpiRequestsCount", (data.recent_requests || []).length);

        _renderDailyChart(data.daily_usage_minutes || []);
        _renderWeeklyChart(data.weekly_usage_by_week || []);
        _renderTopRankedBars("topAppsList", data.top_apps || [], "Chưa có dữ liệu ứng dụng trong kỳ này.", true);
        _renderTopRankedBars("topDomainsList", data.top_domains || [], "Chưa có dữ liệu tên miền trong kỳ này.", false);
        _renderRecentRequests(data.recent_requests || []);
    } catch (err) {
        _ogkShowBanner("error", `Lỗi kết nối khi tải biểu đồ báo cáo: ${err}`);
    }
}
