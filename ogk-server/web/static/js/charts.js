/* The same API response feeds both chart renderers, the KPIs and the lists. */
let _dailyChartInstance = null;
let _weeklyChartInstance = null;
let _lastReportData = null;
let reportRequest;

function _ogkGetAuthHeaders() { return getAuthHeaders(); }
function _ogkEscapeHtml(value) { return escapeHtml(value); }
function _ogkShowBanner(type, message) { showBanner(type, message); }
function _isDarkTheme() { return document.documentElement.dataset.theme === "dark"; }

function palette() {
    const style = getComputedStyle(document.documentElement);
    const color = name => style.getPropertyValue("--" + name).trim();
    return {
        daily: color("accent"), weekly: color("info"), line: color("danger"),
        grid: color("border"), ticks: color("muted"), text: color("text")
    };
}

function _drawFallbackBarChart(canvas, labels, values, barColor, unitLabel, counts) {
    const ctx = canvas.getContext("2d");
    const {clientWidth: width, clientHeight: height} = canvas.parentElement;
    if (!width || !height) return;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    ctx.scale(dpr, dpr);
    const colors = palette();
    const left = 36, right = counts ? 30 : 8;
    const bottom = height - 28;
    const plotHeight = bottom - 18;
    const plotWidth = width - left - right;
    const step = plotWidth / Math.max(1, labels.length);
    const barWidth = Math.min(36, step * .62);
    const max = Math.max(1, Math.ceil(Math.max(...values) / 4)) * 4;
    const maxCount = counts && Math.max(1, Math.ceil(Math.max(...counts) / 4)) * 4;
    const center = i => left + step * (i + .5);
    ctx.font = "11px Inter, sans-serif";
    ctx.fillStyle = colors.ticks;
    ctx.strokeStyle = colors.grid;
    for (let i = 0; i <= 4; i++) {
        const y = bottom - plotHeight * i / 4;
        ctx.beginPath();
        ctx.moveTo(left, y);
        ctx.lineTo(width - right, y);
        ctx.stroke();
        ctx.textAlign = "right";
        ctx.fillText(max * i / 4, left - 6, y + 4);
        if (counts) {
            ctx.textAlign = "left";
            ctx.fillText(maxCount * i / 4, width - right + 6, y + 4);
        }
    }
    ctx.textAlign = "center";
    const stride = Math.ceil(42 / step);
    values.forEach((v, i) => {
        const x = center(i);
        const h = v / max * plotHeight;
        ctx.fillStyle = barColor;
        ctx.fillRect(x - barWidth / 2, bottom - h, barWidth, h);
        if (step >= 48 && !counts) {
            ctx.fillStyle = colors.text;
            ctx.fillText(v + unitLabel, x, bottom - h - 6);
        }
        if (i % stride === 0) {
            ctx.fillStyle = colors.ticks;
            ctx.fillText(labels[i].slice(-5), x, bottom + 20);
        }
    });
    if (counts) {
        ctx.strokeStyle = colors.line;
        ctx.lineWidth = 1.75;
        ctx.beginPath();
        counts.forEach((v, i) => ctx.lineTo(center(i), bottom - v / maxCount * plotHeight));
        ctx.stroke();
    }
}

function renderChart(canvas, labels, minutes, counts) {
    const colors = palette();
    const barColor = counts ? colors.daily : colors.weekly;
    canvas.setAttribute("aria-label", labels.map((label, i) =>
        label + " " + minutes[i] + " phút" + (counts ? ", " + counts[i] + " lượt chặn" : "")
    ).join(". "));
    if (!window.Chart || window.__chartJsOffline) {
        _drawFallbackBarChart(canvas, labels, minutes, barColor, "p", counts);
        return null;
    }
    const datasets = [{
        label: "Phút sử dụng", data: minutes, backgroundColor: barColor,
        borderRadius: 5, maxBarThickness: counts ? 30 : 40, order: 2
    }];
    const ticks = { color: colors.ticks, font: { family: "Inter", size: 11 }, maxRotation: 0 };
    const scales = {
        x: {
            grid: { display: false }, border: { display: false },
            ticks: {
                ...ticks, maxTicksLimit: counts ? 7 : 4, autoSkipPadding: 8,
                callback: i => counts ? labels[i].slice(-5) : labels[i].split("–")
            }
        },
        y: {
            beginAtZero: true, grid: { color: colors.grid }, border: { display: false },
            ticks: { ...ticks, precision: 0, maxTicksLimit: 6 }
        }
    };
    if (counts) {
        datasets.push({
            type: "line", label: "Lượt chặn", data: counts, yAxisID: "y1", order: 1,
            borderColor: colors.line, backgroundColor: colors.line, borderWidth: 1.75,
            pointRadius: counts.length > 14 ? 2 : 3, pointHoverRadius: 5, tension: .2
        });
        scales.y1 = {
            beginAtZero: true, position: "right", border: { display: false },
            grid: { display: false }, ticks: { ...ticks, precision: 0, maxTicksLimit: 6 }
        };
    }
    return new Chart(canvas, {
        type: "bar", data: { labels, datasets },
        options: {
            responsive: true, maintainAspectRatio: false, animation: false, scales,
            interaction: { mode: "index", intersect: false },
            plugins: {
                legend: { display: false },
                tooltip: { backgroundColor: _isDarkTheme() ? "#26343b" : "#0f172a", padding: 10, cornerRadius: 8 }
            }
        }
    });
}

function _renderDailyChart(rows) {
    _dailyChartInstance?.destroy();
    _dailyChartInstance = renderChart(document.getElementById("dailyUsageChart"),
        rows.map(row => row.label || row.date), rows.map(row => row.used_minutes), rows.map(row => row.blocked_count));
}

function _renderWeeklyChart(rows) {
    _weeklyChartInstance?.destroy();
    _weeklyChartInstance = renderChart(document.getElementById("weeklyUsageChart"),
        rows.map(row => row.week_label), rows.map(row => row.used_minutes));
}

function _renderTopRankedBars(containerId, items, emptyMessage, isAppList) {
    const el = document.getElementById(containerId);
    if (!items?.length) {
        el.textContent = emptyMessage;
        return;
    }
    const metric = item => isAppList ? item.duration_minutes : item.count;
    const max = Math.max(1, ...items.map(metric));
    el.innerHTML = items.slice(0, 10).map((item, index) => `
        <div class="hairline-row rank-row">
            <span class="rank-num">${String(index + 1).padStart(2, "0")}</span>
            <span class="mono">${_ogkEscapeHtml(item.name)}</span>
            <div class="rank-value">
                ${metric(item)} ${isAppList ? "phút" : "lượt"}
                ${item.blocked_count ? `<span>Chặn ${item.blocked_count}</span>` : ""}
            </div>
            <div class="mini-track"><div style="width:${100 * metric(item) / max}%"></div></div>
        </div>`).join("");
}

function _renderRecentRequests(items) {
    const el = document.getElementById("reportRequestsList");
    if (!items?.length) {
        el.textContent = "Chưa có yêu cầu từ thiết bị này.";
        return;
    }
    el.innerHTML = items.map(r => {
        const [tone, text] = r.status === "APPROVED" ? ["safe", "Đã đồng ý"] :
            r.status === "REJECTED" ? ["danger", "Đã từ chối"] : ["warn", "Chờ duyệt"];
        const label = r.request_type === "MORE_TIME"
            ? `Xin thêm ${r.requested_minutes} phút`
            : `Xin mở chặn <code>${_ogkEscapeHtml(r.target_name)}</code>`;
        return `<div class="hairline-row recent-row">
            <div><strong>${label}</strong>
                <p>“${_ogkEscapeHtml(r.child_reason)}”</p>
                ${r.parent_note ? `<p>Bạn đã trả lời “${_ogkEscapeHtml(r.parent_note)}”</p>` : ""}
            </div>
            <span class="status-pill ${tone}">${text}</span>
        </div>`;
    }).join("");
}

function _renderAllFromCache() {
    if (!_lastReportData) return;
    _renderDailyChart(_lastReportData.daily_usage_minutes);
    _renderWeeklyChart(_lastReportData.weekly_usage_by_week);
}

window.addEventListener("ogk:themechange", _renderAllFromCache);
const fallbackResize = new ResizeObserver(() => {
    if (!window.Chart || window.__chartJsOffline) _renderAllFromCache();
});
document.querySelectorAll(".plot").forEach(plot => fallbackResize.observe(plot));

async function loadUsageCharts(deviceId, days = 7) {
    reportRequest?.abort();
    reportRequest = new AbortController();
    const {signal} = reportRequest;
    const report = document.getElementById("reportData");
    report.setAttribute("aria-busy", "true");
    document.getElementById("statusBanner").classList.remove("show");
    try {
        const res = await fetch(`/reports/${deviceId}/summary?days=${days}`, {
            method: "GET", credentials: "same-origin", headers: _ogkGetAuthHeaders(), signal
        });
        if (res.status === 401) return location.replace("/login");
        if (!res.ok) throw new Error();
        const data = await res.json();
        await document.fonts.ready;
        if (signal.aborted) return;
        _lastReportData = data;
        report.hidden = false;
        const period = data.period_days;
        const set = (id, value) => document.getElementById(id).textContent = value;
        set("kpiPeriodLabel", `Tổng ${period} ngày`);
        set("kpiBlockedLabel", `Lượt chặn (${period} ngày)`);
        set("kpiTodayUsed", data.used_minutes_today);
        set("kpiTodayQuota", data.quota_minutes_today);
        set("kpiWeeklyTotal", (period === 7 ? data.weekly_total_minutes : data.period_total_minutes).toLocaleString("vi-VN"));
        set("kpiDailyAvg", data.daily_average_minutes.toLocaleString("vi-VN"));
        set("kpiBlockedWeek", period === 7 ? data.total_blocked_week : data.total_blocked_period);
        set("kpiBlockedToday", data.total_blocked_today);
        set("kpiRequestsCount", data.recent_requests.length);
        _renderAllFromCache();
        _renderTopRankedBars("topAppsList", data.top_apps, "Chưa có dữ liệu ứng dụng trong kỳ này.", true);
        _renderTopRankedBars("topDomainsList", data.top_domains, "Chưa có dữ liệu tên miền trong kỳ này.", false);
        _renderRecentRequests(data.recent_requests);
    } catch {
        if (signal.aborted) return;
        report.hidden = true;
        _lastReportData = null;
        _ogkShowBanner("error", "Chưa tải được báo cáo. Hãy làm mới để thử lại.");
    } finally {
        if (!signal.aborted) report.removeAttribute("aria-busy");
    }
}
