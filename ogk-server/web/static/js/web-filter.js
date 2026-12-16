// Policy section 05. Changing a control only edits the draft until the parent saves.
const webFilter = (() => {
    const root = document.getElementById("webSafety");
    const switches = Array.from(root.querySelectorAll("[data-web]"));
    const feeds = Array.from(root.querySelectorAll("[data-feed]"));
    const allowed = document.getElementById("dnsAllowlist");
    const blocked = document.getElementById("dnsBlacklist");
    const advice = document.getElementById("webAdvice");
    const events = document.getElementById("webEvents");
    const refresh = document.getElementById("refreshWeb");
    const preset = document.getElementById("webPreset");
    let snapshots = null;
    let currentDevice, currentSignal;

    function read() {
        const options = Object.fromEntries(switches.map(el => [el.dataset.web, el.checked]));
        options.allowlist = parseLines(allowed.value).map(name => name.replace(/\.$/, ""));
        return options;
    }

    function updateHints() {
        const opts = read();
        const selected = feeds.filter(el => opts[el.dataset.feed]);
        for (const el of feeds) {
            const stats = snapshots?.[el.dataset.feed];
            el.textContent = stats?.count
                ? `${stats.count.toLocaleString("vi-VN")} tên miền · Tải lúc ${formatDateTime(new Date(stats.updated_at * 1000).toISOString())}`
                : snapshots ? "Chưa có danh sách trên máy" : "Chưa có dữ liệu đồng bộ";
        }
        let note = "";
        if (opts.strict) note = "Đang chọn chế độ nghiêm ngặt. Bộ lọc tự động và tải danh sách sẽ tạm dừng.";
        else if (!selected.length && (opts.auto_update || opts.ai)) note = "Chọn ít nhất một nhóm để cập nhật danh sách hoặc dùng AI.";
        else if (selected.some(el => !snapshots?.[el.dataset.feed]?.count) && !opts.auto_update)
            note = "Bật tự cập nhật để tải danh sách cho nhóm chưa có dữ liệu. Máy cần kết nối Internet khi tải.";
        advice.textContent = note;
        advice.hidden = !note;
        preset.disabled = opts.strict;
        switches.forEach(el => el.disabled = opts.strict && el.dataset.web !== "strict");
    }

    function renderEvents(rows) {
        events.replaceChildren();
        if (!rows.length) {
            events.textContent = "Chưa ghi nhận lượt chặn hoặc cảnh báo nào.";
            return;
        }
        const seen = new Set();
        for (const item of rows) {
            const name = (item.target_name || "").toLowerCase();
            if (!name || seen.has(name)) continue;
            seen.add(name);
            const row = document.createElement("div");
            row.className = "web-event";
            const info = document.createElement("div");
            const heading = document.createElement("strong");
            heading.textContent = name;
            const details = document.createElement("p");
            const status = item.event_type === "WEB_WARNING" ? "Cảnh báo" : "Đã chặn";
            details.textContent = [status, item.reason, formatDateTime(item.occurred_at)].filter(Boolean).join(" · ");
            info.append(heading, details);
            row.append(info);
            // Never infer permission for a parent domain from a shortened event.
            if (!item.reason?.includes("đã rút gọn") && /^[a-z0-9.-]+\.[a-z0-9-]+$/.test(name)) {
                const button = document.createElement("button");
                button.type = "button";
                button.className = "btn btn-outline";
                button.textContent = "Cho phép";
                button.setAttribute("aria-label", "Cho phép " + name);
                button.onclick = () => {
                    allowed.value = [...new Set([...read().allowlist, name])].join("\n");
                    blocked.value = parseLines(blocked.value).filter(val => val.replace(/\.$/, "") !== name).join("\n");
                    renderCategoryChips();
                    allowed.focus();
                    showBanner("success", "Đã thêm vào bản nháp. Bấm Lưu chính sách để áp dụng.");
                };
                row.append(button);
            }
            events.append(row);
            if (seen.size === 5) break;
        }
    }

    async function loadEvents() {
        const id = currentDevice, signal = currentSignal;
        refresh.disabled = true;
        events.textContent = "Đang tải…";
        try {
            const res = await fetch(`/events/${id}?web_only=true&page_size=30`, {
                headers: getAuthHeaders(), credentials: "same-origin", signal
            });
            if (!res.ok) throw new Error();
            const data = await res.json();
            if (signal.aborted || id !== currentDevice) return;
            snapshots = data.feed_status;
            updateHints();
            renderEvents(data.items);
        } catch {
            if (!signal.aborted) events.textContent = "Chưa tải được hoạt động. Hãy thử làm mới.";
        } finally {
            if (!signal.aborted) refresh.disabled = false;
        }
    }

    function reset() {
        snapshots = null;
        allowed.removeAttribute("aria-invalid");
        allowed.value = "";
        switches.forEach(el => el.checked = false);
        updateHints();
        events.replaceChildren();
    }

    function load(opts, id, signal) {
        currentDevice = id;
        currentSignal = signal;
        switches.forEach(el => el.checked = !!opts?.[el.dataset.web]);
        allowed.value = (opts?.allowlist || []).join("\n");
        updateHints();
        loadEvents();
    }

    function showError(message) {
        showBanner("error", message);
        allowed.setAttribute("aria-invalid", "true");
        return false;
    }

    function validate(payload) {
        const opts = payload.web_filter;
        if (opts.allowlist.some(name => payload.dns_blacklist.includes(name)))
            return showError("Hãy bỏ tên miền trùng khỏi danh sách chặn hoặc danh sách cho phép.");
        if (!opts.strict && (opts.auto_update || opts.ai) && !feeds.some(el => opts[el.dataset.feed])) {
            showBanner("error", "Chọn ít nhất một nhóm trong mục Bảo vệ web thông minh.");
            return false;
        }
        allowed.removeAttribute("aria-invalid");
        return true;
    }

    preset.onclick = () => {
        switches.forEach(el => el.checked = el.dataset.web !== "strict");
        updateHints();
    };
    refresh.onclick = loadEvents;
    switches.forEach(el => el.addEventListener("change", updateHints));
    allowed.addEventListener("input", () => allowed.removeAttribute("aria-invalid"));
    return {reset, load, read, validate, showError};
})();
