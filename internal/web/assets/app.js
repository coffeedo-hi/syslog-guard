(function () {
  "use strict";

  const PAGE_SIZE = 50;
  const MAX_LIVE_TAIL_ROWS = 100;

  const state = {
    activeTab: "overview",
    preset: "important",
    expertMode: false,
    offset: 0,
    total: 0,
    authEnabled: false,
    authenticated: false,
    eventSource: null,
    refreshTimer: null,
    devicesByIP: new Map(),
    rulesById: new Map(),
  };

  function el(id) {
    return document.getElementById(id);
  }

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function formatLocalTime(iso) {
    if (!iso) {
      return "-";
    }
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) {
      return String(iso);
    }
    return d.toLocaleString("zh-TW", { hour12: false });
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) {
      return n + " B";
    }
    if (n < 1024 * 1024) {
      return (n / 1024).toFixed(1) + " KB";
    }
    if (n < 1024 * 1024 * 1024) {
      return (n / (1024 * 1024)).toFixed(2) + " MB";
    }
    return (n / (1024 * 1024 * 1024)).toFixed(2) + " GB";
  }

  function riskBadgeClass(risk) {
    switch (risk) {
      case "危險":
        return "badge badge-danger";
      case "警告":
        return "badge badge-warning";
      case "提醒":
        return "badge badge-notice";
      default:
        return "badge badge-normal";
    }
  }

  function verifyStatusLabel(status) {
    switch (status) {
      case "ok":
        return { text: "完整無誤", cls: "badge badge-online" };
      case "tampered":
      case "mismatch":
        return { text: "雜湊不符（疑似竄改）", cls: "badge badge-danger" };
      case "missing":
        return { text: "檔案遺失", cls: "badge badge-danger" };
      case "pruned":
        return { text: "已依容量清理", cls: "badge badge-normal" };
      default:
        return { text: "待驗證", cls: "badge badge-warning" };
    }
  }

  function ruleTypeLabel(rt) {
    switch (rt) {
      case "risk_level":
        return "風險等級";
      case "frequency":
        return "頻率門檻";
      case "event_id":
        return "特定 EventID";
      case "heartbeat_offline":
        return "設備失聯";
      default:
        return rt || "-";
    }
  }

  function setConnStatus(ok, text) {
    const badge = el("connection-indicator");
    badge.className = "conn-badge " + (ok ? "conn-ok" : "conn-err");
    badge.textContent = text;
  }

  function setFeedback(node, text, isOk) {
    node.textContent = text;
    node.className = "inline-feedback" + (isOk === true ? " ok" : isOk === false ? " err" : "");
    if (node.id === "archive-feedback") {
      node.className += " block-feedback";
    }
  }

  function openModal(id) {
    el(id).classList.remove("hidden");
  }

  function closeModal(id) {
    el(id).classList.add("hidden");
  }

  async function apiFetch(url, options) {
    const opts = Object.assign({ credentials: "same-origin" }, options || {});
    const headers = new Headers(opts.headers || {});
    if (opts.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    opts.headers = headers;

    const res = await fetch(url, opts);
    if (res.status === 401 && state.authEnabled) {
      state.authenticated = false;
      stopLiveTail();
      openModal("login-overlay");
      throw new Error("尚未登入或工作階段已過期");
    }

    const text = await res.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_e) {
        data = null;
      }
    }
    if (!res.ok) {
      const msg = (data && data.error) ? data.error : ("請求失敗（HTTP " + res.status + "）");
      throw new Error(msg);
    }
    return data;
  }

  async function checkAuthAndBoot() {
    try {
      const status = await apiFetch("/api/auth/status");
      state.authEnabled = Boolean(status.auth_enabled);
      state.authenticated = Boolean(status.authenticated);
      updateLANWarning(Boolean(status.insecure_lan_warning));
      el("btn-logout").classList.toggle("hidden", !state.authEnabled || !state.authenticated);

      if (state.authEnabled && !state.authenticated) {
        setConnStatus(false, "需要登入");
        openModal("login-overlay");
        el("login-password").focus();
        return;
      }

      closeModal("login-overlay");
      setConnStatus(true, "監控連線正常");
      await refreshActiveTab(true);
      startAutoRefresh();
    } catch (err) {
      setConnStatus(false, "無法連線");
    }
  }

  function updateLANWarning(show) {
    el("lan-warning-banner").classList.toggle("hidden", !show);
  }

  function startAutoRefresh() {
    if (state.refreshTimer) {
      clearInterval(state.refreshTimer);
    }
    state.refreshTimer = setInterval(function () {
      if (state.authEnabled && !state.authenticated) {
        return;
      }
      loadDashboard();
      if (state.activeTab === "overview" && state.offset === 0) {
        loadEvents();
      } else if (state.activeTab === "devices") {
        loadDevices();
      }
    }, 10000);
  }

  async function refreshActiveTab(includeDashboard) {
    if (includeDashboard) {
      await loadDashboard();
    }
    switch (state.activeTab) {
      case "overview":
        await loadEvents();
        break;
      case "devices":
        await loadDevices();
        break;
      case "alerts":
        await Promise.all([loadAlertRules(), loadAlertHistory()]);
        break;
      case "archives":
        await loadArchives();
        break;
      case "settings":
        await loadSettings();
        break;
    }
  }

  async function loadDashboard() {
    try {
      const kpi = await apiFetch("/api/dashboard");
      setConnStatus(true, "監控連線正常");
      updateLANWarning(Boolean(kpi.insecure_lan_warning));

      const status = kpi.system_status || "green";
      const banner = el("status-banner");
      const light = el("status-light");
      banner.className = "status-banner status-" + status;
      light.className = "status-light light-" + status;

      const labelMap = { green: "正常", yellow: "需注意", red: "警報" };
      el("status-title").textContent = "系統狀態：" + (labelMap[status] || status);
      el("status-reason").textContent = kpi.status_reason_zh || "目前系統與所有設備運作正常";

      el("kpi-blocked").textContent = String(kpi.today_blocked_count || 0);
      el("kpi-login-fail").textContent = String(kpi.today_login_fail_count || 0);
      el("kpi-danger").textContent = String(kpi.today_danger_count || 0);
      el("kpi-devices").textContent = String(kpi.online_devices || 0) + " / " + String(kpi.total_devices || 0);
      const offline = Number(kpi.offline_devices || 0);
      el("kpi-devices-hint").textContent = offline > 0
        ? ("警告：目前有 " + offline + " 台設備失聯")
        : "所有設備皆在線回報";

      el("kpi-queue").textContent = "佇列：" + String(kpi.queue_depth || 0) + " / " + String(kpi.queue_capacity || 0);
      const dropped = Number(kpi.dropped_events_count || 0);
      const droppedPill = el("kpi-dropped-pill");
      droppedPill.classList.toggle("hidden", dropped <= 0);
      droppedPill.textContent = "遺失日誌：" + dropped;
    } catch (_err) {
      setConnStatus(false, "連線異常");
    }
  }

  function buildEventQueryParams(forExport) {
    const params = new URLSearchParams();
    if (state.preset) {
      params.set("preset", state.preset);
    }
    const q = el("search-keyword").value.trim();
    if (q) {
      params.set("q", q);
    }
    if (state.expertMode) {
      const vendor = el("filter-vendor").value;
      const risk = el("filter-risk").value;
      const parseErr = el("filter-parse-error").checked;
      if (vendor) {
        params.set("vendor", vendor);
      }
      if (risk) {
        params.set("risk", risk);
      }
      if (parseErr) {
        params.set("parse_error", "1");
      }
    }
    if (!forExport) {
      params.set("limit", String(PAGE_SIZE));
      params.set("offset", String(state.offset));
    }
    return params;
  }

  async function loadEvents() {
    const tbody = el("events-tbody");
    const empty = el("events-empty");
    try {
      const params = buildEventQueryParams(false);
      const data = await apiFetch("/api/events?" + params.toString());
      const items = Array.isArray(data.items) ? data.items : [];
      state.total = Number(data.total || 0);

      clearNode(tbody);
      empty.classList.toggle("hidden", items.length > 0);

      for (const ev of items) {
        const tr = makeEl("tr", "clickable");
        tr.addEventListener("click", function () {
          showEventDetail(ev.id);
        });

        tr.appendChild(makeEl("td", "cell-nowrap", formatLocalTime(ev.event_time)));

        const riskTd = makeEl("td", "cell-nowrap");
        riskTd.appendChild(makeEl("span", riskBadgeClass(ev.risk_level_zh), ev.risk_level_zh || "正常"));
        tr.appendChild(riskTd);

        const devName = ev.device_display_name || ev.source_host || ev.source_ip || "-";
        tr.appendChild(makeEl("td", "cell-nowrap", devName));
        tr.appendChild(makeEl("td", "", ev.summary_zh || ev.raw_message || "-"));

        const expCls = state.expertMode ? "expert-only cell-mono" : "expert-only hidden cell-mono";
        const expTextCls = state.expertMode ? "expert-only" : "expert-only hidden";

        tr.appendChild(makeEl("td", expCls, ev.src_ip || "-"));
        tr.appendChild(makeEl("td", expCls, ev.dst_ip || "-"));
        tr.appendChild(makeEl("td", expCls, ev.policy_id || "-"));
        tr.appendChild(makeEl("td", expCls, ev.event_id || "-"));
        tr.appendChild(makeEl("td", expTextCls, ev.action || "-"));
        tr.appendChild(makeEl("td", expTextCls, ev.user_name || "-"));
        tr.appendChild(makeEl("td", expTextCls, ev.interface_name || "-"));

        const statusTd = makeEl("td", state.expertMode ? "expert-only cell-nowrap" : "expert-only hidden cell-nowrap");
        if (ev.parse_error) {
          statusTd.appendChild(makeEl("span", "badge badge-warning", "解析異常"));
        } else {
          statusTd.appendChild(makeEl("span", "badge badge-normal", "正常"));
        }
        tr.appendChild(statusTd);

        tbody.appendChild(tr);
      }

      const currentPage = Math.floor(state.offset / PAGE_SIZE) + 1;
      const totalPages = Math.max(1, Math.ceil(state.total / PAGE_SIZE));
      el("events-summary").textContent = "共 " + state.total + " 筆事件";
      el("page-indicator").textContent = "第 " + currentPage + " / " + totalPages + " 頁";
      el("btn-prev-page").disabled = state.offset <= 0;
      el("btn-next-page").disabled = state.offset + PAGE_SIZE >= state.total;
    } catch (err) {
      clearNode(tbody);
      empty.textContent = "讀取事件失敗：" + err.message;
      empty.classList.remove("hidden");
    }
  }

  function applyExpertMode() {
    const nodes = document.querySelectorAll(".expert-only");
    for (const node of nodes) {
      node.classList.toggle("hidden", !state.expertMode);
    }
    if (!state.expertMode) {
      stopLiveTail();
    }
  }

  async function showEventDetail(eventId) {
    try {
      const ev = await apiFetch("/api/events/" + encodeURIComponent(String(eventId)));
      renderEventDetailModal(ev);
    } catch (err) {
      alert("讀取事件明細失敗：" + err.message);
    }
  }

  function renderEventDetailModal(ev) {
    const body = el("event-modal-body");
    clearNode(body);

    const summary = makeEl("div", "detail-summary", ev.summary_zh || "（無白話摘要）");
    body.appendChild(summary);

    const grid = makeEl("div", "detail-grid");
    const fields = [
      ["事件編號", ev.id],
      ["風險等級", ev.risk_level_zh || "-"],
      ["事件分類", ev.category_zh || "-"],
      ["發生時間", formatLocalTime(ev.event_time) + " (" + (ev.event_time || "-") + ")"],
      ["設備顯示名稱", ev.device_display_name || "-"],
      ["設備 IP / 主機", (ev.source_ip || "-") + (ev.source_host ? " (" + ev.source_host + ")" : "")],
      ["廠牌 / 產品", (ev.vendor || "-") + " / " + (ev.product || "-")],
      ["動作 / 類型", (ev.action || "-") + " (" + (ev.log_type || "-") + "/" + (ev.log_subtype || "-") + ")"],
      ["來源 IP:Port", (ev.src_ip || "-") + (ev.src_port ? ":" + ev.src_port : "")],
      ["目的 IP:Port", (ev.dst_ip || "-") + (ev.dst_port ? ":" + ev.dst_port : "")],
      ["使用者帳號", ev.user_name || "-"],
      ["網路介面", ev.interface_name || "-"],
      ["原則編號 (Policy ID)", ev.policy_id || "-"],
      ["EventID", ev.event_id || "-"],
      ["解析狀態", ev.parse_error ? "解析異常（已保留原始訊息）" : "正常"],
      ["Facility / Severity", String(ev.facility) + " / " + String(ev.severity)],
    ];

    for (const pair of fields) {
      const kv = makeEl("div", "detail-kv");
      kv.appendChild(makeEl("span", "detail-k", pair[0]));
      kv.appendChild(makeEl("span", "detail-v", String(pair[1])));
      grid.appendChild(kv);
    }
    body.appendChild(grid);

    if (ev.extra_fields && Object.keys(ev.extra_fields).length > 0) {
      body.appendChild(makeEl("div", "detail-section-label", "延伸技術欄位（extra_fields）"));
      body.appendChild(makeEl("pre", "detail-pre", JSON.stringify(ev.extra_fields, null, 2)));
    }

    body.appendChild(makeEl("div", "detail-section-label", "原始 Syslog 訊息（raw_message）"));
    body.appendChild(makeEl("pre", "detail-pre", ev.raw_message || ""));

    openModal("event-modal");
  }

  function startLiveTail() {
    if (state.eventSource) {
      return;
    }
    const feed = el("live-tail-feed");
    clearNode(feed);

    const es = new EventSource("/api/stream");
    state.eventSource = es;

    const statusBadge = el("live-tail-status");
    const btn = el("btn-toggle-stream");
    statusBadge.className = "badge badge-online";
    statusBadge.textContent = "即時串流中";
    btn.textContent = "暫停串流";

    es.addEventListener("syslog", function (evt) {
      let ev;
      try {
        ev = JSON.parse(evt.data);
      } catch (_e) {
        return;
      }
      const row = makeEl("div", "live-tail-row");
      row.appendChild(makeEl("span", "live-tail-time", formatLocalTime(ev.event_time)));
      row.appendChild(makeEl("span", riskBadgeClass(ev.risk_level_zh), ev.risk_level_zh || "正常"));
      row.appendChild(makeEl("span", "live-tail-text", "[" + (ev.source_ip || "-") + "] " + (ev.summary_zh || ev.raw_message || "")));
      row.addEventListener("click", function () {
        renderEventDetailModal(ev);
      });
      feed.insertBefore(row, feed.firstChild);
      while (feed.children.length > MAX_LIVE_TAIL_ROWS) {
        feed.removeChild(feed.lastChild);
      }
    });

    es.onerror = function () {
      statusBadge.className = "badge badge-warning";
      statusBadge.textContent = "重新連線中";
    };
  }

  function stopLiveTail() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    const statusBadge = el("live-tail-status");
    const btn = el("btn-toggle-stream");
    if (statusBadge) {
      statusBadge.className = "badge badge-normal";
      statusBadge.textContent = "已暫停";
    }
    if (btn) {
      btn.textContent = "開啟即時串流";
    }
  }

  // Devices tab
  async function loadDevices() {
    const tbody = el("devices-tbody");
    const empty = el("devices-empty");
    try {
      const data = await apiFetch("/api/devices");
      const items = Array.isArray(data.items) ? data.items : [];
      state.devicesByIP.clear();
      clearNode(tbody);
      empty.classList.toggle("hidden", items.length > 0);

      for (const dev of items) {
        state.devicesByIP.set(dev.source_ip, dev);
        const tr = makeEl("tr");

        const stTd = makeEl("td", "cell-nowrap");
        const isOnline = dev.status === "online";
        stTd.appendChild(makeEl("span", isOnline ? "badge badge-online" : "badge badge-offline", isOnline ? "在線" : "失聯"));
        tr.appendChild(stTd);

        tr.appendChild(makeEl("td", "", dev.display_name || "（未命名）"));
        tr.appendChild(makeEl("td", "cell-mono cell-nowrap", dev.source_ip));
        tr.appendChild(makeEl("td", "", dev.hostname || "-"));
        tr.appendChild(makeEl("td", "", (dev.vendor || "-") + " / " + (dev.product || "-")));
        tr.appendChild(makeEl("td", "cell-nowrap", formatLocalTime(dev.last_seen)));
        tr.appendChild(makeEl("td", "cell-mono", String(dev.total_events || 0)));
        tr.appendChild(makeEl("td", "cell-mono", Number(dev.current_eps || 0).toFixed(2)));
        tr.appendChild(makeEl("td", "cell-mono", String(dev.heartbeat_timeout_sec || 300)));
        tr.appendChild(makeEl("td", "", dev.muted ? "是" : "否"));

        const actTd = makeEl("td", "cell-actions");
        const editBtn = makeEl("button", "btn btn-secondary btn-sm", "編輯");
        editBtn.type = "button";
        editBtn.addEventListener("click", function () {
          openDeviceModal(dev);
        });
        actTd.appendChild(editBtn);
        tr.appendChild(actTd);

        tbody.appendChild(tr);
      }
    } catch (err) {
      clearNode(tbody);
      empty.textContent = "讀取設備失敗：" + err.message;
      empty.classList.remove("hidden");
    }
  }

  function openDeviceModal(dev) {
    el("dev-edit-ip").value = dev.source_ip;
    el("dev-edit-ip-text").textContent = dev.source_ip;
    el("dev-edit-name").value = dev.display_name || "";
    el("dev-edit-timeout").value = String(dev.heartbeat_timeout_sec || 300);
    el("dev-edit-muted").checked = Boolean(dev.muted);
    el("device-form-error").classList.add("hidden");
    openModal("device-modal");
  }

  // Alerts tab
  async function loadAlertRules() {
    const tbody = el("rules-tbody");
    const empty = el("rules-empty");
    try {
      const data = await apiFetch("/api/alerts/rules");
      const items = Array.isArray(data.items) ? data.items : [];
      state.rulesById.clear();
      clearNode(tbody);
      empty.classList.toggle("hidden", items.length > 0);

      for (const r of items) {
        state.rulesById.set(r.id, r);
        const tr = makeEl("tr");

        const enTd = makeEl("td", "cell-nowrap");
        enTd.appendChild(makeEl("span", r.enabled ? "badge badge-online" : "badge badge-normal", r.enabled ? "啟用" : "停用"));
        tr.appendChild(enTd);

        tr.appendChild(makeEl("td", "", r.name));
        tr.appendChild(makeEl("td", "cell-nowrap", ruleTypeLabel(r.rule_type)));

        const condParts = [];
        if (r.match_risk_level_zh) condParts.push("風險=" + r.match_risk_level_zh);
        if (r.match_category_zh) condParts.push("分類=" + r.match_category_zh);
        if (r.match_vendor) condParts.push("廠牌=" + r.match_vendor);
        if (r.match_event_id) condParts.push("EventID=" + r.match_event_id);
        if (r.match_action) condParts.push("動作=" + r.match_action);
        if (r.group_by) condParts.push("分組=" + r.group_by);
        tr.appendChild(makeEl("td", "", condParts.length ? condParts.join("，") : "全部事件"));

        tr.appendChild(makeEl("td", "cell-mono cell-nowrap", r.threshold_count + "次 / " + r.window_sec + "s / " + r.cooldown_sec + "s"));

        const channels = [];
        if (r.notify_email) channels.push("Email");
        if (r.notify_webhook) channels.push("Webhook" + (r.webhook_template ? "(" + r.webhook_template + ")" : ""));
        tr.appendChild(makeEl("td", "cell-nowrap", channels.length ? channels.join("、") : "僅紀錄"));

        const actTd = makeEl("td", "cell-actions");
        const editBtn = makeEl("button", "btn btn-secondary btn-sm", "編輯");
        editBtn.type = "button";
        editBtn.addEventListener("click", function () {
          openRuleModal(r);
        });
        const delBtn = makeEl("button", "btn btn-danger btn-sm", "刪除");
        delBtn.type = "button";
        delBtn.addEventListener("click", async function () {
          if (!confirm("確定要刪除告警規則「" + r.name + "」？")) {
            return;
          }
          try {
            await apiFetch("/api/alerts/rules/" + encodeURIComponent(String(r.id)), { method: "DELETE" });
            await loadAlertRules();
          } catch (err) {
            alert("刪除失敗：" + err.message);
          }
        });
        actTd.appendChild(editBtn);
        actTd.appendChild(delBtn);
        tr.appendChild(actTd);

        tbody.appendChild(tr);
      }
    } catch (err) {
      clearNode(tbody);
      empty.textContent = "讀取告警規則失敗：" + err.message;
      empty.classList.remove("hidden");
    }
  }

  function openRuleModal(rule) {
    el("rule-modal-title").textContent = rule ? "編輯告警規則" : "新增告警規則";
    el("rule-id").value = rule ? String(rule.id) : "";
    el("rule-name").value = rule ? (rule.name || "") : "";
    el("rule-type").value = rule ? (rule.rule_type || "risk_level") : "risk_level";
    el("rule-risk").value = rule ? (rule.match_risk_level_zh || "") : "";
    el("rule-category").value = rule ? (rule.match_category_zh || "") : "";
    el("rule-vendor").value = rule ? (rule.match_vendor || "") : "";
    el("rule-event-id").value = rule ? (rule.match_event_id || "") : "";
    el("rule-action").value = rule ? (rule.match_action || "") : "";
    el("rule-group-by").value = rule ? (rule.group_by || "") : "";
    el("rule-threshold").value = String(rule ? (rule.threshold_count || 1) : 1);
    el("rule-window").value = String(rule ? (rule.window_sec || 60) : 60);
    el("rule-cooldown").value = String(rule ? (rule.cooldown_sec !== undefined ? rule.cooldown_sec : 300) : 300);
    el("rule-webhook-tpl").value = rule ? (rule.webhook_template || "") : "";
    el("rule-enabled").checked = rule ? Boolean(rule.enabled) : true;
    el("rule-notify-email").checked = rule ? Boolean(rule.notify_email) : false;
    el("rule-notify-webhook").checked = rule ? Boolean(rule.notify_webhook) : false;
    el("rule-form-error").classList.add("hidden");
    openModal("rule-modal");
  }

  async function loadAlertHistory() {
    const tbody = el("alert-history-tbody");
    const empty = el("alert-history-empty");
    try {
      const data = await apiFetch("/api/alerts/history?limit=100");
      const items = Array.isArray(data.items) ? data.items : [];
      clearNode(tbody);
      empty.classList.toggle("hidden", items.length > 0);

      for (const h of items) {
        const tr = makeEl("tr");
        tr.appendChild(makeEl("td", "cell-nowrap", formatLocalTime(h.triggered_at)));
        const riskTd = makeEl("td", "cell-nowrap");
        riskTd.appendChild(makeEl("span", riskBadgeClass(h.risk_level_zh), h.risk_level_zh || "提醒"));
        tr.appendChild(riskTd);
        tr.appendChild(makeEl("td", "", h.rule_name || "-"));
        tr.appendChild(makeEl("td", "", h.title_zh || "-"));
        tr.appendChild(makeEl("td", "", h.message_zh || "-"));
        tr.appendChild(makeEl("td", "cell-nowrap", h.channel || "-"));
        tr.appendChild(makeEl("td", "cell-nowrap", h.delivery_status || "-"));
        tr.appendChild(makeEl("td", "cell-mono", String(h.suppressed_count || 0)));
        tbody.appendChild(tr);
      }
    } catch (err) {
      clearNode(tbody);
      empty.textContent = "讀取告警歷史失敗：" + err.message;
      empty.classList.remove("hidden");
    }
  }

  // Archives tab
  async function loadArchives() {
    const tbody = el("archives-tbody");
    const empty = el("archives-empty");
    try {
      const data = await apiFetch("/api/archives?limit=100");
      const items = Array.isArray(data.items) ? data.items : [];
      clearNode(tbody);
      empty.classList.toggle("hidden", items.length > 0);

      for (const rec of items) {
        const tr = makeEl("tr");
        tr.appendChild(makeEl("td", "cell-mono cell-nowrap", rec.archive_date));
        tr.appendChild(makeEl("td", "cell-mono cell-nowrap", rec.source_ip));
        tr.appendChild(makeEl("td", "cell-mono", String(rec.event_count || 0)));
        tr.appendChild(makeEl("td", "cell-mono cell-nowrap", formatBytes(rec.size_bytes)));

        const hashShort = rec.sha256_hash ? (rec.sha256_hash.slice(0, 16) + "…") : "-";
        const hashTd = makeEl("td", "cell-mono", hashShort);
        if (rec.sha256_hash) {
          hashTd.title = rec.sha256_hash;
        }
        tr.appendChild(hashTd);

        const vs = verifyStatusLabel(rec.verify_status);
        const stTd = makeEl("td", "cell-nowrap");
        stTd.appendChild(makeEl("span", vs.cls, vs.text));
        tr.appendChild(stTd);

        tr.appendChild(makeEl("td", "cell-nowrap", rec.last_verified_at ? formatLocalTime(rec.last_verified_at) : "-"));

        const actTd = makeEl("td", "cell-actions");
        const verifyBtn = makeEl("button", "btn btn-secondary btn-sm", "驗證 SHA-256");
        verifyBtn.type = "button";
        verifyBtn.addEventListener("click", async function () {
          setFeedback(el("archive-feedback"), "正在驗證歸檔 #" + rec.id + " 的完整性...", null);
          try {
            const res = await apiFetch("/api/archives/" + encodeURIComponent(String(rec.id)) + "/verify", { method: "POST" });
            const st = verifyStatusLabel(res.status || res.verify_status);
            setFeedback(el("archive-feedback"), "歸檔 #" + rec.id + " 驗證結果：" + st.text, (res.status || res.verify_status) === "ok");
            await loadArchives();
          } catch (err) {
            setFeedback(el("archive-feedback"), "驗證失敗：" + err.message, false);
          }
        });
        actTd.appendChild(verifyBtn);

        if (rec.verify_status !== "pruned") {
          const dlLink = makeEl("a", "btn btn-secondary btn-sm", "下載");
          dlLink.href = "/api/archives/" + encodeURIComponent(String(rec.id)) + "/download";
          actTd.appendChild(dlLink);
        }
        tr.appendChild(actTd);

        tbody.appendChild(tr);
      }
    } catch (err) {
      clearNode(tbody);
      empty.textContent = "讀取歸檔清單失敗：" + err.message;
      empty.classList.remove("hidden");
    }
  }

  // Settings tab
  async function loadSettings() {
    try {
      const cfg = await apiFetch("/api/settings");
      el("setting-retention").value = String(cfg.retention_days || 14);
      el("setting-max-archive").value = String(cfg.max_archive_mb || 2048);
      el("setting-webhook-tpl").value = cfg.default_webhook_template || "generic";

      setStatusBadge(el("status-auth"), Boolean(cfg.auth_enabled), "已啟用", "未啟用");
      setStatusBadge(el("status-smtp"), Boolean(cfg.smtp_configured), "已設定", "未設定");
      setStatusBadge(el("status-webhook"), Boolean(cfg.webhook_configured), "已設定", "未設定");
      el("status-listen-addr").textContent = cfg.listen_addr || "-";
      updateLANWarning(Boolean(cfg.insecure_lan_warning));
    } catch (err) {
      setFeedback(el("settings-feedback"), "讀取設定失敗：" + err.message, false);
    }
  }

  function setStatusBadge(node, active, activeText, inactiveText) {
    node.className = active ? "badge badge-online" : "badge badge-normal";
    node.textContent = active ? activeText : inactiveText;
  }

  function bindEvents() {
    // Tab switching
    const tabBtns = document.querySelectorAll(".tab-btn");
    for (const btn of tabBtns) {
      btn.addEventListener("click", function () {
        const target = btn.getAttribute("data-tab");
        if (!target) return;
        state.activeTab = target;
        for (const b of tabBtns) {
          const isActive = b === btn;
          b.classList.toggle("active", isActive);
          b.setAttribute("aria-selected", String(isActive));
        }
        const panels = document.querySelectorAll(".tab-panel");
        for (const p of panels) {
          const match = p.id === "tab-" + target;
          p.classList.toggle("active", match);
          p.classList.toggle("hidden", !match);
        }
        refreshActiveTab(false);
      });
    }

    // Refresh
    el("btn-refresh").addEventListener("click", function () {
      refreshActiveTab(true);
    });

    // Logout
    el("btn-logout").addEventListener("click", async function () {
      try {
        await apiFetch("/api/auth/logout", { method: "POST" });
      } catch (_e) {
        // Ignore logout errors and show login overlay.
      }
      stopLiveTail();
      state.authenticated = false;
      el("btn-logout").classList.add("hidden");
      openModal("login-overlay");
    });

    // Login form
    el("login-form").addEventListener("submit", async function (evt) {
      evt.preventDefault();
      const errBox = el("login-error");
      errBox.classList.add("hidden");
      const password = el("login-password").value;
      try {
        await apiFetch("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ password: password }),
        });
        el("login-password").value = "";
        state.authenticated = true;
        el("btn-logout").classList.toggle("hidden", !state.authEnabled);
        closeModal("login-overlay");
        setConnStatus(true, "監控連線正常");
        await refreshActiveTab(true);
        startAutoRefresh();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      }
    });

    // Preset buttons
    const presetBtns = document.querySelectorAll(".preset-btn");
    for (const btn of presetBtns) {
      btn.addEventListener("click", function () {
        state.preset = btn.getAttribute("data-preset") || "important";
        state.offset = 0;
        for (const b of presetBtns) {
          b.classList.toggle("active", b === btn);
        }
        loadEvents();
      });
    }

    // Simple / Expert mode toggle
    el("mode-toggle").addEventListener("change", function (evt) {
      state.expertMode = Boolean(evt.target.checked);
      applyExpertMode();
      loadEvents();
    });

    // Search form
    el("search-form").addEventListener("submit", function (evt) {
      evt.preventDefault();
      state.offset = 0;
      loadEvents();
    });

    // Export CSV
    el("btn-export-csv").addEventListener("click", function () {
      const params = buildEventQueryParams(true);
      window.location.href = "/api/events/export.csv?" + params.toString();
    });

    // Pagination
    el("btn-prev-page").addEventListener("click", function () {
      if (state.offset >= PAGE_SIZE) {
        state.offset -= PAGE_SIZE;
        loadEvents();
      }
    });
    el("btn-next-page").addEventListener("click", function () {
      if (state.offset + PAGE_SIZE < state.total) {
        state.offset += PAGE_SIZE;
        loadEvents();
      }
    });

    // Live Tail controls
    el("btn-toggle-stream").addEventListener("click", function () {
      if (state.eventSource) {
        stopLiveTail();
      } else {
        startLiveTail();
      }
    });
    el("btn-clear-stream").addEventListener("click", function () {
      clearNode(el("live-tail-feed"));
    });

    // Device form submit
    el("device-form").addEventListener("submit", async function (evt) {
      evt.preventDefault();
      const errBox = el("device-form-error");
      errBox.classList.add("hidden");
      const ip = el("dev-edit-ip").value;
      const payload = {
        display_name: el("dev-edit-name").value.trim(),
        heartbeat_timeout_sec: Number(el("dev-edit-timeout").value) || 300,
        muted: el("dev-edit-muted").checked,
      };
      try {
        await apiFetch("/api/devices/" + encodeURIComponent(ip), {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        closeModal("device-modal");
        await loadDevices();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      }
    });

    // Alert rules
    el("btn-new-rule").addEventListener("click", function () {
      openRuleModal(null);
    });

    el("rule-form").addEventListener("submit", async function (evt) {
      evt.preventDefault();
      const errBox = el("rule-form-error");
      errBox.classList.add("hidden");
      const id = el("rule-id").value;
      const payload = {
        name: el("rule-name").value.trim(),
        enabled: el("rule-enabled").checked,
        rule_type: el("rule-type").value,
        match_vendor: el("rule-vendor").value.trim(),
        match_category_zh: el("rule-category").value,
        match_risk_level_zh: el("rule-risk").value,
        match_event_id: el("rule-event-id").value.trim(),
        match_action: el("rule-action").value.trim(),
        group_by: el("rule-group-by").value.trim(),
        threshold_count: Number(el("rule-threshold").value) || 1,
        window_sec: Number(el("rule-window").value) || 60,
        cooldown_sec: Number(el("rule-cooldown").value) || 0,
        notify_email: el("rule-notify-email").checked,
        notify_webhook: el("rule-notify-webhook").checked,
        webhook_template: el("rule-webhook-tpl").value,
      };
      try {
        if (id) {
          await apiFetch("/api/alerts/rules/" + encodeURIComponent(id), {
            method: "PUT",
            body: JSON.stringify(payload),
          });
        } else {
          await apiFetch("/api/alerts/rules", {
            method: "POST",
            body: JSON.stringify(payload),
          });
        }
        closeModal("rule-modal");
        await loadAlertRules();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      }
    });

    // Test alerts
    el("btn-test-email").addEventListener("click", async function () {
      const fb = el("test-alert-result");
      setFeedback(fb, "正在發送測試 Email...", null);
      try {
        await apiFetch("/api/alerts/test", {
          method: "POST",
          body: JSON.stringify({ channel: "email", template: "" }),
        });
        setFeedback(fb, "測試 Email 已送出", true);
        await loadAlertHistory();
      } catch (err) {
        setFeedback(fb, err.message, false);
      }
    });
    el("btn-test-webhook").addEventListener("click", async function () {
      const fb = el("test-alert-result");
      const tpl = el("test-webhook-template").value;
      setFeedback(fb, "正在發送測試 Webhook (" + tpl + ")...", null);
      try {
        await apiFetch("/api/alerts/test", {
          method: "POST",
          body: JSON.stringify({ channel: "webhook", template: tpl }),
        });
        setFeedback(fb, "測試 Webhook (" + tpl + ") 已送出", true);
        await loadAlertHistory();
      } catch (err) {
        setFeedback(fb, err.message, false);
      }
    });

    // Manual archive run
    el("btn-run-archive").addEventListener("click", async function () {
      const fb = el("archive-feedback");
      setFeedback(fb, "正在執行歸檔作業...", null);
      try {
        const res = await apiFetch("/api/archives/run", { method: "POST" });
        setFeedback(fb, "歸檔作業完成，本次封存 " + String(res.archived_count || 0) + " 筆事件", true);
        await loadArchives();
      } catch (err) {
        setFeedback(fb, "執行歸檔失敗：" + err.message, false);
      }
    });

    // Settings form
    el("settings-form").addEventListener("submit", async function (evt) {
      evt.preventDefault();
      const fb = el("settings-feedback");
      setFeedback(fb, "儲存中...", null);
      const payload = {
        retention_days: Number(el("setting-retention").value) || 14,
        max_archive_mb: Number(el("setting-max-archive").value) || 2048,
        default_webhook_template: el("setting-webhook-tpl").value,
      };
      try {
        await apiFetch("/api/settings", {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        setFeedback(fb, "設定已儲存", true);
        await loadSettings();
      } catch (err) {
        setFeedback(fb, err.message, false);
      }
    });

    // Modal close buttons & backdrops
    const closers = document.querySelectorAll("[data-close-modal]");
    for (const c of closers) {
      c.addEventListener("click", function () {
        const target = c.getAttribute("data-close-modal");
        if (target) {
          closeModal(target);
        }
      });
    }

    document.addEventListener("keydown", function (evt) {
      if (evt.key === "Escape") {
        closeModal("event-modal");
        closeModal("device-modal");
        closeModal("rule-modal");
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    bindEvents();
    applyExpertMode();
    checkAuthAndBoot();
  });
})();
