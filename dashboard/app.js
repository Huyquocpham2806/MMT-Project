"use strict";

const ui = Object.fromEntries(
  [
    "app-status", "auth-section", "family-section", "login-form", "register-form",
    "login-email", "register-email", "child-form", "child-select", "pair-button",
    "pair-result", "pair-code", "pair-countdown", "device-list", "refresh-devices",
    "logout-button", "family-overview", "family-range", "family-auto-refresh",
    "kpi-state", "kpi-state-sub", "kpi-time", "kpi-time-sub", "kpi-blocked",
    "kpi-requests", "quick-lock", "quick-unlock", "quick-add-time", "quick-cmd-status",
    "family-usage-chart", "family-chart-note", "family-top-domains", "family-top-apps",
    "pair-commands", "pair-cmd-enroll", "pair-cmd-agent", "pair-cmd-tray",
  ].map((id) => [id, document.getElementById(id)]),
);

let pairExpiry = 0;
// Keep server-issued CSRF token in JS memory only (never localStorage or URL query).
let sessionCsrfToken = "";
let cachedDevices = [];
let familyChart = null;
let familyAutoTimer = null;

function csrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  if (meta?.content) return meta.content.trim();
  const cookie = document.cookie.split("; ").find((part) => part.startsWith("csrf_token="));
  if (cookie) return decodeURIComponent(cookie.slice("csrf_token=".length));
  return sessionCsrfToken;
}

async function ensureCsrf() {
  // Hydrate CSRF token from GET /auth/me when the server sends it in JSON rather than a cookie.
  if (csrfToken()) return;
  try {
    const me = await requestJson("/auth/me");
    if (typeof me?.csrf_token === "string" && me.csrf_token.trim()) {
      sessionCsrfToken = me.csrf_token.trim();
    }
  } catch (error) {
    if (error.message === "HTTP 401") throw error;
  }
}

async function requestJson(path, method = "GET", body) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") {
    const token = csrfToken();
    if (token) headers["X-CSRF-Token"] = token;
  }
  const response = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    cache: "no-store",
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.status === 204 ? null : response.json();
}

function report(message, error) {
  ui["app-status"].textContent = message;
  if (error) console.error(`[L1][web] ${message}: ${error.message}`);
  else console.info(`[L1][web] ${message}`);
}

function showFamily(visible) {
  ui["auth-section"].hidden = visible;
  ui["family-section"].hidden = !visible;
  ui["logout-button"].hidden = !visible;
}

function clearPairCode() {
  pairExpiry = 0;
  ui["pair-result"].hidden = true;
  ui["pair-code"].textContent = "";
  ui["pair-countdown"].textContent = "";
  if (ui["pair-commands"]) ui["pair-commands"].hidden = true;
  for (const id of ["pair-cmd-enroll", "pair-cmd-agent", "pair-cmd-tray"]) {
    if (ui[id]) ui[id].textContent = "";
  }
}

function buildAgentCommands(serverUrl, code) {
  const base = String(serverUrl || "http://127.0.0.1:8000").replace(/\/+$/, "");
  return {
    enroll: `.\\.venv\\Scripts\\python.exe -m agent.service --server-url ${base} --data-dir .\\ogk-demo --enroll ${code}`,
    agent: `.\\.venv\\Scripts\\python.exe -m agent.service --dev --server-url ${base} --data-dir .\\ogk-demo --dns-port 53 --manage-system-dns`,
    tray: `$env:OGK_LOCAL_TOKEN = (Get-Content .\\ogk-demo\\local_ipc.token).Trim(); .\\.venv\\Scripts\\python.exe -m agent.tray`,
  };
}

function updateCountdown() {
  if (!pairExpiry) return;
  const seconds = Math.max(0, Math.ceil((pairExpiry - Date.now()) / 1000));
  if (seconds === 0) {
    clearPairCode();
    report("Mã ghép đôi đã hết hạn. Hãy tạo mã mới.");
    return;
  }
  ui["pair-countdown"].textContent = `Còn ${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}

async function loadChildren() {
  const raw = await requestJson("/children");
  const children = Array.isArray(raw) ? raw : (raw && typeof raw === "object" ? raw.children : null);
  if (!Array.isArray(children)) throw new Error("Danh sách hồ sơ không hợp lệ");
  const previous = ui["child-select"].value;
  ui["child-select"].replaceChildren();
  for (const child of children) {
    const option = document.createElement("option");
    option.value = child.child_id;
    option.textContent = child.name;
    ui["child-select"].append(option);
  }
  if (children.some((child) => child.child_id === previous)) ui["child-select"].value = previous;
  ui["pair-button"].disabled = children.length === 0;
  if (ui["child-select"].value !== previous) clearPairCode();
}

async function loadDevices() {
  const raw = await requestJson("/devices");
  const devices = Array.isArray(raw) ? raw : (raw && typeof raw === "object" ? raw.devices : null);
  if (!Array.isArray(devices)) throw new Error("Danh sách thiết bị không hợp lệ");
  cachedDevices = devices;
  ui["device-list"].replaceChildren();
  if (devices.length === 0) {
    const empty = document.createElement("li");
    empty.textContent = "Chưa có thiết bị nào được ghép.";
    ui["device-list"].append(empty);
    return;
  }
  const stateLabels = {
    active: "Đang hoạt động",
    idle: "Đang nghỉ (rảnh)",
    grace: "Sắp khóa (60s ân hạn)",
    locked: "Đang bị khóa",
  };
  for (const device of devices) {
    const row = document.createElement("li");
    const label = document.createElement("span");
    const state = document.createElement("span");
    label.textContent = device.hostname || device.device_id;
    const revoked = device.revoked === true;
    const online = !revoked && (device.online === true || device.state === "online");
    state.textContent = revoked ? "Đã gỡ" : (online ? "Online" : "Offline");
    state.className = `device-state ${online ? "online" : "offline"}`;
    row.append(label, state);
    if (!revoked) {
      const unpairBtn = document.createElement("button");
      unpairBtn.type = "button";
      unpairBtn.className = "secondary unpair-btn";
      unpairBtn.textContent = "Gỡ thiết bị";
      unpairBtn.addEventListener("click", async () => {
        if (typeof confirm === "function") {
          const ok = confirm(`Gỡ kết nối máy "${device.hostname || device.device_id}" khỏi tài khoản?`);
          if (!ok) return;
        }
        unpairBtn.disabled = true;
        try {
          await requestJson(`/devices/${encodeURIComponent(device.device_id)}`, "DELETE");
          await loadDevices();
          await loadFamilyOverview();
          report(`Đã gỡ thiết bị ${device.hostname || device.device_id}. Chạy lệnh --reset trên máy trẻ để xóa dữ liệu cũ.`);
        } catch (error) {
          report("Không gỡ được thiết bị", error);
          unpairBtn.disabled = false;
        }
      });
      row.append(unpairBtn);
    }
    if (!revoked && (typeof device.used_sec_today === "number" || stateLabels[device.state])) {
      const meta = document.createElement("span");
      meta.className = `device-meta${device.state === "locked" ? " locked" : ""}`;
      const parts = [];
      if (stateLabels[device.state]) parts.push(stateLabels[device.state]);
      if (typeof device.used_sec_today === "number") {
        parts.push(`Đã dùng ${(device.used_sec_today / 60).toFixed(1)} phút hôm nay`);
      }
      if (typeof device.policy_version === "number" && device.policy_version > 0) {
        parts.push(`Luật v${device.policy_version}`);
      }
      if (Array.isArray(device.recent_apps) && device.recent_apps.length > 0) {
        parts.push(`Gần đây: ${device.recent_apps.slice(0, 3).join(", ")}`);
      }
      meta.textContent = parts.join(" · ");
      row.append(meta);
    }
    ui["device-list"].append(row);
  }
}

function renderBarList(listEl, items, { emptyText, unitLabel, valueKey }) {
  if (!listEl) return;
  listEl.replaceChildren();
  if (!Array.isArray(items) || items.length === 0) {
    const li = document.createElement("li");
    li.className = "field-help";
    li.textContent = emptyText;
    listEl.append(li);
    return;
  }
  const top = items.slice(0, 8);
  const maxVal = Math.max(...top.map((item) => Number(item[valueKey]) || 0), 1);
  for (const item of top) {
    const val = Number(item[valueKey]) || 0;
    const pct = Math.max(6, Math.round((val / maxVal) * 100));
    const li = document.createElement("li");
    li.className = "bar-row";

    const head = document.createElement("div");
    head.className = "bar-row-head";
    const name = document.createElement("span");
    name.textContent = String(item.subject || "");
    const metric = document.createElement("strong");
    metric.textContent = unitLabel === "phút" ? `${val.toFixed(1)} phút` : `${val} lượt`;
    head.append(name, metric);

    const track = document.createElement("div");
    track.className = "bar-track";
    const fill = document.createElement("div");
    fill.className = "bar-fill";
    fill.style.width = `${pct}%`;
    track.append(fill);

    li.append(head, track);
    listEl.append(li);
  }
}

async function loadFamilyOverview() {
  if (!ui["family-overview"]) return;
  const childId = ui["child-select"].value;
  const hasChild = Boolean(childId);
  for (const btnId of ["quick-lock", "quick-unlock", "quick-add-time"]) {
    if (ui[btnId]) ui[btnId].disabled = !hasChild;
  }
  if (!hasChild) {
    if (ui["kpi-state"]) ui["kpi-state"].textContent = "Chưa có hồ sơ";
    if (ui["kpi-time"]) ui["kpi-time"].textContent = "0.0 phút";
    return;
  }

  const stateLabels = {
    active: "Đang hoạt động",
    idle: "Đang nghỉ (rảnh)",
    grace: "Sắp khóa (60s)",
    locked: "Đang bị khóa",
  };
  const childDevices = cachedDevices.filter((d) => !d.revoked && d.child_id === childId);
  const primaryDev = childDevices.find((d) => d.online) || childDevices[0];
  if (primaryDev) {
    const st = stateLabels[primaryDev.state] || (primaryDev.online ? "Online" : "Offline");
    ui["kpi-state"].textContent = primaryDev.online ? st : "Offline";
    ui["kpi-state"].className = `kpi-value${primaryDev.state === "locked" ? " is-danger" : (primaryDev.online ? " is-ok" : "")}`;
    ui["kpi-state-sub"].textContent = `${primaryDev.hostname || primaryDev.device_id} · Luật v${primaryDev.policy_version ?? 0}`;
  } else {
    ui["kpi-state"].textContent = "Chưa ghép máy";
    ui["kpi-state"].className = "kpi-value";
    ui["kpi-state-sub"].textContent = "Tạo mã ghép đôi bên dưới để kết nối";
  }

  const range = ui["family-range"]?.value === "week" ? "week" : "day";
  try {
    const [reportData, reqData, polData] = await Promise.all([
      requestJson(`/children/${encodeURIComponent(childId)}/reports?range=${range}`),
      requestJson(`/children/${encodeURIComponent(childId)}/requests`).catch(() => ({ requests: [] })),
      requestJson(`/children/${encodeURIComponent(childId)}/policy`).catch(() => null),
    ]);

    const realUsedMin = primaryDev && typeof primaryDev.used_sec_today === "number"
      ? primaryDev.used_sec_today / 60
      : Number(reportData?.total_min || 0);
    const displayMin = Math.max(realUsedMin, Number(reportData?.total_min || 0));
    ui["kpi-time"].textContent = `${displayMin.toFixed(1)} phút`;

    if (polData?.daily_quota_min) {
      const wd = polData.daily_quota_min.weekday ?? 90;
      const we = polData.daily_quota_min.weekend ?? 120;
      ui["kpi-time-sub"].textContent = `Hạn mức: ${wd}p ngày thường · ${we}p cuối tuần`;
    }
    ui["kpi-blocked"].textContent = `${Number(reportData?.blocked_count || 0)} lần`;

    const pendingCount = Array.isArray(reqData?.requests)
      ? reqData.requests.filter((r) => r.status === "pending").length
      : 0;
    ui["kpi-requests"].textContent = `${pendingCount} đang chờ`;
    ui["kpi-requests"].className = `kpi-value${pendingCount > 0 ? " is-warn" : ""}`;

    renderBarList(ui["family-top-domains"], reportData?.top_domains || [], {
      emptyText: "Chưa ghi nhận truy vấn tên miền qua OGK.",
      unitLabel: "lượt",
      valueKey: "count",
    });
    renderBarList(ui["family-top-apps"], reportData?.top_apps || [], {
      emptyText: "Chưa ghi nhận thời lượng ứng dụng.",
      unitLabel: "phút",
      valueKey: "minutes",
    });

    if (familyChart) {
      familyChart.destroy();
      familyChart = null;
    }
    const buckets = Array.isArray(reportData?.by_day) ? reportData.by_day : [];
    const ChartCtor = typeof Chart === "function" ? Chart : null;
    if (ChartCtor && ui["family-usage-chart"]) {
      const todayKey = new Date().toISOString().slice(0, 10);
      const labels = buckets.length ? buckets.map((b) => b.date) : [todayKey];
      const values = buckets.length
        ? buckets.map((b) => (
          b.date === todayKey
            ? Math.max(Number(b.minutes || 0), Number(realUsedMin.toFixed(1)))
            : Number(b.minutes || 0)
        ))
        : [Number(realUsedMin.toFixed(1))];
      familyChart = new ChartCtor(ui["family-usage-chart"], {
        type: "bar",
        data: {
          labels,
          datasets: [{
            label: "Phút sử dụng",
            data: values,
            backgroundColor: "#27644d",
            borderRadius: 6,
          }],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: { y: { beginAtZero: true } },
        },
      });
      if (ui["family-chart-note"]) {
        ui["family-chart-note"].textContent = range === "day"
          ? `Thời gian đo trực tiếp trên thiết bị hôm nay: ${realUsedMin.toFixed(1)} phút.`
          : `Tổng thời gian 7 ngày gần nhất: ${displayMin.toFixed(1)} phút (hôm nay: ${realUsedMin.toFixed(1)} phút).`;
      }
    }
  } catch {
    if (ui["family-chart-note"]) ui["family-chart-note"].textContent = "Chưa tải được dữ liệu biểu đồ.";
  }
}

function syncFamilyAutoRefresh() {
  if (familyAutoTimer !== null) {
    clearInterval(familyAutoTimer);
    familyAutoTimer = null;
  }
  if (!ui["family-overview"] || !ui["family-auto-refresh"]?.checked) return;
  familyAutoTimer = setInterval(async () => {
    if (ui["family-section"].hidden) return;
    try {
      await loadDevices();
      await loadFamilyOverview();
    } catch {
      // Ignore transient poll errors.
    }
  }, 3000);
}

async function sendQuickCommand(cmd) {
  const childId = ui["child-select"].value;
  if (!childId || !ui["quick-cmd-status"]) return;
  const body = cmd === "add_time" ? { cmd, minutes: 15 } : { cmd };
  for (const id of ["quick-lock", "quick-unlock", "quick-add-time"]) {
    if (ui[id]) ui[id].disabled = true;
  }
  try {
    await requestJson(`/children/${encodeURIComponent(childId)}/commands`, "POST", body);
    const msgMap = {
      lock: "Đã gửi lệnh Khóa máy tới thiết bị trẻ (máy trẻ sẽ hiện màn hình khóa và nút Xin thêm giờ).",
      unlock: "Đã gửi lệnh Mở khóa tới thiết bị trẻ.",
      add_time: "Đã cộng thêm +15 phút cho thiết bị trẻ.",
    };
    ui["quick-cmd-status"].textContent = msgMap[cmd] || "Đã gửi lệnh.";
    setTimeout(async () => {
      try {
        await loadDevices();
        await loadFamilyOverview();
      } catch {
        // Ignore transient poll errors.
      }
    }, 700);
  } catch (error) {
    ui["quick-cmd-status"].textContent = `Chưa gửi được lệnh: ${error.message}`;
  } finally {
    for (const id of ["quick-lock", "quick-unlock", "quick-add-time"]) {
      if (ui[id]) ui[id].disabled = !ui["child-select"].value;
    }
  }
}

async function refreshFamily() {
  await ensureCsrf();
  await Promise.all([loadChildren(), loadDevices()]);
  showFamily(true);
  await loadFamilyOverview();
  syncFamilyAutoRefresh();
}

ui["register-form"].addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const submit = form.querySelector('button[type="submit"]');
  submit.disabled = true;
  try {
    const values = new FormData(form);
    const email = String(values.get("email") || "").trim();
    const displayName = String(values.get("display_name") || "").trim() || email.split("@")[0] || "Phụ huynh";
    await requestJson("/auth/register", "POST", {
      email,
      password: values.get("password"),
      display_name: displayName,
    });
    ui["login-email"].value = email;
    form.reset();
    report("Đã tạo tài khoản. Vui lòng đăng nhập.");
  } catch (error) {
    report("Không tạo được tài khoản", error);
  } finally {
    submit.disabled = false;
  }
});

ui["login-form"].addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const submit = form.querySelector('button[type="submit"]');
  submit.disabled = true;
  try {
    const values = new FormData(form);
    const result = await requestJson("/auth/login", "POST", {
      email: values.get("email"), password: values.get("password"),
    });
    if (typeof result?.csrf_token === "string" && result.csrf_token.trim()) {
      sessionCsrfToken = result.csrf_token.trim();
    }
    form.reset();
    await refreshFamily();
    report("Đã đăng nhập.");
  } catch (error) {
    report("Không đăng nhập được", error);
  } finally {
    submit.disabled = false;
  }
});

ui["child-form"].addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const submit = form.querySelector('button[type="submit"]');
  submit.disabled = true;
  try {
    const name = String(new FormData(form).get("name") || "").trim();
    if (!name) return;
    await requestJson("/children", "POST", { name });
    form.reset();
    await loadChildren();
    report("Đã thêm hồ sơ trẻ.");
  } catch (error) {
    report("Không thêm được hồ sơ", error);
  } finally {
    submit.disabled = false;
  }
});

ui["child-select"].addEventListener("change", () => {
  clearPairCode();
  loadFamilyOverview();
});

ui["pair-button"].addEventListener("click", async () => {
  const childId = ui["child-select"].value;
  if (!childId) return;
  ui["pair-button"].disabled = true;
  clearPairCode();
  try {
    const result = await requestJson("/enroll/code", "POST", { child_id: childId });
    if (!/^[A-Za-z0-9]{8}$/.test(result?.code || "")) throw new Error("Mã ghép đôi không hợp lệ");
    pairExpiry = result.expires_at ? Date.parse(result.expires_at) : Date.now() + 10 * 60 * 1000;
    if (!Number.isFinite(pairExpiry) || pairExpiry <= Date.now()) throw new Error("Mã đã hết hạn");
    ui["pair-code"].textContent = result.code;
    ui["pair-result"].hidden = false;
    if (ui["pair-commands"] && ui["pair-cmd-enroll"]) {
      const fallbackOrigin = typeof location !== "undefined" && location?.origin ? location.origin : "http://127.0.0.1:8000";
      const cmds = buildAgentCommands(result.server_lan_url || fallbackOrigin, result.code);
      ui["pair-cmd-enroll"].textContent = cmds.enroll;
      if (ui["pair-cmd-agent"]) ui["pair-cmd-agent"].textContent = cmds.agent;
      if (ui["pair-cmd-tray"]) ui["pair-cmd-tray"].textContent = cmds.tray;
      ui["pair-commands"].hidden = false;
    }
    updateCountdown();
    report("Đã tạo mã ghép đôi và lệnh kết nối cho máy trẻ.");
  } catch (error) {
    report("Không tạo được mã ghép đôi", error);
  } finally {
    ui["pair-button"].disabled = false;
  }
});

ui["refresh-devices"].addEventListener("click", async () => {
  try {
    await loadDevices();
    await loadFamilyOverview();
    report("Đã cập nhật danh sách thiết bị.");
  } catch (error) {
    report("Không cập nhật được thiết bị", error);
  }
});

if (ui["family-range"]) {
  ui["family-range"].addEventListener("change", loadFamilyOverview);
}
if (ui["family-auto-refresh"]) {
  ui["family-auto-refresh"].addEventListener("change", syncFamilyAutoRefresh);
}
if (ui["quick-lock"]) {
  ui["quick-lock"].addEventListener("click", () => sendQuickCommand("lock"));
}
if (ui["quick-unlock"]) {
  ui["quick-unlock"].addEventListener("click", () => sendQuickCommand("unlock"));
}
if (ui["quick-add-time"]) {
  ui["quick-add-time"].addEventListener("click", () => sendQuickCommand("add_time"));
}
async function copyCommandText(text) {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback on plain HTTP or denied permission.
    }
  }
  if (typeof document !== "undefined" && typeof document.execCommand === "function" && document.body) {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.top = "-9999px";
    area.style.left = "-9999px";
    document.body.append(area);
    area.focus();
    area.select();
    area.setSelectionRange(0, text.length);
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    } finally {
      area.remove();
    }
    if (ok) return true;
  }
  return false;
}

if (typeof document.querySelectorAll === "function") {
  for (const btn of document.querySelectorAll(".copy-cmd-btn")) {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const targetEl = targetId ? document.getElementById(targetId) : null;
      const text = targetEl?.textContent || "";
      if (!text) return;
      const copied = await copyCommandText(text);
      if (copied) {
        const old = btn.textContent;
        btn.textContent = "Đã chép!";
        setTimeout(() => { btn.textContent = old; }, 1500);
        report("Đã sao chép lệnh vào clipboard.");
      } else {
        if (targetEl && typeof window !== "undefined" && window.getSelection && document.createRange) {
          const range = document.createRange();
          range.selectNodeContents(targetEl);
          const sel = window.getSelection();
          sel?.removeAllRanges();
          sel?.addRange(range);
        }
        report("Đã bôi đen sẵn lệnh — bạn nhấn Ctrl+C để sao chép.");
      }
    });
  }
}

ui["logout-button"].addEventListener("click", async () => {
  try {
    await requestJson("/auth/logout", "POST");
    sessionCsrfToken = "";
    cachedDevices = [];
    if (familyAutoTimer !== null) {
      clearInterval(familyAutoTimer);
      familyAutoTimer = null;
    }
    if (familyChart) {
      familyChart.destroy();
      familyChart = null;
    }
    clearPairCode();
    ui["device-list"].replaceChildren();
    showFamily(false);
    report("Đã đăng xuất.");
  } catch (error) {
    report("Không đăng xuất được", error);
  }
});

setInterval(updateCountdown, 1000);
setInterval(async () => {
  if (ui["family-section"].hidden) return;
  try { await loadDevices(); } catch (error) { report("Không cập nhật được thiết bị", error); }
}, 60000);

refreshFamily().catch((error) => {
  if (error.message !== "HTTP 401") report("Chưa tải được dữ liệu gia đình", error);
});
