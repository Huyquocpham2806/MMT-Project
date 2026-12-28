"use strict";

const ui = Object.fromEntries(
  [
    "app-status", "auth-section", "family-section", "login-form", "register-form",
    "login-email", "register-email", "child-form", "child-select", "pair-button",
    "pair-result", "pair-code", "pair-countdown", "device-list", "refresh-devices",
    "logout-button",
  ].map((id) => [id, document.getElementById(id)]),
);

let pairExpiry = 0;
// Keep server-issued CSRF token in JS memory only (never localStorage or URL query).
let sessionCsrfToken = "";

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

async function refreshFamily() {
  await ensureCsrf();
  await Promise.all([loadChildren(), loadDevices()]);
  showFamily(true);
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

ui["child-select"].addEventListener("change", clearPairCode);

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
    updateCountdown();
    report("Đã tạo mã ghép đôi cho hồ sơ đã chọn.");
  } catch (error) {
    report("Không tạo được mã ghép đôi", error);
  } finally {
    ui["pair-button"].disabled = false;
  }
});

ui["refresh-devices"].addEventListener("click", async () => {
  try {
    await loadDevices();
    report("Đã cập nhật danh sách thiết bị.");
  } catch (error) {
    report("Không cập nhật được thiết bị", error);
  }
});

ui["logout-button"].addEventListener("click", async () => {
  try {
    await requestJson("/auth/logout", "POST");
    sessionCsrfToken = "";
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
