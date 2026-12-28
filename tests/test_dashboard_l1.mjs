import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const script = readFileSync(new URL("../dashboard/app.js", import.meta.url), "utf8");

test("Chart.js is packaged locally for later report pages", () => {
  const chart = readFileSync(new URL("../dashboard/vendor/chart.umd.min.js", import.meta.url), "utf8");
  assert.match(chart.slice(0, 100), /Chart\.js v4\.6\.1/);
});

function element(tag = "div") {
  return {
    tag, children: [], listeners: {}, hidden: false, disabled: false, textContent: "", value: "",
    values: {},
    addEventListener(type, callback) { this.listeners[type] = callback; },
    append(...children) { this.children.push(...children); if (this.tag === "select" && this.children.length === children.length) this.value = children[0].value; },
    replaceChildren() { this.children = []; this.value = ""; },
    querySelector() { return this.submitButton ||= element("button"); },
    reset() { this.values = {}; },
    async trigger(type) { await this.listeners[type]({ preventDefault() {}, currentTarget: this }); },
  };
}

async function setup({ cookie = "csrf_token=local-test-token", contractEnvelopes = false, meCsrf = "" } = {}) {
  const ids = [
    "app-status", "auth-section", "family-section", "login-form", "register-form",
    "login-email", "register-email", "child-form", "child-select", "pair-button",
    "pair-result", "pair-code", "pair-countdown", "device-list", "refresh-devices",
    "logout-button",
  ];
  const elements = new Map(ids.map((id) => [id, element(id === "child-select" ? "select" : "div")]));
  elements.get("family-section").hidden = true;
  const calls = [];
  const intervals = [];
  let now = Date.now();
  let devices = [];
  let children = [];
  const responses = {
    "GET /auth/me": () => (meCsrf ? { user_id: "par_01", role: "parent", csrf_token: meCsrf } : null),
    "GET /children": () => (contractEnvelopes ? { children } : children),
    "GET /devices": () => (contractEnvelopes ? { devices } : devices),
    "POST /auth/register": () => ({ user_id: "par_01", role: "parent" }),
    "POST /auth/login": () => (contractEnvelopes ? { user_id: "par_01", role: "parent", csrf_token: "server-login-csrf" } : {}),
    "POST /auth/logout": () => null,
    "POST /children": (body) => { children = [{ child_id: "ch_01", name: body.name }]; return children[0]; },
    "POST /enroll/code": () => ({ code: "ABCD1234" }),
  };
  runInNewContext(script, {
    document: {
      cookie,
      getElementById: (id) => elements.get(id),
      querySelector: () => null,
      createElement: (tag) => element(tag),
    },
    FormData: class { constructor(form) { this.values = form.values; } get(key) { return this.values[key]; } },
    fetch: async (path, options) => {
      calls.push({ path, options });
      const handler = responses[`${options.method} ${path}`];
      assert.ok(handler, `Unexpected request: ${options.method} ${path}`);
      const result = handler(options.body && JSON.parse(options.body));
      if (result === null && path === "/auth/me") return { ok: false, status: 404, json: async () => ({}) };
      return { ok: true, status: 200, json: async () => result };
    },
    Date: class extends Date { static now() { return now; } },
    setInterval: (callback, ms) => intervals.push({ callback, ms }),
    console: { info() {}, error() {} },
  });
  await new Promise((resolve) => setImmediate(resolve));
  return {
    elements, calls, intervals,
    advance: (milliseconds) => { now += milliseconds; },
    setDevices: (value) => { devices = value; },
  };
}

test("parent can register, log in, add child, and receive an expiring pairing code", async () => {
  const { elements, calls, intervals } = await setup();
  elements.get("register-form").values = { email: "parent@example.test", password: "password123" };
  await elements.get("register-form").trigger("submit");
  elements.get("login-form").values = { email: "parent@example.test", password: "password123" };
  await elements.get("login-form").trigger("submit");
  assert.equal(elements.get("family-section").hidden, false);
  elements.get("child-form").values = { name: "Bé An" };
  await elements.get("child-form").trigger("submit");
  assert.equal(elements.get("child-select").value, "ch_01");
  await elements.get("pair-button").trigger("click");
  assert.equal(elements.get("pair-code").textContent, "ABCD1234");
  assert.match(elements.get("pair-countdown").textContent, /^Còn 10:00$/);
  assert.equal(calls.find((call) => call.path === "/enroll/code").options.body, '{"child_id":"ch_01"}');
  assert.ok(calls.filter((call) => call.options.method === "POST").every((call) => call.options.headers["X-CSRF-Token"] === "local-test-token"));
  assert.ok(intervals.some((entry) => entry.ms === 1000));
});

test("device refresh displays online and offline states without injecting markup", async () => {
  const { elements, setDevices } = await setup();
  setDevices([
    { device_id: "dev_01", hostname: "Máy của An", online: true },
    { device_id: "dev_02", hostname: "<img src=x>", online: false },
  ]);
  await elements.get("refresh-devices").trigger("click");
  const rows = elements.get("device-list").children;
  assert.equal(rows[0].children[1].textContent, "Online");
  assert.equal(rows[1].children[1].textContent, "Offline");
  assert.equal(rows[1].children[0].textContent, "<img src=x>");
});

test("pairing code disappears after ten minutes", async () => {
  const { elements, intervals, advance } = await setup();
  elements.get("child-form").values = { name: "Bé An" };
  await elements.get("child-form").trigger("submit");
  await elements.get("pair-button").trigger("click");
  advance(10 * 60 * 1000);
  intervals.find((entry) => entry.ms === 1000).callback();
  assert.equal(elements.get("pair-result").hidden, true);
  assert.equal(elements.get("pair-code").textContent, "");
});

test("supports CONTRACT v1.0 envelopes, display_name registration, and in-memory CSRF from login and /auth/me", async () => {
  const { elements, calls, setDevices } = await setup({ cookie: "", contractEnvelopes: true, meCsrf: "me-csrf-token" });
  elements.get("register-form").values = { display_name: "Mẹ", email: "parent@example.test", password: "password1234" };
  await elements.get("register-form").trigger("submit");
  const regBody = JSON.parse(calls.find((call) => call.path === "/auth/register").options.body);
  assert.equal(regBody.display_name, "Mẹ");

  elements.get("login-form").values = { email: "parent@example.test", password: "password1234" };
  await elements.get("login-form").trigger("submit");
  setDevices([
    { device_id: "dev_01", hostname: "Máy An", online: true, revoked: false },
    { device_id: "dev_02", hostname: "Máy cũ", online: false, revoked: true },
  ]);
  await elements.get("refresh-devices").trigger("click");
  assert.equal(elements.get("device-list").children[0].children[1].textContent, "Online");
  assert.equal(elements.get("device-list").children[1].children[1].textContent, "Đã gỡ");

  elements.get("child-form").values = { name: "Bé An" };
  await elements.get("child-form").trigger("submit");
  assert.equal(calls.find((call) => call.path === "/children" && call.options.method === "POST").options.headers["X-CSRF-Token"], "server-login-csrf");

  await elements.get("logout-button").trigger("click");
  assert.equal(calls.find((call) => call.path === "/auth/logout").options.headers["X-CSRF-Token"], "server-login-csrf");
});

test("family overview renders usage chart, top websites, quick controls, and copy-paste agent pairing commands", async () => {
  const extraIds = [
    "family-overview", "family-range", "family-auto-refresh", "kpi-state", "kpi-state-sub",
    "kpi-time", "kpi-time-sub", "kpi-blocked", "kpi-requests", "quick-lock", "quick-unlock",
    "quick-add-time", "quick-cmd-status", "family-usage-chart", "family-chart-note",
    "family-top-domains", "family-top-apps", "pair-commands", "pair-cmd-enroll",
    "pair-cmd-agent", "pair-cmd-tray",
  ];
  const baseIds = [
    "app-status", "auth-section", "family-section", "login-form", "register-form",
    "login-email", "register-email", "child-form", "child-select", "pair-button",
    "pair-result", "pair-code", "pair-countdown", "device-list", "refresh-devices",
    "logout-button",
  ];
  const elements = new Map([...baseIds, ...extraIds].map((id) => {
    const el = element(id === "child-select" || id === "family-range" ? "select" : "div");
    el.style = {};
    if (id === "family-auto-refresh") el.checked = false;
    return [id, el];
  }));
  elements.get("family-section").hidden = true;
  const calls = [];
  const charts = [];
  runInNewContext(script, {
    document: {
      cookie: "csrf_token=tok-fam",
      getElementById: (id) => elements.get(id),
      querySelector: () => null,
      querySelectorAll: () => [],
      createElement: (tag) => { const el = element(tag); el.style = {}; return el; },
    },
    Chart: class { constructor(canvas, cfg) { charts.push(cfg); } destroy() {} },
    FormData: class { constructor(form) { this.values = form.values; } get(key) { return this.values[key]; } },
    fetch: async (path, options) => {
      calls.push({ path, options });
      if (path === "/auth/me") return { ok: true, status: 200, json: async () => ({ user_id: "par_1", csrf_token: "tok-fam" }) };
      if (path === "/children") return { ok: true, status: 200, json: async () => ({ children: [{ child_id: "ch_01", name: "Bé Minh" }] }) };
      if (path === "/devices") return { ok: true, status: 200, json: async () => ({ devices: [{ device_id: "dev_1", child_id: "ch_01", hostname: "WIN11-MINH", online: true, state: "active", used_sec_today: 900, policy_version: 4, revoked: false }] }) };
      if (path.startsWith("/children/ch_01/reports")) {
        return {
          ok: true, status: 200,
          json: async () => ({
            total_min: 15.0, blocked_count: 3,
            by_day: [{ date: "2026-12-28", minutes: 15.0 }],
            top_apps: [{ subject: "chrome.exe", minutes: 15.0 }],
            top_domains: [{ subject: "wikipedia.org", count: 12 }, { subject: "example.edu.vn", count: 5 }],
          }),
        };
      }
      if (path === "/children/ch_01/requests") return { ok: true, status: 200, json: async () => ({ requests: [{ id: "req_1", status: "pending" }] }) };
      if (path === "/children/ch_01/policy") return { ok: true, status: 200, json: async () => ({ daily_quota_min: { weekday: 90, weekend: 120 } }) };
      if (path === "/enroll/code") return { ok: true, status: 201, json: async () => ({ code: "ZXCV5678", server_lan_url: "http://10.126.43.35:8000" }) };
      if (path === "/children/ch_01/commands") return { ok: true, status: 200, json: async () => ({ command_id: "cmd_1", cmd: "lock" }) };
      throw new Error(`Unexpected fetch: ${path}`);
    },
    setInterval: () => 1,
    clearInterval: () => {},
    setTimeout: () => 1,
    console: { info() {}, error() {} },
  });
  await new Promise((resolve) => setTimeout(resolve, 25));

  assert.equal(elements.get("kpi-state").textContent, "Đang hoạt động");
  assert.match(elements.get("kpi-time").textContent, /15\.0 phút/);
  assert.equal(elements.get("kpi-blocked").textContent, "3 lần");
  assert.equal(elements.get("kpi-requests").textContent, "1 đang chờ");
  assert.equal(charts.length, 1);
  assert.equal(elements.get("family-top-domains").children.length, 2);
  assert.equal(elements.get("family-top-apps").children.length, 1);

  await elements.get("pair-button").trigger("click");
  assert.equal(elements.get("pair-commands").hidden, false);
  assert.match(elements.get("pair-cmd-enroll").textContent, /10\.126\.43\.35:8000.*--enroll ZXCV5678/);
  assert.match(elements.get("pair-cmd-agent").textContent, /--dns-port 53 --manage-system-dns/);
  assert.match(elements.get("pair-cmd-tray").textContent, /-m agent\.tray/);

  await elements.get("quick-lock").trigger("click");
  assert.ok(calls.some((c) => c.path === "/children/ch_01/commands" && JSON.parse(c.options.body).cmd === "lock"));
});

test("unpair button revokes device via DELETE /devices/{id} with CSRF while preserving row layout", async () => {
  const { elements, calls, setDevices } = await setup();
  let currentDevices = [
    { device_id: "dev_01", hostname: "WIN11-AN", online: true, revoked: false },
    { device_id: "dev_02", hostname: "WIN11-OLD", online: false, revoked: true },
  ];
  setDevices(currentDevices);
  await elements.get("refresh-devices").trigger("click");

  const rows = elements.get("device-list").children;
  assert.equal(rows[0].children[0].textContent, "WIN11-AN");
  assert.equal(rows[0].children[1].textContent, "Online");
  const unpairBtn = rows[0].children.find((child) => child.tag === "button" && child.textContent === "Gỡ thiết bị");
  assert.ok(unpairBtn, "Expected unpair button on active device row");
  assert.equal(rows[1].children.some((child) => child.tag === "button"), false, "Revoked device must not show unpair button");

  // Run an isolated context that also stubs DELETE /devices/dev_01.
  const delCalls = [];
  const ids = [
    "app-status", "auth-section", "family-section", "login-form", "register-form",
    "login-email", "register-email", "child-form", "child-select", "pair-button",
    "pair-result", "pair-code", "pair-countdown", "device-list", "refresh-devices",
    "logout-button",
  ];
  const delElements = new Map(ids.map((id) => [id, element(id === "child-select" ? "select" : "div")]));
  delElements.get("family-section").hidden = true;
  runInNewContext(script, {
    document: {
      cookie: "csrf_token=tok-unpair",
      getElementById: (id) => delElements.get(id),
      querySelector: () => null,
      createElement: (tag) => element(tag),
    },
    FormData: class { constructor(form) { this.values = form.values; } get(key) { return this.values[key]; } },
    fetch: async (path, options) => {
      delCalls.push({ path, options });
      if (path === "/children") return { ok: true, status: 200, json: async () => [] };
      if (path === "/devices" && options.method === "GET") {
        return { ok: true, status: 200, json: async () => ({ devices: currentDevices }) };
      }
      if (path === "/devices/dev_01" && options.method === "DELETE") {
        currentDevices = currentDevices.map((d) => (d.device_id === "dev_01" ? { ...d, online: false, revoked: true } : d));
        return { ok: true, status: 200, json: async () => ({ status: "revoked", device_id: "dev_01" }) };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    },
    setInterval: () => 1,
    console: { info() {}, error() {} },
  });
  await new Promise((resolve) => setImmediate(resolve));
  const btn = delElements.get("device-list").children[0].children.find((c) => c.tag === "button");
  await btn.trigger("click");
  const delReq = delCalls.find((c) => c.path === "/devices/dev_01" && c.options.method === "DELETE");
  assert.ok(delReq, "Clicking Gỡ thiết bị must call DELETE /devices/dev_01");
  assert.equal(delReq.options.headers["X-CSRF-Token"], "tok-unpair");
  assert.equal(delElements.get("device-list").children[0].children[1].textContent, "Đã gỡ");
});
