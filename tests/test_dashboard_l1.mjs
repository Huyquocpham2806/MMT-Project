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
