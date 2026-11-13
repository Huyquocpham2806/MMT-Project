import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const script = readFileSync(new URL("../dashboard/ping.js", import.meta.url), "utf8");

async function clickWith(response) {
  const elements = new Map(
    ["ping-button", "ping-status", "ping-log"].map((id) => [
      id,
      { disabled: false, textContent: "", addEventListener(_event, callback) { this.click = callback; } },
    ]),
  );
  const messages = [];
  runInNewContext(script, {
    document: { getElementById: (id) => elements.get(id) },
    fetch: async (path, options) => {
      assert.equal(path, "/ping");
      assert.equal(options.cache, "no-store");
      return response;
    },
    console: { info: (message) => messages.push(message), error: (message) => messages.push(message) },
  });
  await elements.get("ping-button").click();
  return { elements, messages };
}

test("Ping reports a successful server response", async () => {
  const { elements, messages } = await clickWith({ ok: true });
  assert.match(elements.get("ping-status").textContent, /đã phản hồi/);
  assert.match(messages[0], /^\[L0\]\[web\]/);
  assert.equal(elements.get("ping-button").disabled, false);
});

test("Ping reports a server error and allows retry", async () => {
  const { elements, messages } = await clickWith({ ok: false, status: 503 });
  assert.match(elements.get("ping-status").textContent, /Chưa kết nối/);
  assert.match(messages[0], /HTTP 503/);
  assert.equal(elements.get("ping-button").disabled, false);
});
