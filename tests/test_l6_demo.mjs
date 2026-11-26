import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { createDemoServer } from './demo_server.mjs';

test('loopback fixture serves UTF-8 UI, CSRF and simulated commands without real device effects', async t => {
  const server = createDemoServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
  const base = `http://127.0.0.1:${server.address().port}`;
  const page = await fetch(`${base}/index.html`);
  assert.match(await page.text(), /DEMO GIẢ LẬP/);
  const token = page.headers.get('set-cookie').match(/csrf_token=([^;]+)/)[1];
  const write = (route, body, method = 'POST') => fetch(base + route, {
    method, headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token }, body: body ? JSON.stringify(body) : undefined,
  });
  assert.equal((await fetch(`${base}/children`)).status, 401);
  assert.equal((await fetch(`${base}/auth/login`, { method: 'POST' })).status, 403);
  assert.equal((await write('/auth/login', {})).status, 200);
  assert.match((await (await fetch(`${base}/children`)).json())[0].name, /dữ liệu giả/);
  assert.equal((await write('/children/ch_demo/commands', { cmd: 'lock' })).status, 202);
  assert.equal((await write('/children/ch_demo/commands', { cmd: 'unknown' })).status, 400);
  assert.equal((await (await fetch(`${base}/enroll`, { method: 'POST' })).status), 405);
  const adapter = await (await fetch(`${base}/integration.mjs`)).text();
  assert.match(adapter, /fixture_decision/);
  await write('/requests/req_time/respond', { fixture_decision: true, fixture_note: 'Lời nhắn giả' });
  assert.equal((await (await fetch(`${base}/children/ch_demo/requests`)).json()).length, 1);
  await write('/children/ch_demo/data', null, 'DELETE');
  assert.equal((await (await fetch(`${base}/children/ch_demo/reports?range=day`)).json()).totalSec, 0);
  assert.equal((await fetch(`${base}/..%5cAGENTS.md`)).status, 404);
});
