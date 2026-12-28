import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { createApi, createChildApi } from '../dashboard/api.mjs';
import { decodeReport } from '../dashboard/integration.mjs';
import { deleteData, validateReport } from '../dashboard/report-model.mjs';
import { mountLiveMonitor, mountReports } from '../dashboard/reports.mjs';
import { dom, reportFixture } from './helpers/report-dom.mjs';

async function page({ search = '', decode = data => data, failure = false } = {}) {
  const document = dom(), calls = [], charts = [];
  const api = async (path, method = 'GET', body) => {
    calls.push({ path, method, body });
    if (failure && method === 'DELETE') throw new Error('HTTP 500');
    return path === '/children' ? [{ child_id: 'ch_01', name: 'An' }] : reportFixture();
  };
  const app = mountReports({ document, api, decode, search, log() {},
    Chart: class { constructor(canvas, config) { charts.push(config); } destroy() {} },
    confirm: () => true, prompt: () => 'XÓA' });
  await app.start();
  return { document, calls, charts, app, $: id => document.getElementById(id) };
}

test('parent day/week reports render minutes, top lists and local Chart config', async () => {
  const { $, calls, charts } = await page();
  assert.match($('total').textContent, /60.0 phút/);
  assert.match($('blocked').textContent, /2/);
  assert.equal($('top-domains').children[0].textContent, 'example.test: 10.0 phút');
  assert.deepEqual(charts[0].data.datasets[0].data, [60]);
  $('range').value = 'week'; await $('range').trigger('change');
  assert.equal(calls.at(-1).path, '/children/ch_01/reports?range=week');
  const html = readFileSync(new URL('../dashboard/reports.html', import.meta.url), 'utf8');
  assert.match(html, /src="vendor\/chart.umd.min.js"/);
  assert.doesNotMatch(html, /https?:\/\//);
});

test('child uses only dedicated today endpoint and has no delete action', async () => {
  const { $, calls, app } = await page({ search: '?view=child&child_id=ch_01' });
  assert.equal($('title').textContent, 'Hôm nay em đã dùng gì');
  assert.equal($('delete-panel').hidden, true);
  assert.equal($('range-control').hidden, true);
  await app.remove();
  assert.deepEqual(calls.map(call => call.path), ['/child-view/ch_01/today']);
});

test('cancel either deletion step sends no request; both confirmations send DELETE', async () => {
  const calls = [], api = async (...args) => calls.push(args);
  assert.equal(await deleteData('ch_01', { api, confirm: () => false, prompt: () => { throw Error('not reached'); } }), false);
  for (const answer of [null, '', 'xóa']) {
    assert.equal(await deleteData('ch_01', { api, confirm: () => true, prompt: () => answer }), false);
  }
  assert.equal(calls.length, 0);
  assert.equal(await deleteData('ch/01', { api, confirm: () => true, prompt: () => 'XÓA' }), true);
  assert.deepEqual(calls, [['/children/ch%2F01/data', 'DELETE']]);
});

test('deletion success clears report; failure keeps data and reports error', async () => {
  const success = await page(); await success.app.remove();
  assert.equal(success.$('report-data').hidden, true);
  assert.match(success.$('delete-status').textContent, /Chưa có xác nhận/);
  const failed = await page({ failure: true }); await failed.app.remove();
  assert.equal(failed.$('report-data').hidden, false);
  assert.match(failed.$('delete-status').textContent, /500/);
});

test('report model sorts top 10 and rejects URL, subdomains and invalid durations', () => {
  const data = reportFixture();
  data.apps = Array.from({ length: 15 }, (_, n) => ({ subject: `app${n}.exe`, durationSec: n }));
  assert.equal(validateReport(data).apps.length, 10);
  assert.equal(validateReport(data).apps[0].subject, 'app14.exe');
  for (const subject of ['https://example.test/private', 'sub.example.test', 'example.test/path', '<img src=x>']) {
    assert.throws(() => validateReport({ ...data, domains: [{ subject, durationSec: 1 }] }));
  }
  assert.throws(() => validateReport({ ...data, totalSec: -1 }));
  assert.throws(() => validateReport({ ...data, blockedCount: 0.5 }));
});

test('CONTRACT v1.0 report adapter decodes domain counts faithfully and rejects empty responses without fake zeros', async () => {
  const contractPayload = {
    total_min: 45.5,
    blocked_count: 3,
    by_day: [{ date: '2026-11-22', minutes: 45.5 }],
    top_apps: [{ subject: 'notepad.exe', minutes: 45.5 }],
    top_domains: [{ subject: 'wikipedia.org', count: 12 }],
  };
  const validDoc = dom();
  const validApp = mountReports({
    document: validDoc,
    search: '?view=child&child_id=ch_01',
    decode: decodeReport,
    Chart: null,
    api: async () => contractPayload,
    log() {},
  });
  await validApp.start();
  assert.equal(validDoc.getElementById('report-data').hidden, false);
  assert.match(validDoc.getElementById('total').textContent, /45.5 phút/);
  assert.equal(validDoc.getElementById('top-domains').children[0].textContent, 'wikipedia.org: 12 lượt');

  const badDoc = dom();
  const badApp = mountReports({
    document: badDoc,
    search: '?view=child&child_id=ch_01',
    api: async () => ({}),
    log() {},
  });
  await badApp.start();
  assert.equal(badDoc.getElementById('report-data').hidden, true);
  assert.match(badDoc.getElementById('report-status').textContent, /total_min|không hợp lệ/);
});

test('child view isolates read-only createChildApi (credentials omit, GET-only, Bearer token, rejects ?token=)', async () => {
  const calls = [];
  const childApi = createChildApi({
    document: dom('csrf_token=parent-secret'),
    fetcher: async (path, options) => {
      calls.push({ path, options });
      if (options.headers.Authorization !== 'Bearer child-ro-token') {
        return { ok: false, status: 401, json: async () => ({}) };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          total_min: 20,
          blocked_count: 1,
          by_day: [{ date: '2026-11-22', minutes: 20 }],
          top_apps: [{ subject: 'notepad.exe', minutes: 20 }],
          top_domains: [{ subject: 'example.test', count: 4 }],
        }),
      };
    },
  });
  await assert.rejects(childApi('/child-view/ch_01/today', 'DELETE'), /read-only/);
  await assert.rejects(childApi('/children/ch_01/reports', 'GET'), /chỉ-đọc/);
  assert.equal(calls.length, 0);

  const document = dom('csrf_token=parent-secret');
  const app = mountReports({
    document,
    childApi,
    search: '?view=child&child_id=ch_01',
    Chart: null,
    log() {},
  });
  await app.start();
  assert.equal(calls[0].options.credentials, 'omit');
  assert.equal(document.getElementById('child-token-panel').hidden, false);

  document.getElementById('child-token-input').value = 'child-ro-token';
  await document.getElementById('child-token-form').trigger('submit');
  assert.equal(document.getElementById('child-token-input').value, '');
  assert.equal(calls[1].options.headers.Authorization, 'Bearer child-ro-token');
  assert.equal(calls[1].options.credentials, 'omit');
  assert.equal(document.getElementById('report-data').hidden, false);
  assert.equal(document.getElementById('child-token-panel').hidden, true);

  const leakDoc = dom();
  const replaced = [];
  const leakCalls = [];
  const leakApp = mountReports({
    document: leakDoc,
    childApi: createChildApi({
      document: leakDoc,
      fetcher: async () => { leakCalls.push(1); return { ok: true, status: 200, json: async () => ({}) }; },
    }),
    search: '?view=child&child_id=ch_01&token=bad-query-token',
    location: { pathname: '/reports.html' },
    history: { replaceState(_s, _t, url) { replaced.push(url); } },
    Chart: null,
    log() {},
  });
  await leakApp.start();
  assert.equal(leakCalls.length, 0);
  assert.equal(leakDoc.getElementById('child-token-panel').hidden, false);
  assert.deepEqual(replaced, ['/reports.html?view=child&child_id=ch_01']);
});

test('createApi hydrates CSRF token from /auth/me via syncCsrf', async () => {
  const calls = [];
  const api = createApi({
    document: dom(''),
    fetcher: async (path, options) => {
      calls.push({ path, options });
      if (path === '/auth/me') return { ok: true, status: 200, json: async () => ({ csrf_token: 'hydrated-csrf' }) };
      return { ok: true, status: 204 };
    },
  });
  assert.equal(await api.syncCsrf(), true);
  await api('/children/ch_01/data', 'DELETE');
  assert.equal(calls[1].options.headers['X-CSRF-Token'], 'hydrated-csrf');
});

test('stale request cannot overwrite a newer report or deleted data', async () => {
  const document = dom(), waiting = [];
  const $ = id => document.getElementById(id);
  $('report-child').value = 'ch_old';
  const app = mountReports({ document, api: (path, method = 'GET') => method === 'DELETE' ?
    Promise.resolve(null) : new Promise(resolve => waiting.push(resolve)),
    decode: data => data, Chart: null, log() {}, confirm: () => true, prompt: () => 'XÓA' });
  const old = app.load();
  $('report-child').value = 'ch_new';
  const current = app.load();
  waiting[1]({ ...reportFixture(), totalSec: 120 }); await current;
  waiting[0]({ ...reportFixture(), totalSec: 6000 }); await old;
  assert.match($('total').textContent, /2.0 phút/);
  const beforeDelete = app.load();
  await app.remove();
  waiting[2](reportFixture()); await beforeDelete;
  assert.equal($('report-data').hidden, true);
});

test('shared API requires CSRF on DELETE, sends session cookies, rejects HTTP errors', async () => {
  const calls = [], document = dom('');
  const api = createApi({ document, fetcher: async (path, options) => {
    calls.push({ path, options }); return { ok: true, status: 204 };
  } });
  await assert.rejects(api('/children/ch_01/data', 'DELETE'), /CSRF/);
  assert.equal(calls.length, 0);
  document.cookie = 'csrf_token=test%20token';
  await api('/children/ch_01/data', 'DELETE');
  assert.equal(calls[0].options.credentials, 'same-origin');
  assert.equal(calls[0].options.headers['X-CSRF-Token'], 'test token');
  assert.equal(calls[0].options.body, undefined);
  const failed = createApi({ document, fetcher: async () => ({ ok: false, status: 403 }) });
  await assert.rejects(failed('/children/ch_01/data', 'DELETE'), /403/);
});

test('live monitor renders device state, real usage minutes, and recent subjects only for parent', async () => {
  const document = dom();
  document.getElementById('report-child').value = 'ch_01';
  document.getElementById('auto-refresh').checked = false;
  const calls = [];
  const monitor = mountLiveMonitor({
    document,
    api: async path => {
      calls.push(path);
      return {
        devices: [
          {
            device_id: 'dev_01',
            child_id: 'ch_01',
            hostname: 'WIN11-MINH',
            online: true,
            state: 'locked',
            used_sec_today: 750,
            policy_version: 3,
            recent_apps: ['chrome.exe', 'charmap.exe'],
            recent_domains: ['wikipedia.org'],
            revoked: false,
          },
        ],
      };
    },
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
  });
  await monitor.start();
  assert.deepEqual(calls, ['/devices']);
  const container = document.getElementById('device-monitor');
  assert.equal(container.children.length, 1);
  const card = container.children[0];
  assert.match(card.children[1].textContent, /12\.5 phút/);
  assert.match(card.children[1].textContent, /v3/);
  assert.match(card.children[2].children[0].textContent, /chrome\.exe, charmap\.exe/);
  assert.match(card.children[2].children[1].textContent, /wikipedia\.org/);

  // Child view must never query /devices.
  const childCalls = [];
  const childMonitor = mountLiveMonitor({
    document: dom(),
    search: '?view=child&child_id=ch_01',
    api: async path => { childCalls.push(path); return { devices: [] }; },
  });
  await childMonitor.start();
  assert.equal(childCalls.length, 0);
});
