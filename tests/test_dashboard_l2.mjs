import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { buildPolicy, domains, paint, categories, APP_FRIENDLY_ALIASES, normalizeAppTarget } from '../dashboard/policy-model.mjs';
import { createApi, createChildApi, extractSafeChildToken } from '../dashboard/api.mjs';
import { decodeChildren, decodeAudit } from '../dashboard/integration.mjs';

const schedule = () => Array.from({ length: 7 }, () => Array(48).fill(1));
const values = () => ({ child_id: 'ch_01', set_by: 'Mẹ', weekday: '90', weekend: '120',
  blocked: 'games.example.test', allowed: 'learn.example.test', exempt: 'school.example.edu.vn',
  apps: `game.exe | ${'a'.repeat(64)} | Ngoài giờ chơi`, categories: ['games'], safesearch: true });

test('paint exports a binary 7 by 48 schedule without changing other days', () => {
  const grid = schedule(); paint(grid, 0, 0, 0); paint(grid, 0, 1, 0);
  const policy = buildPolicy(values(), grid);
  assert.equal(policy.schedule.length, 7); assert.equal(policy.schedule[0].length, 48);
  assert.deepEqual(policy.schedule[0].slice(0, 3), [0, 0, 1]);
  assert.equal(policy.schedule[1][0], 1);
  paint(grid, 0, 0, 1); assert.equal(policy.schedule[0][0], 0);
});
test('payload uses contract fields and leaves signing/version to the server', () => {
  const policy = buildPolicy(values(), schedule());
  assert.deepEqual(policy.daily_quota_min, { weekday: 90, weekend: 120 });
  assert.deepEqual(policy.domain_rules.blocked_categories, ['games']);
  assert.equal(policy.app_rules.items[0].reason, 'Ngoài giờ chơi');
  assert.ok(policy.exempt.includes('111.gov.vn'));
  assert.equal(policy.safesearch, true);
  assert.equal('hmac' in policy, false); assert.equal('policy_version' in policy, false);
});
test('reject invalid quota, schedule, app hash, URLs and conflicting exemptions', () => {
  assert.throws(() => buildPolicy({ ...values(), weekday: '-1' }, schedule()));
  assert.throws(() => buildPolicy(values(), [[1]]));
  assert.throws(() => buildPolicy({ ...values(), apps: 'game.exe | abc | Lý do' }, schedule()));
  assert.throws(() => domains('https://example.test/path'));
  assert.throws(() => buildPolicy({ ...values(), blocked: 'gov.vn' }, schedule()));
  assert.throws(() => buildPolicy({ ...values(), blocked: 'school.example.edu.vn' }, schedule()));
});
test('lists support removal and normalize duplicate domains', () => {
  const policy = buildPolicy({ ...values(), apps: '', blocked: 'GAME.example.test game.example.test' }, schedule());
  assert.deepEqual(policy.app_rules.items, []);
  assert.deepEqual(policy.domain_rules.blocked, ['game.example.test']);
});
const csv = name => readFileSync(new URL(`../data/${name}`, import.meta.url), 'utf8').trim().split(/\r?\n/).slice(1).map(line => line.split(','));
test('category dataset has 200 unique safe fixtures across six groups', () => {
  const rows = csv('categories.csv'); assert.equal(rows.length, 200);
  assert.equal(new Set(rows.map(row => row[0])).size, rows.length);
  assert.deepEqual([...new Set(rows.map(row => row[1]))].sort(), categories.map(row => row[0]).sort());
  assert.ok(rows.every(row => row[0].endsWith('.example.test')));
});
test('DNS cases preserve all requested groups, with simulation clearly identified', () => {
  const rows = csv('test_domains.csv'); assert.equal(rows.length, 60);
  assert.equal(new Set(rows.map(row => row[0])).size, 60);
  for (const [group, count] of [['education',20], ['entertainment',10], ['social',8], ['games',7], ['doh',5], ['inappropriate',10]]) {
    assert.equal(rows.filter(row => row[1] === group).length, count);
  }
  assert.ok(rows.filter(row => row[3] === 'simulated').every(row => row[0].endsWith('.example.test')));
  assert.ok(rows.filter(row => row[1] === 'education').every(row => row[2] === 'allow'));
});

function element() {
  return {
    children: [], listeners: {}, dataset: {}, value: '', textContent: '', hidden: false,
    append(...items) { this.children.push(...items); if (!this.value && items[0]?.value) this.value = items[0].value; },
    replaceChildren() { this.children = []; },
    setAttribute() {}, addEventListener(type, fn) { this.listeners[type] = fn; }, reset() {},
  };
}
async function startPage(search = '', cookie = 'csrf_token=test-local', {
  hash = '', contractEnvelopes = false, meCsrf = '', childAuthRequired = false,
} = {}) {
  const elements = new Map(); const calls = []; const replacedUrls = [];
  const source = readFileSync(new URL('../dashboard/policy.mjs', import.meta.url), 'utf8').replace(/^import[^\n]+\n/gm, '');
  const context = {
    categories, paint, buildPolicy, APP_FRIENDLY_ALIASES, normalizeAppTarget, createChildApi, extractSafeChildToken, decodeChildren, decodeAudit,
    URLSearchParams, location: { search, hash, pathname: '/policy.html' },
    history: { replaceState(_state, _title, url) { replacedUrls.push(url); } },
    document: {
      cookie, querySelector: () => null,
      getElementById(id) { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); },
      createElement: element, createTextNode: text => text,
    },
    FormData: class {
      constructor() { this.data = { ...values(), category: 'games', safesearch: 'on' }; delete this.data.categories; }
      [Symbol.iterator]() { return Object.entries(this.data)[Symbol.iterator](); }
      getAll(key) { return key === 'category' ? ['games'] : []; }
      has(key) { return key in this.data; }
    },
    fetch: async (path, options) => {
      calls.push({ path, options });
      if (path === '/auth/me') {
        return meCsrf
          ? { ok: true, status: 200, json: async () => ({ csrf_token: meCsrf }) }
          : { ok: false, status: 404, json: async () => ({}) };
      }
      if (path.startsWith('/child-view/') && childAuthRequired && options.headers?.Authorization !== 'Bearer child-read-token') {
        return { ok: false, status: 401, json: async () => ({}) };
      }
      if (path === '/children') {
        const list = [{ child_id: 'ch_01', name: 'An' }];
        return { ok: true, status: 200, json: async () => (contractEnvelopes ? { children: list } : list) };
      }
      if (path.endsWith('/audit')) {
        const items = contractEnvelopes
          ? [{ who: 'Mẹ', action: 'policy_updated', at: '2026-11-21T00:00:00Z', ip: '127.0.0.1', old_val: 'v1', new_val: 'v2' }]
          : [{ who: '<script>alert(1)</script>', at: '2026-11-21T00:00:00Z', ip: '127.0.0.1', old: {}, new: { safesearch: true } }];
        return { ok: true, status: 200, json: async () => (contractEnvelopes ? { items } : items) };
      }
      return { ok: true, status: 204, json: async () => null };
    },
    console: { info() {} },
  };
  context.api = createApi({ fetcher: context.fetch, document: context.document });
  runInNewContext(source, context);
  await new Promise(resolve => setImmediate(resolve));
  return { elements, calls, replacedUrls };
}
test('parent page submits contract route with CSRF and renders audit as text', async () => {
  const { elements, calls } = await startPage();
  assert.equal(elements.get('schedule').children.length, 343);
  assert.equal(elements.get('audit').children[0].children[0].textContent, 'Ai đổi: <script>alert(1)</script>');
  await elements.get('policy-form').listeners.submit({ preventDefault() {}, currentTarget: {} });
  const write = calls.find(call => call.options.method === 'PUT');
  assert.equal(write.path, '/children/ch_01/policy');
  assert.equal(write.options.headers['X-CSRF-Token'], 'test-local');
  assert.equal(JSON.parse(write.options.body).schedule[6].length, 48);
});
test('missing CSRF prevents policy writes', async () => {
  const { elements, calls } = await startPage('', '');
  await elements.get('policy-form').listeners.submit({ preventDefault() {}, currentTarget: {} });
  assert.equal(calls.some(call => call.options.method === 'PUT'), false);
  assert.match(elements.get('status').textContent, /CSRF/);
});
test('parent policy page hydrates CSRF via /auth/me and decodes CONTRACT v1.0 children/audit envelopes', async () => {
  const { elements, calls } = await startPage('', '', { contractEnvelopes: true, meCsrf: 'server-me-csrf' });
  const entryTexts = elements.get('audit').children[0].children.map(p => p.textContent);
  assert.ok(entryTexts.includes('Hành động: policy_updated'));
  assert.ok(entryTexts.includes('Trước: v1'));
  assert.ok(entryTexts.includes('Sau: v2'));
  await elements.get('policy-form').listeners.submit({ preventDefault() {}, currentTarget: {} });
  const write = calls.find(call => call.options.method === 'PUT');
  assert.equal(write.options.headers['X-CSRF-Token'], 'server-me-csrf');
});
test('child view only requests the paired child audit route, omits parent cookies, and hides editing', async () => {
  const { elements, calls, replacedUrls } = await startPage(
    '?view=child&child_id=ch_01',
    'csrf_token=parent-cookie',
    { hash: '#child_token=child-read-token', contractEnvelopes: true, childAuthRequired: true },
  );
  assert.equal(elements.get('policy-form').hidden, true);
  assert.equal(elements.get('save').disabled, true);
  assert.deepEqual(calls.map(call => call.path), ['/child-view/ch_01/audit']);
  assert.equal(calls[0].options.credentials, 'omit');
  assert.equal(calls[0].options.headers.Authorization, 'Bearer child-read-token');
  assert.deepEqual(replacedUrls, ['/policy.html?view=child&child_id=ch_01']);
  // Attempting submit in childView must never issue a PUT request.
  await elements.get('policy-form').listeners.submit({ preventDefault() {}, currentTarget: {} });
  assert.equal(calls.some(call => call.options.method === 'PUT'), false);
});
test('child audit view rejects ?token= query parameter without leaking it to server', async () => {
  const { elements, calls, replacedUrls } = await startPage(
    '?view=child&child_id=ch_01&token=leaked-secret',
    '',
    { childAuthRequired: true },
  );
  assert.equal(calls.length, 0);
  assert.equal(elements.get('child-token-panel').hidden, false);
  assert.match(elements.get('status').textContent, /\?token=/);
  assert.deepEqual(replacedUrls, ['/policy.html?view=child&child_id=ch_01']);
});

test('parent policy page auto-fills set_by from logged-in parent display_name in /auth/me', async () => {
  const elements = new Map();
  const calls = [];
  const setByInput = element();
  const formEl = element();
  formEl.querySelector = (selector) => (selector.includes('name="set_by"') ? setByInput : null);
  elements.set('policy-form', formEl);

  const source = readFileSync(new URL('../dashboard/policy.mjs', import.meta.url), 'utf8').replace(/^import[^\n]+\n/gm, '');
  const context = {
    categories, paint, buildPolicy, APP_FRIENDLY_ALIASES, normalizeAppTarget, createChildApi, extractSafeChildToken, decodeChildren, decodeAudit,
    URLSearchParams, location: { search: '', hash: '', pathname: '/policy.html' },
    history: { replaceState() {} },
    document: {
      cookie: 'csrf_token=tok-me', querySelector: () => null,
      getElementById(id) { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); },
      createElement: element, createTextNode: text => text,
    },
    FormData: class {
      constructor() { this.data = { ...values(), set_by: setByInput.value, category: 'games', safesearch: 'on' }; delete this.data.categories; }
      [Symbol.iterator]() { return Object.entries(this.data)[Symbol.iterator](); }
      getAll(key) { return key === 'category' ? ['games'] : []; }
      has(key) { return key in this.data; }
    },
    fetch: async (path, options) => {
      calls.push({ path, options });
      if (path === '/auth/me') {
        return { ok: true, status: 200, json: async () => ({ user_id: 'par_01', display_name: 'Bố Huy', email: 'huy@example.test', csrf_token: 'tok-me' }) };
      }
      if (path === '/children') return { ok: true, status: 200, json: async () => ({ children: [{ child_id: 'ch_01', name: 'An' }] }) };
      if (path === '/children/ch_01/policy') {
        if (options.method === 'GET') {
          return { ok: true, status: 200, json: async () => ({ policy_version: 2, set_by: 'Tên cũ', daily_quota_min: { weekday: 90, weekend: 120 }, domain_rules: { blocked: [], allowed: [], blocked_categories: ['games'] }, app_rules: { mode: 'blocklist', items: [] }, exempt: ['111.gov.vn'], safesearch: true, schedule: schedule() }) };
        }
        return { ok: true, status: 200, json: async () => ({ policy_version: 3 }) };
      }
      if (path.endsWith('/audit')) return { ok: true, status: 200, json: async () => ({ items: [] }) };
      return { ok: true, status: 204, json: async () => null };
    },
    console: { info() {} },
  };
  context.api = createApi({ fetcher: context.fetch, document: context.document });
  runInNewContext(source, context);
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));

  assert.equal(setByInput.value, 'Bố Huy');
  await formEl.listeners.submit({ preventDefault() {}, currentTarget: formEl });
  const putReq = calls.find(c => c.options.method === 'PUT' && c.path === '/children/ch_01/policy');
  assert.ok(putReq);
  assert.equal(JSON.parse(putReq.options.body).set_by, 'Bố Huy');
});

test('parent policy page supports 1-click unblock followed by immediate 1-click re-block', async () => {
  const elements = new Map();
  const calls = [];
  let serverPolicy = {
    policy_version: 2,
    set_by: 'Bố Huy',
    daily_quota_min: { weekday: 90, weekend: 120 },
    domain_rules: { blocked: ['tiktok.com'], allowed: ['wikipedia.org'], blocked_categories: ['games'] },
    app_rules: { mode: 'blocklist', items: [] },
    exempt: ['111.gov.vn'],
    safesearch: true,
    schedule: schedule(),
  };

  const source = readFileSync(new URL('../dashboard/policy.mjs', import.meta.url), 'utf8').replace(/^import[^\n]+\n/gm, '');
  const context = {
    categories, paint, buildPolicy, APP_FRIENDLY_ALIASES, normalizeAppTarget, createChildApi, extractSafeChildToken, decodeChildren, decodeAudit,
    URLSearchParams, location: { search: '', hash: '', pathname: '/policy.html' },
    history: { replaceState() {} },
    document: {
      cookie: 'csrf_token=tok-toggle', querySelector: () => null,
      getElementById(id) { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); },
      createElement: element, createTextNode: text => text,
    },
    FormData: class {
      constructor() { this.data = {}; }
      [Symbol.iterator]() { return Object.entries(this.data)[Symbol.iterator](); }
      getAll() { return []; }
      has() { return false; }
    },
    fetch: async (path, options) => {
      calls.push({ path, options });
      if (path === '/auth/me') return { ok: true, status: 200, json: async () => ({ display_name: 'Bố Huy', csrf_token: 'tok-toggle' }) };
      if (path === '/children') return { ok: true, status: 200, json: async () => ({ children: [{ child_id: 'ch_01', name: 'Tuấn' }] }) };
      if (path === '/children/ch_01/requests') return { ok: true, status: 200, json: async () => ({ requests: [] }) };
      if (path === '/children/ch_01/policy') {
        if (options.method === 'PUT') {
          const body = JSON.parse(options.body);
          serverPolicy = { ...body, policy_version: serverPolicy.policy_version + 1 };
        }
        return { ok: true, status: 200, json: async () => serverPolicy };
      }
      if (path.endsWith('/audit')) return { ok: true, status: 200, json: async () => ({ items: [] }) };
      return { ok: true, status: 204, json: async () => null };
    },
    console: { info() {} },
  };
  context.api = createApi({ fetcher: context.fetch, document: context.document });
  runInNewContext(source, context);
  await new Promise(resolve => setTimeout(resolve, 15));

  // 1. Click "Mở chặn" on tiktok.com -> removed from blocked and moved into #recent-unblocked.
  const unblockChip = elements.get('active-blocks').children[0];
  const unblockBtn = unblockChip.children[1];
  assert.equal(unblockBtn.textContent, 'Mở chặn');
  await unblockBtn.listeners.click();
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.deepEqual(serverPolicy.domain_rules.blocked, []);
  assert.equal(elements.get('recent-unblocked-section').hidden, false);

  // 2. Click "Chặn lại ngay" immediately -> tiktok.com returns to blocked and stays out of allowed.
  const reblockChip = elements.get('recent-unblocked').children[0];
  const reblockBtn = reblockChip.children[1];
  assert.equal(reblockBtn.textContent, 'Chặn lại ngay');
  await reblockBtn.listeners.click();
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.deepEqual(serverPolicy.domain_rules.blocked, ['tiktok.com']);
  assert.equal(serverPolicy.domain_rules.allowed.includes('tiktok.com'), false);
});

test('buildPolicy accepts friendly app names (word, excel, discord) without requiring 64-char SHA-256', () => {
  const policy = buildPolicy(
    { ...values(), apps: 'word\nexcel\ndiscord | Không dùng giờ học\nroblox' },
    schedule(),
  );
  assert.deepEqual(
    policy.app_rules.items.map(i => [i.name, i.sha256, i.reason]),
    [
      ['winword.exe', '', 'Ứng dụng bị chặn theo luật gia đình'],
      ['excel.exe', '', 'Ứng dụng bị chặn theo luật gia đình'],
      ['discord.exe', '', 'Không dùng giờ học'],
      ['robloxplayerbeta.exe', '', 'Ứng dụng bị chặn theo luật gia đình'],
    ],
  );
});
