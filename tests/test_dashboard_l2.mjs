import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { buildPolicy, domains, paint, categories } from '../dashboard/policy-model.mjs';
import { createApi } from '../dashboard/api.mjs';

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
async function startPage(search = '', cookie = 'csrf_token=test-local') {
  const elements = new Map(); const calls = [];
  const source = readFileSync(new URL('../dashboard/policy.mjs', import.meta.url), 'utf8').replace(/^import[^\n]+\n/gm, '');
  const context = {
    categories, paint, buildPolicy, URLSearchParams, location: { search },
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
      const data = path === '/children' ? [{ child_id: 'ch_01', name: 'An' }] :
        path.endsWith('/audit') ? [{ who: '<script>alert(1)</script>', at: '2026-11-21T00:00:00Z', ip: '127.0.0.1', old: {}, new: { safesearch: true } }] : null;
      return { ok: true, status: data ? 200 : 204, json: async () => data };
    },
    console: { info() {} },
  };
  context.api = createApi({ fetcher: context.fetch, document: context.document });
  runInNewContext(source, context);
  await new Promise(resolve => setImmediate(resolve));
  return { elements, calls };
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
test('child view only requests the paired child audit route and hides editing', async () => {
  const { elements, calls } = await startPage('?view=child&child_id=ch_01');
  assert.equal(elements.get('policy-form').hidden, true);
  assert.deepEqual(calls.map(call => call.path), ['/child-view/ch_01/audit']);
});
