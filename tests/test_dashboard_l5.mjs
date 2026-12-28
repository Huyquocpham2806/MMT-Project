import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mountControls, commandBody } from '../dashboard/controls.mjs';
import { createApi } from '../dashboard/api.mjs';
import { dom } from './helpers/report-dom.mjs';

const fixture = () => [{ id: 'req/01', kind: 'unblock', subject: 'example.test', note: '<b>Em đang học</b>' }];
// Deliberately test-only wire keys. Production CONTRACT defines no response body yet.
const encoder = ({ approved, note }) => ({ fixture_decision: approved, fixture_note: note });

async function setup({ search = '', fail = false, encode = encoder, rows = fixture() } = {}) {
  const document = dom(), calls = [];
  document.getElementById('report-child').value = 'ch_01';
  const app = mountControls({ document, search, encode, decode: data => data, log() {},
    api: async (path, method = 'GET', body) => {
      calls.push({ path, method, body });
      if (method === 'POST' && fail) throw new Error('HTTP 503');
      return method === 'GET' ? rows : null;
    } });
  await app.start();
  return { app, calls, $: id => document.getElementById(id) };
}

test('three emergency buttons send exact contract commands and never claim execution', async () => {
  const { $, calls } = await setup();
  for (const id of ['lock-now', 'unlock-now', 'add-time']) await $(id).trigger('click');
  assert.deepEqual(calls.filter(c => c.method === 'POST'), [
    { path: '/children/ch_01/commands', method: 'POST', body: { cmd: 'lock' } },
    { path: '/children/ch_01/commands', method: 'POST', body: { cmd: 'unlock' } },
    { path: '/children/ch_01/commands', method: 'POST', body: { cmd: 'add_time', minutes: 15 } },
  ]);
  assert.match($('command-status').textContent, /Chưa có dữ liệu xác nhận/);
  assert.throws(() => commandBody('purge'));
});

test('request row renders text and agree/reject posts only through injected confirmed encoder', async () => {
  const { $, calls } = await setup();
  const article = $('requests').children[0];
  assert.equal(article.children[1].textContent, '<b>Em đang học</b>');
  const form = article.children[2], input = form.children[0].children[0];
  input.value = ' Đồng ý học tiếp ';
  await form.children[1].trigger('click');
  const form2 = $('requests').children[0].children[2];
  form2.children[0].children[0].value = 'Con nghỉ một lát nhé';
  await form2.children[2].trigger('click');
  const posts = calls.filter(c => c.method === 'POST');
  assert.deepEqual(posts.map(c => c.path), ['/requests/req%2F01/respond', '/requests/req%2F01/respond']);
  assert.deepEqual(posts.map(c => c.body), [
    { fixture_decision: true, fixture_note: 'Đồng ý học tiếp' },
    { fixture_decision: false, fixture_note: 'Con nghỉ một lát nhé' },
  ]);
});

test('production response encoder outputs CONTRACT v1.0 payload and rejects invalid input', async () => {
  const { encodeResponse, decodeRequests } = await import('../dashboard/integration.mjs');
  const { app, calls } = await setup({ encode: encodeResponse });
  await app.respond(fixture()[0], true, 'Con học tiếp nhé');
  await app.respond(fixture()[0], false, 'Nghỉ ngơi nhé');
  const posts = calls.filter(c => c.method === 'POST');
  assert.deepEqual(posts.map(c => c.body), [
    { decision: 'approved', minutes: 15, reply: 'Con học tiếp nhé' },
    { decision: 'rejected', reply: 'Nghỉ ngơi nhé' },
  ]);
  assert.throws(() => encodeResponse({ approved: 'yes', note: '' }));
  assert.throws(() => encodeResponse({ approved: true, note: 'https://bad.test' }));

  const decoded = decodeRequests({
    requests: [
      { id: 'req_1', kind: 'more_time', subject: 'screen_time', note: 'Em làm bài', status: 'pending' },
      { id: 'req_2', kind: 'unblock', subject: 'example.test', note: 'Trang học', status: 'approved' },
    ],
  });
  assert.deepEqual(decoded, [
    { id: 'req_1', kind: 'more_time', subject: '', note: 'Em làm bài' },
  ]);
});

test('child view has no parent controls and cannot send commands or responses', async () => {
  const { app, calls, $ } = await setup({ search: '?view=child&child_id=ch_01' });
  await app.send('lock'); await app.respond(fixture()[0], true, 'ok');
  assert.equal($('commands-panel').hidden, true);
  assert.equal(calls.length, 0);
});

test('server failure reports error and enables retry without execution claim', async () => {
  const { $, app } = await setup({ fail: true });
  await app.send('lock');
  assert.match($('command-status').textContent, /Chưa gửi được lệnh.*503/);
  assert.equal($('lock-now').disabled, false);
  await app.respond(fixture()[0], false, 'Lúc khác nhé');
  assert.match($('command-status').textContent, /Chưa gửi được phản hồi.*503/);
});

test('duplicate clicks are ignored while command is pending', async () => {
  const document = dom(), calls = [];
  document.getElementById('report-child').value = 'ch_01';
  let resolve;
  const app = mountControls({ document, log() {}, api: (path, method) => {
    calls.push(path);
    if (method === 'POST') return new Promise(done => { resolve = done; });
    return Promise.resolve([]);
  }, decode: data => data });
  await app.start();
  const first = app.send('lock'); await app.send('lock');
  assert.equal(calls.filter(path => path.endsWith('/commands')).length, 1);
  assert.equal(document.getElementById('delete-data').disabled, true);
  resolve(null); await first;
});

test('missing CSRF blocks command and response writes before fetch', async () => {
  const document = dom(''), calls = [];
  document.getElementById('report-child').value = 'ch_01';
  const api = createApi({ document, fetcher: async (path, options) => {
    calls.push({ path, options }); return { ok: true, status: 200, json: async () => fixture() };
  } });
  const app = mountControls({ document, api, decode: data => data, encode: encoder, log() {} });
  await app.start(); await app.send('lock'); await app.respond(fixture()[0], true, 'Được nhé');
  assert.equal(calls.filter(call => call.options.method === 'POST').length, 0);
  assert.match(document.getElementById('command-status').textContent, /CSRF/);
});

test('URL subjects or notes are rejected before request rows are displayed', async () => {
  const { $ } = await setup({ rows: [{ ...fixture()[0], subject: 'https://example.test/private' }] });
  assert.equal($('requests').children.length, 0);
  assert.match($('request-status').textContent, /không hợp lệ hoặc URL/);
});

test('clearing after deletion invalidates a pending request list', async () => {
  const document = dom();
  document.getElementById('report-child').value = 'ch_01';
  let resolve;
  const app = mountControls({ document, decode: data => data, log() {},
    api: () => new Promise(done => { resolve = done; }) });
  const loading = app.loadRequests();
  app.clear();
  resolve(fixture()); await loading;
  assert.equal(document.getElementById('requests').children.length, 0);
});

test('more_time request shows selectable minutes and sends chosen minutes on approve', async () => {
  const { encodeResponse } = await import('../dashboard/integration.mjs');
  const { $, calls } = await setup({
    encode: encodeResponse,
    rows: [{ id: 'req_time_1', kind: 'more_time', subject: '', note: 'Em làm nốt bài tập' }],
  });
  const form = $('requests').children[0].children[2];
  const minSelect = form.children[1].children[0];
  const approveBtn = form.children[2];
  assert.equal(approveBtn.textContent, 'Đồng ý (+15 phút)');
  minSelect.value = '30';
  await minSelect.trigger('change');
  assert.equal(approveBtn.textContent, 'Đồng ý (+30 phút)');
  await approveBtn.trigger('click');
  const post = calls.find(c => c.path === '/requests/req_time_1/respond' && c.method === 'POST');
  assert.deepEqual(post.body, { decision: 'approved', minutes: 30, reply: '' });

  // Selecting 0 minutes sends unlock-only approval without adding bonus minutes.
  const form2 = $('requests').children[0].children[2];
  const minSelect2 = form2.children[1].children[0];
  const approveBtn2 = form2.children[2];
  minSelect2.value = '0';
  await minSelect2.trigger('change');
  assert.equal(approveBtn2.textContent, 'Đồng ý (chỉ mở khóa)');
  await approveBtn2.trigger('click');
  const posts = calls.filter(c => c.path === '/requests/req_time_1/respond' && c.method === 'POST');
  assert.deepEqual(posts.at(-1).body, { decision: 'approved', minutes: 0, reply: '' });
});
