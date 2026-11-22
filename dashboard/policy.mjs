import { categories, paint, buildPolicy } from './policy-model.mjs';

const $ = id => document.getElementById(id);
const childView = new URLSearchParams(location.search).get('view') === 'child';
const days = ['Thứ hai', 'Thứ ba', 'Thứ tư', 'Thứ năm', 'Thứ sáu', 'Thứ bảy', 'Chủ nhật'];
let schedule = Array.from({ length: 7 }, () => Array(48).fill(1));
let generation = 0, drawing = null;
const say = message => { $('status').textContent = message; console.info(`[L2][web] ${message}`); };

async function api(path, method = 'GET', body) {
  const headers = { Accept: 'application/json' };
  if (method !== 'GET') {
    // CSRF token binds cookie-authenticated writes to the legitimate session page.
    const token = document.querySelector('meta[name="csrf-token"]')?.content ||
      document.cookie.split('; ').find(v => v.startsWith('csrf_token='))?.slice(11);
    if (!token) throw new Error('Thiếu CSRF token. Hãy đăng nhập lại.');
    headers['X-CSRF-Token'] = decodeURIComponent(token);
    headers['Content-Type'] = 'application/json';
  }
  const response = await fetch(path, { method, headers, credentials: 'same-origin', cache: 'no-store',
    ...(body ? { body: JSON.stringify(body) } : {}) });
  if (!response.ok) throw new Error(`Máy chủ trả mã ${response.status}`);
  return response.status === 204 ? null : response.json();
}

function renderSchedule() {
  $('schedule').replaceChildren();
  days.forEach((day, d) => {
    const label = document.createElement('strong'); label.textContent = day; $('schedule').append(label);
    for (let s = 0; s < 48; s++) {
      const cell = document.createElement('button');
      cell.type = 'button'; cell.dataset.day = d; cell.dataset.slot = s;
      cell.className = 'time-cell';
      cell.textContent = `${String(Math.floor(s / 2)).padStart(2, '0')}:${s % 2 ? '30' : '00'}`;
      cell.setAttribute('aria-label', `${day} ${cell.textContent}`);
      cell.setAttribute('aria-pressed', String(Boolean(schedule[d][s])));
      cell.addEventListener('click', e => { if (e.detail === 0) apply(cell, 1 - schedule[d][s]); });
      $('schedule').append(cell);
    }
  });
}
function apply(cell, value) {
  paint(schedule, Number(cell.dataset.day), Number(cell.dataset.slot), value);
  cell.setAttribute('aria-pressed', String(Boolean(value)));
}
$('schedule').addEventListener('pointerdown', e => {
  const cell = e.target.closest('.time-cell'); if (!cell || e.button !== 0) return;
  drawing = { id: e.pointerId, value: 1 - schedule[cell.dataset.day][cell.dataset.slot] };
  apply(cell, drawing.value); cell.focus(); e.preventDefault();
  $('schedule').setPointerCapture(e.pointerId);
});
$('schedule').addEventListener('pointermove', e => {
  if (!drawing || drawing.id !== e.pointerId) return;
  const cell = document.elementFromPoint(e.clientX, e.clientY)?.closest('.time-cell');
  if (cell && $('schedule').contains(cell)) apply(cell, drawing.value);
});
for (const name of ['pointerup', 'pointercancel', 'lostpointercapture']) {
  $('schedule').addEventListener(name, () => { drawing = null; });
}
categories.forEach(([value, title]) => {
  const label = document.createElement('label'), input = document.createElement('input');
  input.type = 'checkbox'; input.name = 'category'; input.value = value;
  label.append(input, document.createTextNode(` ${title}`)); $('categories').append(label);
});
renderSchedule();

async function loadAudit() {
  const id = $('child').value, version = generation;
  if (!childView) {
    $('child-audit-link').href = `policy.html?view=child&child_id=${encodeURIComponent(id)}`;
    $('child-audit-link').hidden = false;
  }
  $('audit').textContent = 'Đang tải…';
  try {
    const path = childView ? '/child-view/' : '/children/';
    const rows = await api(`${path}${encodeURIComponent(id)}/audit`);
    if (generation !== version) return;
    if (!Array.isArray(rows)) throw new Error('Dữ liệu nhật ký không hợp lệ');
    $('audit').replaceChildren();
    if (!rows.length) $('audit').textContent = 'Chưa có thay đổi nào.';
    for (const row of rows) {
      const article = document.createElement('article'); article.className = 'audit-entry';
      for (const [label, value] of [['Ai đổi', row.who], ['Lúc nào (UTC)', row.at], ['IP', row.ip], ['Trước', row.old], ['Sau', row.new]]) {
        const p = document.createElement('p');
        p.textContent = `${label}: ${typeof value === 'object' ? JSON.stringify(value) : value ?? '—'}`;
        article.append(p);
      }
      $('audit').append(article);
    }
  } catch (error) { if (generation === version) $('audit').textContent = `Không tải được nhật ký: ${error.message}`; }
}
$('audit-refresh').addEventListener('click', loadAudit);
$('child').addEventListener('change', () => {
  generation++; $('policy-form').reset(); schedule = Array.from({ length: 7 }, () => Array(48).fill(1));
  renderSchedule(); loadAudit();
});
$('policy-form').addEventListener('submit', async e => {
  e.preventDefault(); const version = generation;
  $('save').disabled = true; $('child').disabled = true;
  try {
    const data = new FormData(e.currentTarget), values = Object.fromEntries(data);
    values.child_id = $('child').value; values.categories = data.getAll('category'); values.safesearch = data.has('safesearch');
    const payload = buildPolicy(values, schedule);
    await api(`/children/${encodeURIComponent(values.child_id)}/policy`, 'PUT', payload);
    if (version === generation) { say('Máy chủ đã nhận luật. Thiết bị sẽ đồng bộ ở nhịp tim kế tiếp.'); await loadAudit(); }
  } catch (error) { say(`Chưa lưu được luật: ${error.message}`); }
  finally { $('save').disabled = false; $('child').disabled = false; }
});

async function start() {
  if (childView) {
    $('policy-form').hidden = true;
    $('draft-note').hidden = true;
    const id = new URLSearchParams(location.search).get('child_id');
    if (!id) throw new Error('Thiếu hồ sơ của em trong liên kết.');
    const option = document.createElement('option'); option.value = id; option.textContent = 'Nhật ký của em'; $('child').append(option);
  } else {
    const children = await api('/children');
    if (!Array.isArray(children) || !children.length) throw new Error('Hãy tạo hồ sơ trẻ ở trang Gia đình trước.');
    for (const child of children) {
      const option = document.createElement('option'); option.value = child.child_id; option.textContent = child.name; $('child').append(option);
    }
    $('child').disabled = false; $('save').disabled = false;
  }
  $('audit-refresh').disabled = false; await loadAudit();
}
start().catch(error => say(error.message));
