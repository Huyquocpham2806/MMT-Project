import { categories, paint, buildPolicy } from './policy-model.mjs';
import { requestJson as api, createChildApi, extractSafeChildToken } from './api.mjs';
import { decodeChildren, decodeAudit } from './integration.mjs';

const $ = id => document.getElementById(id);
const childView = new URLSearchParams(location.search).get('view') === 'child';
const days = ['Thứ hai', 'Thứ ba', 'Thứ tư', 'Thứ năm', 'Thứ sáu', 'Thứ bảy', 'Chủ nhật'];
let schedule = Array.from({ length: 7 }, () => Array(48).fill(1));
let generation = 0, drawing = null;
const say = message => { $('status').textContent = message; console.info(`[L2][web] ${message}`); };

// Security (F-13): in childView, use a strict GET-only /child-view/ client with credentials:'omit'
// so parent session cookies and write routes are never used from the child screen.
const activeApi = childView
  ? createChildApi({ fetcher: typeof fetch === 'function' ? fetch : undefined, document })
  : api;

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
  if (childView) return;
  paint(schedule, Number(cell.dataset.day), Number(cell.dataset.slot), value);
  cell.setAttribute('aria-pressed', String(Boolean(value)));
}
$('schedule').addEventListener('pointerdown', e => {
  if (childView) return;
  const cell = e.target.closest('.time-cell'); if (!cell || e.button !== 0) return;
  drawing = { id: e.pointerId, value: 1 - schedule[cell.dataset.day][cell.dataset.slot] };
  apply(cell, drawing.value); cell.focus(); e.preventDefault();
  $('schedule').setPointerCapture(e.pointerId);
});
$('schedule').addEventListener('pointermove', e => {
  if (childView || !drawing || drawing.id !== e.pointerId) return;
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
    const raw = await activeApi(`${path}${encodeURIComponent(id)}/audit`);
    if (generation !== version) return;
    const rows = decodeAudit(raw);
    $('audit').replaceChildren();
    if (!rows.length) $('audit').textContent = 'Chưa có thay đổi nào.';
    for (const row of rows) {
      const article = document.createElement('article'); article.className = 'audit-entry';
      const fields = [['Ai đổi', row.who]];
      if (row.action) fields.push(['Hành động', row.action]);
      fields.push(['Lúc nào (UTC)', row.at], ['IP', row.ip], ['Trước', row.old], ['Sau', row.new]);
      for (const [label, value] of fields) {
        const p = document.createElement('p');
        p.textContent = `${label}: ${typeof value === 'object' && value !== null ? JSON.stringify(value) : value ?? '—'}`;
        article.append(p);
      }
      $('audit').append(article);
    }
    if (childView && $('child-token-panel')) $('child-token-panel').hidden = true;
  } catch (error) {
    if (generation !== version) return;
    if (childView && /401|403/.test(error.message) && $('child-token-panel')) {
      $('child-token-panel').hidden = false;
      $('audit').textContent = 'Cần mã xem chỉ-đọc của thiết bị trẻ để xem nhật ký.';
      return;
    }
    $('audit').textContent = `Không tải được nhật ký: ${error.message}`;
  }
}
$('audit-refresh').addEventListener('click', loadAudit);
$('child').addEventListener('change', () => {
  if (childView) return;
  generation++; $('policy-form').reset(); schedule = Array.from({ length: 7 }, () => Array(48).fill(1));
  renderSchedule(); loadAudit();
});
$('policy-form').addEventListener('submit', async e => {
  e.preventDefault();
  if (childView) return;
  const version = generation;
  $('save').disabled = true; $('child').disabled = true;
  try {
    const data = new FormData(e.currentTarget), values = Object.fromEntries(data);
    values.child_id = $('child').value; values.categories = data.getAll('category'); values.safesearch = data.has('safesearch');
    const payload = buildPolicy(values, schedule);
    await activeApi(`/children/${encodeURIComponent(values.child_id)}/policy`, 'PUT', payload);
    if (version === generation) { say('Máy chủ đã nhận luật. Thiết bị sẽ đồng bộ ở nhịp tim kế tiếp.'); await loadAudit(); }
  } catch (error) { say(`Chưa lưu được luật: ${error.message}`); }
  finally { $('save').disabled = false; $('child').disabled = false; }
});

if ($('child-token-form')) {
  $('child-token-form').addEventListener('submit', async e => {
    e.preventDefault();
    if (!childView) return;
    const input = $('child-token-input');
    const raw = input?.value || '';
    try {
      activeApi.setToken(raw);
      if (input) input.value = '';
      say('Đã nạp mã xem chỉ-đọc vào bộ nhớ phiên hiện tại.');
      await loadAudit();
    } catch (error) {
      say(error.message);
    }
  });
}

async function start() {
  if (childView) {
    $('policy-form').hidden = true;
    $('draft-note').hidden = true;
    $('save').disabled = true;
    $('child').disabled = true;
    const id = new URLSearchParams(location.search).get('child_id');
    if (!id) throw new Error('Thiếu hồ sơ của em trong liên kết.');
    const tokenInfo = extractSafeChildToken({
      search: location.search,
      hash: location.hash || '',
      history: globalThis.history,
      location,
    });
    const option = document.createElement('option'); option.value = id; option.textContent = 'Nhật ký của em'; $('child').append(option);
    if (tokenInfo.rejectedQueryToken) {
      if ($('child-token-panel')) $('child-token-panel').hidden = false;
      $('audit-refresh').disabled = false;
      say('Không chấp nhận mã xem trong đường dẫn (?token=). Hãy nhập mã chỉ-đọc bên dưới.');
      return;
    }
    if (tokenInfo.token) {
      activeApi.setToken(tokenInfo.token);
    }
  } else {
    if (typeof activeApi.syncCsrf === 'function') await activeApi.syncCsrf();
    const children = decodeChildren(await activeApi('/children'));
    if (!children.length) throw new Error('Hãy tạo hồ sơ trẻ ở trang Gia đình trước.');
    for (const child of children) {
      const option = document.createElement('option'); option.value = child.child_id; option.textContent = child.name; $('child').append(option);
    }
    $('child').disabled = false; $('save').disabled = false;
  }
  $('audit-refresh').disabled = false; await loadAudit();
}
start().catch(error => say(error.message));
