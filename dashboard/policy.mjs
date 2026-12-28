import { categories, paint, buildPolicy } from './policy-model.mjs';
import { requestJson as api, createChildApi, extractSafeChildToken } from './api.mjs';
import { decodeChildren, decodeAudit } from './integration.mjs';

const $ = id => document.getElementById(id);
const childView = new URLSearchParams(location.search).get('view') === 'child';
const days = ['Thứ hai', 'Thứ ba', 'Thứ tư', 'Thứ năm', 'Thứ sáu', 'Thứ bảy', 'Chủ nhật'];
let schedule = Array.from({ length: 7 }, () => Array(48).fill(1));
let generation = 0, drawing = null, loadedPolicy = null, currentParentName = '';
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
function applyParentAuthorToForm() {
  const form = $('policy-form');
  if (typeof form?.querySelector !== 'function') return;
  const field = form.querySelector('[name="set_by"]');
  if (field && currentParentName) field.value = currentParentName;
}

function applyLoadedPolicyToForm(pol) {
  loadedPolicy = pol;
  const form = $('policy-form');
  if (!pol || typeof pol !== 'object' || typeof form?.querySelector !== 'function') return;

  const setVal = (name, val) => {
    const field = form.querySelector(`[name="${name}"]`);
    if (field) field.value = val ?? '';
  };
  setVal('set_by', currentParentName || pol.set_by || '');
  setVal('weekday', String(pol.daily_quota_min?.weekday ?? 90));
  setVal('weekend', String(pol.daily_quota_min?.weekend ?? 120));

  if (Array.isArray(pol.schedule) && pol.schedule.length === 7 && pol.schedule.every(r => Array.isArray(r) && r.length === 48)) {
    schedule = pol.schedule.map(row => row.map(v => (v ? 1 : 0)));
    renderSchedule();
  }

  const appLines = (pol.app_rules?.items || [])
    .filter(item => item && item.name)
    .map(item => `${item.name} | ${item.sha256 || '0'.repeat(64)} | ${item.reason || 'Ứng dụng bị chặn'}`);
  setVal('apps', appLines.join('\n'));
  setVal('blocked', (pol.domain_rules?.blocked || []).join('\n'));
  setVal('allowed', (pol.domain_rules?.allowed || []).join('\n'));
  setVal('exempt', (pol.exempt?.length ? pol.exempt : ['school.example.edu.vn', '111.gov.vn']).join('\n'));

  const blockedCats = new Set(pol.domain_rules?.blocked_categories || []);
  if (typeof form.querySelectorAll === 'function') {
    for (const cb of form.querySelectorAll('input[name="category"]')) {
      cb.checked = blockedCats.has(cb.value);
    }
  }
  const safeCb = form.querySelector('input[name="safesearch"]');
  if (safeCb) safeCb.checked = pol.safesearch !== false;

  if ($('draft-note')) {
    $('draft-note').textContent = `Đang hiển thị luật hiện tại v${pol.policy_version ?? 1} (đặt bởi ${pol.set_by || 'Phụ huynh'}). Chỉnh xong bấm Lưu luật hoặc bấm Mở chặn nhanh bên dưới.`;
  }
  renderActiveBlocks(pol);
}

function renderActiveBlocks(pol) {
  const box = $('active-blocks-box');
  const list = $('active-blocks');
  if (!box || !list) return;
  list.replaceChildren();
  const blockedDomains = Array.isArray(pol?.domain_rules?.blocked) ? pol.domain_rules.blocked : [];
  const blockedApps = Array.isArray(pol?.app_rules?.items) ? pol.app_rules.items : [];
  if (!blockedDomains.length && !blockedApps.length) {
    box.hidden = true;
    return;
  }
  box.hidden = false;

  const makeChip = (kind, label, onUnblock) => {
    const chip = document.createElement('div');
    chip.className = 'block-chip';
    const text = document.createElement('span');
    text.textContent = `${kind === 'domain' ? 'Web' : 'App'}: ${label}`;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'secondary unblock-chip-btn';
    btn.textContent = 'Mở chặn';
    btn.addEventListener('click', () => onUnblock(btn));
    chip.append(text, btn);
    list.append(chip);
  };

  for (const dom of blockedDomains) {
    makeChip('domain', dom, async (btn) => {
      btn.disabled = true;
      await quickUnblockItem({ kind: 'domain', target: dom });
    });
  }
  for (const app of blockedApps) {
    if (!app?.name) continue;
    makeChip('app', app.name, async (btn) => {
      btn.disabled = true;
      await quickUnblockItem({ kind: 'app', target: app.name });
    });
  }
}

async function quickUnblockItem({ kind, target }) {
  if (childView || !loadedPolicy || !$('child').value) return;
  const childId = $('child').value;
  const next = JSON.parse(JSON.stringify(loadedPolicy));
  delete next.hmac;
  delete next.policy_version;
  delete next.policy_id;
  delete next.set_at;
  if (currentParentName) next.set_by = currentParentName;

  if (kind === 'domain') {
    const norm = String(target).trim().toLowerCase();
    next.domain_rules = next.domain_rules || { blocked: [], allowed: [], blocked_categories: [] };
    const before = (next.domain_rules.blocked || []).map(d => String(d).trim().toLowerCase());
    next.domain_rules.blocked = before.filter(d => d !== norm);
    const wasExplicitlyBlocked = next.domain_rules.blocked.length < before.length;
    if (!wasExplicitlyBlocked) {
      const allowed = new Set((next.domain_rules.allowed || []).map(d => String(d).trim().toLowerCase()));
      allowed.add(norm);
      next.domain_rules.allowed = [...allowed];
    }
  } else {
    const norm = String(target).trim().toLowerCase();
    next.app_rules = next.app_rules || { mode: 'blocklist', items: [] };
    next.app_rules.items = (next.app_rules.items || []).filter(it => String(it?.name || '').toLowerCase() !== norm);
  }
  try {
    const updated = await activeApi(`/children/${encodeURIComponent(childId)}/policy`, 'PUT', next);
    if (updated && typeof updated === 'object') applyLoadedPolicyToForm(updated);
    say(`Đã mở chặn "${target}" và đẩy luật mới tới máy trẻ.`);
    await loadAudit();
  } catch (error) {
    say(`Chưa mở chặn được "${target}": ${error.message}`);
  }
}

async function loadCurrentPolicy() {
  if (childView || !$('child').value) return;
  const id = $('child').value, version = generation;
  try {
    const pol = await activeApi(`/children/${encodeURIComponent(id)}/policy`);
    if (generation !== version || !pol || typeof pol !== 'object') return;
    applyLoadedPolicyToForm(pol);
  } catch {
    // Keep default form draft if child has no saved policy yet.
  }
}

$('audit-refresh').addEventListener('click', loadAudit);
$('child').addEventListener('change', () => {
  if (childView) return;
  generation++; $('policy-form').reset(); applyParentAuthorToForm(); schedule = Array.from({ length: 7 }, () => Array(48).fill(1));
  renderSchedule(); loadCurrentPolicy(); loadAudit();
});
$('policy-form').addEventListener('submit', async e => {
  e.preventDefault();
  if (childView) return;
  const version = generation;
  $('save').disabled = true; $('child').disabled = true;
  try {
    const data = new FormData(e.currentTarget), values = Object.fromEntries(data);
    if (currentParentName) values.set_by = currentParentName;
    else if (!String(values.set_by || '').trim()) values.set_by = 'Phụ huynh';
    values.child_id = $('child').value; values.categories = data.getAll('category'); values.safesearch = data.has('safesearch');
    const payload = buildPolicy(values, schedule);
    if (payload.domain_rules?.blocked?.length && payload.domain_rules?.allowed?.length) {
      const blockedSet = new Set(payload.domain_rules.blocked.map(d => String(d).toLowerCase()));
      payload.domain_rules.allowed = payload.domain_rules.allowed.filter(d => !blockedSet.has(String(d).toLowerCase()));
    }
    const saved = await activeApi(`/children/${encodeURIComponent(values.child_id)}/policy`, 'PUT', payload);
    if (version === generation) {
      if (saved && typeof saved === 'object') applyLoadedPolicyToForm(saved);
      say('Máy chủ đã nhận luật và đẩy ngay xuống thiết bị trẻ.');
      await loadAudit();
    }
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
    try {
      const me = await activeApi('/auth/me');
      if (me && typeof me === 'object') {
        const display = String(me.display_name || '').trim();
        const emailPrefix = String(me.email || '').split('@')[0].trim();
        currentParentName = display || emailPrefix;
        applyParentAuthorToForm();
      }
    } catch {
      // Ignore if mock test does not return /auth/me profile.
    }
    const children = decodeChildren(await activeApi('/children'));
    if (!children.length) throw new Error('Hãy tạo hồ sơ trẻ ở trang Gia đình trước.');
    for (const child of children) {
      const option = document.createElement('option'); option.value = child.child_id; option.textContent = child.name; $('child').append(option);
    }
    $('child').disabled = false; $('save').disabled = false;
  }
  $('audit-refresh').disabled = false;
  await loadCurrentPolicy();
  await loadAudit();
}
start().catch(error => say(error.message));
