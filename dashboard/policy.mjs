import { categories, paint, buildPolicy, APP_FRIENDLY_ALIASES, normalizeAppTarget } from './policy-model.mjs';
import { requestJson as api, createChildApi, extractSafeChildToken } from './api.mjs';
import { decodeChildren, decodeAudit } from './integration.mjs';

const $ = id => document.getElementById(id);
const childView = new URLSearchParams(location.search).get('view') === 'child';
const days = ['Thứ hai', 'Thứ ba', 'Thứ tư', 'Thứ năm', 'Thứ sáu', 'Thứ bảy', 'Chủ nhật'];
let schedule = Array.from({ length: 7 }, () => Array(48).fill(1));
let generation = 0, drawing = null, loadedPolicy = null, currentParentName = '';
let recentlyUnblocked = [];
const say = message => { $('status').textContent = message; console.info(`[L2][web] ${message}`); };

function storageKeyForChild(childId) {
  return `ogk_recent_unblocked_${childId || 'default'}`;
}

function loadRecentUnblockedFromStorage(childId) {
  try {
    if (typeof sessionStorage === 'undefined') return [];
    const raw = sessionStorage.getItem(storageKeyForChild(childId));
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter(it => it && typeof it.target === 'string' && it.target.trim()) : [];
  } catch {
    return [];
  }
}

function saveRecentUnblockedToStorage(childId, items) {
  try {
    if (typeof sessionStorage === 'undefined') return;
    sessionStorage.setItem(storageKeyForChild(childId), JSON.stringify(items.slice(0, 12)));
  } catch {
    // Ignore storage unavailability in sandboxed tests.
  }
}

function rememberUnblocked(kind, target) {
  const norm = String(target || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!norm) return;
  recentlyUnblocked = [
    { kind, target: norm },
    ...recentlyUnblocked.filter(it => !(it.kind === kind && it.target === norm)),
  ].slice(0, 12);
  saveRecentUnblockedToStorage($('child')?.value, recentlyUnblocked);
}

function forgetUnblocked(kind, target) {
  const norm = String(target || '').trim().toLowerCase().replace(/\.+$/, '');
  recentlyUnblocked = recentlyUnblocked.filter(it => !(it.kind === kind && it.target === norm));
  saveRecentUnblockedToStorage($('child')?.value, recentlyUnblocked);
}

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
  if (!pol || typeof pol !== 'object') return;
  const form = $('policy-form');
  if (typeof form?.querySelector === 'function') {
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
      .map(item => (
        item.sha256
          ? `${item.name} | ${item.sha256} | ${item.reason || 'Ứng dụng bị chặn'}`
          : `${item.name} | ${item.reason || 'Ứng dụng bị chặn'}`
      ));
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
  }

  if ($('draft-note')) {
    $('draft-note').textContent = `Đang hiển thị luật hiện tại v${pol.policy_version ?? 1} (đặt bởi ${pol.set_by || 'Phụ huynh'}). Chỉnh xong bấm Lưu luật hoặc bấm Mở chặn/Chặn lại nhanh bên dưới.`;
  }
  renderActiveBlocks(pol);
}

function renderActiveBlocks(pol) {
  const box = $('active-blocks-box');
  const list = $('active-blocks');
  const recentSec = $('recent-unblocked-section');
  const recentList = $('recent-unblocked');
  if (!box || !list) return;
  if (childView) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  list.replaceChildren();
  const blockedDomains = Array.isArray(pol?.domain_rules?.blocked) ? pol.domain_rules.blocked : [];
  const blockedApps = Array.isArray(pol?.app_rules?.items) ? pol.app_rules.items : [];
  const blockedDomainSet = new Set(blockedDomains.map(d => String(d).trim().toLowerCase()));
  const blockedAppSet = new Set(blockedApps.map(a => String(a?.name || '').trim().toLowerCase()));

  const makeChip = (kind, label, buttonText, btnClass, onClick) => {
    const chip = document.createElement('div');
    chip.className = kind === 'reblock-domain' || kind === 'reblock-app' ? 'block-chip is-unblocked' : 'block-chip';
    const text = document.createElement('span');
    const prefix = kind.endsWith('domain') ? 'Web' : 'App';
    text.textContent = `${prefix}: ${label}`;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = btnClass;
    btn.textContent = buttonText;
    btn.addEventListener('click', () => onClick(btn));
    chip.append(text, btn);
    return chip;
  };

  if (!blockedDomains.length && !blockedApps.length) {
    const empty = document.createElement('span');
    empty.className = 'field-help';
    empty.textContent = 'Chưa có trang web hoặc ứng dụng nào đang bị chặn riêng.';
    list.append(empty);
  } else {
    for (const dom of blockedDomains) {
      list.append(makeChip('domain', dom, 'Mở chặn', 'secondary unblock-chip-btn', async (btn) => {
        btn.disabled = true;
        await quickUnblockItem({ kind: 'domain', target: dom });
      }));
    }
    for (const app of blockedApps) {
      if (!app?.name) continue;
      list.append(makeChip('app', app.name, 'Mở chặn', 'secondary unblock-chip-btn', async (btn) => {
        btn.disabled = true;
        await quickUnblockItem({ kind: 'app', target: app.name });
      }));
    }
  }

  if (recentSec && recentList) {
    recentList.replaceChildren();
    const candidates = recentlyUnblocked.filter(it => (
      it.kind === 'domain' ? !blockedDomainSet.has(it.target) : !blockedAppSet.has(it.target)
    ));
    recentSec.hidden = candidates.length === 0;
    for (const item of candidates) {
      recentList.append(makeChip(
        item.kind === 'domain' ? 'reblock-domain' : 'reblock-app',
        item.target,
        'Chặn lại ngay',
        'danger-soft unblock-chip-btn',
        async (btn) => {
          btn.disabled = true;
          await quickBlockItem({ kind: item.kind, target: item.target });
        },
      ));
    }
  }
}

function cloneBasePolicyForQuickEdit() {
  const base = loadedPolicy && typeof loadedPolicy === 'object'
    ? JSON.parse(JSON.stringify(loadedPolicy))
    : buildPolicy({
        child_id: $('child').value,
        set_by: currentParentName || 'Phụ huynh',
        weekday: '90',
        weekend: '120',
        blocked: '',
        allowed: '',
        exempt: 'school.example.edu.vn\n111.gov.vn',
        apps: '',
        categories: ['games', 'social', 'inappropriate'],
        safesearch: true,
      }, schedule);
  delete base.hmac;
  delete base.policy_version;
  delete base.policy_id;
  delete base.set_at;
  if (currentParentName) base.set_by = currentParentName;
  else if (!String(base.set_by || '').trim()) base.set_by = 'Phụ huynh';
  return base;
}

async function quickBlockItem({ kind, target }) {
  if (childView || !$('child').value) return;
  const childId = $('child').value;
  const raw = String(target || '').trim().toLowerCase().replace(/^https?:\/\//i, '').replace(/\/.*$/, '').replace(/\.+$/, '');
  if (!raw || /\s/.test(raw)) {
    say('Hãy nhập tên miền (vd: tiktok.com) hoặc ứng dụng (vd: word, excel, discord, notepad.exe).');
    return;
  }
  const looksLikeKnownApp = raw.endsWith('.exe') || Boolean(APP_FRIENDLY_ALIASES[raw]) || !raw.includes('.');
  const effectiveKind = kind || (looksLikeKnownApp ? 'app' : 'domain');
  const next = cloneBasePolicyForQuickEdit();
  let normalizedTarget = raw;

  if (effectiveKind === 'domain') {
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(raw)) {
      say(`Tên miền "${raw}" chưa đúng định dạng (ví dụ: tiktok.com).`);
      return;
    }
    const exemptSet = new Set([...(next.exempt || []), '111.gov.vn', 'school.example.edu.vn'].map(d => String(d).toLowerCase()));
    if (exemptSet.has(raw) || raw === 'gov.vn' || raw === 'edu.vn') {
      say(`Không thể chặn miền miễn chặn bắt buộc "${raw}".`);
      return;
    }
    next.domain_rules = next.domain_rules || { blocked: [], allowed: [], blocked_categories: [] };
    const blocked = new Set((next.domain_rules.blocked || []).map(d => String(d).trim().toLowerCase()));
    blocked.add(raw);
    next.domain_rules.blocked = [...blocked];
    next.domain_rules.allowed = (next.domain_rules.allowed || []).filter(d => String(d).trim().toLowerCase() !== raw);
  } else {
    normalizedTarget = normalizeAppTarget(raw);
    if (!normalizedTarget) {
      say(`Tên ứng dụng "${raw}" chưa hợp lệ (ví dụ: word, excel, discord, notepad.exe).`);
      return;
    }
    next.app_rules = next.app_rules || { mode: 'blocklist', items: [] };
    const items = Array.isArray(next.app_rules.items) ? next.app_rules.items : [];
    if (!items.some(it => String(it?.name || '').trim().toLowerCase() === normalizedTarget)) {
      items.push({ name: normalizedTarget, sha256: '', reason: 'Phụ huynh chặn nhanh' });
    }
    next.app_rules.items = items;
  }

  try {
    await activeApi(`/children/${encodeURIComponent(childId)}/policy`, 'PUT', next);
    forgetUnblocked(effectiveKind, normalizedTarget);
    await loadCurrentPolicy();
    say(`Đã chặn ngay "${normalizedTarget}" và đẩy luật tức thì xuống máy trẻ.`);
    await loadAudit();
  } catch (error) {
    say(`Chưa chặn được "${normalizedTarget}": ${error.message}`);
  }
}

async function quickUnblockItem({ kind, target }) {
  if (childView || !loadedPolicy || !$('child').value) return;
  const childId = $('child').value;
  const next = cloneBasePolicyForQuickEdit();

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
    await activeApi(`/children/${encodeURIComponent(childId)}/policy`, 'PUT', next);
    rememberUnblocked(kind, target);
    await loadCurrentPolicy();
    say(`Đã mở chặn "${target}". Bạn có thể bấm "Chặn lại ngay" ở mục Vừa mở chặn bất cứ lúc nào.`);
    await loadAudit();
  } catch (error) {
    say(`Chưa mở chặn được "${target}": ${error.message}`);
  }
}

async function loadApprovedUnblocks() {
  if (childView || !$('child').value) return;
  const id = $('child').value;
  recentlyUnblocked = loadRecentUnblockedFromStorage(id);
  try {
    const raw = await activeApi(`/children/${encodeURIComponent(id)}/requests`);
    const rows = Array.isArray(raw?.requests) ? raw.requests : (Array.isArray(raw) ? raw : []);
    for (const row of rows) {
      if (row?.kind === 'unblock' && row?.status === 'approved' && typeof row.subject === 'string' && row.subject.trim()) {
        const subj = row.subject.trim().toLowerCase().replace(/\.+$/, '');
        const kind = subj.endsWith('.exe') ? 'app' : 'domain';
        if (!recentlyUnblocked.some(it => it.kind === kind && it.target === subj)) {
          recentlyUnblocked.push({ kind, target: subj });
        }
      }
    }
  } catch {
    // Ignore if requests endpoint is unavailable in minimal tests.
  }
  if (loadedPolicy) renderActiveBlocks(loadedPolicy);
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
    renderActiveBlocks(null);
  }
}

if ($('quick-block-btn')) {
  $('quick-block-btn').addEventListener('click', async () => {
    const input = $('quick-block-input');
    const val = input?.value || '';
    if (!val.trim()) return;
    $('quick-block-btn').disabled = true;
    try {
      await quickBlockItem({ kind: '', target: val });
      if (input) input.value = '';
    } finally {
      $('quick-block-btn').disabled = false;
    }
  });
}

if (typeof document.querySelectorAll === 'function') {
  for (const btn of document.querySelectorAll('.preset-app-btn')) {
    btn.addEventListener('click', async () => {
      const appName = btn.getAttribute('data-app');
      if (!appName) return;
      btn.disabled = true;
      try {
        await quickBlockItem({ kind: 'app', target: appName });
      } finally {
        btn.disabled = false;
      }
    });
  }
}

$('audit-refresh').addEventListener('click', loadAudit);
$('child').addEventListener('change', () => {
  if (childView) return;
  generation++; $('policy-form').reset(); applyParentAuthorToForm(); schedule = Array.from({ length: 7 }, () => Array(48).fill(1));
  renderSchedule(); loadApprovedUnblocks(); loadCurrentPolicy(); loadAudit();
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
    await activeApi(`/children/${encodeURIComponent(values.child_id)}/policy`, 'PUT', payload);
    if (version === generation) {
      await loadCurrentPolicy();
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
  await loadApprovedUnblocks();
  await loadCurrentPolicy();
  await loadAudit();
}
start().catch(error => say(error.message));
