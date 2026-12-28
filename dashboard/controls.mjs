import { requestJson } from './api.mjs';
import { decodeRequests, encodeResponse } from './integration.mjs';
import { safeDomain } from './report-model.mjs';

export function commandBody(cmd) {
  if (!['lock', 'unlock', 'add_time'].includes(cmd)) throw new Error('Lệnh không hợp lệ');
  return cmd === 'add_time' ? { cmd, minutes: 15 } : { cmd };
}

function requestsView(rows) {
  if (!Array.isArray(rows)) throw new Error('Danh sách yêu cầu không hợp lệ');
  const ids = new Set();
  return rows.map(row => {
    if (typeof row.id !== 'string' || !row.id || ids.has(row.id) ||
        !['more_time', 'unblock'].includes(row.kind) || typeof row.note !== 'string' ||
        row.note.length > 500 || typeof row.subject !== 'string' ||
        (row.kind === 'unblock' && !row.subject) ||
        (row.kind === 'more_time' && row.subject && row.subject !== 'screen_time') ||
        (row.kind === 'unblock' && !safeDomain(row.subject) && !/^[\w .-]+\.exe$/i.test(row.subject)) ||
        /https?:\/\/|www\./i.test(row.note)) throw new Error('Yêu cầu chứa dữ liệu không hợp lệ hoặc URL');
    ids.add(row.id);
    return {
      id: row.id,
      kind: row.kind,
      subject: row.kind === 'more_time' ? '' : row.subject,
      note: row.note,
    };
  });
}

export function mountControls({ document, api = requestJson, search = '',
  decode = decodeRequests, encode = encodeResponse, log = console.info } = {}) {
  const $ = id => document.getElementById(id);
  const childView = new URLSearchParams(search).get('view') === 'child';
  let generation = 0, busy = false;
  let approvedUnblocks = [];
  const say = message => { $('command-status').textContent = message; log(`[L5][web] ${message}`); };
  const buttons = [];
  const rowButtons = [];
  function renderRecentUnblocks() {
    const box = $('recent-unblocks');
    if (!box) return;
    box.replaceChildren();
    if (!approvedUnblocks.length) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    const heading = document.createElement('p');
    heading.className = 'quick-block-sub';
    heading.textContent = 'Đã duyệt mở chặn gần đây — bấm để chặn lại ngay:';
    box.append(heading);
    const list = document.createElement('div');
    list.className = 'active-blocks-list';
    for (const subj of approvedUnblocks.slice(0, 8)) {
      const chip = document.createElement('div');
      chip.className = 'block-chip is-unblocked';
      const label = document.createElement('span');
      label.textContent = subj;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'danger-soft unblock-chip-btn';
      btn.textContent = 'Chặn lại ngay';
      btn.addEventListener('click', () => quickReblock(subj, btn));
      chip.append(label, btn);
      list.append(chip);
    }
    box.append(list);
  }
  async function quickReblock(subject, btn) {
    if (childView || busy || !$('report-child').value) return;
    const id = $('report-child').value;
    const norm = String(subject || '').trim().toLowerCase().replace(/\.+$/, '');
    if (!norm) return;
    if (btn) btn.disabled = true;
    try {
      const pol = await api(`/children/${encodeURIComponent(id)}/policy`);
      if (!pol || typeof pol !== 'object') throw new Error('Chưa có luật để cập nhật');
      const next = JSON.parse(JSON.stringify(pol));
      delete next.hmac;
      delete next.policy_version;
      delete next.policy_id;
      delete next.set_at;
      if (norm.endsWith('.exe')) {
        next.app_rules = next.app_rules || { mode: 'blocklist', items: [] };
        const items = Array.isArray(next.app_rules.items) ? next.app_rules.items : [];
        if (!items.some(it => String(it?.name || '').trim().toLowerCase() === norm)) {
          items.push({ name: norm, sha256: '', reason: 'Phụ huynh chặn lại nhanh' });
        }
        next.app_rules.items = items;
      } else {
        next.domain_rules = next.domain_rules || { blocked: [], allowed: [], blocked_categories: [] };
        const blocked = new Set((next.domain_rules.blocked || []).map(d => String(d).trim().toLowerCase()));
        blocked.add(norm);
        next.domain_rules.blocked = [...blocked];
        next.domain_rules.allowed = (next.domain_rules.allowed || []).filter(d => String(d).trim().toLowerCase() !== norm);
      }
      await api(`/children/${encodeURIComponent(id)}/policy`, 'PUT', next);
      approvedUnblocks = approvedUnblocks.filter(s => s !== norm);
      renderRecentUnblocks();
      say(`Đã chặn lại "${norm}" ngay lập tức và đẩy xuống máy trẻ.`);
    } catch (error) {
      say(`Chưa chặn lại được "${norm}": ${error.message}`);
      if (btn) btn.disabled = false;
    }
  }
  function clear() {
    generation++;
    approvedUnblocks = [];
    renderRecentUnblocks();
    $('requests').replaceChildren(); rowButtons.length = 0;
    $('request-status').textContent = '';
    $('command-status').textContent = '';
  }
  function setBusy(value) {
    busy = value;
    for (const button of [...buttons, ...rowButtons]) button.disabled = value;
    for (const id of ['report-child', 'delete-data']) $(id).disabled = value;
  }
  async function send(cmd) {
    if (childView || busy || $('emergency-controls').disabled || !$('report-child').value) return;
    const id = $('report-child').value;
    setBusy(true);
    try {
      await api(`/children/${encodeURIComponent(id)}/commands`, 'POST', commandBody(cmd));
      say('Server đã nhận lệnh. Chưa có dữ liệu xác nhận máy trẻ đã thực thi.');
    } catch (error) { say(`Chưa gửi được lệnh: ${error.message}`); }
    finally { setBusy(false); }
  }
  async function respond(row, approved, note, minutes) {
    if (childView || busy || $('emergency-controls').disabled || !$('report-child').value) return;
    if (typeof note !== 'string' || note.length > 500 || /https?:\/\/|www\./i.test(note)) {
      say('Lời nhắn tối đa 500 ký tự, không chứa URL.'); return;
    }
    setBusy(true);
    try {
      // Wire keys must come from a confirmed adapter, never from guessed JSON fields.
      const payloadArg = row.kind === 'more_time' && approved && Number.isInteger(minutes)
        ? { approved, note: note.trim(), minutes }
        : { approved, note: note.trim() };
      const body = encode(payloadArg);
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('Thiếu body phản hồi đã chốt');
      await api(`/requests/${encodeURIComponent(row.id)}/respond`, 'POST', body);
      if (approved && row.kind === 'unblock' && row.subject) {
        const norm = String(row.subject).trim().toLowerCase().replace(/\.+$/, '');
        if (norm && !approvedUnblocks.includes(norm)) approvedUnblocks = [norm, ...approvedUnblocks];
        renderRecentUnblocks();
      }
      const grantedMin = Number.isInteger(minutes) ? minutes : 15;
      say(
        row.kind === 'more_time' && approved
          ? (grantedMin === 0
            ? 'Đã đồng ý mở khóa (giữ nguyên giờ còn lại, không cộng thêm) và đẩy lệnh tới máy trẻ.'
            : `Đã đồng ý cấp thêm +${grantedMin} phút và đẩy lệnh tới máy trẻ.`)
          : 'Server đã nhận phản hồi. Chưa xác nhận thay đổi trên máy trẻ.',
      );
      await loadRequests();
    } catch (error) { say(`Chưa gửi được phản hồi: ${error.message}`); }
    finally { setBusy(false); }
  }
  async function loadRequests({ background = false } = {}) {
    if (childView || !$('report-child').value) return;
    // Khong lam mat chu phu huynh dang go trong o tra loi hoac chon so phut khi tu dong lam moi 3s.
    if (background) {
      const active = document.activeElement;
      const reqContainer = $('requests');
      if (active && reqContainer && typeof reqContainer.contains === 'function' && reqContainer.contains(active)) {
        return;
      }
    }
    const id = $('report-child').value, version = ++generation;
    if (!background) {
      $('requests').replaceChildren(); rowButtons.length = 0;
      $('request-status').textContent = 'Đang tải yêu cầu…';
    }
    try {
      const raw = await api(`/children/${encodeURIComponent(id)}/requests`);
      if (version !== generation) return;
      if (background) {
        $('requests').replaceChildren(); rowButtons.length = 0;
      }
      const rawList = Array.isArray(raw?.requests) ? raw.requests : [];
      for (const item of rawList) {
        if (item?.kind === 'unblock' && item?.status === 'approved' && typeof item.subject === 'string') {
          const norm = item.subject.trim().toLowerCase().replace(/\.+$/, '');
          if (norm && !approvedUnblocks.includes(norm)) approvedUnblocks.push(norm);
        }
      }
      renderRecentUnblocks();
      const rows = requestsView(decode(raw));
      $('request-status').textContent = rows.length ? 'Lắng nghe lời nhắn của con.' : 'Chưa có yêu cầu đang chờ.';
      for (const row of rows) {
        const article = document.createElement('article'); article.className = 'audit-entry';
        const title = document.createElement('h3');
        title.textContent = row.kind === 'more_time' ? 'Xin thêm giờ' : `Em nghĩ bị chặn nhầm: ${row.subject}`;
        const note = document.createElement('p'); note.textContent = row.note;
        const form = document.createElement('form');
        const label = document.createElement('label'); label.textContent = 'Lời nhắn trả lời (tối đa 500 ký tự, không ghi thông tin riêng tư)';
        const input = document.createElement('textarea'); input.maxLength = 500;
        input.setAttribute('aria-label', 'Lời nhắn trả lời'); label.append(input);
        form.addEventListener('submit', event => event.preventDefault());
        form.append(label);
        let minutesSelect = null;
        if (row.kind === 'more_time') {
          const minLabel = document.createElement('label');
          minLabel.textContent = 'Số phút cấp thêm cho con';
          minutesSelect = document.createElement('select');
          minutesSelect.setAttribute('aria-label', 'Số phút cấp thêm');
          for (const [mins, labelTxt] of [
            [0, 'Chỉ mở khóa (không cộng thêm)'],
            [5, '+5 phút'],
            [10, '+10 phút'],
            [15, '+15 phút'],
            [30, '+30 phút'],
            [60, '+60 phút'],
          ]) {
            const opt = document.createElement('option');
            opt.value = String(mins);
            opt.textContent = labelTxt;
            minutesSelect.append(opt);
          }
          minutesSelect.value = '15';
          minLabel.append(minutesSelect);
          form.append(minLabel);
        }
        let approveBtn = null;
        for (const [approved, text] of [[true, row.kind === 'more_time' ? 'Đồng ý (+15 phút)' : 'Đồng ý'], [false, 'Từ chối']]) {
          const button = document.createElement('button'); button.type = 'button'; button.textContent = text;
          button.disabled = busy;
          if (approved) approveBtn = button;
          button.addEventListener('click', () => {
            const chosen = minutesSelect ? Number.parseInt(minutesSelect.value, 10) : undefined;
            return respond(row, approved, input.value, Number.isInteger(chosen) ? chosen : undefined);
          });
          rowButtons.push(button); form.append(button);
        }
        if (minutesSelect && approveBtn) {
          minutesSelect.addEventListener('change', () => {
            approveBtn.textContent = minutesSelect.value === '0'
              ? 'Đồng ý (chỉ mở khóa)'
              : `Đồng ý (+${minutesSelect.value} phút)`;
          });
        }
        article.append(title, note, form); $('requests').append(article);
      }
      log('[L5][web] Requests loaded');
    } catch (error) { if (version === generation) {
      $('requests').replaceChildren();
      $('request-status').textContent = `Chưa tải được yêu cầu: ${error.message}`;
      log('[L5][web] Requests unavailable');
    } }
  }
  async function start() {
    $('commands-panel').hidden = childView;
    if (childView) {
      // Defense-in-depth (F-13): lock parent controls fieldset in read-only child view.
      $('emergency-controls').disabled = true;
      return;
    }
    for (const [id, cmd] of [['lock-now', 'lock'], ['unlock-now', 'unlock'], ['add-time', 'add_time']]) {
      const button = $(id); buttons.push(button);
      button.disabled = !$('report-child').value;
      button.addEventListener('click', () => send(cmd));
    }
    buttons.push($('refresh-requests'));
    $('refresh-requests').disabled = !$('report-child').value;
    $('refresh-requests').addEventListener('click', loadRequests);
    $('report-child').addEventListener('change', () => { say(''); return loadRequests(); });
    await loadRequests();
  }
  return { start, send, respond, loadRequests, clear };
}
