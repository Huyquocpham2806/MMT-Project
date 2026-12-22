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
  const say = message => { $('command-status').textContent = message; log(`[L5][web] ${message}`); };
  const buttons = [];
  const rowButtons = [];
  function clear() {
    generation++;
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
  async function respond(row, approved, note) {
    if (childView || busy || $('emergency-controls').disabled || !$('report-child').value) return;
    if (typeof note !== 'string' || note.length > 500 || /https?:\/\/|www\./i.test(note)) {
      say('Lời nhắn tối đa 500 ký tự, không chứa URL.'); return;
    }
    setBusy(true);
    try {
      // Wire keys must come from a confirmed adapter, never from guessed JSON fields.
      const body = encode({ approved, note: note.trim() });
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('Thiếu body phản hồi đã chốt');
      await api(`/requests/${encodeURIComponent(row.id)}/respond`, 'POST', body);
      say('Server đã nhận phản hồi. Chưa xác nhận thay đổi trên máy trẻ.');
      await loadRequests();
    } catch (error) { say(`Chưa gửi được phản hồi: ${error.message}`); }
    finally { setBusy(false); }
  }
  async function loadRequests() {
    if (childView || !$('report-child').value) return;
    const id = $('report-child').value, version = ++generation;
    $('requests').replaceChildren(); rowButtons.length = 0;
    $('request-status').textContent = 'Đang tải yêu cầu…';
    try {
      const raw = await api(`/children/${encodeURIComponent(id)}/requests`);
      if (version !== generation) return;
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
        for (const [approved, text] of [[true, 'Đồng ý'], [false, 'Từ chối']]) {
          const button = document.createElement('button'); button.type = 'button'; button.textContent = text;
          button.disabled = busy;
          button.addEventListener('click', () => respond(row, approved, input.value));
          rowButtons.push(button); form.append(button);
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
