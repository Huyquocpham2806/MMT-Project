import { requestJson, createChildApi, extractSafeChildToken } from './api.mjs';
import { decodeChildren, decodeReport } from './integration.mjs';
import { deleteData, validateReport } from './report-model.mjs';
import { mountControls } from './controls.mjs';

export function mountReports({
  document, api, childApi, decode = decodeReport,
  Chart = globalThis.Chart, search = '', hash = '', history = globalThis.history,
  location = globalThis.location, confirm = globalThis.confirm,
  prompt = globalThis.prompt, log = console.info, onDeleted = () => {},
} = {}) {
  const $ = id => document.getElementById(id);
  const params = new URLSearchParams(search), childView = params.get('view') === 'child';
  // Security (F-13): isolate read-only child view from parent session cookies unless test injects api.
  const activeApi = api || (childView ? (childApi || createChildApi({ document })) : requestJson);
  let generation = 0, chart = null, deleting = false;
  const say = message => { $('report-status').textContent = message; log(`[L4][web] ${message}`); };
  function clear() {
    chart?.destroy(); chart = null; $('report-data').hidden = true;
    for (const id of ['total', 'blocked', 'chart-note']) $(id).textContent = '';
    for (const id of ['top-apps', 'top-domains', 'buckets']) $(id).replaceChildren();
  }
  function list(id, rows) {
    $(id).replaceChildren();
    for (const text of rows.length ? rows : ['Chưa có sử dụng trong khoảng này.']) {
      const li = document.createElement('li'); li.textContent = text; $(id).append(li);
    }
  }
  async function load() {
    if (deleting) return;
    const version = ++generation, id = $('report-child').value;
    clear();
    if (!id) { say('Hãy chọn hồ sơ trẻ.'); return; }
    $('audit-link').href = childView ? `policy.html?view=child&child_id=${encodeURIComponent(id)}` : 'policy.html';
    if (!childView) {
      $('child-link').href = `reports.html?view=child&child_id=${encodeURIComponent(id)}`;
      $('child-link-row').hidden = false;
    }
    const range = $('range').value === 'week' ? 'week' : 'day';
    const path = childView ? `/child-view/${encodeURIComponent(id)}/today` :
      `/children/${encodeURIComponent(id)}/reports?range=${range}`;
    say('Đang tải báo cáo…');
    try {
      const response = await activeApi(path);
      if (version !== generation) return;
      const data = validateReport(decode(response));
      $('total').textContent = `${childView ? 'Hôm nay em đã dùng' : 'Tổng thời gian'}: ${(data.totalSec / 60).toFixed(1)} phút`;
      $('blocked').textContent = `Số lần bị chặn: ${data.blockedCount}`;
      list('top-apps', data.apps.map(row => `${row.subject}: ${(row.durationSec / 60).toFixed(1)} phút`));
      list('top-domains', data.domains.map(row => (
        row.count !== undefined
          ? `${row.subject}: ${row.count} lượt`
          : `${row.subject}: ${(row.durationSec / 60).toFixed(1)} phút`
      )));
      list('buckets', data.buckets.map(row => `${row.ts}: ${(row.durationSec / 60).toFixed(1)} phút`));
      $('report-data').hidden = false;
      if (childView && $('child-token-panel')) $('child-token-panel').hidden = true;
      if (Chart) {
        try {
          chart = new Chart($('usage-chart'), { type: 'bar', data: {
            labels: data.buckets.map(row => row.ts.replace('T', ' ').replace('Z', ' UTC')),
            datasets: [{ label: 'Phút sử dụng', data: data.buckets.map(row => row.durationSec / 60), backgroundColor: '#126d62' }],
          }, options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true } } } });
        } catch { $('chart-note').textContent = 'Chưa vẽ được biểu đồ. Em vẫn xem được số liệu bên dưới.'; }
      } else $('chart-note').textContent = 'Chưa tải được thư viện biểu đồ. Số liệu có bên dưới.';
      say(childView ? '🌱 Đây là số liệu để em và bố mẹ cùng xem.' : 'Đã tải báo cáo từ Server.');
    } catch (error) {
      if (version !== generation) return;
      clear();
      if (childView && /401|403/.test(error.message) && $('child-token-panel')) {
        $('child-token-panel').hidden = false;
        say('Cần mã xem chỉ-đọc của thiết bị trẻ để tải báo cáo hôm nay.');
        return;
      }
      say(`Chưa tải được báo cáo: ${error.message}`);
    }
  }
  async function remove() {
    if (childView || deleting || !$('report-child').value) return;
    const id = $('report-child').value;
    deleting = true;
    $('emergency-controls').disabled = true;
    for (const name of ['delete-data', 'report-child', 'range', 'refresh-report']) $(name).disabled = true;
    try {
      if (await deleteData(id, { api: activeApi, confirm, prompt })) {
        generation++; clear();
        onDeleted();
        $('delete-status').textContent = 'Server đã chấp nhận yêu cầu xóa. Chưa có xác nhận xóa trên máy trẻ.';
        log('[L4][web] Server accepted data deletion');
      } else $('delete-status').textContent = 'Đã hủy. Không gửi yêu cầu xóa.';
    } catch (error) { $('delete-status').textContent = `Chưa xóa được dữ liệu: ${error.message}`; log('[L4][web] Data deletion failed'); }
    finally {
      deleting = false;
      $('emergency-controls').disabled = false;
      for (const name of ['delete-data', 'report-child', 'range', 'refresh-report']) $(name).disabled = false;
    }
  }
  $('report-child').addEventListener('change', () => { $('delete-status').textContent = ''; return load(); });
  $('range').addEventListener('change', load);
  $('refresh-report').addEventListener('click', load);
  $('delete-data').addEventListener('click', remove);
  if ($('child-token-form')) {
    $('child-token-form').addEventListener('submit', async event => {
      event.preventDefault();
      if (!childView || typeof activeApi.setToken !== 'function') return;
      const input = $('child-token-input');
      const raw = input?.value || '';
      try {
        activeApi.setToken(raw);
        if (input) input.value = '';
        say('Đã nạp mã xem chỉ-đọc vào bộ nhớ phiên hiện tại.');
        await load();
      } catch (error) {
        say(error.message);
      }
    });
  }
  async function start() {
    $('delete-panel').hidden = childView;
    $('range-control').hidden = childView;
    $('child-link-row').hidden = true;
    try {
      if (childView) {
        $('title').textContent = 'Hôm nay em đã dùng gì';
        $('intro').textContent = '🌱 Cùng bố mẹ xem em đã dùng thời gian thế nào nhé!';
        $('delete-data').disabled = true;
        $('report-child').disabled = true;
        const id = params.get('child_id');
        if (!id) throw new Error('Thiếu hồ sơ đã ghép đôi của em.');
        const tokenInfo = extractSafeChildToken({ search, hash, history, location });
        const option = document.createElement('option'); option.value = id; option.textContent = 'Số liệu của em'; $('report-child').append(option);
        if (tokenInfo.rejectedQueryToken) {
          if ($('child-token-panel')) $('child-token-panel').hidden = false;
          $('refresh-report').disabled = false;
          say('Không chấp nhận mã xem trong đường dẫn (?token=). Hãy nhập mã chỉ-đọc bên dưới.');
          return;
        }
        if (tokenInfo.token && typeof activeApi.setToken === 'function') {
          activeApi.setToken(tokenInfo.token);
        }
      } else {
        if (typeof activeApi.syncCsrf === 'function') await activeApi.syncCsrf();
        const children = decodeChildren(await activeApi('/children'));
        if (!children.length) throw new Error('Hãy tạo hồ sơ ở trang Gia đình trước.');
        for (const child of children) {
          const option = document.createElement('option'); option.value = child.child_id; option.textContent = child.name; $('report-child').append(option);
        }
        $('report-child').disabled = false; $('delete-data').disabled = false;
      }
      $('refresh-report').disabled = false;
      await load();
    } catch (error) { say(error.message); }
  }
  return { start, load, remove };
}

if (typeof document !== 'undefined') {
  const options = {
    document, search: location.search, hash: location.hash, history, location,
  };
  const controls = mountControls(options);
  await mountReports({ ...options, onDeleted: controls.clear }).start();
  await controls.start();
}
