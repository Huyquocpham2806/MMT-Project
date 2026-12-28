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

export function mountLiveMonitor({
  document, api = requestJson, search = '',
  setIntervalFn = globalThis.setInterval,
  clearIntervalFn = globalThis.clearInterval,
  setTimeoutFn = globalThis.setTimeout,
  onAutoRefresh = null,
} = {}) {
  const $ = id => document.getElementById(id);
  const childView = new URLSearchParams(search).get('view') === 'child';
  let timer = null;
  let generation = 0;

  const stateLabels = {
    active: ['Đang hoạt động', 'online'],
    idle: ['Đang nghỉ (rảnh)', 'idle'],
    grace: ['Sắp khóa (60s ân hạn)', 'grace'],
    locked: ['Đang bị khóa', 'locked'],
  };

  function formatMinutes(sec) {
    if (typeof sec !== 'number' || !Number.isFinite(sec) || sec < 0) return '0.0 phút';
    return `${(sec / 60).toFixed(1)} phút`;
  }

  function renderDevices(devices) {
    const container = $('device-monitor');
    if (!container) return;
    container.replaceChildren();
    if (!devices.length) {
      const empty = document.createElement('p');
      empty.className = 'field-help';
      empty.textContent = 'Chưa có thiết bị nào ghép với hồ sơ này.';
      container.append(empty);
      return;
    }
    for (const dev of devices) {
      const card = document.createElement('article');
      card.className = `live-device-card${dev.state === 'locked' ? ' is-locked' : ''}`;

      const top = document.createElement('div');
      top.className = 'live-device-head';
      const name = document.createElement('strong');
      name.textContent = dev.hostname || dev.device_id;

      const badges = document.createElement('div');
      badges.className = 'live-badges';
      const conn = document.createElement('span');
      conn.className = `device-state ${dev.online ? 'online' : 'offline'}`;
      conn.textContent = dev.online ? 'Online' : 'Offline';
      badges.append(conn);

      const [stateText, stateClass] = stateLabels[dev.state] || ['Chưa rõ', 'offline'];
      const mode = document.createElement('span');
      mode.className = `device-state ${stateClass}`;
      mode.textContent = stateText;
      badges.append(mode);
      top.append(name, badges);

      const metrics = document.createElement('p');
      metrics.className = 'live-metrics';
      const usedText = `Thời gian thực hôm nay: ${formatMinutes(dev.used_sec_today)}`;
      const policyText = typeof dev.policy_version === 'number' ? `Luật đang chạy: v${dev.policy_version}` : '';
      metrics.textContent = [usedText, policyText].filter(Boolean).join(' · ');

      const activity = document.createElement('div');
      activity.className = 'live-activity';
      const apps = Array.isArray(dev.recent_apps) ? dev.recent_apps : [];
      const domains = Array.isArray(dev.recent_domains) ? dev.recent_domains : [];

      const appLine = document.createElement('p');
      appLine.textContent = apps.length
        ? `Ứng dụng vừa/đang mở (5p gần nhất): ${apps.join(', ')}`
        : 'Ứng dụng vừa/đang mở: chưa ghi nhận hoạt động mới.';
      const domainLine = document.createElement('p');
      domainLine.textContent = domains.length
        ? `Tên miền vừa truy cập (10p gần nhất): ${domains.join(', ')}`
        : 'Tên miền vừa truy cập: chưa có truy vấn DNS qua OGK.';
      activity.append(appLine, domainLine);

      card.append(top, metrics, activity);
      container.append(card);
    }
  }

  async function refreshDevices() {
    if (childView) return;
    const childId = $('report-child')?.value;
    if (!childId) return;
    const version = ++generation;
    try {
      const raw = await api('/devices');
      if (version !== generation) return;
      const list = Array.isArray(raw) ? raw : (raw && typeof raw === 'object' ? raw.devices : null);
      if (!Array.isArray(list)) return;
      const matched = list.filter(d => !d.revoked && d.child_id === childId);
      renderDevices(matched);
    } catch {
      // Keep last known monitor card on transient errors.
    }
  }

  function stopAuto() {
    if (timer !== null && typeof clearIntervalFn === 'function') {
      clearIntervalFn(timer);
      timer = null;
    }
  }

  function startAuto() {
    stopAuto();
    const toggle = $('auto-refresh');
    if (childView || (toggle && !toggle.checked) || typeof setIntervalFn !== 'function') return;
    timer = setIntervalFn(() => {
      refreshDevices();
      if (typeof onAutoRefresh === 'function') onAutoRefresh();
    }, 3000);
  }

  async function start() {
    if (childView) return;
    $('report-child')?.addEventListener('change', refreshDevices);
    $('refresh-report')?.addEventListener('click', refreshDevices);
    $('auto-refresh')?.addEventListener('change', startAuto);
    for (const id of ['lock-now', 'unlock-now', 'add-time']) {
      $(id)?.addEventListener('click', () => {
        if (typeof setTimeoutFn === 'function') setTimeoutFn(refreshDevices, 700);
      });
    }
    await refreshDevices();
    startAuto();
  }

  return { start, refreshDevices, stopAuto };
}

if (typeof document !== 'undefined') {
  const options = {
    document, search: location.search, hash: location.hash, history, location,
  };
  const controls = mountControls(options);
  const reports = mountReports({ ...options, onDeleted: controls.clear });
  const monitor = mountLiveMonitor({
    ...options,
    onAutoRefresh: () => Promise.all([reports.load(), controls.loadRequests({ background: true })]),
  });
  await reports.start();
  await controls.start();
  await monitor.start();
}
