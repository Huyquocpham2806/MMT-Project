// CONTRACT v1.0 wire adapters for OGK Server (Khối B) <-> Dashboard (Khối C).

const URL_PATTERN = /https?:\/\/|www\./i;

function nonNegativeNumber(value, message) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new Error(message);
  }
  return value;
}

function nonNegativeInteger(value, message) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(message);
  }
  return value;
}

function bucketTimestamp(value) {
  if (typeof value !== 'string') throw new Error('Mốc ngày báo cáo không hợp lệ');
  if (/^\d{4}-\d{2}-\d{2}$/.test(value)) return `${value}T00:00:00Z`;
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(value)) return value;
  throw new Error('Mốc ngày báo cáo phải là YYYY-MM-DD hoặc UTC ISO-8601');
}

export function decodeChildren(raw) {
  const list = Array.isArray(raw) ? raw : (raw && typeof raw === 'object' ? raw.children : null);
  if (!Array.isArray(list)) throw new Error('Danh sách hồ sơ không hợp lệ');
  return list.map(row => {
    if (!row || typeof row !== 'object' || typeof row.child_id !== 'string' || !row.child_id.trim() ||
        typeof row.name !== 'string' || !row.name.trim()) {
      throw new Error('Hồ sơ trẻ chứa dữ liệu không hợp lệ');
    }
    return {
      child_id: row.child_id,
      name: row.name,
      age_group: row.age_group,
      policy_version: row.policy_version,
      online_devices: row.online_devices,
    };
  });
}

export function decodeDevices(raw) {
  const list = Array.isArray(raw) ? raw : (raw && typeof raw === 'object' ? raw.devices : null);
  if (!Array.isArray(list)) throw new Error('Danh sách thiết bị không hợp lệ');
  return list.map(row => {
    if (!row || typeof row !== 'object' || typeof row.device_id !== 'string' || !row.device_id.trim()) {
      throw new Error('Thiết bị chứa dữ liệu không hợp lệ');
    }
    return row;
  });
}

export function decodeAudit(raw) {
  const list = Array.isArray(raw) ? raw : (raw && typeof raw === 'object' ? raw.items : null);
  if (!Array.isArray(list)) throw new Error('Dữ liệu nhật ký không hợp lệ');
  return list.map(row => {
    if (!row || typeof row !== 'object') throw new Error('Mục nhật ký không hợp lệ');
    return {
      id: row.id,
      who: row.who,
      action: row.action,
      at: row.at,
      ip: row.ip,
      old: row.old_val !== undefined ? row.old_val : row.old,
      new: row.new_val !== undefined ? row.new_val : row.new,
    };
  });
}

export function decodeReport(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Dữ liệu báo cáo từ Server không hợp lệ');
  }
  const totalMin = nonNegativeNumber(raw.total_min, 'Thiếu hoặc sai tổng phút sử dụng (total_min)');
  const blockedCount = nonNegativeInteger(raw.blocked_count, 'Thiếu hoặc sai số lần bị chặn (blocked_count)');
  if (!Array.isArray(raw.by_day) || !Array.isArray(raw.top_apps) || !Array.isArray(raw.top_domains)) {
    throw new Error('Báo cáo thiếu by_day, top_apps hoặc top_domains');
  }

  const buckets = raw.by_day.map(row => {
    if (!row || typeof row !== 'object') throw new Error('Mốc biểu đồ không hợp lệ');
    const minutes = nonNegativeNumber(row.minutes, 'Thời lượng ngày không hợp lệ');
    return { ts: bucketTimestamp(row.date), durationSec: Math.round(minutes * 60) };
  });

  const apps = raw.top_apps.map(row => {
    if (!row || typeof row !== 'object' || typeof row.subject !== 'string') {
      throw new Error('Mục ứng dụng trong báo cáo không hợp lệ');
    }
    const minutes = nonNegativeNumber(row.minutes, 'Thời lượng ứng dụng không hợp lệ');
    return { subject: row.subject, durationSec: Math.round(minutes * 60) };
  });

  const domains = raw.top_domains.map(row => {
    if (!row || typeof row !== 'object' || typeof row.subject !== 'string') {
      throw new Error('Mục tên miền trong báo cáo không hợp lệ');
    }
    // Preserve DNS query count faithfully (PRIVACY: never infer web duration from DNS hits).
    if (row.count !== undefined) {
      return { subject: row.subject, count: nonNegativeInteger(row.count, 'Số lượt truy cập tên miền không hợp lệ') };
    }
    const minutes = nonNegativeNumber(row.minutes, 'Thời lượng tên miền không hợp lệ');
    return { subject: row.subject, durationSec: Math.round(minutes * 60) };
  });

  return { totalSec: Math.round(totalMin * 60), blockedCount, buckets, apps, domains };
}

export function decodeRequests(raw) {
  const list = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw.requests : null;
  if (!Array.isArray(list)) {
    throw new Error('Danh sách yêu cầu từ Server không đúng định dạng {requests: [...]}');
  }
  const pending = [];
  for (const row of list) {
    if (!row || typeof row !== 'object') throw new Error('Yêu cầu không hợp lệ');
    if (row.status !== undefined && typeof row.status !== 'string') {
      throw new Error('Trạng thái yêu cầu không hợp lệ');
    }
    // Only surface pending child requests for parent action.
    if (row.status !== undefined && row.status !== 'pending') continue;
    const kind = row.kind;
    const rawSubject = typeof row.subject === 'string' ? row.subject.trim().toLowerCase() : '';
    if (URL_PATTERN.test(rawSubject)) {
      throw new Error('Yêu cầu chứa URL không được phép');
    }
    // Agent Service normalizes empty more_time subject to "screen_time" for Server schema min_length=1.
    const subject = kind === 'more_time' && rawSubject === 'screen_time' ? '' : rawSubject;
    pending.push({ id: row.id, kind, subject, note: row.note });
  }
  return pending;
}

export function encodeResponse({ approved, note = '', minutes = 15 } = {}) {
  if (typeof approved !== 'boolean') {
    throw new Error('Quyết định phản hồi phải là đồng ý hoặc từ chối');
  }
  if (typeof note !== 'string' || note.length > 500 || URL_PATTERN.test(note)) {
    throw new Error('Lời nhắn tối đa 500 ký tự, không chứa URL.');
  }
  const reply = note.trim();
  if (approved) {
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > 180) {
      throw new Error('Số phút cộng thêm phải từ 1 đến 180.');
    }
    return { decision: 'approved', minutes, reply };
  }
  return { decision: 'rejected', reply };
}
