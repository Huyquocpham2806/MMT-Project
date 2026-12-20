// Internal view models only: these names are NOT proposed API JSON fields.
export function safeDomain(subject) {
  if (typeof subject !== 'string' || subject.length > 253) return false;
  if (!/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(subject)) return false;
  const parts = subject.split('.');
  if (parts.some(p => p.length > 63 || p.startsWith('-') || p.endsWith('-'))) return false;
  if (!/^[a-z]{2,63}$/.test(parts.at(-1))) return false;
  // A conservative subset, not a public-suffix database. Never guess/truncate URLs.
  return parts.length === 2 || (parts.length === 3 &&
    /\.(edu|gov|com|net|org)\.vn$/.test(subject));
}

function seconds(value) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new Error('Thời lượng báo cáo không hợp lệ');
  }
  return value;
}

export function validateReport(report) {
  if (!report || !Number.isSafeInteger(report.blockedCount) || report.blockedCount < 0) {
    throw new Error('Số lần bị chặn không hợp lệ');
  }
  const top = (rows, domains) => {
    if (!Array.isArray(rows)) throw new Error('Thiếu danh sách ứng dụng/tên miền');
    return rows.map(row => {
      if (typeof row.subject !== 'string' || !row.subject.trim() ||
          (domains ? !safeDomain(row.subject) : !/^[\w .-]+\.exe$/i.test(row.subject))) {
        throw new Error('Báo cáo chứa tên ứng dụng/tên miền không hợp lệ; không hiển thị URL');
      }
      if (domains && row.count !== undefined) {
        if (!Number.isSafeInteger(row.count) || row.count < 0) {
          throw new Error('Số lượt tên miền không hợp lệ');
        }
        return { subject: row.subject, count: row.count };
      }
      return { subject: row.subject, durationSec: seconds(row.durationSec) };
    }).sort((a, b) => (b.count ?? b.durationSec) - (a.count ?? a.durationSec)).slice(0, 10);
  };
  if (!Array.isArray(report.buckets)) throw new Error('Thiếu các mốc thời gian');
  return {
    totalSec: seconds(report.totalSec), blockedCount: report.blockedCount,
    buckets: report.buckets.map(row => {
      if (typeof row.ts !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(row.ts) ||
          !Number.isFinite(Date.parse(row.ts))) throw new Error('Mốc thời gian phải là UTC ISO-8601');
      return { ts: row.ts, durationSec: seconds(row.durationSec) };
    }),
    apps: top(report.apps, false), domains: top(report.domains, true),
  };
}

export async function deleteData(id, { api, confirm, prompt }) {
  if (!id || !confirm('Bước 1/2: Xóa toàn bộ dữ liệu của hồ sơ đang chọn?')) return false;
  if (prompt('Bước 2/2: Gõ XÓA để gửi yêu cầu. Không thể hoàn tác.') !== 'XÓA') return false;
  await api(`/children/${encodeURIComponent(id)}/data`, 'DELETE');
  return true;
}
