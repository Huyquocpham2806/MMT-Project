export const categories = [
  ['education', 'Giáo dục'], ['entertainment', 'Giải trí'], ['social', 'Mạng xã hội'],
  ['games', 'Trò chơi'], ['inappropriate', 'Không phù hợp lứa tuổi'], ['unclassified', 'Chưa phân loại'],
];

export function paint(schedule, day, slot, value) {
  if (day < 0 || day > 6 || slot < 0 || slot > 47 || ![0, 1].includes(value)) throw new Error('Ô lịch không hợp lệ');
  schedule[day][slot] = value;
}

export function domains(text) {
  const items = [...new Set(text.split(/\s+/).filter(Boolean).map(item => item.toLowerCase()))];
  if (items.some(item => item.length > 253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(item))) {
    throw new Error('Chỉ nhập tên miền, không nhập URL hoặc đường dẫn.');
  }
  return items;
}

export function buildPolicy(values, schedule) {
  const weekday = Number(values.weekday), weekend = Number(values.weekend);
  if (![weekday, weekend].every(n => Number.isInteger(n) && n >= 0 && n <= 1440)) throw new Error('Hạn mức phải từ 0 đến 1440 phút.');
  if (schedule.length !== 7 || schedule.some(row => row.length !== 48 || row.some(n => ![0, 1].includes(n)))) throw new Error('Lịch phải có 7 × 48 ô.');
  const blocked = domains(values.blocked), allowed = domains(values.allowed), exempt = domains(values.exempt);
  if (!exempt.includes('111.gov.vn')) exempt.push('111.gov.vn');
  if (blocked.some(item => [...allowed, ...exempt].some(safe => item === safe || safe.endsWith('.' + item) || item.endsWith('.' + safe)))) throw new Error('Miền chặn trùng miền được phép hoặc miễn chặn.');
  const items = values.apps.split('\n').filter(line => line.trim()).map(line => {
    const [name, sha256, reason, ...extra] = line.split('|').map(part => part.trim());
    if (extra.length || !/^[\w .-]+\.exe$/i.test(name) || !/^[a-f0-9]{64}$/i.test(sha256 || '') || !reason) throw new Error('Ứng dụng cần tên.exe | SHA-256 đủ 64 ký tự | lý do.');
    return { name, sha256: sha256.toLowerCase(), reason };
  });
  if (!values.set_by.trim()) throw new Error('Hãy nhập người đặt luật.');
  return {
    child_id: values.child_id, age_group: '6-11', set_by: values.set_by.trim(),
    daily_quota_min: { weekday, weekend }, schedule: schedule.map(row => [...row]),
    warnings_min: [10, 5, 1], grace_sec: 60, app_rules: { mode: 'blocklist', items },
    domain_rules: { blocked, allowed, blocked_categories: values.categories },
    safesearch: values.safesearch, exempt,
  };
}
