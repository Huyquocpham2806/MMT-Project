export const categories = [
  ['education', 'Giáo dục'], ['entertainment', 'Giải trí'], ['social', 'Mạng xã hội'],
  ['games', 'Trò chơi'], ['inappropriate', 'Không phù hợp lứa tuổi'], ['unclassified', 'Chưa phân loại'],
];

// Anh xa ten goi than thien -> ten tien trinh .exe thuc te tren Windows.
export const APP_FRIENDLY_ALIASES = {
  word: 'winword.exe',
  msword: 'winword.exe',
  'word.exe': 'winword.exe',
  winword: 'winword.exe',
  excel: 'excel.exe',
  powerpoint: 'powerpnt.exe',
  ppt: 'powerpnt.exe',
  'powerpoint.exe': 'powerpnt.exe',
  powerpnt: 'powerpnt.exe',
  discord: 'discord.exe',
  zalo: 'zalo.exe',
  roblox: 'robloxplayerbeta.exe',
  'roblox.exe': 'robloxplayerbeta.exe',
  steam: 'steam.exe',
  telegram: 'telegram.exe',
  notepad: 'notepad.exe',
  paint: 'mspaint.exe',
  'paint.exe': 'mspaint.exe',
  calc: 'calculatorapp.exe',
  calculator: 'calculatorapp.exe',
  chrome: 'chrome.exe',
  edge: 'msedge.exe',
  'edge.exe': 'msedge.exe',
  firefox: 'firefox.exe',
  coccoc: 'browser.exe',
  vscode: 'code.exe',
  code: 'code.exe',
  spotify: 'spotify.exe',
  minecraft: 'minecraftlauncher.exe',
  capcut: 'capcut.exe',
  messenger: 'messenger.exe',
  teams: 'ms-teams.exe',
  valorant: 'valorant-win64-shipping.exe',
};

export function normalizeAppTarget(raw) {
  const cleaned = String(raw || '').trim().toLowerCase();
  if (!cleaned || /[\\/:?&#]/.test(cleaned)) return '';
  if (APP_FRIENDLY_ALIASES[cleaned]) return APP_FRIENDLY_ALIASES[cleaned];
  if (cleaned.endsWith('.exe')) {
    return /^[\w .-]+\.exe$/i.test(cleaned) ? cleaned : '';
  }
  if (/^[a-z0-9_-]{2,64}$/i.test(cleaned)) {
    return `${cleaned}.exe`;
  }
  return '';
}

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
    const parts = line.split('|').map(part => part.trim());
    if (parts.length > 3) throw new Error('Ứng dụng chỉ hỗ trợ định dạng: tên (vd word, discord.exe) hoặc tên.exe | lý do hoặc tên.exe | SHA-256 | lý do.');
    const rawName = parts[0] || '';
    const name = normalizeAppTarget(rawName);
    if (!name) throw new Error(`Tên ứng dụng "${rawName}" không hợp lệ (ví dụ: word, discord, excel, game.exe).`);
    let sha256 = '';
    let reason = 'Ứng dụng bị chặn theo luật gia đình';
    if (parts.length === 2) {
      if (/^[a-f0-9]{64}$/i.test(parts[1])) sha256 = parts[1].toLowerCase();
      else if (parts[1]) reason = parts[1];
    } else if (parts.length === 3) {
      const rawHash = parts[1] || '';
      if (rawHash && !/^[a-f0-9]{64}$/i.test(rawHash)) {
        throw new Error('Mã SHA-256 (nếu nhập) phải đủ 64 ký tự hex, hoặc bỏ trống.');
      }
      sha256 = rawHash.toLowerCase();
      reason = parts[2] || reason;
    }
    return { name, sha256, reason };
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
