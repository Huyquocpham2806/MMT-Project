// UI-only fixture server speaking CONTRACT v1.0. Binds loopback, keeps data in RAM, never contacts an Agent.
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(fileURLToPath(new URL('../dashboard/', import.meta.url)));

function contractReportFixture() {
  return {
    total_min: 60.0,
    blocked_count: 2,
    by_day: [{ date: '2026-11-22', minutes: 60.0 }],
    top_apps: [{ subject: 'notepad.exe', minutes: 60.0 }],
    top_domains: [{ subject: 'example.test', count: 5 }],
  };
}

export function createDemoServer() {
  const csrf = randomBytes(24).toString('hex');
  let signedIn = false, deleted = false;
  const children = [{ child_id: 'ch_demo', name: 'An (dữ liệu giả)', age_group: '6-11', policy_version: 1, online_devices: 1 }];
  let requests = [
    { id: 'req_time', child_id: 'ch_demo', device_id: 'dev_demo', kind: 'more_time', subject: 'screen_time', note: 'Em muốn thêm giờ để làm bài.', status: 'pending', reply: '' },
    { id: 'req_page', child_id: 'ch_demo', device_id: 'dev_demo', kind: 'unblock', subject: 'example.test', note: 'Em nghĩ trang học bị chặn nhầm.', status: 'pending', reply: '' },
  ];
  const audit = [];
  return http.createServer(async (req, res) => {
    const send = (status, data) => {
      res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(data));
    };
    try {
      const url = new URL(req.url, 'http://127.0.0.1');
      const route = url.pathname;
      if (/^\/(auth\/|children(?:\/|$)|devices$|enroll\/|requests\/|ping$|child-view\/)/.test(route)) {
        const chunks = []; let size = 0;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > 65536) { send(413, {}); return; }
          chunks.push(chunk);
        }
        const raw = Buffer.concat(chunks).toString('utf8');
        const body = raw ? JSON.parse(raw) : {};
        // Demonstrate the UI's CSRF header; this fixture has no real accounts.
        if (req.method !== 'GET' && req.headers['x-csrf-token'] !== csrf) { send(403, {}); return; }
        if (route === '/auth/register' && req.method === 'POST') { send(201, { user_id: 'par_demo', email: body.email || '', role: 'parent' }); return; }
        if (route === '/auth/login' && req.method === 'POST') { signedIn = true; send(200, { user_id: 'par_demo', role: 'parent', csrf_token: csrf }); return; }
        if (route === '/auth/logout' && req.method === 'POST') { signedIn = false; send(200, { status: 'logged_out' }); return; }
        if (route === '/auth/me' && req.method === 'GET') {
          if (!signedIn) { send(401, {}); return; }
          send(200, { user_id: 'par_demo', email: 'parent@example.test', display_name: 'Phụ huynh (giả lập)', role: 'parent', csrf_token: csrf }); return;
        }
        if (route === '/ping' && req.method === 'GET') { send(200, { status: 'ok', service: 'ogk-demo-mock', demo: true }); return; }
        if (!signedIn && !route.startsWith('/child-view/')) { send(401, {}); return; }
        if (route === '/children' && req.method === 'POST') {
          children.push({ child_id: `ch_demo_${children.length}`, name: String(body.name || 'Trẻ giả lập').slice(0, 80), age_group: '6-11', policy_version: 1, online_devices: 0 });
          send(201, children.at(-1)); return;
        }
        if (route === '/children' && req.method === 'GET') { send(200, { children }); return; }
        if (route === '/devices' && req.method === 'GET') {
          send(200, { devices: [{ device_id: 'dev_demo', child_id: 'ch_demo', hostname: 'Máy giả lập — không có Agent', online: true, revoked: false }] }); return;
        }
        if (route === '/enroll/code' && req.method === 'POST') {
          send(201, { code: 'DEMO1234', child_id: body.child_id || 'ch_demo', expires_at: new Date(Date.now() + 600000).toISOString() }); return;
        }
        if (route.endsWith('/policy') && req.method === 'PUT') {
          audit.push({ id: `aud_${audit.length + 1}`, who: body.set_by || 'Phụ huynh', action: 'policy_updated', at: new Date().toISOString(), ip: '127.0.0.1', old_val: 'v1', new_val: `quota=${body.daily_quota_min?.weekday}/${body.daily_quota_min?.weekend}m` });
          send(200, body); return;
        }
        if (route.endsWith('/audit') && req.method === 'GET') { send(200, { items: audit }); return; }
        if ((route.endsWith('/reports') || route.endsWith('/today')) && req.method === 'GET') {
          const report = contractReportFixture();
          if (url.searchParams.get('range') === 'week') {
            report.total_min *= 7;
            report.by_day[0].minutes *= 7;
          }
          send(200, deleted ? { total_min: 0, blocked_count: 0, by_day: [], top_apps: [], top_domains: [] } : report); return;
        }
        if (route.endsWith('/requests') && req.method === 'GET') { send(200, { requests }); return; }
        if (route.endsWith('/respond') && req.method === 'POST') {
          if (!['approved', 'rejected'].includes(body.decision) || typeof (body.reply ?? '') !== 'string') { send(400, {}); return; }
          const reqId = decodeURIComponent(route.split('/')[2]);
          requests = requests.map(item => (item.id === reqId ? { ...item, status: body.decision, reply: body.reply || '' } : item));
          send(200, { request_id: reqId, status: body.decision }); return;
        }
        if (route.endsWith('/commands') && req.method === 'POST') {
          if (!['lock', 'unlock', 'add_time'].includes(body.cmd)) { send(400, {}); return; }
          send(202, { demo: true, cmd: body.cmd, ws_pushed: false }); return; // Receipt only: no lock/unlock code exists here.
        }
        if (route.endsWith('/data') && req.method === 'DELETE') { deleted = true; requests = []; send(200, { status: 'purged', deleted_events: 0, ws_pushed: 0 }); return; }
        send(404, {}); return;
      }
      if (req.method !== 'GET') { send(405, {}); return; }
      const target = path.resolve(root, `.${decodeURIComponent(route === '/' ? '/index.html' : route)}`);
      if (!target.startsWith(root + path.sep) || !['.html', '.css', '.js', '.mjs'].includes(path.extname(target))) { send(404, {}); return; }
      let content = await readFile(target, 'utf8');
      if (target.endsWith('.html')) content = content.replace(/(<body[^>]*>)/, '$1<p role="status" style="margin:12px;padding:16px;background:#fff1c2;color:#49380a;border:2px solid #a77b17">DEMO GIẢ LẬP — dữ liệu trong RAM, không có Server/Agent thật. Dùng thông tin giả; nút khóa không khóa máy.</p>');
      const types = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.mjs': 'text/javascript' };
      res.writeHead(200, { 'Content-Type': `${types[path.extname(target)]}; charset=utf-8`, 'Cache-Control': 'no-store', 'Set-Cookie': `csrf_token=${csrf}; Path=/; SameSite=Strict` });
      res.end(content);
    } catch { send(400, { demo: true, error: 'Invalid fixture request or missing file' }); }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.argv[2] || 8765);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Port must be 1–65535');
  createDemoServer().listen(port, '127.0.0.1', () => console.info(`[L6][web] MOCK ONLY http://127.0.0.1:${port} — no Agent, no device actions`));
}
