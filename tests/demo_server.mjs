// UI-only fixture server. Binds loopback, keeps data in RAM, never contacts an Agent.
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { reportFixture } from './helpers/report-dom.mjs';

const root = path.resolve(fileURLToPath(new URL('../dashboard/', import.meta.url)));
export function createDemoServer() {
  const csrf = randomBytes(24).toString('hex');
  let signedIn = false, deleted = false;
  const children = [{ child_id: 'ch_demo', name: 'An (dữ liệu giả)' }];
  let requests = [
    { id: 'req_time', kind: 'more_time', subject: '', note: 'Em muốn thêm giờ để làm bài.' },
    { id: 'req_page', kind: 'unblock', subject: 'example.test', note: 'Em nghĩ trang học bị chặn nhầm.' },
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
        // Demonstrate the existing UI's CSRF header; this fixture has no real accounts.
        if (req.method !== 'GET' && req.headers['x-csrf-token'] !== csrf) { send(403, {}); return; }
        if (route === '/auth/register' && req.method === 'POST') { send(201, {}); return; }
        if (route === '/auth/login' && req.method === 'POST') { signedIn = true; send(200, {}); return; }
        if (route === '/auth/logout' && req.method === 'POST') { signedIn = false; send(200, {}); return; }
        if (route === '/ping' && req.method === 'GET') { send(200, { demo: true }); return; }
        if (!signedIn && !route.startsWith('/child-view/')) { send(401, {}); return; }
        if (route === '/children' && req.method === 'POST') {
          children.push({ child_id: `ch_demo_${children.length}`, name: String(body.name || 'Trẻ giả lập').slice(0, 80) });
          send(201, children.at(-1)); return;
        }
        if (route === '/children' && req.method === 'GET') { send(200, children); return; }
        if (route === '/devices' && req.method === 'GET') {
          send(200, [{ device_id: 'dev_demo', hostname: 'Máy giả lập — không có Agent', online: true }]); return;
        }
        if (route === '/enroll/code' && req.method === 'POST') {
          send(200, { code: 'DEMO1234', expires_at: new Date(Date.now() + 600000).toISOString() }); return;
        }
        if (route.endsWith('/policy') && req.method === 'PUT') {
          audit.push({ who: body.set_by, at: new Date().toISOString(), ip: '127.0.0.1', old: {}, new: body });
          send(202, {}); return;
        }
        if (route.endsWith('/audit') && req.method === 'GET') { send(200, audit); return; }
        if ((route.endsWith('/reports') || route.endsWith('/today')) && req.method === 'GET') {
          const report = reportFixture();
          if (url.searchParams.get('range') === 'week') {
            report.totalSec *= 7;
            report.buckets[0].durationSec *= 7;
          }
          send(200, deleted ? { totalSec: 0, blockedCount: 0, buckets: [], apps: [], domains: [] } : report); return;
        }
        if (route.endsWith('/requests') && req.method === 'GET') { send(200, requests); return; }
        if (route.endsWith('/respond') && req.method === 'POST') {
          if (typeof body.fixture_decision !== 'boolean' || typeof body.fixture_note !== 'string') { send(400, {}); return; }
          requests = requests.filter(item => item.id !== decodeURIComponent(route.split('/')[2]));
          send(202, {}); return;
        }
        if (route.endsWith('/commands') && req.method === 'POST') {
          if (!['lock', 'unlock', 'add_time'].includes(body.cmd)) { send(400, {}); return; }
          send(202, { demo: true }); return; // Receipt only: no lock/unlock code exists here.
        }
        if (route.endsWith('/data') && req.method === 'DELETE') { deleted = true; requests = []; send(202, {}); return; }
        send(404, {}); return;
      }
      if (req.method !== 'GET') { send(405, {}); return; }
      if (route === '/integration.mjs') {
        res.writeHead(200, { 'Content-Type': 'text/javascript', 'Cache-Control': 'no-store' });
        res.end('export const decodeReport=x=>x;export const decodeRequests=x=>x;export const encodeResponse=({approved,note})=>({fixture_decision:approved,fixture_note:note});');
        return;
      }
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
