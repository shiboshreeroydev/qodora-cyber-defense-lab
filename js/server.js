// Qodora Cyber Defense Lab - Hollywood SOC dashboard server (Node stdlib only, no npm install)
// Binds to 127.0.0.1 only. Designed and developed by Shiboshree Roy.
const http = require('http');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const ROOT = path.join(__dirname, '..');
const PORT = process.env.PORT || 7331;

function sendJson(res, obj, code = 200) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  if (url.pathname === '/' || url.pathname === '/index.html') {
    const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'));
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(html);
  }
  if (url.pathname === '/api/health') {
    return sendJson(res, { status: 'online', lab: 'Qodora Cyber Defense Lab v1.0.0', node: process.version, time: new Date().toISOString() });
  }
  if (url.pathname === '/api/report') {
    const p = path.join(ROOT, 'data', 'report.json');
    if (!fs.existsSync(p)) return sendJson(res, { error: 'No report yet. Click RUN DEFENSE SCAN.' }, 404);
    return sendJson(res, JSON.parse(fs.readFileSync(p, 'utf8')));
  }
  if (url.pathname === '/api/run-demo' && req.method === 'POST') {
    const py = process.platform === 'win32' ? 'python' : 'python3';
    const child = spawn(py, [path.join(ROOT, 'python', 'lab.py'), 'demo'], { cwd: ROOT });
    let out = '', err = '';
    child.stdout.on('data', d => out += d);
    child.stderr.on('data', d => err += d);
    child.on('close', code => {
      if (code !== 0) return sendJson(res, { error: err || 'scan failed' }, 500);
      try { sendJson(res, JSON.parse(out)); } catch { sendJson(res, { error: 'bad scan output' }, 500); }
    });
    return;
  }
  if (url.pathname === '/api/classify' && req.method === 'POST') {
    let body = '';
    req.on('data', d => body += d);
    req.on('end', () => {
      let text = '';
      try { text = String(JSON.parse(body).text || '').slice(0, 2000); } catch {}
      if (!text) return sendJson(res, { error: 'text required' }, 400);
      const py = process.platform === 'win32' ? 'python' : 'python3';
      const child = spawn(py, [path.join(ROOT, 'python', 'lab.py'), 'classify', text], { cwd: ROOT });
      let out = '';
      child.stdout.on('data', d => out += d);
      child.on('close', () => { try { sendJson(res, JSON.parse(out)); } catch { sendJson(res, { error: 'classify failed' }, 500); } });
    });
    return;
  }
  sendJson(res, { error: 'not found' }, 404);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`Qodora Cyber Defense Lab SOC terminal: http://127.0.0.1:${PORT}`);
});
