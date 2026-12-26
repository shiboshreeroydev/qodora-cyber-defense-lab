// Qodora Cyber Defense Lab v2.0.0 - SOC dashboard server (Node stdlib only)
// Binds 127.0.0.1 only. Tool installs are allowlist-only (config/tools.json IDs),
// terminal commands are allowlisted and run without a shell.
// Designed and developed by Shiboshree Roy.
const http = require('http');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const ROOT = path.join(__dirname, '..');
const PORT = process.env.PORT || 7331;
const PY = process.platform === 'win32' ? 'python' : 'python3';
let installJob = { running: false, id: null, log: [], done: null };

function sendJson(res, obj, code = 200) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}
function readBody(req, cb) {
  let body = '';
  req.on('data', d => { body += d; if (body.length > 200000) req.destroy(); });
  req.on('end', () => { try { cb(JSON.parse(body || '{}')); } catch { cb({}); } });
}
function runPython(args, cb) {
  const child = spawn(PY, [path.join(ROOT, 'python', 'lab.py'), ...args], { cwd: ROOT });
  let out = '', err = '';
  child.stdout.on('data', d => out += d);
  child.stderr.on('data', d => err += d);
  child.on('close', code => cb(code, out, err));
}
function pythonJson(res, args) {
  runPython(args, (code, out, err) => {
    try { sendJson(res, JSON.parse(out)); }
    catch { sendJson(res, { error: (err || out || 'command failed').slice(-800) }, 500); }
  });
}

// Allowlisted terminal commands -> python lab.py subcommands (argv, no shell)
function terminalCommand(raw) {
  const parts = String(raw || '').trim().split(/\s+/).filter(Boolean);
  const cmd = (parts[0] || '').toLowerCase();
  const rest = parts.slice(1).join(' ');
  switch (cmd) {
    case 'help': return { text: [
      'scan                     real defense scan of this machine',
      'system                   OS + listening ports audit',
      'tools                    defense tools arsenal status',
      'install <tool-id>        one-click install a missing tool (e.g. install nmap)',
      'classify <message>       phishing / malware-lure / safe check',
      'domain <domain>          typosquat check vs trusted domains',
      'ioc <text>               extract IPs / URLs / hashes from text',
      'headers <url>            HTTP security-header audit (authorized targets)',
      'tls <host>               TLS certificate check (authorized targets)',
      'scan-host <host>         port scan (localhost / LAN / authorized only)',
      'version | whoami | clear'].join('\n') };
    case 'version': return { text: 'Qodora Cyber Defense Lab v2.0.0 — Rust + Python + C# + JavaScript + Ruby' };
    case 'whoami': return { text: 'defender@qodora-lab — Designed and developed by Shiboshree Roy' };
    case 'scan': return { args: ['demo'] };
    case 'system': return { args: ['system'] };
    case 'tools': return { args: ['tools'] };
    case 'classify': return rest ? { args: ['classify', rest] } : { text: 'usage: classify <message>' };
    case 'domain': return parts[1] ? { args: ['domain', parts[1]] } : { text: 'usage: domain <domain>' };
    case 'ioc': return rest ? { args: ['ioc', rest] } : { text: 'usage: ioc <text>' };
    case 'headers': return parts[1] ? { args: ['headers', parts[1]] } : { text: 'usage: headers <url>' };
    case 'tls': return parts[1] ? { args: ['tls', parts[1]] } : { text: 'usage: tls <host>' };
    case 'scan-host': return parts[1] ? { args: ['scan-host', parts[1]] } : { text: 'usage: scan-host <host>' };
    case 'install': return parts[1] ? { install: parts[1].toLowerCase() } : { text: 'usage: install <tool-id>  (see: tools)' };
    default: return { text: `unknown command: ${cmd} — type "help"` };
  }
}

function startInstall(toolId) {
  if (installJob.running) return { error: `install already running: ${installJob.id}` };
  const registry = JSON.parse(fs.readFileSync(path.join(ROOT, 'config', 'tools.json'), 'utf8')).tools;
  const tool = registry.find(t => t.id === toolId);
  if (!tool) return { error: `unknown tool id "${toolId}" — allowlist only, see Tools Arsenal` };
  installJob = { running: true, id: toolId, log: [`[INSTALL] ${tool.name} ...`], done: null };
  const child = spawn(PY, [path.join(ROOT, 'python', 'lab.py'), 'tool-install', toolId], { cwd: ROOT });
  let out = '';
  child.stdout.on('data', d => out += d);
  child.stderr.on('data', d => installJob.log.push(String(d).trim()));
  child.on('close', () => {
    let result = {};
    try { result = JSON.parse(out); } catch {}
    installJob.running = false;
    installJob.done = result;
    installJob.log.push(result.ok
      ? `[INSTALL] ${tool.name} installed successfully ✓ (re-check Tools Arsenal; restart lab if PATH needs refresh)`
      : `[INSTALL] ${tool.name} FAILED: ${result.error || 'exit ' + result.exit_code} — Windows may need UAC approval / App Installer (winget).`);
  });
  return { started: true, id: toolId, name: tool.name };
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  if (url.pathname === '/' || url.pathname === '/index.html') {
    const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'));
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(html);
  }
  if (url.pathname === '/api/health')
    return sendJson(res, { status: 'online', lab: 'Qodora Cyber Defense Lab v2.0.0', node: process.version, platform: process.platform, time: new Date().toISOString() });
  if (url.pathname === '/api/report') {
    const p = path.join(ROOT, 'data', 'report.json');
    if (!fs.existsSync(p)) return sendJson(res, { error: 'No report yet. Click RUN DEFENSE SCAN.' }, 404);
    return sendJson(res, JSON.parse(fs.readFileSync(p, 'utf8')));
  }
  if (url.pathname === '/api/run-demo' && req.method === 'POST') return pythonJson(res, ['demo']);
  if (url.pathname === '/api/system') return pythonJson(res, ['system']);
  if (url.pathname === '/api/tools') return pythonJson(res, ['tools']);
  if (url.pathname === '/api/tools/install' && req.method === 'POST') {
    return readBody(req, body => {
      if (body.confirm !== true) return sendJson(res, { error: 'confirm:true required' }, 400);
      const r = startInstall(String(body.id || '').toLowerCase());
      sendJson(res, r, r.error ? 400 : 200);
    });
  }
  if (url.pathname === '/api/tools/install-status')
    return sendJson(res, { running: installJob.running, id: installJob.id, log: installJob.log.slice(-30), done: installJob.done });
  if (url.pathname === '/api/classify' && req.method === 'POST') {
    return readBody(req, body => {
      const text = String(body.text || '').slice(0, 2000);
      if (!text) return sendJson(res, { error: 'text required' }, 400);
      pythonJson(res, ['classify', text]);
    });
  }
  if (url.pathname === '/api/terminal' && req.method === 'POST') {
    return readBody(req, body => {
      const action = terminalCommand(body.command);
      if (action.text) return sendJson(res, { output: action.text });
      if (action.install) {
        const r = startInstall(action.install);
        return sendJson(res, { output: r.error || `[INSTALL] started: ${r.name} — watch Tools Arsenal / install status`, install: r });
      }
      runPython(action.args, (code, out, err) => {
        let pretty = out;
        try { pretty = JSON.stringify(JSON.parse(out), null, 2); } catch {}
        sendJson(res, { output: (pretty || err || 'no output').slice(0, 12000) });
      });
    });
  }
  sendJson(res, { error: 'not found' }, 404);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`Qodora Cyber Defense Lab v2.0.0 SOC terminal: http://127.0.0.1:${PORT}`);
});
