// server.js — Cloud Console server (Node.js + Express)
// Run: CONSOLE_SECRET=... ALLOW_ORIGIN=https://site.example node server.js
//
// Env:
//   CONSOLE_SECRET  required. The site sends it in the X-Console-Secret header.
//   ALLOW_ORIGIN    optional. One origin, "*", or a comma-separated list. Default "*".
//   CONSOLE_ROOT    optional. Folder that /ls, /cat and /rm may touch. Default: process cwd.
//   PORT            optional. Default 8080. Binds 0.0.0.0.
//
// API (the site is the contract, do not change these shapes):
//   GET  /health                                  -> 200 {ok, hostname, uptime, node, root, time}
//   POST /exec  {cmd, cwd?, timeout?}             -> 200 {stdout, stderr, code, cwd, error}
//   GET  /ls?path=.                               -> 200 {path, entries:[{name,type,size,mtime}]}
//   GET  /cat?path=file                           -> 200 {path, content, truncated, limitBytes}
//   POST /rm    {path, recursive?}                -> 200 {ok, removed}
//   Every endpoint except /health needs X-Console-Secret. Bad or missing -> 401 {error}.

'use strict';

const express = require('express');
const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const fsp = fs.promises;
const os = require('os');
const path = require('path');

/* ------------------------------- environment ------------------------------- */

const PORT = Number(process.env.PORT) || 8080;
const HOST = '0.0.0.0';
const SECRET = String(process.env.CONSOLE_SECRET || '');
const ORIGINS = String(process.env.ALLOW_ORIGIN || '*')
  .split(',')
  .map((s) => s.trim().replace(/\/+$/, ''))
  .filter(Boolean);
const ROOT = path.resolve(process.env.CONSOLE_ROOT || process.cwd());

const TIMEOUT_DEFAULT_MS = 30 * 1000;
const TIMEOUT_MAX_MS = 120 * 1000;
const MAX_OUTPUT_BYTES = 512 * 1024; // per stream, then the text is cut
const MAX_READ_BYTES = 200 * 1024; // /cat

if (!SECRET) {
  console.error('FATAL: CONSOLE_SECRET is not set.');
  console.error('Set CONSOLE_SECRET to a long random value before you start the server, for example:');
  console.error("  CONSOLE_SECRET=$(node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\") node server.js");
  process.exit(1);
}
if (SECRET.length < 16) {
  console.warn('WARNING: CONSOLE_SECRET is short. Use at least 32 random characters.');
}
if (ORIGINS.includes('*')) {
  console.log('CORS: every origin is allowed. Set ALLOW_ORIGIN to your site URL to lock this down.');
} else {
  console.log('CORS: allowed origins: ' + ORIGINS.join(', '));
}
if (!fs.existsSync(ROOT) || !fs.statSync(ROOT).isDirectory()) {
  console.error('FATAL: CONSOLE_ROOT is not a folder: ' + ROOT);
  process.exit(1);
}

/* --------------------------------- helpers --------------------------------- */

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1); // Railway / one reverse proxy in front of this server
app.use(express.json({ limit: '1mb' }));

function secretMatches(given) {
  const a = Buffer.from(String(given || ''), 'utf8');
  const b = Buffer.from(SECRET, 'utf8');
  if (a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(a, b);
  } catch (e) {
    return false;
  }
}

// CORS for every request, including /health and the OPTIONS preflight.
app.use((req, res, next) => {
  const origin = req.get('Origin');
  if (ORIGINS.includes('*')) {
    res.setHeader('Access-Control-Allow-Origin', '*');
  } else if (origin && ORIGINS.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  } else if (!origin) {
    res.setHeader('Access-Control-Allow-Origin', ORIGINS[0]);
  }
  // No header is set for a disallowed origin: the browser then blocks the reply.
  res.setHeader(
    'Access-Control-Allow-Headers',
    'Content-Type, X-Console-Secret, X-Console-Uid, Authorization, X-Device-Id, X-Device-Fingerprint, X-Postback-Secret, X-Client'
  );
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Max-Age', '600');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// k24 rewards app routes: /api/*, /postback/:network and /admin/ads/*.
// They do their own auth (Firebase ID token, postback secret, Console secret)
// and are mounted here, before the console route guard below. Existing
// /exec, /ls, /cat and /rm routes are unchanged.
require('./ads')(app, { consoleSecret: SECRET });

// /health is the only open endpoint. The site sends the header anyway; it is not needed here.
app.get('/health', (req, res) => {
  res.json({
    ok: true,
    hostname: os.hostname(),
    uptime: Math.round(process.uptime()),
    node: process.version,
    root: ROOT,
    time: new Date().toISOString()
  });
});

// Auth for everything else.
app.use((req, res, next) => {
  if (!secretMatches(req.get('X-Console-Secret'))) {
    return res.status(401).json({ error: 'bad secret' });
  }
  next();
});

// Resolve a request path inside ROOT. Symlinks are resolved when the target exists.
async function resolveInside(rel) {
  const raw = String(rel === undefined || rel === null ? '.' : rel);
  if (raw.includes('\0')) throw new Error('path is outside the root folder');
  const target = path.resolve(ROOT, '.' + path.sep + raw);
  let real = target;
  try {
    real = await fsp.realpath(target);
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
    // The file may not exist yet (rm). Check the deepest existing parent instead.
    let parent = path.dirname(target);
    for (;;) {
      try {
        const realParent = await fsp.realpath(parent);
        real = path.join(realParent, path.relative(parent, target));
        break;
      } catch (err) {
        if (err.code !== 'ENOENT') throw err;
        if (parent === ROOT || path.dirname(parent) === parent) {
          real = target;
          break;
        }
        parent = path.dirname(parent);
      }
    }
  }
  if (real !== ROOT && !real.startsWith(ROOT + path.sep)) {
    throw new Error('path is outside the root folder');
  }
  return { target, real };
}

function showPath(abs) {
  const rel = path.relative(ROOT, abs).split(path.sep).join('/');
  return rel ? '~/' + rel : '~';
}

function cut(text) {
  if (text.length <= MAX_OUTPUT_BYTES) return { text, cut: false };
  return {
    text: text.slice(0, MAX_OUTPUT_BYTES) + '\n[output stopped at ' + MAX_OUTPUT_BYTES + ' bytes]',
    cut: true
  };
}

/* ---------------------------------- /exec ---------------------------------- */

app.post('/exec', async (req, res) => {
  const body = req.body || {};
  const cmd = String(body.cmd === undefined || body.cmd === null ? '' : body.cmd);
  if (!cmd.trim()) return res.status(400).json({ error: 'empty command' });

  let cwd;
  try {
    const resolved = await resolveInside(body.cwd || '.');
    const st = await fsp.stat(resolved.real);
    if (!st.isDirectory()) return res.status(400).json({ error: 'cwd is not a folder' });
    cwd = resolved.real;
  } catch (e) {
    return res.status(400).json({ error: e.code === 'ENOENT' ? 'cwd does not exist' : e.message });
  }

  let timeout = Number(body.timeout);
  if (!Number.isFinite(timeout) || timeout <= 0) timeout = TIMEOUT_DEFAULT_MS;
  timeout = Math.min(Math.max(Math.floor(timeout), 1000), TIMEOUT_MAX_MS);

  const child = spawn(cmd, {
    cwd,
    shell: process.env.SHELL || '/bin/bash',
    detached: true, // own process group, so the timeout kills children too
    stdio: ['ignore', 'pipe', 'pipe']
  });

  let stdout = '';
  let stderr = '';
  let stopped = false;
  const startedAt = Date.now();
  let done = false;

  child.stdout.on('data', (chunk) => {
    if (stdout.length <= MAX_OUTPUT_BYTES) stdout += chunk.toString('utf8');
  });
  child.stderr.on('data', (chunk) => {
    if (stderr.length <= MAX_OUTPUT_BYTES) stderr += chunk.toString('utf8');
  });

  const timer = setTimeout(() => {
    stopped = true;
    killTree(child);
  }, timeout);

  function killTree(proc) {
    try {
      process.kill(-proc.pid, 'SIGKILL');
    } catch (e) {
      try {
        proc.kill('SIGKILL');
      } catch (err) {
        /* already gone */
      }
    }
  }

  function finish(code, note) {
    if (done) return;
    done = true;
    clearTimeout(timer);
    const out = cut(stdout);
    const err = cut(stderr);
    res.json({
      stdout: out.text,
      stderr: err.text,
      code: typeof code === 'number' && Number.isFinite(code) ? code : 1,
      cwd: showPath(cwd),
      error: note || null
    });
  }

  child.on('error', (e) => finish(1, 'could not start the command: ' + e.message));

  child.on('close', (code, signal) => {
    if (stopped) {
      return finish(
        124,
        'command stopped after ' + timeout + ' ms (limit ' + TIMEOUT_MAX_MS + ' ms), runtime ' +
          (Date.now() - startedAt) + ' ms'
      );
    }
    if (signal) return finish(1, 'command ended by signal ' + signal);
    finish(typeof code === 'number' ? code : 1, null);
  });

  // If the client goes away, do not leave the command running.
  res.on('close', () => {
    if (!done) {
      stopped = true;
      killTree(child);
    }
  });
});

/* ----------------------------------- /ls ----------------------------------- */

app.get('/ls', async (req, res) => {
  let dir;
  try {
    const resolved = await resolveInside(req.query.path || '.');
    const st = await fsp.stat(resolved.real);
    if (!st.isDirectory()) return res.status(400).json({ error: 'not a folder' });
    dir = resolved.real;
  } catch (e) {
    return res.status(400).json({ error: e.code === 'ENOENT' ? 'no such folder' : e.message });
  }

  try {
    const rows = await fsp.readdir(dir, { withFileTypes: true });
    const entries = await Promise.all(
      rows.map(async (r) => {
        const full = path.join(dir, r.name);
        let size = 0;
        let mtime = null;
        let type = r.isDirectory() ? 'dir' : 'file';
        try {
          const st = await fsp.lstat(full);
          size = st.size;
          mtime = st.mtime;
          if (st.isDirectory()) type = 'dir';
          else if (st.isSymbolicLink()) {
            const target = await fsp.stat(full);
            type = target.isDirectory() ? 'dir' : 'file';
            size = target.size;
          }
        } catch (e) {
          /* a broken link or a race: show what we know */
        }
        return { name: r.name, type, size, mtime };
      })
    );
    res.json({ path: showPath(dir), entries });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

/* ---------------------------------- /cat ----------------------------------- */

app.get('/cat', async (req, res) => {
  if (!req.query.path) return res.status(400).json({ error: 'path is required' });

  let file;
  try {
    const resolved = await resolveInside(req.query.path);
    const st = await fsp.stat(resolved.real);
    if (!st.isFile()) return res.status(400).json({ error: 'not a file' });
    file = resolved.real;
  } catch (e) {
    return res.status(400).json({ error: e.code === 'ENOENT' ? 'no such file' : e.message });
  }

  let handle;
  try {
    const st = await fsp.stat(file);
    handle = await fsp.open(file, 'r');
    const buf = Buffer.alloc(Math.min(st.size, MAX_READ_BYTES));
    let read = 0;
    while (read < buf.length) {
      const { bytesRead } = await handle.read(buf, read, buf.length - read, read);
      if (bytesRead === 0) break;
      read += bytesRead;
    }
    res.json({
      path: String(req.query.path),
      content: buf.subarray(0, read).toString('utf8'),
      truncated: st.size > read,
      limitBytes: MAX_READ_BYTES
    });
  } catch (e) {
    res.status(400).json({ error: e.message });
  } finally {
    if (handle) handle.close().catch(() => {});
  }
});

/* ----------------------------------- /rm ----------------------------------- */

app.post('/rm', async (req, res) => {
  const body = req.body || {};
  const rel = typeof body.path === 'string' ? body.path : '';
  if (!rel.trim()) return res.status(400).json({ error: 'path is required' });

  let target;
  try {
    const resolved = await resolveInside(rel);
    target = resolved.real;
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }

  if (target === ROOT) {
    return res.status(400).json({ error: 'refusing to delete the root folder' });
  }

  try {
    const st = await fsp.lstat(target);
    if (st.isDirectory() && body.recursive !== true) {
      return res.status(400).json({ error: 'this is a folder; send recursive: true to delete it' });
    }
    await fsp.rm(target, { recursive: body.recursive === true, force: false });
    res.json({ ok: true, removed: rel });
  } catch (e) {
    res.status(400).json({ error: e.code === 'ENOENT' ? 'no such file or folder' : e.message });
  }
});

/* ---------------------------------- 404 ----------------------------------- */

app.use((req, res) => {
  res.status(404).json({ error: 'no such endpoint' });
});

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'body must be JSON' });
  }
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'body is too large' });
  }
  console.error('request failed:', err && err.message ? err.message : err);
  res.status(500).json({ error: 'internal error' });
});

/* --------------------------------- listen ---------------------------------- */

const server = app.listen(PORT, HOST, () => {
  console.log('Cloud Console server on http://' + HOST + ':' + PORT);
  console.log('root: ' + ROOT);
  console.log('command time limit: ' + TIMEOUT_MAX_MS + ' ms (default ' + TIMEOUT_DEFAULT_MS + ' ms)');
});

function shutdown(signal) {
  console.log(signal + ' received, closing.');
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
