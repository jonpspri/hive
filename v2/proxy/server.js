import express from 'express';
import { createProxyMiddleware } from 'http-proxy-middleware';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const PROXY_PORT = parseInt(process.env.HIVE_PROXY_PORT || '3001', 10);
const GO_API_PORT = parseInt(process.env.HIVE_API_PORT || '3002', 10);
const GO_API_URL = process.env.HIVE_API_URL || `http://127.0.0.1:${GO_API_PORT}`;
const TTYD_PORT = parseInt(process.env.HIVE_TTYD_PORT || '7681', 10);
const TTYD_URL = `http://127.0.0.1:${TTYD_PORT}`;
// SECURITY (V3 F10): the token may also be supplied as a mounted file
// (Kubernetes secret volume / Docker secret) via HIVE_DASHBOARD_TOKEN_FILE;
// the env var wins when both are set. The shipped entrypoint resolves this
// before launch, so this is only a fallback for standalone runs.
function resolveDashboardToken() {
  if (process.env.HIVE_DASHBOARD_TOKEN) return process.env.HIVE_DASHBOARD_TOKEN;
  const file = process.env.HIVE_DASHBOARD_TOKEN_FILE;
  if (file) {
    try { return fs.readFileSync(file, 'utf8').trim(); } catch { /* fall through to fail-closed */ }
  }
  return '';
}
const DASHBOARD_TOKEN = resolveDashboardToken();
const STATIC_DIR = process.env.HIVE_STATIC_DIR || path.join(__dirname, 'public');

// SECURITY (V3 §3.1): fail closed. With no token, requireAuth below used to
// be a silent no-op — every mutation on this port (published on all
// interfaces in the shipped compose) was unauthenticated — and the old guard
// only fired under NODE_ENV=production, which nothing in the shipped config
// sets. The shipped entrypoint auto-generates and persists a token, so a
// missing token here means the proxy was started outside the supported
// deployment path: refuse to serve rather than run unauthenticated.
if (!DASHBOARD_TOKEN) {
  console.error('[SECURITY] HIVE_DASHBOARD_TOKEN is not set — refusing to start with all mutations unauthenticated.');
  console.error('[SECURITY] Set HIVE_DASHBOARD_TOKEN (or HIVE_DASHBOARD_TOKEN_FILE), or start via the shipped entrypoint, which auto-generates and persists a token.');
  process.exit(1);
}

// SECURITY (V3 §3.2): ttyd's basic-auth credential is a RANDOM PER-BOOT
// value the entrypoint writes 0600 to this file — never the dashboard token
// (which must not appear on ttyd's world-readable /proc argv) and never
// durable. The proxy injects it as Basic auth when forwarding /terminal, so
// the operator UX (dashboard token via ?token= / cookie) is unchanged while
// the ttyd argv carries only a throwaway loopback credential.
let ttydAuthHeader = '';
if (process.env.HIVE_TTYD_CREDENTIAL_FILE) {
  try {
    const cred = fs.readFileSync(process.env.HIVE_TTYD_CREDENTIAL_FILE, 'utf8').trim();
    if (cred) ttydAuthHeader = 'Basic ' + Buffer.from(cred).toString('base64');
  } catch { /* ttyd runs unauthenticated on loopback; proxy gate still applies */ }
}

const app = express();
app.disable('x-powered-by');

function requireAuth(req, res, next) {
  // Unreachable: the startup guard above refuses to run without a token.
  // Fail closed (500), never silently allow, if that invariant is broken.
  if (!DASHBOARD_TOKEN) return res.status(500).json({ error: 'server misconfigured' });
  const authHeader = req.headers.authorization || '';
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) return res.status(401).json({ error: 'Unauthorized' });
  const supplied = Buffer.from(match[1]);
  const expected = Buffer.from(DASHBOARD_TOKEN);
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  next();
}

app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.redoc.ly",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "worker-src blob:",
    "img-src 'self' data: https:",
    "font-src 'self' https:",
    "connect-src 'self' https: ws: wss:",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; '));
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('Pragma', 'no-cache');
  next();
});

const PUBLIC_POST_PATHS = ['/api/contribute/register'];
app.use((req, res, next) => {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    if (PUBLIC_POST_PATHS.some(p => req.url.startsWith(p))) return next();
    return requireAuth(req, res, next);
  }
  next();
});

const apiProxy = createProxyMiddleware({
  target: GO_API_URL,
  changeOrigin: true,
  pathRewrite: (path) => `/api${path}`,
  on: {
    proxyReq(proxyReq, req) {
      if (req.headers.upgrade) return;
      proxyReq.removeHeader('X-Hive-User');
      proxyReq.removeHeader('X-Hive-Role');
      if (DASHBOARD_TOKEN) {
        proxyReq.setHeader('X-Hive-Internal', DASHBOARD_TOKEN);
      } else {
        proxyReq.removeHeader('X-Hive-Internal');
      }
    },
    error(err, req, res) {
      console.error(`[proxy] ${req.method} ${req.url} → ${err.message}`);
      if (res.writeHead) {
        res.writeHead(502, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Go API unavailable', detail: err.message }));
      }
    },
  },
});
// OpenAPI spec — serve from dashboard dir (bypasses Go API proxy)
const DASHBOARD_DIR = process.env.HIVE_DASHBOARD_DIR || path.join(__dirname, '..', 'dashboard');
app.get('/api/openapi.json', (_req, res) => {
  const specPath = path.join(DASHBOARD_DIR, 'openapi.json');
  try {
    res.type('json').send(fs.readFileSync(specPath, 'utf8'));
  } catch {
    res.status(404).json({ error: 'OpenAPI spec not found' });
  }
});

// Redoc API documentation (read-only)
app.get('/api-docs', (_req, res) => {
  res.type('html').send(`<!DOCTYPE html>
<html><head>
  <title>Hive API Reference</title>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link href="https://fonts.googleapis.com/css?family=Montserrat:300,400,700|Roboto:300,400,700" rel="stylesheet">
  <style>body { margin: 0; padding: 0; }</style>
</head><body>
  <redoc spec-url="/api/openapi.json"></redoc>
  <script src="https://cdn.redoc.ly/redoc/latest/bundles/redoc.standalone.js"></script>
</body></html>`);
});

app.use('/api', apiProxy);

const ttydProxy = createProxyMiddleware({
  target: TTYD_URL,
  changeOrigin: true,
  pathRewrite: (p) => p.replace(/^\/terminal/, '') || '/',
  on: {
    // Inject the per-boot ttyd credential (§3.2) on both plain HTTP and the
    // websocket upgrade so /terminal keeps working through the proxy while
    // the credential itself stays off the client entirely.
    proxyReq(proxyReq) {
      if (ttydAuthHeader) proxyReq.setHeader('Authorization', ttydAuthHeader);
    },
    proxyReqWs(proxyReq) {
      if (ttydAuthHeader) proxyReq.setHeader('Authorization', ttydAuthHeader);
    },
    error(err, req, res) {
      console.error(`[ttyd-proxy] ${req.method} ${req.url} → ${err.message}`);
      if (res.writeHead) {
        res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end('Terminal unavailable');
      }
    },
  },
});
app.use('/terminal', (req, res, next) => {
  const host = req.headers.host || '';
  const isHosted = host.endsWith('.hive.kubestellar.io');
  if (isHosted) {
    const cookies = (req.headers.cookie || '').split(';').reduce((acc, c) => {
      const [k, ...v] = c.trim().split('=');
      if (k) acc[k] = v.join('=');
      return acc;
    }, {});
    const user = cookies['hive_hub_user'];
    if (!user) {
      if (req.headers.upgrade === 'websocket') {
        req.socket.destroy();
        return;
      }
      res.status(401).send('Terminal access requires authentication');
      return;
    }
  }
  next();
}, ttydProxy);

app.use(express.static(STATIC_DIR, { index: false }));

const indexPath = path.join(STATIC_DIR, 'index.html');
let indexHtml = '';
try { indexHtml = fs.readFileSync(indexPath, 'utf8'); } catch { /* built at startup */ }

function serveIndex(_req, res) {
  if (!indexHtml) {
    try { indexHtml = fs.readFileSync(indexPath, 'utf8'); } catch { /* ignore */ }
  }
  // SECURITY: never inject the dashboard token into the served HTML. Doing so
  // handed the only API credential to every visitor who could reach this port,
  // reducing "authentication" to "can you open the page". The frontend now
  // obtains the token only from an operator who pastes it (stored in
  // localStorage), so the served page carries no secret.
  res.sendFile(indexPath);
}

const contributeProxy = createProxyMiddleware({
  target: GO_API_URL,
  changeOrigin: true,
  on: {
    proxyReq(proxyReq, req) {
      if (!req.headers.upgrade) {
        proxyReq.removeHeader('X-Hive-Internal');
        proxyReq.removeHeader('X-Hive-User');
        proxyReq.removeHeader('X-Hive-Role');
      }
      proxyReq.setHeader('X-Forwarded-Host', req.headers.host || '');
    },
  },
});
app.get('/contribute', contributeProxy);
app.get('/contribute/', contributeProxy);

const leaderboardProxy = createProxyMiddleware({
  target: GO_API_URL,
  changeOrigin: true,
});
app.get('/leaderboard', leaderboardProxy);
app.get('/leaderboard/', leaderboardProxy);

app.get('/snapshot/leaderboard', (_req, res) => res.redirect('/leaderboard'));

const snapshotProxy = createProxyMiddleware({
  target: GO_API_URL,
  changeOrigin: true,
});
app.get('/snapshot', snapshotProxy);

app.get('/', serveIndex);
app.get('/{*splat}', serveIndex);

const server = app.listen(PROXY_PORT, () => {
  console.log(`[hive-proxy] Dashboard proxy on :${PROXY_PORT} → Go API at ${GO_API_URL}`);
});

server.on('upgrade', (req, socket, head) => {
  if (req.url.startsWith('/api/contribute/ws')) {
    req.url = req.url.replace(/^\/api/, '');
    apiProxy.upgrade(req, socket, head);
    return;
  }
  if (req.url.startsWith('/terminal')) {
    const host = req.headers.host || '';
    const isHosted = host.endsWith('.hive.kubestellar.io');
    if (isHosted) {
      const cookies = (req.headers.cookie || '').split(';').reduce((acc, c) => {
        const [k, ...v] = c.trim().split('=');
        if (k) acc[k] = v.join('=');
        return acc;
      }, {});
      if (!cookies['hive_hub_user']) {
        socket.destroy();
        return;
      }
    } else if (DASHBOARD_TOKEN) {
      const params = new URL(req.url, `http://${req.headers.host}`).searchParams;
      const token = params.get('token') || '';
      const supplied = Buffer.from(token);
      const expected = Buffer.from(DASHBOARD_TOKEN);
      if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
        socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
      }
    }
    ttydProxy.upgrade(req, socket, head);
  }
});
