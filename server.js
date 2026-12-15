const express = require('express');
const http = require('http');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

// ---- Settings (override with environment variables on Render) ----
const PORT = parseInt(process.env.PORT || '3000', 10);
const REPORT_THRESHOLD = parseInt(process.env.REPORT_THRESHOLD || '100', 10); // reports from different people
const SUSPEND_MINUTES = parseInt(process.env.SUSPEND_MINUTES || '5', 10);
const REPORT_WINDOW_HOURS = parseInt(process.env.REPORT_WINDOW_HOURS || '24', 10);
// Sites allowed to use this server (e.g. your Neocities address). Empty = any site.
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').map((x) => x.trim()).filter(Boolean);
const OFFER_SECONDS = parseInt(process.env.OFFER_SECONDS || '15', 10); // time to accept or skip a candidate
const MAX_CONNECTIONS_PER_IP = parseInt(process.env.MAX_CONNECTIONS_PER_IP || '20', 10);
const SUSPEND_MS = SUSPEND_MINUTES * 60 * 1000;
const REPORT_WINDOW_MS = REPORT_WINDOW_HOURS * 60 * 60 * 1000;

const app = express();
app.set('trust proxy', true);
app.get('/', (_req, res) => res.sendFile(path.join(__dirname, 'index.html')));

app.get('/healthz', (_req, res) => res.send('ok'));

// ICE servers for WebRTC. Add a TURN server with env vars TURN_URL, TURN_USER, TURN_CRED.
let cfCache = { at: 0, servers: null };
async function cloudflareIceServers() {
  const id = process.env.CF_TURN_KEY_ID;
  const token = process.env.CF_TURN_API_TOKEN;
  if (!id || !token) return null;
  if (cfCache.servers && Date.now() - cfCache.at < 30 * 60 * 1000) return cfCache.servers;
  try {
    const r = await fetch(`https://rtc.live.cloudflare.com/v1/turn/keys/${id}/credentials/generate-ice-servers`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ttl: 86400 }),
      signal: AbortSignal.timeout(4000),
    });
    const j = await r.json();
    if (!Array.isArray(j.iceServers)) return null;
    // Port 53 is blocked by browsers and only causes timeouts.
    const servers = j.iceServers.map((s) => ({ ...s, urls: [].concat(s.urls).filter((u) => !/:53(\?|$)/.test(u)) }));
    cfCache = { at: Date.now(), servers };
    return servers;
  } catch (_) {
    return null;
  }
}

app.get('/ice', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const o = (req.headers || {}).origin;
  res.set('Access-Control-Allow-Origin', ALLOWED_ORIGINS.length ? (ALLOWED_ORIGINS.includes(o) ? o : ALLOWED_ORIGINS[0]) : '*');
  const cf = await cloudflareIceServers();
  if (cf) return res.json({ iceServers: cf });
  const iceServers = [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'] }];
  if (process.env.TURN_URL) {
    iceServers.push({
      urls: process.env.TURN_URL.split(',').map((s) => s.trim()),
      username: process.env.TURN_USER || '',
      credential: process.env.TURN_CRED || '',
    });
  }
  res.json({ iceServers });
});

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 64 * 1024 });

// ---- Helpers ----
function clientIp(req) {
  const xf = req.headers['x-forwarded-for'];
  let ip =
    req.headers['cf-connecting-ip'] ||
    req.headers['true-client-ip'] ||
    (xf ? xf.split(',')[0].trim() : req.socket.remoteAddress || '');
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  return ip;
}

function isPrivateIp(ip) {
  return (
    !ip ||
    ip === '::1' ||
    ip.startsWith('127.') ||
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
    ip.startsWith('fc') ||
    ip.startsWith('fd')
  );
}

const geoCache = new Map();
async function lookupCountry(req, ip) {
  const cf = req.headers['cf-ipcountry'];
  if (cf && /^[A-Za-z]{2}$/.test(cf) && cf.toUpperCase() !== 'XX') return cf.toUpperCase();
  if (geoCache.has(ip)) return geoCache.get(ip);
  if (isPrivateIp(ip)) return null;
  try {
    const r = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}?fields=success,country_code`, {
      signal: AbortSignal.timeout(2500),
    });
    const j = await r.json();
    if (j && j.success && /^[A-Za-z]{2}$/.test(j.country_code || '')) {
      const code = j.country_code.toUpperCase();
      if (geoCache.size > 5000) geoCache.clear();
      geoCache.set(ip, code);
      return code;
    }
  } catch (_) {
    /* lookup failed: the client shows a globe instead */
  }
  return null;
}

const hashIp = (ip) => crypto.createHash('sha256').update('vocly:' + ip).digest('hex').slice(0, 24);

// ---- State ----
const clients = new Set();
let queue = [];
const suspended = new Map(); // ipKey -> timestamp when the pause ends
const reports = new Map(); // offender ipKey -> Map(reporter ipKey -> timestamp)

const send = (ws, obj) => {
  if (ws.readyState === 1) ws.send(JSON.stringify(obj));
};

function cleanName(n) {
  const t = String(n || '')
    .replace(/[\u0000-\u001f\u007f<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 20);
  return t || 'Guest';
}

function resetPair(c) {
  clearTimeout(c.offerTimer);
  c.offerTimer = null;
  c.accepted = false;
  c.inCall = false;
}

function leaveChat(c, notifyPartner = true) {
  queue = queue.filter((x) => x !== c);
  resetPair(c);
  const p = c.partner;
  if (p) {
    c.partner = null;
    p.partner = null;
    resetPair(p);
    if (notifyPartner) send(p.ws, { type: 'partner-left' });
  }
}

function secondsLeft(ipKey) {
  const until = suspended.get(ipKey);
  if (!until) return 0;
  const s = Math.ceil((until - Date.now()) / 1000);
  if (s <= 0) {
    suspended.delete(ipKey);
    return 0;
  }
  return s;
}

// Step 1: two people are shown to each other. Nobody's microphone is used yet.
function pair(a, b) {
  a.partner = b;
  b.partner = a;
  a.accepted = b.accepted = false;
  a.inCall = b.inCall = false;
  send(a.ws, { type: 'candidate', peer: { name: b.name, country: b.country }, seconds: OFFER_SECONDS });
  send(b.ws, { type: 'candidate', peer: { name: a.name, country: a.country }, seconds: OFFER_SECONDS });
  const t = setTimeout(() => offerExpired(a, b), OFFER_SECONDS * 1000 + 500);
  a.offerTimer = b.offerTimer = t;
}

// Nobody (or only one person) accepted in time.
function offerExpired(a, b) {
  if (a.partner !== b || a.inCall) return;
  a.partner = b.partner = null;
  for (const x of [a, b]) {
    const accepted = x.accepted;
    resetPair(x);
    // The one who accepted searches again; the one who did not answer goes back to the start.
    send(x.ws, accepted ? { type: 'partner-left', reason: 'timeout' } : { type: 'idle', reason: 'timeout' });
  }
}

// Step 2: both accepted, so the call starts.
function startCall(a, b) {
  clearTimeout(a.offerTimer);
  a.offerTimer = b.offerTimer = null;
  a.inCall = b.inCall = true;
  send(a.ws, { type: 'matched', role: 'caller', peer: { name: b.name, country: b.country } });
  send(b.ws, { type: 'matched', role: 'callee', peer: { name: a.name, country: a.country } });
}

function findPartner(c) {
  const s = secondsLeft(c.ipKey);
  if (s > 0) return send(c.ws, { type: 'suspended', seconds: s });
  leaveChat(c);
  while (queue.length) {
    const m = queue.shift();
    if (m !== c && m.ws.readyState === 1 && !m.partner) return pair(c, m);
  }
  queue.push(c);
  send(c.ws, { type: 'searching' });
}

function handleReport(c) {
  const offender = c.partner;
  if (!offender || !c.inCall) return; // reports only count from inside a real call
  const now = Date.now();
  const bucket = reports.get(offender.ipKey) || new Map();
  for (const [k, t] of bucket) if (now - t > REPORT_WINDOW_MS) bucket.delete(k);
  bucket.set(c.ipKey, now); // each reporter counts once
  reports.set(offender.ipKey, bucket);

  const reached = bucket.size >= REPORT_THRESHOLD;
  if (reached) {
    reports.delete(offender.ipKey);
    suspended.set(offender.ipKey, now + SUSPEND_MS);
  }

  leaveChat(c, false);
  send(c.ws, { type: 'reported' });

  if (reached) {
    for (const other of clients) {
      if (other.ipKey === offender.ipKey) {
        leaveChat(other);
        send(other.ws, { type: 'suspended', seconds: SUSPEND_MINUTES * 60 });
      }
    }
  } else {
    // Let the other person know the call ended, without saying why.
    const p = offender;
    p.partner = null;
    send(p.ws, { type: 'partner-left' });
  }
}

// ---- WebSocket ----
wss.on('connection', async (ws, req) => {
  if (ALLOWED_ORIGINS.length && !ALLOWED_ORIGINS.includes(req.headers.origin)) return ws.close(1008, 'origin not allowed');
  const ip = clientIp(req);
  const c = { ws, ip, ipKey: hashIp(ip), country: null, name: 'Guest', partner: null, accepted: false, inCall: false, offerTimer: null, alive: true, msgs: 0, lastSeen: Date.now() };
  let sameIp = 0;
  for (const o of clients) if (o.ipKey === c.ipKey) sameIp++;
  if (sameIp >= MAX_CONNECTIONS_PER_IP) return ws.close(1008, 'too many connections');
  clients.add(c);

  ws.on('pong', () => (c.alive = true));
  ws.on('message', (raw) => {
    if (++c.msgs > 400) return ws.terminate(); // flood protection (counter resets every 10 s)
    c.lastSeen = Date.now();
    let m;
    try {
      m = JSON.parse(raw);
    } catch (_) {
      return;
    }
    switch (m.type) {
      case 'find':
        if (m.name !== undefined) c.name = cleanName(m.name);
        findPartner(c);
        break;
      case 'accept':
        if (c.partner && !c.inCall && !c.accepted) {
          c.accepted = true;
          if (c.partner.accepted) startCall(c.partner, c);
        }
        break;
      case 'decline':
        if (c.partner && !c.inCall) {
          leaveChat(c); // tells the other person, who searches again
          findPartner(c);
        }
        break;
      case 'hb':
        break;
      case 'leave':
        leaveChat(c);
        break;
      case 'signal':
        if (c.partner && m.data && typeof m.data === 'object') send(c.partner.ws, { type: 'signal', data: m.data });
        break;
      case 'report':
        handleReport(c);
        break;
    }
  });
  ws.on('close', () => {
    leaveChat(c);
    clients.delete(c);
  });
  ws.on('error', () => {});

  c.country = await lookupCountry(req, ip);
  send(ws, { type: 'hello', online: clients.size });
});

// Keep connections healthy and drop dead ones.
setInterval(() => {
  for (const c of clients) {
    // No sign of life for 15 s (page closed, phone locked, tab frozen): end their call.
    if (!c.alive || Date.now() - c.lastSeen > 15000) {
      c.ws.terminate();
      continue;
    }
    c.alive = false;
    c.ws.ping();
  }
}, 10000);

// Online counter.
setInterval(() => {
  const n = clients.size;
  for (const c of clients) send(c.ws, { type: 'online', n });
}, 8000);

setInterval(() => {
  for (const c of clients) c.msgs = 0;
  const now = Date.now();
  for (const [k, until] of suspended) if (until <= now) suspended.delete(k);
  for (const [k, bucket] of reports) {
    for (const [r, t] of bucket) if (now - t > REPORT_WINDOW_MS) bucket.delete(r);
    if (!bucket.size) reports.delete(k);
  }
}, 10000);

process.on('uncaughtException', (e) => console.error('uncaughtException', e));
process.on('unhandledRejection', (e) => console.error('unhandledRejection', e));

server.listen(PORT, () => console.log(`Vocly running on port ${PORT}`));
