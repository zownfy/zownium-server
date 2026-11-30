// Zownium Key Server - zero dependencies, Node 18+ (22 recommended)
// Shared key = unlimited simultaneous players. Once key = one active session at a time.
// Storage: Upstash Redis (REST) when UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN are set,
// otherwise a local data.json (lost on every restart on Render free).
//
// v2: sessions are now tracked per LOGIN (keyed by sid), not per KEY.
//   - v1 only ever called putSession() for "once" keys, so a "shared" key had no session row at all:
//     /admin/kick on a shared key was a silent no-op, and /admin/sessions never listed anyone using one.
//   - Revoke/kick now drop every live session of a key, not just the one the old per-key row happened to hold.
//   - The server still tells the client how often to heartbeat (the "heartbeat" field in /login's reply), so making
//     that faster (HEARTBEAT_SEC) speeds up how fast a revoke/kick is *noticed* with NO client-side changes.
const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PORT = process.env.PORT || 3000;
const SECRET = process.env.SECRET || "";            // REQUIRED: same secret you type in the manager's Secret box
if (SECRET.length < 16) { console.error("SECRET env var missing/too short (min 16 chars). Set it in your host's Environment settings."); process.exit(1); }
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || "";   // REQUIRED for /admin/* (empty = admin disabled)
if (!ADMIN_TOKEN) console.warn("WARNING: ADMIN_TOKEN not set, revoke/kick/sessions are disabled.");
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, "data.json");
// Heartbeat drives how fast a revoke/kick is noticed (worst case ~= HEARTBEAT_SEC, not minutes). The client reads
// this value from /login's reply every time, so changing it here needs no client update.
const HEARTBEAT_SEC = +process.env.HEARTBEAT_SEC || 12;
const SESSION_TTL = (+process.env.SESSION_TTL || Math.max(30, HEARTBEAT_SEC * 3)) * 1000; // missed beats tolerated before a session is considered dead
const EPOCH = 1735689600;
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
// Only the dashboard needs to call /admin/*; everything else (the Minecraft client) isn't a browser and ignores CORS.
const ADMIN_ORIGIN = process.env.ADMIN_ORIGIN || "https://zownfy.github.io";

const UP_URL = String(process.env.UPSTASH_REDIS_REST_URL || "").trim().replace(/\/+$/, "");
const UP_TOKEN = String(process.env.UPSTASH_REDIS_REST_TOKEN || "").trim();
const USE_REDIS = !!(UP_URL && UP_TOKEN);
const K_REVOKED = "zk:revoked", K_SESS = "zk:sessions2"; // new hash: v1's "zk:sessions" was keyed by key, not sid

/* ---------- key decode (same rules as index.html / Auth.java) ---------- */
function decodeKey(raw) {
  const s = String(raw || "").toUpperCase().replace(/[- ]/g, "");
  if (s.length !== 20) return null;
  let acc = 0, bits = 0; const b = [];
  for (let i = 0; i < 20 && b.length < 12; i++) {
    const v = B32.indexOf(s[i]); if (v < 0) return null;
    acc = ((acc << 5) | v) & 0xffff; bits += 5;
    if (bits >= 8) { bits -= 8; b.push((acc >> bits) & 255); }
  }
  const sig = crypto.createHmac("sha256", SECRET).update(Buffer.from(b.slice(0, 6))).digest().subarray(0, 6);
  if (!crypto.timingSafeEqual(sig, Buffer.from(b.slice(6, 12)))) return null;
  const once = (b[0] & 128) !== 0;
  const minutes = (b[0] & 127) * 16777216 + b[1] * 65536 + b[2] * 256 + b[3];
  // canonical form re-encoded from the 12 signed bytes: ignores the padding bits of the last char
  let canon = "", a2 = 0, b2 = 0;
  for (const x of b) { a2 = (a2 << 8) | x; b2 += 8; while (b2 >= 5) { b2 -= 5; canon += B32[(a2 >> b2) & 31]; } a2 &= (1 << b2) - 1; }
  if (b2 > 0) canon += B32[(a2 << (5 - b2)) & 31];
  return { exp: EPOCH + minutes * 60, once, canon };
}
const norm = k => { const d = decodeKey(k); return d ? d.canon : String(k || "").toUpperCase().replace(/[- ]/g, ""); };
const pretty = k => k.replace(/(.{5})/g, "$1-").replace(/-$/, "");

/* ---------- state ---------- */
// sessions[sid] = { key, player, last, ip, once }. Several sids can share the same `key` (shared keys do, on
// purpose); "once" keys are only ever allowed one *live* sid per key, enforced in /login.
let db = { revoked: {}, sessions: {} };
let loaded = !USE_REDIS;                // with Redis, nothing is served until the stored data is loaded
const kicked = new Map();               // sid -> ts : a kicked/logged-out sid may not silently reclaim its key

if (!USE_REDIS) {
  try { db = Object.assign(db, JSON.parse(fs.readFileSync(DATA_FILE, "utf8"))); } catch (e) {}
  console.warn("WARNING: Upstash not configured - revoked keys are lost on every restart.");
}

// Optional one-time migration / fallback: REVOKED_KEYS env (comma separated). Re-applied on every start.
function mergeEnvRevoked() {
  for (const k of String(process.env.REVOKED_KEYS || "").split(",")) {
    const n = norm(k.trim());
    if (n && !db.revoked[n]) { db.revoked[n] = Date.now(); q("HSET", K_REVOKED, n, String(db.revoked[n])); }
  }
}

/* ---------- Upstash (REST pipeline) ---------- */
async function redis(cmds) {
  const r = await fetch(UP_URL + "/pipeline", {
    method: "POST",
    headers: { Authorization: "Bearer " + UP_TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify(cmds),
    signal: AbortSignal.timeout(5000),
  });
  if (!r.ok) throw new Error("upstash HTTP " + r.status);
  const out = await r.json();
  const bad = out.find(x => x && x.error);
  if (bad) throw new Error("upstash: " + bad.error);
  return out.map(x => x.result);
}
let pending = [], flushing = false;
function q(...cmd) { if (USE_REDIS) pending.push(cmd); }
async function flush() {
  if (!USE_REDIS || flushing || !pending.length) return;
  flushing = true;
  const batch = pending; pending = [];
  try { await redis(batch); }
  catch (e) { pending = batch.concat(pending); console.error("redis write failed, will retry:", e.message); }
  flushing = false;
}
setInterval(flush, 2000).unref();
const pairs = x => Array.isArray(x) ? x : Object.entries(x || {}).flat();

async function loadRedis() {
  for (let i = 0; ; i++) {
    try {
      const [rev, ses] = await redis([["HGETALL", K_REVOKED], ["HGETALL", K_SESS]]);
      const R = pairs(rev), S = pairs(ses);
      for (let j = 0; j < R.length; j += 2) db.revoked[R[j]] = +R[j + 1] || Date.now();
      for (let j = 0; j < S.length; j += 2) {
        try {
          const s = JSON.parse(S[j + 1]);
          if (!s || !s.key) continue; // defensive: skip anything not shaped like a v2 session row
          s.last = Date.now(); // grace: owner has SESSION_TTL to heartbeat after a restart
          db.sessions[S[j]] = s;
        } catch (e) {}
      }
      mergeEnvRevoked();
      loaded = true;
      console.log("Upstash loaded: " + Object.keys(db.revoked).length + " revoked, " + Object.keys(db.sessions).length + " sessions");
      return;
    } catch (e) {
      console.error("Upstash load failed (retrying):", e.message);
      await new Promise(r => setTimeout(r, Math.min(30000, 2000 * (i + 1))));
    }
  }
}

/* ---------- housekeeping ---------- */
let dirty = false; // file mode only
const save = () => { dirty = true; };
setInterval(() => {
  const now = Date.now();
  for (const sid in db.sessions) if (now - db.sessions[sid].last > SESSION_TTL) { delete db.sessions[sid]; q("HDEL", K_SESS, sid); dirty = true; }
  if (!USE_REDIS && dirty) { dirty = false; try { fs.writeFileSync(DATA_FILE + ".tmp", JSON.stringify(db)); fs.renameSync(DATA_FILE + ".tmp", DATA_FILE); } catch (e) { console.error("save fail", e.message); } }
}, 5000).unref();

/* ---------- helpers ---------- */
const rl = new Map(); // ip -> [count, windowStart]
function limited(ip, max = 60) {
  const now = Date.now(); let r = rl.get(ip);
  if (!r || now - r[1] > 60000) { r = [0, now]; rl.set(ip, r); }
  return ++r[0] > max;
}
// brute-force guard on the admin token: 5 bad attempts from one IP -> that IP is locked out for 10 minutes,
// independent of the normal request rate limit above (which only applies to non-admin routes).
const adminFails = new Map(); // ip -> [count, firstFailTs]
const ADMIN_MAX_FAILS = 5, ADMIN_LOCKOUT_MS = 10 * 60000;
function adminLocked(ip) {
  const r = adminFails.get(ip);
  return !!(r && r[0] >= ADMIN_MAX_FAILS && Date.now() - r[1] < ADMIN_LOCKOUT_MS);
}
function adminFail(ip) {
  const r = adminFails.get(ip);
  if (!r || Date.now() - r[1] > ADMIN_LOCKOUT_MS) adminFails.set(ip, [1, Date.now()]);
  else r[0]++;
}
setInterval(() => {
  rl.clear();
  const t = Date.now() - 3600000;
  for (const [s, ts] of kicked) if (ts < t) kicked.delete(s);
  for (const [ip, r] of adminFails) if (Date.now() - r[1] > ADMIN_LOCKOUT_MS) adminFails.delete(ip);
}, 300000).unref();

function send(res, code, obj, origin) {
  const s = JSON.stringify(obj);
  res.writeHead(code, { "Access-Control-Allow-Origin": origin || "*", "Vary": "Origin", "Content-Type": "application/json", "Content-Length": Buffer.byteLength(s), "Cache-Control": "no-store" });
  res.end(s);
}
function body(req) {
  return new Promise(r => {
    let d = ""; req.on("data", c => { d += c; if (d.length > 4096) req.destroy(); });
    req.on("end", () => { try { r(JSON.parse(d || "{}")); } catch (e) { r({}); } });
    req.on("close", () => r({})); req.on("error", () => r({}));
  });
}
function checkKey(raw) {
  const d = decodeKey(raw);
  if (!d) return { err: "INVALID_KEY" };
  const k = d.canon;
  if (db.revoked[k]) return { err: "REVOKED" };
  if (d.exp <= Date.now() / 1000) return { err: "EXPIRED" };
  return { k, d };
}
const live = s => s && Date.now() - s.last <= SESSION_TTL;
const newSid = () => crypto.randomBytes(16).toString("hex");
function putSession(sid, s) { db.sessions[sid] = s; q("HSET", K_SESS, sid, JSON.stringify(s)); save(); }
function dropSid(sid, markKicked) {
  const cur = db.sessions[sid];
  if (!cur) return false;
  if (markKicked) kicked.set(sid, Date.now());
  delete db.sessions[sid]; q("HDEL", K_SESS, sid); save();
  return true;
}
/** Every currently-live sid logged in under this key (0..N: shared keys can have many at once). */
function liveSidsForKey(k) {
  const out = [];
  for (const sid in db.sessions) if (db.sessions[sid].key === k && live(db.sessions[sid])) out.push(sid);
  return out;
}
/** Drops every live session of a key right now (used by revoke and kick alike) and returns how many it hit. */
function dropAllForKey(k) {
  let n = 0;
  for (const sid of liveSidsForKey(k)) if (dropSid(sid, true)) n++;
  return n;
}

/* ---------- routes ---------- */
const routes = {
  "POST /login": async (req, res, ip) => {
    const j = await body(req); const c = checkKey(j.key);
    if (c.err) return send(res, 200, { ok: false, error: c.err });
    if (c.d.once && liveSidsForKey(c.k).length) return send(res, 200, { ok: false, error: "KEY_IN_USE" });
    const sid = newSid();
    putSession(sid, { key: c.k, player: String(j.player || "").slice(0, 32), last: Date.now(), ip, once: c.d.once });
    return send(res, 200, { ok: true, sid, exp: c.d.exp, once: c.d.once, heartbeat: HEARTBEAT_SEC });
  },
  "POST /heartbeat": async (req, res, ip) => {
    const j = await body(req); const c = checkKey(j.key);
    if (c.err) return send(res, 200, { ok: false, error: c.err });
    const sid = String(j.sid || "");
    const cur = db.sessions[sid];
    if (live(cur) && cur.key === c.k) { cur.last = Date.now(); return send(res, 200, { ok: true, exp: c.d.exp }); }
    if (kicked.has(sid)) return send(res, 200, { ok: false, error: "SESSION_TAKEN" }); // explicitly revoked/kicked: never silently reclaim
    if (sid) { // our row lapsed (e.g. a network blip past SESSION_TTL) and nobody kicked it: reclaim it
      putSession(sid, { key: c.k, player: cur ? cur.player : "", last: Date.now(), ip, once: c.d.once });
      return send(res, 200, { ok: true, exp: c.d.exp });
    }
    return send(res, 200, { ok: false, error: "SESSION_TAKEN" });
  },
  "POST /logout": async (req, res) => {
    const j = await body(req); dropSid(String(j.sid || ""), true);
    return send(res, 200, { ok: true });
  },
  "GET /health": async (req, res) => send(res, 200, { ok: true, loaded, store: USE_REDIS ? "upstash" : "file", sessions: Object.keys(db.sessions).length, pendingWrites: pending.length }),

  /* admin: header  x-admin-token: <ADMIN_TOKEN> */
  "POST /admin/revoke": async (req, res, ip) => {
    const j = await body(req); const k = norm(j.key);
    db.revoked[k] = Date.now(); q("HSET", K_REVOKED, k, String(db.revoked[k]));
    const n = dropAllForKey(k); save();
    console.log(`[admin] revoke ${pretty(k)} by ${ip} (dropped ${n} live session${n === 1 ? "" : "s"})`);
    send(res, 200, { ok: true, dropped: n });
  },
  "POST /admin/unrevoke": async (req, res, ip) => {
    const j = await body(req); const k = norm(j.key);
    delete db.revoked[k]; q("HDEL", K_REVOKED, k); save();
    console.log(`[admin] unrevoke ${pretty(k)} by ${ip}`);
    send(res, 200, { ok: true });
  },
  "POST /admin/kick": async (req, res, ip) => {
    const j = await body(req); const k = norm(j.key);
    const n = dropAllForKey(k);
    console.log(`[admin] kick ${pretty(k)} by ${ip} (dropped ${n} live session${n === 1 ? "" : "s"})`);
    send(res, 200, { ok: true, dropped: n });
  },
  "GET /admin/revoked": async (req, res) => send(res, 200, { ok: true, count: Object.keys(db.revoked).length, keys: Object.keys(db.revoked).map(pretty) }),
  "GET /admin/sessions": async (req, res) => send(res, 200, {
    ok: true, revoked: Object.keys(db.revoked).length,
    sessions: Object.entries(db.sessions).filter(([, s]) => live(s))
      .map(([sid, s]) => ({ key: pretty(s.key), player: s.player, ip: s.ip, once: !!s.once, secondsAgo: Math.round((Date.now() - s.last) / 1000) })),
  }),
};

http.createServer(async (req, res) => {
  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
  const isAdmin = req.url.split("?")[0].includes("/admin/");
  const origin = isAdmin ? ADMIN_ORIGIN : "*";
  if (req.method === "OPTIONS") { res.writeHead(204, { "Access-Control-Allow-Origin": origin, "Vary": "Origin", "Access-Control-Allow-Methods": "GET,POST,OPTIONS", "Access-Control-Allow-Headers": "content-type,x-admin-token", "Access-Control-Max-Age": "86400" }); return res.end(); }
  const route = req.method + " " + req.url.split("?")[0];
  const h = routes[route];
  if (!h) return send(res, 404, { ok: false, error: "NOT_FOUND" }, origin);
  if (route !== "GET /health" && !loaded) return send(res, 503, { ok: false, error: "SERVER_STARTING" }, origin);
  if (isAdmin) {
    if (adminLocked(ip)) return send(res, 429, { ok: false, error: "LOCKED_OUT" }, origin);
    const t = String(req.headers["x-admin-token"] || "");
    const okT = ADMIN_TOKEN && t.length === ADMIN_TOKEN.length && crypto.timingSafeEqual(Buffer.from(t), Buffer.from(ADMIN_TOKEN));
    if (!okT) { adminFail(ip); return send(res, 401, { ok: false, error: "UNAUTHORIZED" }, origin); }
  } else if (limited(ip)) return send(res, 429, { ok: false, error: "RATE_LIMIT" }, origin);
  try { await h(req, res, ip); } catch (e) { send(res, 500, { ok: false, error: "SERVER_ERROR" }, origin); }
}).listen(PORT, () => console.log("Zownium key server on :" + PORT + " (store: " + (USE_REDIS ? "upstash" : "file") + ", heartbeat: " + HEARTBEAT_SEC + "s)"));

if (USE_REDIS) loadRedis(); else mergeEnvRevoked();

process.on("uncaughtException", e => console.error("uncaught", e && e.message));
process.on("unhandledRejection", e => console.error("unhandled", e && e.message));

module.exports = { decodeKey };
