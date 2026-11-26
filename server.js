// Zownium Key Server - zero dependencies, Node 18+ (22 recommended)
// Shared key = unlimited simultaneous players. Once key = one active session at a time.
// Storage: Upstash Redis (REST) when UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN are set,
// otherwise a local data.json (lost on every restart on Render free).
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
const SESSION_TTL = (+process.env.SESSION_TTL || 150) * 1000; // no heartbeat for 150s => key free
const HEARTBEAT_SEC = 60;
const EPOCH = 1735689600;
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

const UP_URL = String(process.env.UPSTASH_REDIS_REST_URL || "").trim().replace(/\/+$/, "");
const UP_TOKEN = String(process.env.UPSTASH_REDIS_REST_TOKEN || "").trim();
const USE_REDIS = !!(UP_URL && UP_TOKEN);
const K_REVOKED = "zk:revoked", K_SESS = "zk:sessions";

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
let db = { revoked: {}, sessions: {} }; // revoked[key]=ts ; sessions[key]={sid,player,last,ip}
let loaded = !USE_REDIS;                // with Redis, nothing is served until the stored data is loaded
const kicked = new Map();               // sid -> ts : kicked/logged-out sessions may not silently reclaim the key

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
        try { const s = JSON.parse(S[j + 1]); s.last = Date.now(); db.sessions[S[j]] = s; } catch (e) {} // grace: owner has SESSION_TTL to heartbeat after a restart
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
  for (const k in db.sessions) if (now - db.sessions[k].last > SESSION_TTL) { delete db.sessions[k]; q("HDEL", K_SESS, k); dirty = true; }
  if (!USE_REDIS && dirty) { dirty = false; try { fs.writeFileSync(DATA_FILE + ".tmp", JSON.stringify(db)); fs.renameSync(DATA_FILE + ".tmp", DATA_FILE); } catch (e) { console.error("save fail", e.message); } }
}, 5000).unref();

/* ---------- helpers ---------- */
const rl = new Map(); // ip -> [count, windowStart]
function limited(ip, max = 60) {
  const now = Date.now(); let r = rl.get(ip);
  if (!r || now - r[1] > 60000) { r = [0, now]; rl.set(ip, r); }
  return ++r[0] > max;
}
setInterval(() => { rl.clear(); const t = Date.now() - 3600000; for (const [s, ts] of kicked) if (ts < t) kicked.delete(s); }, 300000).unref();

function send(res, code, obj) {
  const s = JSON.stringify(obj);
  res.writeHead(code, { "Access-Control-Allow-Origin": "*", "Content-Type": "application/json", "Content-Length": Buffer.byteLength(s), "Cache-Control": "no-store" });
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
function putSession(k, s) { db.sessions[k] = s; q("HSET", K_SESS, k, JSON.stringify(s)); save(); }
function dropSession(k, markKicked) {
  const cur = db.sessions[k];
  if (cur && markKicked) kicked.set(cur.sid, Date.now());
  if (cur) { delete db.sessions[k]; q("HDEL", K_SESS, k); save(); }
}

/* ---------- routes ---------- */
const routes = {
  "POST /login": async (req, res, ip) => {
    const j = await body(req); const c = checkKey(j.key);
    if (c.err) return send(res, 200, { ok: false, error: c.err });
    const cur = db.sessions[c.k];
    if (c.d.once && live(cur) && cur.sid !== j.sid)
      return send(res, 200, { ok: false, error: "KEY_IN_USE" });
    let sid = c.d.once && live(cur) ? cur.sid : newSid(); // same client re-login keeps its session
    if (c.d.once) putSession(c.k, { sid, player: String(j.player || "").slice(0, 32), last: Date.now(), ip });
    // shared keys are stateless; we still hand out a sid so the client code stays identical
    return send(res, 200, { ok: true, sid, exp: c.d.exp, once: c.d.once, heartbeat: HEARTBEAT_SEC });
  },
  "POST /heartbeat": async (req, res, ip) => {
    const j = await body(req); const c = checkKey(j.key);
    if (c.err) return send(res, 200, { ok: false, error: c.err });
    if (!c.d.once) return send(res, 200, { ok: true, exp: c.d.exp });
    const cur = db.sessions[c.k];
    // heartbeats only touch memory: no disk / Redis write per heartbeat
    if (live(cur) && cur.sid === j.sid) { cur.last = Date.now(); return send(res, 200, { ok: true, exp: c.d.exp }); }
    if (!live(cur) && j.sid && !kicked.has(j.sid)) { // our session lapsed (e.g. network blip) and nobody took it: reclaim
      putSession(c.k, { sid: j.sid, player: cur ? cur.player : "", last: Date.now(), ip });
      return send(res, 200, { ok: true, exp: c.d.exp });
    }
    return send(res, 200, { ok: false, error: "SESSION_TAKEN" });
  },
  "POST /logout": async (req, res) => {
    const j = await body(req); const k = norm(j.key); const cur = db.sessions[k];
    if (cur && cur.sid === j.sid) dropSession(k, true);
    return send(res, 200, { ok: true });
  },
  "GET /health": async (req, res) => send(res, 200, { ok: true, loaded, store: USE_REDIS ? "upstash" : "file", sessions: Object.keys(db.sessions).length, pendingWrites: pending.length }),

  /* admin: header  x-admin-token: <ADMIN_TOKEN> */
  "POST /admin/revoke": async (req, res) => { const j = await body(req); const k = norm(j.key); db.revoked[k] = Date.now(); q("HSET", K_REVOKED, k, String(db.revoked[k])); dropSession(k, true); save(); send(res, 200, { ok: true }); },
  "POST /admin/unrevoke": async (req, res) => { const j = await body(req); const k = norm(j.key); delete db.revoked[k]; q("HDEL", K_REVOKED, k); save(); send(res, 200, { ok: true }); },
  "POST /admin/kick": async (req, res) => { const j = await body(req); dropSession(norm(j.key), true); send(res, 200, { ok: true }); },
  "GET /admin/revoked": async (req, res) => send(res, 200, { ok: true, count: Object.keys(db.revoked).length, keys: Object.keys(db.revoked).map(pretty) }),
  "GET /admin/sessions": async (req, res) => send(res, 200, { ok: true, revoked: Object.keys(db.revoked).length,
    sessions: Object.entries(db.sessions).filter(([, s]) => live(s)).map(([k, s]) => ({ key: pretty(k), player: s.player, ip: s.ip, secondsAgo: Math.round((Date.now() - s.last) / 1000) })) }),
};

http.createServer(async (req, res) => {
  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
  if (req.method === "OPTIONS") { res.writeHead(204, { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,POST,OPTIONS", "Access-Control-Allow-Headers": "content-type,x-admin-token", "Access-Control-Max-Age": "86400" }); return res.end(); }
  const route = req.method + " " + req.url.split("?")[0];
  const h = routes[route];
  if (!h) return send(res, 404, { ok: false, error: "NOT_FOUND" });
  if (route !== "GET /health" && !loaded) return send(res, 503, { ok: false, error: "SERVER_STARTING" });
  if (route.includes("/admin/")) {
    const t = String(req.headers["x-admin-token"] || "");
    const okT = ADMIN_TOKEN && t.length === ADMIN_TOKEN.length && crypto.timingSafeEqual(Buffer.from(t), Buffer.from(ADMIN_TOKEN));
    if (!okT) return send(res, 401, { ok: false, error: "UNAUTHORIZED" });
  } else if (limited(ip)) return send(res, 429, { ok: false, error: "RATE_LIMIT" });
  try { await h(req, res, ip); } catch (e) { send(res, 500, { ok: false, error: "SERVER_ERROR" }); }
}).listen(PORT, () => console.log("Zownium key server on :" + PORT + " (store: " + (USE_REDIS ? "upstash" : "file") + ")"));

if (USE_REDIS) loadRedis(); else mergeEnvRevoked();

process.on("uncaughtException", e => console.error("uncaught", e && e.message));
process.on("unhandledRejection", e => console.error("unhandled", e && e.message));

module.exports = { decodeKey };
  
