// Zownium Key Server - zero dependencies, Node 18+
// Shared key = unlimited simultaneous players. Once key = one active session at a time.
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

/* ---------- state ---------- */
let db = { revoked: {}, sessions: {} }; // revoked[key]=ts ; sessions[key]={sid,player,last,ip}
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DATA_FILE, "utf8"))); } catch (e) {}
// Render free disk is wiped on every restart/redeploy, so data.json (and the revoked list) is lost.
// REVOKED_KEYS env var (comma separated keys) is re-applied on every start so revokes survive restarts.
for (const k of String(process.env.REVOKED_KEYS || "").split(",")) { const n = norm(k.trim()); if (n) db.revoked[n] = db.revoked[n] || Date.now(); }
const kicked = new Map(); // sid -> ts : kicked/logged-out sessions may not silently reclaim the key
let dirty = false;
const save = () => { dirty = true; };
setInterval(() => {
  const now = Date.now();
  for (const k in db.sessions) if (now - db.sessions[k].last > SESSION_TTL) { delete db.sessions[k]; dirty = true; }
  if (dirty) { dirty = false; try { fs.writeFileSync(DATA_FILE + ".tmp", JSON.stringify(db)); fs.renameSync(DATA_FILE + ".tmp", DATA_FILE); } catch (e) { console.error("save fail", e.message); } }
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

/* ---------- routes ---------- */
const routes = {
  "POST /login": async (req, res, ip) => {
    const j = await body(req); const c = checkKey(j.key);
    if (c.err) return send(res, 200, { ok: false, error: c.err });
    const cur = db.sessions[c.k];
    if (c.d.once && live(cur) && cur.sid !== j.sid)
      return send(res, 200, { ok: false, error: "KEY_IN_USE" });
    let sid = c.d.once && live(cur) ? cur.sid : newSid(); // same client re-login keeps its session
    if (c.d.once) { db.sessions[c.k] = { sid, player: String(j.player || "").slice(0, 32), last: Date.now(), ip }; save(); }
    // shared keys are stateless; we still hand out a sid so the client code stays identical
    return send(res, 200, { ok: true, sid, exp: c.d.exp, once: c.d.once, heartbeat: HEARTBEAT_SEC });
  },
  "POST /heartbeat": async (req, res, ip) => {
    const j = await body(req); const c = checkKey(j.key);
    if (c.err) return send(res, 200, { ok: false, error: c.err });
    if (!c.d.once) return send(res, 200, { ok: true, exp: c.d.exp });
    const cur = db.sessions[c.k];
    if (live(cur) && cur.sid === j.sid) { cur.last = Date.now(); return send(res, 200, { ok: true, exp: c.d.exp }); }
    if (!live(cur) && j.sid && !kicked.has(j.sid)) { // our session lapsed (e.g. network blip) and nobody took it: reclaim
      db.sessions[c.k] = { sid: j.sid, player: cur ? cur.player : "", last: Date.now(), ip }; save();
      return send(res, 200, { ok: true, exp: c.d.exp });
    }
    return send(res, 200, { ok: false, error: "SESSION_TAKEN" });
  },
  "POST /logout": async (req, res) => {
    const j = await body(req); const k = norm(j.key); const cur = db.sessions[k];
    if (cur && cur.sid === j.sid) { kicked.set(cur.sid, Date.now()); delete db.sessions[k]; save(); }
    return send(res, 200, { ok: true });
  },
  "GET /health": async (req, res) => send(res, 200, { ok: true, sessions: Object.keys(db.sessions).length }),

  /* admin: header  x-admin-token: <ADMIN_TOKEN> */
  "POST /admin/revoke": async (req, res) => { const j = await body(req); const k = norm(j.key); db.revoked[k] = Date.now(); if (db.sessions[k]) kicked.set(db.sessions[k].sid, Date.now()); delete db.sessions[k]; save(); send(res, 200, { ok: true }); },
  "POST /admin/unrevoke": async (req, res) => { const j = await body(req); delete db.revoked[norm(j.key)]; save(); send(res, 200, { ok: true }); },
  "POST /admin/kick": async (req, res) => { const j = await body(req); const k = norm(j.key); if (db.sessions[k]) kicked.set(db.sessions[k].sid, Date.now()); delete db.sessions[k]; save(); send(res, 200, { ok: true }); },
  "GET /admin/sessions": async (req, res) => send(res, 200, { ok: true, revoked: Object.keys(db.revoked).length,
    sessions: Object.entries(db.sessions).filter(([, s]) => live(s)).map(([k, s]) => ({ key: k.replace(/(.{5})/g, "$1-").slice(0, -1), player: s.player, ip: s.ip, secondsAgo: Math.round((Date.now() - s.last) / 1000) })) }),
};

http.createServer(async (req, res) => {
  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
  if (req.method === "OPTIONS") { res.writeHead(204, { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,POST,OPTIONS", "Access-Control-Allow-Headers": "content-type,x-admin-token", "Access-Control-Max-Age": "86400" }); return res.end(); }
  const route = req.method + " " + req.url.split("?")[0];
  const h = routes[route];
  if (!h) return send(res, 404, { ok: false, error: "NOT_FOUND" });
  if (route.includes("/admin/")) {
    const t = String(req.headers["x-admin-token"] || "");
    const okT = ADMIN_TOKEN && t.length === ADMIN_TOKEN.length && crypto.timingSafeEqual(Buffer.from(t), Buffer.from(ADMIN_TOKEN));
    if (!okT) return send(res, 401, { ok: false, error: "UNAUTHORIZED" });
  } else if (limited(ip)) return send(res, 429, { ok: false, error: "RATE_LIMIT" });
  try { await h(req, res, ip); } catch (e) { send(res, 500, { ok: false, error: "SERVER_ERROR" }); }
}).listen(PORT, () => console.log("Zownium key server on :" + PORT));

process.on("uncaughtException", e => console.error("uncaught", e && e.message));
process.on("unhandledRejection", e => console.error("unhandled", e && e.message));

module.exports = { decodeKey };
                         
