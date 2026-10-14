import crypto from "crypto";
import util from "util";
import fetch from "node-fetch";
import { getAdminSnapshot } from "./db.js";
import { isCheckRunning } from "./scheduler.js";

// Owner-only admin page at /admin. Login is "Log in with Discord"; only the Discord account
// whose ID equals OWNER_ID gets in. Read-only: it never shows or touches anyone's OpenSea tokens.

const TIMEZONE = process.env.TIMEZONE || "UTC";
const SESSION_MS = 12 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

// --- recent problems: remembers the last few console.error / console.warn lines ---
const recent = [];
for (const level of ["error", "warn"]) {
  const original = console[level].bind(console);
  console[level] = (...args) => {
    try {
      const text = args
        .map((a) => (typeof a === "string" ? a : a instanceof Error ? a.message : util.inspect(a, { depth: 1, breakLength: Infinity })))
        .join(" ")
        .slice(0, 300);
      recent.push({ t: Date.now(), level, text });
      if (recent.length > 40) recent.shift();
    } catch {
      /* never let logging break the bot */
    }
    original(...args);
  };
}

// --- login session: a signed cookie, valid for 12 hours ---
const SECRET = crypto.createHash("sha256").update(`admin-session:${process.env.ENCRYPTION_KEY || ""}`).digest();

function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
  return `${body}.${sig}`;
}

function verify(token) {
  if (!token || typeof token !== "string" || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
  const a = Buffer.from(sig || "");
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (!data.exp || data.exp < Date.now()) return null;
    if (!process.env.OWNER_ID || data.uid !== process.env.OWNER_ID) return null;
    return data;
  } catch {
    return null;
  }
}

function isConfigured() {
  return !!(process.env.DISCORD_CLIENT_ID && process.env.DISCORD_CLIENT_SECRET && process.env.OWNER_ID && process.env.ENCRYPTION_KEY);
}

function isHttps(req) {
  return req.secure || req.get("x-forwarded-proto") === "https";
}

function baseUrl(req) {
  const fromEnv = process.env.PUBLIC_BASE_URL || process.env.RENDER_EXTERNAL_URL;
  if (fromEnv) return fromEnv.replace(/\/+$/, "");
  return `${isHttps(req) ? "https" : "http"}://${req.get("host")}`;
}

function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) {
      try {
        out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
      } catch {
        /* ignore bad cookie */
      }
    }
  }
  return out;
}

function setCookie(req, res, name, value, maxAgeSec) {
  res.append(
    "Set-Cookie",
    `${name}=${encodeURIComponent(value)}; Path=/admin; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${isHttps(req) ? "; Secure" : ""}`
  );
}

// --- page helpers ---
const esc = (v) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const fmtDate = (ts) =>
  ts ? new Date(ts).toLocaleString("en-GB", { timeZone: TIMEZONE, dateStyle: "medium", timeStyle: "short" }) : "never";

function fmtDuration(sec) {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}

const shortAddr = (a) => `${a.slice(0, 6)}...${a.slice(-4)}`;

const PAGE_STYLE = `
:root{--bg:#f2f4fa;--card:#fff;--ink:#1c2135;--muted:#5b6380;--line:#d9deee;--accent:#5865f2;--bad:#c0392b;--ok:#1f7a4d}
@media (prefers-color-scheme:dark){:root{--bg:#161a2b;--card:#1e2338;--ink:#e8ebf8;--muted:#9aa3c4;--line:#2d3452;--accent:#7b86ff;--bad:#ff8a7a;--ok:#6fd6a0}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:900px;margin:0 auto;padding:24px 16px 60px}h1{font-size:1.5rem;margin:0 0 4px}h2{font-size:1.05rem;margin:28px 0 8px}
.sub{color:var(--muted);margin:0 0 18px}.sub a{color:var(--accent)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}.card b{display:block;font-size:1.4rem}.card span{color:var(--muted);font-size:.85rem}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px}
table{width:100%;border-collapse:collapse;font-size:.9rem}th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);white-space:nowrap}
td.msg{white-space:normal;word-break:break-word;font-family:ui-monospace,Menlo,monospace;font-size:.8rem}
tr:last-child td{border-bottom:0}.bad{color:var(--bad)}.ok{color:var(--ok)}.empty{padding:14px;color:var(--muted)}
.btn{display:inline-block;background:var(--accent);color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:600}
`;

function shell(title, inner) {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>${esc(title)}</title><style>${PAGE_STYLE}</style></head><body><main>${inner}</main></body></html>`;
}

function renderDashboard() {
  const snap = getAdminSnapshot();
  const now = Date.now();
  const wallets = [...snap.wallets].sort((a, b) => (a.pat_expires_at ?? Infinity) - (b.pat_expires_at ?? Infinity));
  const expired = wallets.filter((w) => w.pat_expires_at && w.pat_expires_at < now).length;
  const soon = wallets.filter((w) => w.pat_expires_at && w.pat_expires_at >= now && w.pat_expires_at - now <= 7 * DAY_MS).length;
  const users = new Set(wallets.map((w) => w.discord_user_id)).size;
  const running = isCheckRunning();

  const stat = (value, label, cls = "") => `<div class="card"><b class="${cls}">${esc(value)}</b><span>${esc(label)}</span></div>`;

  const userRows = wallets
    .map((w) => {
      let status = '<span class="ok">Active</span>';
      if (!w.pat_expires_at) status = "No expiry";
      else if (w.pat_expires_at < now) status = '<span class="bad">Expired</span>';
      else {
        const days = Math.ceil((w.pat_expires_at - now) / DAY_MS);
        status = days <= 7 ? `<span class="bad">${days}d left</span>` : `${days}d left`;
      }
      return `<tr><td>${esc(w.discord_user_id)}</td><td>${esc(shortAddr(w.address))}</td><td>${esc(fmtDate(w.created_at))}</td><td>${esc(fmtDate(w.pat_expires_at))}</td><td>${status}</td></tr>`;
    })
    .join("");

  const problemRows = [...recent]
    .reverse()
    .map((r) => `<tr><td>${esc(fmtDate(r.t))}</td><td class="${r.level === "error" ? "bad" : ""}">${esc(r.level)}</td><td class="msg">${esc(r.text)}</td></tr>`)
    .join("");

  return shell(
    "Vexora admin",
    `<h1>Vexora admin</h1>
<p class="sub">Times in ${esc(TIMEZONE)} · <a href="/admin">Refresh</a> · <a href="/admin/logout">Log out</a></p>
<div class="grid">
${stat(running ? "Running" : "Idle", "Eligibility check", running ? "ok" : "")}
${stat(users, "Users with a wallet")}
${stat(wallets.length, "Connected wallets")}
${stat(soon, "Expiring within 7 days", soon ? "bad" : "")}
${stat(expired, "Expired connections", expired ? "bad" : "")}
${stat(snap.pendingConnects, "Open connect links")}
${stat(snap.trackedDrops, "Tracked drops")}
${stat(snap.discoveredDrops, "Watcher finds")}
${stat(snap.notificationsTotal, "Notifications sent")}
${stat(snap.storage, "Storage")}
${stat(fmtDuration(process.uptime()), "Bot uptime")}
${stat(snap.watcherLastSweepDoneAt ? fmtDate(snap.watcherLastSweepDoneAt) : "not yet", "Last watcher sweep")}
</div>
<h2>Connected wallets</h2>
<div class="wrap">${userRows ? `<table><tr><th>Discord ID</th><th>Wallet</th><th>Connected</th><th>Expires</th><th>Status</th></tr>${userRows}</table>` : '<div class="empty">No wallets connected yet.</div>'}</div>
<h2>Recent problems</h2>
<div class="wrap">${problemRows ? `<table><tr><th>Time</th><th>Level</th><th>Message</th></tr>${problemRows}</table>` : '<div class="empty">Nothing logged since the bot last started.</div>'}</div>`
  );
}

export function mountAdmin(app) {
  app.use("/admin", (req, res, next) => {
    res.set({
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
    });
    next();
  });

  app.get("/admin/login", (req, res) => {
    if (!isConfigured()) return res.status(503).type("text").send("Admin page is not configured yet.");
    const state = crypto.randomBytes(16).toString("hex");
    setCookie(req, res, "admin_state", state, 600);
    const params = new URLSearchParams({
      client_id: process.env.DISCORD_CLIENT_ID,
      response_type: "code",
      redirect_uri: `${baseUrl(req)}/admin/callback`,
      scope: "identify",
      state,
    });
    res.redirect(302, `https://discord.com/oauth2/authorize?${params}`);
  });

  app.get("/admin/callback", async (req, res) => {
    if (!isConfigured()) return res.status(503).type("text").send("Admin page is not configured yet.");
    const { code, state, error } = req.query;
    const saved = parseCookies(req).admin_state;
    setCookie(req, res, "admin_state", "", 0);
    if (error || !code || !state || !saved || state !== saved) {
      return res.status(400).type("text").send("Login failed. Open /admin and try again.");
    }
    try {
      const tokenRes = await fetch("https://discord.com/api/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: process.env.DISCORD_CLIENT_ID,
          client_secret: process.env.DISCORD_CLIENT_SECRET,
          grant_type: "authorization_code",
          code: String(code),
          redirect_uri: `${baseUrl(req)}/admin/callback`,
        }),
      });
      if (!tokenRes.ok) throw new Error(`token exchange failed: ${tokenRes.status}`);
      const { access_token } = await tokenRes.json();
      const meRes = await fetch("https://discord.com/api/users/@me", { headers: { Authorization: `Bearer ${access_token}` } });
      if (!meRes.ok) throw new Error(`user lookup failed: ${meRes.status}`);
      const me = await meRes.json();
      if (me.id !== process.env.OWNER_ID) {
        console.warn(`Admin login refused for Discord user ${me.id}`);
        return res.status(403).type("text").send("This Discord account is not allowed.");
      }
      setCookie(req, res, "admin_session", sign({ uid: me.id, exp: Date.now() + SESSION_MS }), SESSION_MS / 1000);
      res.redirect(302, "/admin");
    } catch (err) {
      console.error("Admin login failed:", err.message);
      res.status(500).type("text").send("Login failed. Check the bot logs.");
    }
  });

  app.get("/admin/logout", (req, res) => {
    setCookie(req, res, "admin_session", "", 0);
    res.redirect(302, "/admin");
  });

  app.get("/admin", (req, res) => {
    if (!isConfigured()) return res.status(503).type("text").send("Admin page is not configured yet.");
    if (!verify(parseCookies(req).admin_session)) {
      return res
        .status(401)
        .type("html")
        .send(shell("Vexora admin", `<h1>Vexora admin</h1><p class="sub">Owner only.</p><a class="btn" href="/admin/login">Log in with Discord</a>`));
    }
    res.type("html").send(renderDashboard());
  });
}
