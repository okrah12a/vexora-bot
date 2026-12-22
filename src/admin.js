import crypto from "crypto";
import util from "util";
import fetch from "node-fetch";
import express from "express";
import { getAdminSnapshot, setResolvedNames, addTrackedDrop, removeTrackedSlugForEveryone, setHidden, setPaused } from "./db.js";
import { getSchedulerStatus } from "./scheduler.js";

// Owner-only admin page at /admin (can pause alerts and manage drops). Login is "Log in with Discord"; only the Discord account
// whose ID equals OWNER_ID gets in. It never shows or touches anyone's OpenSea tokens.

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

// Each form carries a token tied to the login cookie, so other sites can't submit it.
const csrfFor = (session) => crypto.createHmac("sha256", SECRET).update(`csrf:${session}`).digest("base64url");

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

function ago(ts) {
  if (!ts) return "never";
  const s = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

function fmtDuration(sec) {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}

const shortAddr = (a) => `${a.slice(0, 6)}...${a.slice(-4)}`;
const CONTEXT_NAMES = { 0: "Server", 1: "DM", 2: "Group chat" };

const PAGE_STYLE = `
:root{--bg:#f2f4fa;--card:#fff;--ink:#1c2135;--muted:#5b6380;--line:#d9deee;--accent:#5865f2;--bad:#c0392b;--warn:#a86400;--ok:#1f7a4d;--soft:#eef0fa}
@media (prefers-color-scheme:dark){:root{--bg:#12162a;--card:#1c2138;--ink:#e8ebf8;--muted:#9aa3c4;--line:#2b3250;--accent:#7b86ff;--bad:#ff8a7a;--warn:#f0b35a;--ok:#6fd6a0;--soft:#161b30}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:860px;margin:0 auto;padding:18px 14px 70px}h1{font-size:1.45rem;margin:0}h2{font-size:1.05rem;margin:30px 0 4px}
.sub{color:var(--muted);margin:2px 0 14px;font-size:.88rem}.sub a,.note a{color:var(--accent)}.note{color:var(--muted);font-size:.84rem;margin:0 0 10px}
.banner{border-radius:12px;padding:12px 14px;margin:0 0 16px;border:1px solid var(--line);background:var(--card)}
.banner b{display:block;font-size:1.02rem}.banner ul{margin:6px 0 0;padding-left:18px;font-size:.9rem}
.banner.ok{border-left:6px solid var(--ok)}.banner.warn{border-left:6px solid var(--warn)}.banner.bad{border-left:6px solid var(--bad)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(138px,1fr));gap:9px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:11px 13px}.tile b{display:block;font-size:1.3rem;line-height:1.25;word-break:break-word}.tile span{color:var(--muted);font-size:.8rem}
.panel{background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
.kv{display:flex;justify-content:space-between;gap:14px;padding:9px 14px;border-bottom:1px solid var(--line);font-size:.9rem}.kv:last-child{border-bottom:0}.kv span:first-child{color:var(--muted)}.kv span:last-child{text-align:right;word-break:break-word}
.wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:.86rem}th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);white-space:nowrap}th{color:var(--muted);font-weight:600}tr:last-child td{border-bottom:0}
td.msg{white-space:normal;word-break:break-word;font:.78rem ui-monospace,Menlo,monospace;min-width:200px}
.bad{color:var(--bad)}.warn{color:var(--warn)}.ok{color:var(--ok)}.muted{color:var(--muted)}.empty{padding:14px;color:var(--muted);font-size:.9rem}
.bar{display:flex;gap:8px;margin:8px 0}.bar input{flex:1;min-width:0;padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:var(--card);color:var(--ink);font:inherit}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin:0 0 10px}.chips button{border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:999px;padding:6px 12px;font:inherit;font-size:.84rem;cursor:pointer}.chips button.on{background:var(--accent);border-color:var(--accent);color:#fff}
.user{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin:0 0 10px}
.user .top{display:flex;justify-content:space-between;gap:10px;align-items:flex-start}.user .name{font-weight:700;font-size:1rem;word-break:break-word}.user .id{color:var(--muted);font-size:.78rem;font-family:ui-monospace,Menlo,monospace}
.badge{display:inline-block;border-radius:999px;padding:2px 10px;font-size:.76rem;font-weight:600;background:var(--soft);border:1px solid var(--line);white-space:nowrap}
.badge.ok{color:var(--ok)}.badge.warn{color:var(--warn)}.badge.bad{color:var(--bad)}
.user .rows{margin-top:8px;border-top:1px solid var(--line);padding-top:4px}
nav{position:sticky;top:0;z-index:5;display:flex;gap:4px;overflow-x:auto;background:var(--bg);padding:8px 0;margin:0 0 12px;border-bottom:1px solid var(--line)}
nav a{padding:7px 12px;border-radius:999px;color:var(--muted);text-decoration:none;font-weight:600;font-size:.88rem;white-space:nowrap}nav a.on{background:var(--accent);color:#fff}
section[hidden]{display:none}form{display:flex;gap:8px;margin:0 0 10px}td form{display:inline-block;margin:0}td.acts form{margin-right:6px}form input[name=slug]:not([type=hidden]){flex:1;min-width:0;padding:10px 12px;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--ink);font:inherit}button.btn{border:0;font:inherit;font-weight:600;cursor:pointer}td .btn{padding:4px 10px;font-size:.8rem}section h2:first-child{margin-top:8px}
details.user{padding:0}.user summary{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:11px 14px;cursor:pointer;list-style:none}.user summary::-webkit-details-marker{display:none}.user summary .id{font-family:inherit}.user .rows{margin:0;padding:4px 0}
.btn{display:inline-block;background:var(--accent);color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:600}
`;

function shell(title, inner) {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>${esc(title)}</title><style>${PAGE_STYLE}</style></head><body><main>${inner}</main></body></html>`;
}

const tile = (value, label, cls = "") => `<div class="tile"><b class="${cls}">${esc(value)}</b><span>${esc(label)}</span></div>`;
const kv = (rows) => `<div class="panel">${rows.map(([k, v]) => `<div class="kv"><span>${esc(k)}</span><span>${v}</span></div>`).join("")}</div>`;
const table = (heads, rows, empty) =>
  rows.length
    ? `<div class="panel wrap"><table><tr>${heads.map((h) => `<th>${esc(h)}</th>`).join("")}</tr>${rows.join("")}</table></div>`
    : `<div class="panel"><div class="empty">${esc(empty)}</div></div>`;

// Looks up usernames for people who haven't run a command since tracking began.
async function resolveNames(client, snap) {
  if (!client || !client.isReady?.()) return;
  const ids = new Set([...snap.wallets.map((w) => w.discord_user_id), ...Object.keys(snap.userActivity)]);
  const missing = [...ids].filter((id) => !snap.userActivity[id]?.username).slice(0, 30);
  const found = [];
  await Promise.all(
    missing.map(async (id) => {
      try {
        const u = await client.users.fetch(id);
        found.push({ id, username: u.username, globalName: u.globalName ?? null });
      } catch {
        /* user not reachable; leave blank */
      }
    })
  );
  if (found.length) {
    setResolvedNames(found);
    for (const f of found) snap.userActivity[f.id] = { ...(snap.userActivity[f.id] || {}), username: f.username, globalName: f.globalName };
  }
}

function whereUsed(a) {
  if (!a || !a.lastSeenAt) return { text: "No activity recorded yet", kind: "none" };
  if (a.lastContext === 1) return { text: "DM with the bot", kind: "dm" };
  if (a.lastContext === 2) return { text: "Group chat", kind: "group" };
  if (a.lastGuildName) return { text: `Server: ${a.lastGuildName}`, kind: "server" };
  return { text: a.lastInstall === "account" ? "A server the bot isn't in" : "A server", kind: "server" };
}

function buildUsers(snap) {
  const now = Date.now();
  const map = new Map();
  for (const w of snap.wallets) {
    if (!map.has(w.discord_user_id)) map.set(w.discord_user_id, { id: w.discord_user_id, wallets: [] });
    map.get(w.discord_user_id).wallets.push(w);
  }
  for (const id of Object.keys(snap.userActivity)) if (!map.has(id)) map.set(id, { id, wallets: [] });
  const users = [...map.values()].map((u) => {
    const a = snap.userActivity[u.id] || {};
    const expiries = u.wallets.map((w) => w.pat_expires_at).filter(Boolean);
    let state = "nowallet";
    if (u.wallets.length) {
      state = "active";
      if (expiries.some((e) => e < now)) state = "expired";
      else if (expiries.some((e) => e - now <= 7 * DAY_MS)) state = "expiring";
    }
    return { ...u, a, state, where: whereUsed(a) };
  });
  users.sort((x, y) => (y.a.lastSeenAt || 0) - (x.a.lastSeenAt || 0));
  return users;
}

function userCard(u) {
  const now = Date.now();
  const a = u.a;
  const display = a.globalName && a.globalName !== a.username ? `${a.globalName} (@${a.username})` : a.username ? `@${a.username}` : "Unknown user";
  const badge =
    u.state === "active" ? '<span class="badge ok">Connected</span>'
    : u.state === "expiring" ? '<span class="badge warn">Expiring soon</span>'
    : u.state === "expired" ? '<span class="badge bad">Expired</span>'
    : '<span class="badge">No wallet</span>';
  const walletRows = u.wallets.length
    ? u.wallets
        .map((w) => {
          let st = "No expiry";
          if (w.pat_expires_at) {
            const days = Math.ceil((w.pat_expires_at - now) / DAY_MS);
            st = days < 0 ? '<span class="bad">expired</span>' : days <= 7 ? `<span class="warn">${days}d left</span>` : `${days}d left`;
          }
          return `<div class="kv"><span>Wallet ${esc(shortAddr(w.address))}</span><span>${st} · ${w.alerts} alert${w.alerts === 1 ? "" : "s"}</span></div>`;
        })
        .join("")
    : '<div class="kv"><span>Wallet</span><span class="muted">none connected</span></div>';
  const by = a.byContext || {};
  const split = [1, 0, 2].filter((c) => by[c]).map((c) => `${CONTEXT_NAMES[c]} ${by[c]}`).join(" · ") || "—";
  const install = a.lastInstall === "account" ? "Own account (user install)" : a.lastInstall === "server" ? "Server install" : "—";
  const search = [display, u.id, ...u.wallets.map((w) => w.address)].join(" ").toLowerCase();
  const whereBadge = u.where.kind === "dm" ? "badge ok" : "badge";
  return `<details class="user" data-kind="${u.where.kind}" data-state="${u.state}" data-search="${esc(search)}">
<summary><div><div class="name">${esc(display)}</div><div class="id">${a.lastSeenAt ? `Active ${esc(ago(a.lastSeenAt))}` : "No activity yet"} · ${u.wallets.length} wallet${u.wallets.length === 1 ? "" : "s"}</div></div>${badge}</summary>
<div class="rows">
<div class="kv"><span>Discord ID</span><span>${esc(u.id)}</span></div>
<div class="kv"><span>Last used from</span><span><span class="${whereBadge}">${esc(u.where.text)}</span></span></div>
<div class="kv"><span>Installed as</span><span>${esc(install)}</span></div>
<div class="kv"><span>Where overall</span><span>${esc(split)}</span></div>
<div class="kv"><span>Last active</span><span>${a.lastSeenAt ? `${esc(ago(a.lastSeenAt))} · /${esc(a.lastCommand)}` : "—"}</span></div>
<div class="kv"><span>Commands run</span><span>${a.commands || 0}${a.firstSeenAt ? ` · since ${esc(fmtDate(a.firstSeenAt))}` : ""}</span></div>
${walletRows}
</div></details>`;
}

const form = (csrf, action, fields, label, ask = "") =>
  `<form method="post" action="/admin/action"${ask ? ` data-ask="${esc(ask)}"` : ""}><input type="hidden" name="csrf" value="${csrf}"><input type="hidden" name="action" value="${action}">${fields}<button class="btn">${esc(label)}</button></form>`;
const slugField = (slug) => `<input type="hidden" name="slug" value="${esc(slug)}">`;

async function renderDashboard(client, csrf) {
  const snap = getAdminSnapshot();
  await resolveNames(client, snap);
  const now = Date.now();
  const sched = getSchedulerStatus();
  const users = buildUsers(snap);
  const ready = !!client?.isReady?.();
  const guilds = ready ? [...client.guilds.cache.values()] : [];
  const expired = snap.wallets.filter((w) => w.pat_expires_at && w.pat_expires_at < now).length;
  const soon = snap.wallets.filter((w) => w.pat_expires_at && w.pat_expires_at >= now && w.pat_expires_at - now <= 7 * DAY_MS).length;
  const errorsHour = recent.filter((r) => r.level === "error" && r.t > now - 3600000).length;
  const walletUsers = users.filter((u) => u.wallets.length).length;

  const count = (fn) => users.filter(fn).length;
  const inDm = count((u) => u.where.kind === "dm");
  const inServer = count((u) => u.where.kind === "server");
  const inGroup = count((u) => u.where.kind === "group");
  const accountInstalls = count((u) => u.a.lastInstall === "account");
  const serverInstalls = count((u) => u.a.lastInstall === "server");
  const noActivity = count((u) => u.where.kind === "none");

  // Health banner
  const issues = [];
  if (snap.alertsPaused) issues.push(["warn", "Mint alerts are paused."]);
  if (!ready) issues.push(["bad", "The Discord bot is not connected."]);
  if (!process.env.PUBLIC_BASE_URL) issues.push(["bad", "PUBLIC_BASE_URL is not set, so /connect links will not work."]);
  if (sched.lastError) issues.push(["warn", `The last eligibility check failed: ${sched.lastError}`]);
  if (process.uptime() > 1200 && !sched.running && (!sched.lastFinishedAt || now - sched.lastFinishedAt > 20 * 60000))
    issues.push(["warn", "No eligibility check has finished in the last 20 minutes."]);
  if (expired) issues.push(["warn", `${expired} wallet connection(s) have expired.`]);
  if (soon) issues.push(["warn", `${soon} wallet connection(s) expire within 7 days.`]);
  if (errorsHour) issues.push(["warn", `${errorsHour} error(s) logged in the last hour.`]);
  const level = issues.some((i) => i[0] === "bad") ? "bad" : issues.length ? "warn" : "ok";
  const banner = `<div class="banner ${level}"><b>${level === "ok" ? "All systems normal" : level === "bad" ? "Needs attention now" : "A few things to look at"}</b>${
    issues.length ? `<ul>${issues.map((i) => `<li>${esc(i[1])}</li>`).join("")}</ul>` : ""
  }</div>`;

  const commands = Object.entries(snap.commandStats).sort((a, b) => b[1] - a[1]).map(([c, n]) => `<tr><td>/${esc(c)}</td><td>${n}</td></tr>`);
  const feed = snap.recentUsage.slice(0, 15).map((e) => {
    const a = snap.userActivity[e.userId] || {};
    const place = e.context === 1 ? "DM" : e.context === 2 ? "Group chat" : e.guildName ? `Server: ${e.guildName}` : "Server";
    return `<tr><td>${esc(ago(e.t))}</td><td>${esc(a.username ? "@" + a.username : e.userId)}</td><td>/${esc(e.command)}</td><td>${esc(place)}</td></tr>`;
  });
  const guildRows = guilds
    .sort((a, b) => b.memberCount - a.memberCount)
    .map((g) => `<tr><td>${esc(g.name)}</td><td>${g.memberCount ?? "?"}</td><td class="muted">${esc(g.id)}</td></tr>`);
  const trackedRows = snap.tracked.map((t) => `<tr><td>${esc(t.slug)}</td><td>${esc(t.by)}</td><td>${esc(fmtDate(t.addedAt))}</td><td class="acts">${form(csrf, "remove", slugField(t.slug), "Remove", `Stop tracking ${t.slug} for everyone?`)}${form(csrf, "hide", slugField(t.slug), "Hide", `Block alerts for ${t.slug}?`)}</td></tr>`);
  const discoveredRows = snap.discovered.map((d) => `<tr><td>${esc(d.name)}</td><td class="muted">${esc(d.slug)}</td><td>${esc(d.expiresAt ? fmtDate(d.expiresAt) : "—")}</td><td>${form(csrf, "hide", slugField(d.slug), "Hide", `Block alerts for ${d.slug}?`)}</td></tr>`);
  const kindRows = Object.entries(snap.notifications.kinds).sort((a, b) => b[1] - a[1]).map(([k, n]) => `<tr><td>${esc(k)}</td><td>${n}</td></tr>`);
  const problemRows = [...recent].reverse().map(
    (r) => `<tr><td>${esc(ago(r.t))}</td><td class="${r.level === "error" ? "bad" : "warn"}">${esc(r.level)}</td><td class="msg">${esc(r.text)}</td></tr>`
  );

  const yes = (v) => (v ? '<span class="ok">set</span>' : '<span class="bad">not set</span>');
  const settings = kv([
    ["Timezone", esc(TIMEZONE)],
    ["Storage", esc(snap.storage)],
    ["Data size", `${snap.dataKb} KB`],
    ["Connection lasts", `${esc(process.env.PAT_EXPIRES_IN_DAYS || 90)} days`],
    ["Public stages excluded", process.env.EXCLUDE_PUBLIC_STAGES === "false" ? "No" : "Yes"],
    ["Checks at once", esc(process.env.CONCURRENCY || 4)],
    ["Keep-alive pings", process.env.KEEP_ALIVE === "false" ? "Off" : "On"],
    ["PUBLIC_BASE_URL", process.env.PUBLIC_BASE_URL ? esc(process.env.PUBLIC_BASE_URL) : yes(false)],
    ["OWNER_ID", yes(process.env.OWNER_ID)],
    ["MONGODB_URI", yes(process.env.MONGODB_URI)],
  ]);

  const script = `<script>(function(){
var tabs=[].slice.call(document.querySelectorAll('nav a'));
function show(){var id=location.hash.slice(1);if(!tabs.some(function(t){return t.hash==='#'+id}))id='overview';
tabs.forEach(function(t){t.classList.toggle('on',t.hash==='#'+id)});
[].forEach.call(document.querySelectorAll('section'),function(x){x.hidden=x.dataset.tab!==id});window.scrollTo(0,0);}
window.addEventListener('hashchange',show);show();
[].forEach.call(document.querySelectorAll('form[data-ask]'),function(f){f.onsubmit=function(){return confirm(f.dataset.ask)};});
document.getElementById('refresh').onclick=function(e){e.preventDefault();location.reload();};
var f='all',q='';var cards=[].slice.call(document.querySelectorAll('.user'));var chips=[].slice.call(document.querySelectorAll('.chips button'));
function apply(){var n=0;cards.forEach(function(c){var ok=(f==='all'||c.dataset.kind===f||c.dataset.state===f||(f==='attention'&&(c.dataset.state==='expiring'||c.dataset.state==='expired')))&&(!q||c.dataset.search.indexOf(q)>-1);c.style.display=ok?'':'none';if(ok)n++;});document.getElementById('shown').textContent=n;}
chips.forEach(function(b){b.onclick=function(){f=b.dataset.f;chips.forEach(function(x){x.classList.toggle('on',x===b)});apply();};});
document.getElementById('q').oninput=function(e){q=e.target.value.toLowerCase().trim();apply();};})();</script>`;

  return shell(
    "Vexora admin",
    `<h1>Vexora admin</h1>
<p class="sub">${esc(ready ? client.user.tag : "bot offline")} · times in ${esc(TIMEZONE)} · <a href="/admin" id="refresh">Refresh</a> · <a href="/admin/logout">Log out</a></p>
<nav><a href="#overview">Overview</a><a href="#users">Users</a><a href="#drops">Drops</a><a href="#logs">Logs</a><a href="#settings">Settings</a></nav>
<section data-tab="overview">
${banner}
${snap.alertsPaused ? form(csrf, "resume", "", "Resume alerts") : form(csrf, "pause", "", "Pause alerts", "Pause automatic mint alerts for everyone?")}
<div class="grid">
${tile(ready ? "Online" : "Offline", "Discord bot", ready ? "ok" : "bad")}
${tile(sched.lastStartedAt ? ago(sched.lastStartedAt) : "Not yet", "Last eligibility check")}
${tile(snap.notifications.last24h, "Alerts, last 24h")}
${tile(soon + expired, "Need renewing", soon + expired ? "warn" : "")}
</div>

<h2>Eligibility checks</h2>
${kv([
  ["Right now", sched.running ? '<span class="ok">Running</span>' : "Idle"],
  ["Last run", sched.lastStartedAt ? `${esc(sched.lastMode)} · ${esc(ago(sched.lastStartedAt))}` : "None since the bot started"],
  ["Took", sched.lastDurationMs != null ? `${(sched.lastDurationMs / 1000).toFixed(1)}s` : "—"],
  ["Last error", sched.lastError ? `<span class="bad">${esc(sched.lastError)}</span>` : "None"],
  ["Runs skipped (one already running)", sched.skippedCount],
  ["Schedule", "Reminders every 5 min · summary at midnight"],
])}

<h2>Alerts sent</h2>
${kv([["Last 30 days", snap.notifications.total], ["Last 24 hours", snap.notifications.last24h]])}
${kindRows.length ? `<div style="height:8px"></div>${table(["Type", "Count"], kindRows, "")}` : ""}
</section>
<section data-tab="users" hidden>
<h2>People <span class="muted">(<span id="shown">${users.length}</span> of ${users.length})</span></h2>
<div class="bar"><input id="q" type="search" placeholder="Search name, ID or wallet"></div>
<div class="chips"><button class="on" data-f="all">All</button><button data-f="dm">DM</button><button data-f="server">Server</button><button data-f="group">Group chat</button><button data-f="attention">Needs renewing</button><button data-f="nowallet">No wallet</button></div>
${users.length ? users.map(userCard).join("") : '<div class="panel"><div class="empty">Nobody has used the bot yet.</div></div>'}

<h2>Totals</h2>
<div class="grid">
${tile(users.length, "People seen")}
${tile(walletUsers, "With a wallet")}
${tile(guilds.length, "Servers")}
${tile(fmtDuration(process.uptime()), "Uptime")}
</div>

<h2>How people use the bot</h2>
<p class="note">Based on each person's most recent command. Tracking started when this page was added, so older users appear after they next use the bot.</p>
<div class="grid">
${tile(inDm, "Last used in a DM")}
${tile(inServer, "Last used in a server")}
${tile(inGroup, "Last used in a group chat")}
${tile(accountInstalls, "Installed to own account")}
${tile(serverInstalls, "Used via a server install")}
${tile(noActivity, "No activity recorded")}
${tile(snap.usageLast24h, "Commands, last 24h")}
${tile(snap.pendingConnects, "Open connect links")}
</div>

<h2>Servers the bot is in</h2>
${table(["Server", "Members", "ID"], guildRows, "The bot isn't in any servers.")}
</section>
<section data-tab="drops" hidden>
${form(csrf, "add", '<input name="slug" required placeholder="OpenSea collection slug">', "Track drop")}
<h2>Hidden drops</h2>
${table(["Slug", ""], snap.hidden.map((h) => `<tr><td>${esc(h)}</td><td>${form(csrf, "unhide", slugField(h), "Unhide")}</td></tr>`), "Nothing is hidden.")}
<h2>Drops being watched</h2>
<p class="note">Added with /trackdrop (${snap.tracked.length}) and found by the watcher (${snap.discoveredCount}${snap.watcherLastSweepDoneAt ? `, last sweep ${esc(ago(snap.watcherLastSweepDoneAt))}` : ""}).</p>
${table(["Tracked drop", "Added by", "When", ""], trackedRows, "No tracked drops.")}
<div style="height:8px"></div>
${table(["Watcher find", "Slug", "Stage ends", ""], discoveredRows, "The watcher hasn't found anything yet.")}
</section>
<section data-tab="logs" hidden>
<h2>Failed DMs</h2>
${table(["When", "Who", "Reason"], snap.dmFailures.map((f) => `<tr><td>${esc(ago(f.t))}</td><td>${esc(snap.userActivity[f.userId]?.username || f.userId)}</td><td class="msg">${esc(f.reason)}</td></tr>`), "No failed DMs.")}
<h2>Recent problems</h2>
${table(["When", "Level", "Message"], problemRows, "Nothing logged since the bot last started.")}

<h2>Recent activity</h2>
${table(["When", "Who", "Command", "From"], feed, "No commands recorded yet.")}

<h2>Command usage</h2>
${table(["Command", "Times used"], commands, "No commands recorded yet.")}
</section>
<section data-tab="settings" hidden>
<h2>Settings</h2>
${settings}
</section>
${script}`
  );
}

export function mountAdmin(app, client) {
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

  app.post("/admin/action", express.urlencoded({ extended: false }), (req, res) => {
    const session = parseCookies(req).admin_session;
    const { csrf, action, slug } = req.body || {};
    if (!verify(session) || csrf !== csrfFor(session)) return res.status(403).type("text").send("Session expired. Open /admin and try again.");
    if (action === "pause" || action === "resume") {
      setPaused(action === "pause");
      console.log(`Admin: alerts ${action}d.`);
      return res.redirect(303, "/admin#overview");
    }
    // Accepts a slug or a pasted OpenSea collection link.
    const clean = String(slug || "").trim().toLowerCase().replace(/^.*opensea\.io\/collection\//, "").split(/[/?#]/)[0];
    if (!/^[a-z0-9_-]{1,100}$/.test(clean)) return res.status(400).type("text").send("That doesn't look like a collection slug.");
    if (action === "add") {
      addTrackedDrop({ discordUserId: process.env.OWNER_ID, slug: clean });
      setHidden(clean, false);
    } else if (action === "remove") removeTrackedSlugForEveryone(clean);
    else if (action === "hide" || action === "unhide") setHidden(clean, action === "hide");
    else return res.status(400).type("text").send("Unknown action.");
    console.log(`Admin: ${action} ${clean}.`);
    res.redirect(303, "/admin#drops");
  });

  app.get("/admin", async (req, res) => {
    if (!isConfigured()) return res.status(503).type("text").send("Admin page is not configured yet.");
    if (!verify(parseCookies(req).admin_session)) {
      return res
        .status(401)
        .type("html")
        .send(shell("Vexora admin", `<h1>Vexora admin</h1><p class="sub">Owner only.</p><a class="btn" href="/admin/login">Log in with Discord</a>`));
    }
    try {
      res.type("html").send(await renderDashboard(client, csrfFor(parseCookies(req).admin_session)));
    } catch (err) {
      console.error("Admin page failed to render:", err.message);
      res.status(500).type("text").send("The admin page hit an error. Check the bot logs.");
    }
  });
}
