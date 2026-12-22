import fs from "fs";
import path from "path";
import { encrypt, decrypt } from "./crypto.js";

const dbPath = process.env.DB_PATH ? process.env.DB_PATH.replace(/\.db$/, ".json") : "./data/bot.json";
fs.mkdirSync(path.dirname(dbPath), { recursive: true });

// State for the new-collection watcher (see watcher.js). Older data files won't have it yet.
function defaultWatcher() {
  return {
    headSlug: null, // newest collection seen (for display)
    recentSlugs: [], // newest ~300 collections seen; the live poll uses these to find its place
    sweep: null, // progress of the current catch-up / daily sweep, so restarts resume
    lastSweepDoneAt: 0,
    discovered: {}, // slug -> { name, stages, addedAt, checkedAt, expiresAt }
    stats: {},
  };
}

function normalize(data) {
  data.wallets = data.wallets || [];
  data.pendingConnects = data.pendingConnects || [];
  data.notifications = data.notifications || [];
  data.watchedSlugs = data.watchedSlugs || [];
  data.nextWalletId = data.nextWalletId || 1;
  data.userActivity = data.userActivity || {}; // per Discord user: names, where and how they use the bot
  data.alertsPaused = !!data.alertsPaused; // admin kill switch for automatic mint alerts
  data.hiddenSlugs = data.hiddenSlugs || []; // drops the admin has blocked from all results
  data.dmFailures = data.dmFailures || []; // latest failed DMs, shown on the admin page
  data.commandStats = data.commandStats || {}; // command name -> times used
  data.usageLog = data.usageLog || []; // the most recent command uses (capped)
  data.watcher = { ...defaultWatcher(), ...(data.watcher || {}) };
  data.watcher.discovered = data.watcher.discovered || {};
  return data;
}

function load() {
  if (!fs.existsSync(dbPath)) return normalize({});
  return normalize(JSON.parse(fs.readFileSync(dbPath, "utf8")));
}

// --- storage backends ---
// Default: a JSON file on disk (fine on your own PC). If MONGODB_URI is set, the whole state
// is stored in MongoDB instead — needed on hosts like Render's free plan, whose disk is wiped
// on every restart. All other functions in this file stay synchronous either way: they change
// the in-memory `state`, and saving to MongoDB happens shortly afterwards in the background.
const mongo = { client: null, coll: null };
let persistTimer = null;
let persistChain = Promise.resolve();

async function persistToMongo() {
  if (!mongo.coll) return;
  const payload = JSON.stringify(state);
  await mongo.coll.updateOne(
    { _id: "state" },
    { $set: { data: payload, updatedAt: new Date() } },
    { upsert: true }
  );
}

function schedulePersist() {
  if (persistTimer) return; // a save is already queued; it will pick up the latest state
  persistTimer = setTimeout(() => {
    persistTimer = null;
    persistChain = persistChain
      .then(persistToMongo)
      .catch((err) => console.error("MongoDB save failed (will retry on the next change):", err.message));
  }, 2000);
}

function save() {
  if (mongo.coll) {
    schedulePersist();
  } else {
    fs.writeFileSync(dbPath, JSON.stringify(state, null, 2));
  }
}

// Call once at startup, before anything reads or writes state.
export async function initDb() {
  const uri = process.env.MONGODB_URI;
  if (!uri) {
    console.log(`Storage: local file (${dbPath})`);
    return;
  }
  const { MongoClient } = await import("mongodb");
  const client = new MongoClient(uri);
  await client.connect();
  mongo.client = client;
  mongo.coll = client.db(process.env.MONGODB_DB || "vexorabot").collection("bot_state");
  const doc = await mongo.coll.findOne({ _id: "state" });
  if (doc?.data) {
    state = normalize(JSON.parse(doc.data));
    console.log("Storage: MongoDB (loaded saved state)");
  } else {
    await persistToMongo(); // first run: seed MongoDB with whatever we have (e.g. a local bot.json)
    console.log("Storage: MongoDB (empty, created new state)");
  }
}

// Call before the process exits so the last changes reach MongoDB.
export async function flushDb() {
  if (!mongo.coll) return;
  if (persistTimer) {
    clearTimeout(persistTimer);
    persistTimer = null;
  }
  await persistChain;
  await persistToMongo();
}

let state = load();

// --- wallets ---

export function upsertWalletAuth({ discordUserId, address, pat, patExpiresAt, jwt, jwtExpiresAt }) {
  const addr = address.toLowerCase();
  let wallet = state.wallets.find((w) => w.discord_user_id === discordUserId && w.address === addr);
  if (!wallet) {
    wallet = {
      id: state.nextWalletId++,
      discord_user_id: discordUserId,
      address: addr,
      created_at: Date.now(),
    };
    state.wallets.push(wallet);
  }
  wallet.pat_encrypted = pat ? encrypt(pat) : null;
  wallet.pat_expires_at = patExpiresAt ?? null;
  wallet.jwt_encrypted = jwt ? encrypt(jwt) : null;
  wallet.jwt_expires_at = jwtExpiresAt ?? null;
  save();
}

export function updateWalletJwt({ walletId, jwt, jwtExpiresAt }) {
  const wallet = state.wallets.find((w) => w.id === walletId);
  if (!wallet) return;
  wallet.jwt_encrypted = encrypt(jwt);
  wallet.jwt_expires_at = jwtExpiresAt;
  save();
}

export function getWalletsForUser(discordUserId) {
  return state.wallets
    .filter((w) => w.discord_user_id === discordUserId)
    .sort((a, b) => a.created_at - b.created_at)
    .map(decorateWallet);
}

export function getAllWallets() {
  return state.wallets.map(decorateWallet);
}

export function removeWallet({ discordUserId, address }) {
  const addr = address.toLowerCase();
  const before = state.wallets.length;
  state.wallets = state.wallets.filter((w) => !(w.discord_user_id === discordUserId && w.address === addr));
  save();
  return { changes: before - state.wallets.length };
}

function decorateWallet(w) {
  return {
    ...w,
    pat: w.pat_encrypted ? decrypt(w.pat_encrypted) : null,
    jwt: w.jwt_encrypted ? decrypt(w.jwt_encrypted) : null,
  };
}

// --- pending connects (the one-time /connect flow) ---

export function createPendingConnect({ token, discordUserId, expiresAt }) {
  state.pendingConnects.push({ token, discord_user_id: discordUserId, nonce: null, created_at: Date.now(), expires_at: expiresAt });
  save();
}

export function getPendingConnect(token) {
  return state.pendingConnects.find((p) => p.token === token) || null;
}

export function setPendingNonce(token, nonce) {
  const pending = getPendingConnect(token);
  if (pending) {
    pending.nonce = nonce;
    save();
  }
}

export function deletePendingConnect(token) {
  state.pendingConnects = state.pendingConnects.filter((p) => p.token !== token);
  save();
}

// --- notification de-duplication ---

export function hasNotified({ walletId, dropSlug, stageId, kind }) {
  return state.notifications.some(
    (n) => n.wallet_id === walletId && n.drop_slug === dropSlug && n.stage_id === stageId && n.kind === kind
  );
}

export function markNotified({ walletId, dropSlug, stageId, kind }) {
  if (hasNotified({ walletId, dropSlug, stageId, kind })) return;
  state.notifications.push({ wallet_id: walletId, drop_slug: dropSlug, stage_id: stageId, kind, sent_at: Date.now() });
  pruneNotifications();
  save();
}

// Keeps the saved state small. Connection warnings stay while their expiry date is still current,
// otherwise an "expired" warning would be sent again.
const KEEP_MS = 30 * 24 * 60 * 60 * 1000;
function pruneNotifications() {
  const cutoff = Date.now() - KEEP_MS;
  state.notifications = state.notifications.filter(
    (n) => n.sent_at > cutoff ||
      (n.drop_slug === "_connection" && state.wallets.some((w) => w.id === n.wallet_id && String(w.pat_expires_at) === n.stage_id))
  );
}

export function recordDmFailure(userId, reason) {
  state.dmFailures.push({ t: Date.now(), userId, reason: String(reason).slice(0, 200) });
  if (state.dmFailures.length > 50) state.dmFailures.splice(0, state.dmFailures.length - 50);
  save();
}

// --- tracked drops (slugs OpenSea's own "upcoming"/"featured" lists don't surface, but the
// user knows about directly — e.g. from a Discord alpha call or their own research) ---

export function addTrackedDrop({ discordUserId, slug }) {
  const normalized = slug.trim().toLowerCase();
  const exists = state.watchedSlugs.some((w) => w.discord_user_id === discordUserId && w.slug === normalized);
  if (!exists) {
    state.watchedSlugs.push({ discord_user_id: discordUserId, slug: normalized, added_at: Date.now() });
    save();
  }
  return { alreadyTracked: exists };
}

export function removeTrackedDrop({ discordUserId, slug }) {
  const normalized = slug.trim().toLowerCase();
  const before = state.watchedSlugs.length;
  state.watchedSlugs = state.watchedSlugs.filter(
    (w) => !(w.discord_user_id === discordUserId && w.slug === normalized)
  );
  save();
  return { changes: before - state.watchedSlugs.length };
}

export function getTrackedDropsForUser(discordUserId) {
  return state.watchedSlugs.filter((w) => w.discord_user_id === discordUserId).map((w) => w.slug);
}

// De-duplicated across all users — this is what the scheduler pulls in alongside the normal
// upcoming/featured lists, so a drop only one person tracks still gets checked for everyone
// with a connected wallet (their own eligibility check still decides if they're actually notified).
export function getTrackedDrops() {
  return [...new Set(state.watchedSlugs.map((w) => w.slug))];
}

// --- new-collection watcher state (used by watcher.js and scheduler.js) ---

export function getWatcherState() {
  return state.watcher;
}

export function saveWatcherState() {
  save();
}

export function upsertDiscoveredDrop(slug, record) {
  state.watcher.discovered[slug] = record;
  save();
}

export function removeDiscoveredDrop(slug) {
  if (state.watcher.discovered[slug]) {
    delete state.watcher.discovered[slug];
    save();
  }
}

// Drops the watcher found that still have a non-public stage that hasn't ended.
// Expired ones are pruned here.
export function getDiscoveredDrops() {
  const now = Date.now();
  const out = [];
  let pruned = false;
  for (const [slug, rec] of Object.entries(state.watcher.discovered)) {
    if (rec.expiresAt && rec.expiresAt < now) {
      delete state.watcher.discovered[slug];
      pruned = true;
      continue;
    }
    out.push({ slug, ...rec });
  }
  if (pruned) save();
  return out;
}

// --- user activity (feeds the admin page; written every time someone runs a command) ---

export function recordUserActivity({ userId, username, globalName, command, context, guildId, guildName, guildInstall, userInstall }) {
  const now = Date.now();
  const rec = state.userActivity[userId] || (state.userActivity[userId] = { firstSeenAt: now, commands: 0, byContext: {} });
  rec.firstSeenAt = rec.firstSeenAt || now;
  rec.username = username || rec.username || null;
  rec.globalName = globalName ?? rec.globalName ?? null;
  rec.lastSeenAt = now;
  rec.lastCommand = command;
  rec.commands = (rec.commands || 0) + 1;
  rec.lastContext = context; // 0 = server, 1 = DM with the bot, 2 = group chat / private channel
  rec.lastGuildId = guildId || null;
  rec.lastGuildName = guildName || null;
  rec.lastInstall = guildInstall ? "server" : userInstall ? "account" : null;
  rec.byContext = rec.byContext || {};
  rec.byContext[context] = (rec.byContext[context] || 0) + 1;
  state.commandStats[command] = (state.commandStats[command] || 0) + 1;
  state.usageLog.push({ t: now, userId, command, context, guildName: guildName || null });
  if (state.usageLog.length > 200) state.usageLog.splice(0, state.usageLog.length - 200);
  save();
}

// Names looked up by the admin page for users who have not run a command since tracking began.
export function setResolvedNames(entries) {
  let changed = false;
  for (const e of entries) {
    const rec = state.userActivity[e.id] || (state.userActivity[e.id] = { firstSeenAt: null, lastSeenAt: null, commands: 0, byContext: {} });
    if (!rec.username && e.username) {
      rec.username = e.username;
      rec.globalName = e.globalName ?? null;
      changed = true;
    }
  }
  if (changed) save();
}

// --- admin controls ---
export const isPaused = () => state.alertsPaused;
export function setPaused(value) {
  state.alertsPaused = !!value;
  save();
}
export const isHidden = (slug) => state.hiddenSlugs.includes(String(slug || "").toLowerCase());
export function setHidden(slug, hidden) {
  const s = slug.trim().toLowerCase();
  state.hiddenSlugs = state.hiddenSlugs.filter((x) => x !== s);
  if (hidden) state.hiddenSlugs.push(s);
  save();
}
export function removeTrackedSlugForEveryone(slug) {
  state.watchedSlugs = state.watchedSlugs.filter((w) => w.slug !== slug.trim().toLowerCase());
  save();
}

// --- admin page (read-only summary; never includes tokens or any encrypted field) ---

export function getAdminSnapshot() {
  const now = Date.now();
  const DAY = 24 * 60 * 60 * 1000;
  const alertsByWallet = {};
  const lastAlertByWallet = {};
  const kinds = {};
  let last24h = 0;
  for (const n of state.notifications) {
    if (n.sent_at > now - DAY) last24h++;
    kinds[n.kind] = (kinds[n.kind] || 0) + 1;
    if (n.drop_slug === "_connection") continue; // expiry warnings are not mint alerts
    alertsByWallet[n.wallet_id] = (alertsByWallet[n.wallet_id] || 0) + 1;
    lastAlertByWallet[n.wallet_id] = Math.max(lastAlertByWallet[n.wallet_id] || 0, n.sent_at || 0);
  }
  return {
    alertsPaused: state.alertsPaused,
    hidden: [...state.hiddenSlugs],
    dmFailures: [...state.dmFailures].reverse(),
    wallets: state.wallets.map((w) => ({
      id: w.id,
      discord_user_id: w.discord_user_id,
      address: w.address,
      created_at: w.created_at,
      pat_expires_at: w.pat_expires_at ?? null,
      alerts: alertsByWallet[w.id] || 0,
      lastAlertAt: lastAlertByWallet[w.id] || null,
    })),
    userActivity: JSON.parse(JSON.stringify(state.userActivity)),
    commandStats: { ...state.commandStats },
    recentUsage: state.usageLog.slice(-25).reverse(),
    usageLast24h: state.usageLog.filter((u) => u.t > now - DAY).length,
    pendingConnects: state.pendingConnects.filter((p) => p.expires_at > now).length,
    notifications: { total: state.notifications.length, last24h, kinds },
    tracked: state.watchedSlugs.map((w) => ({ slug: w.slug, by: w.discord_user_id, addedAt: w.added_at })),
    discovered: Object.entries(state.watcher.discovered)
      .slice(0, 30)
      .map(([slug, r]) => ({ slug, name: r.name || slug, expiresAt: r.expiresAt || null, addedAt: r.addedAt || null })),
    discoveredCount: Object.keys(state.watcher.discovered).length,
    watcherLastSweepDoneAt: state.watcher.lastSweepDoneAt || 0,
    storage: mongo.coll ? "MongoDB" : "Local file",
    dataKb: Math.round(JSON.stringify(state).length / 1024),
  };
}
