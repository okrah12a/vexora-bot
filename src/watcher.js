// New-collection watcher.
//
// Problem it solves: OpenSea's public drop calendar doesn't list every mint (Thousand, Kid Story
// and TH3 L4NDSC4P3S were all missing), and the bot can only check a wallet against drops it
// knows exist. This watcher finds them itself, using only OpenSea's own API:
//
//   1. LIVE POLL (every few minutes): read the newest collections. For each one not seen
//      before, ask OpenSea "does this collection have a drop, and what are its stages?"
//   2. SWEEP (one-time catch-up on first start, then once a day): walk backwards through the
//      newest collections for N days and ask the same question. This finds mints whose drop was
//      configured after the collection was created, and covers everything from before the
//      bot's first start.
//   3. Any collection with a drop that still has a NON-PUBLIC stage that hasn't ended is saved
//      as "discovered". The scheduler then checks your wallet against discovered drops exactly
//      like it does for the calendar's drops, and sends the same DMs and reminders.
//
// Requests share openseaDrops.js's global throttle, and the watcher pauses while a scheduler
// check is running so it never delays your reminders.

import {
  getWatcherState,
  saveWatcherState,
  upsertDiscoveredDrop,
  removeDiscoveredDrop,
  getDiscoveredDrops,
} from "./db.js";
import { listCollectionsPage, getCollectionCreatedAt, getDropBySlugOrNull, sleep as realSleep } from "./openseaDrops.js";
import { isCheckRunning } from "./scheduler.js";

const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

function isPublicStage(stage) {
  return /public/i.test(stage?.stage_type ?? "") || /^\s*public\b/i.test(stage?.label ?? "");
}

// Decides what a getDrop response means.
//   isDrop:   the collection really has a drop (at least one stage)
//   relevant: it still has a non-public stage that hasn't ended (worth checking your wallet on)
export function assessDrop(details, nowMs) {
  const raw = details?.stages ?? [details?.active_stage, details?.next_stage].filter(Boolean);
  const stages = (raw ?? []).filter(Boolean);
  if (stages.length === 0) return { isDrop: false };

  const clean = stages.map((s) => ({
    uuid: s.uuid,
    label: s.label,
    stage_type: s.stage_type,
    start_time: s.start_time,
    end_time: s.end_time,
  }));

  let relevant = false;
  let expiresAt = 0;
  for (const s of clean.filter((x) => !isPublicStage(x))) {
    const end = Date.parse(s.end_time ?? "");
    const start = Date.parse(s.start_time ?? "");
    const t = Number.isFinite(end) ? end : Number.isFinite(start) ? start : NaN;
    if (!Number.isFinite(t)) {
      relevant = true; // no usable timing — keep it rather than risk missing a mint
      expiresAt = Math.max(expiresAt, nowMs + 7 * DAY);
      continue;
    }
    if (t >= nowMs) relevant = true;
    expiresAt = Math.max(expiresAt, t + DAY);
  }
  return { isDrop: true, relevant, stages: clean, name: details.collection_name ?? details.name ?? null, expiresAt };
}

async function mapLimit(items, limit, fn) {
  let i = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (i < items.length) {
      const idx = i++;
      await fn(items[idx]);
    }
  });
  await Promise.all(workers);
}

export function createWatcher(deps) {
  const {
    api,
    store,
    isBusy = () => false,
    sleep = realSleep,
    now = () => Date.now(),
    log = (...a) => console.log("[watcher]", ...a),
    config = {},
  } = deps;

  const cfg = {
    pollMs: 3 * MIN,
    backfillDays: 10,
    sweepDays: 7,
    sweepEveryMs: 24 * HOUR,
    refreshEveryMs: 60 * MIN,
    maxSweepPages: 300, // 300 pages x 100 = 30,000 collections, a hard safety stop
    maxLivePages: 10, // 1,000 collections; the poll normally needs 1 page
    concurrency: 4,
    startDelayMs: 15000,
    ...config,
  };

  const stats = { lastPollAt: null, lastPollFresh: 0, checked: 0, notDrop: 0, finished: 0, discoveredNow: 0, errors: 0, lastError: null, startedAt: now() };
  const recentlyChecked = new Map(); // slug -> time we last asked OpenSea about it (live poll only)
  let retry = []; // slugs whose check failed; tried again on the next live poll (in memory only)
  let lastRefreshAt = 0;
  let started = false;

  async function waitIfBusy() {
    const startedWaiting = now();
    // Let a running scheduler check finish first, but never wait more than 2 minutes.
    while (isBusy() && now() - startedWaiting < 2 * MIN) await sleep(2000);
  }

  // Asks OpenSea about one collection and records the result. Returns what happened.
  async function checkSlug(slug) {
    stats.checked++;
    let details;
    try {
      details = await api.getDropBySlugOrNull(slug);
    } catch (err) {
      stats.errors++;
      stats.lastError = `${slug}: ${err.message}`.slice(0, 200);
      return "error";
    }
    if (!details) {
      stats.notDrop++;
      return "notDrop";
    }
    const a = assessDrop(details, now());
    if (!a.isDrop) {
      stats.notDrop++;
      return "notDrop";
    }
    const existing = store.discovered()[slug];
    if (!a.relevant) {
      stats.finished++;
      if (existing) store.remove(slug);
      return "finished";
    }
    store.upsert(slug, {
      name: a.name ?? existing?.name ?? null,
      stages: a.stages,
      addedAt: existing?.addedAt ?? now(),
      checkedAt: now(),
      expiresAt: a.expiresAt,
    });
    if (!existing) {
      stats.discoveredNow++;
      const first = a.stages.find((s) => !isPublicStage(s));
      log(`discovered drop: ${slug}${a.name ? ` (${a.name})` : ""} — first non-public stage "${first?.label ?? "?"}" @ ${first?.start_time ?? "?"}`);
    }
    return "drop";
  }

  async function checkMany(slugs) {
    await mapLimit(slugs, cfg.concurrency, async (slug) => {
      const result = await checkSlug(slug);
      if (result === "error") retry.push({ slug, tries: 1 });
    });
  }

  async function retryFailed() {
    if (retry.length === 0) return;
    const batch = retry.splice(0);
    await mapLimit(batch, cfg.concurrency, async ({ slug, tries }) => {
      stats.checked--; // don't double count a retry as a new check
      const result = await checkSlug(slug);
      if (result === "error" && tries < 3) retry.push({ slug, tries: tries + 1 });
    });
  }

  // --- 1. live poll ---
  // Remembers its place with the newest ~300 collections it has seen (not just one). OpenSea
  // hides junk/test collections quickly, so any single "last seen" collection can disappear;
  // it only takes ONE of the remembered ones still being listed to know where we left off.
  async function livePoll() {
    await waitIfBusy();
    await retryFailed();
    const w = store.state();
    const known = new Set(w.recentSlugs ?? (w.headSlug ? [w.headSlug] : []));
    const firstRun = known.size === 0;
    let cursor = null;
    let pages = 0;
    let reachedKnown = false;
    let page1 = [];
    const fresh = [];

    while (pages < cfg.maxLivePages) {
      const { slugs, next } = await api.listCollectionsPage({ cursor });
      pages++;
      if (pages === 1) page1 = slugs;
      for (const slug of slugs) {
        if (known.has(slug)) {
          reachedKnown = true;
          break;
        }
        fresh.push(slug);
      }
      // First ever run: take just the newest page, the sweep does the backlog.
      if (reachedKnown || !next || firstRun) break;
      cursor = next;
    }

    if (!firstRun && !reachedKnown) {
      // Could not find our place. Do NOT touch a sweep that is in progress. Just note the gap;
      // if no sweep is running, ask for one so nothing is missed.
      log(`live poll: did not find any remembered collection in ${pages} pages (bot was off a long time?). Processing what it saw${w.sweep ? "; a sweep is already running." : " and scheduling a catch-up sweep."}`);
      if (!w.sweep) w.lastSweepDoneAt = 0;
    }

    // Skip anything we asked about very recently (belt and braces against re-checking).
    const cutoff = now() - 60 * MIN;
    const todo = fresh.filter((slug) => !(recentlyChecked.get(slug) > cutoff));
    for (const slug of todo) recentlyChecked.set(slug, now());
    if (recentlyChecked.size > 20000) {
      for (const [slug, t] of recentlyChecked) if (t < cutoff) recentlyChecked.delete(slug);
    }

    if (todo.length > 0) await checkMany(todo);

    // Remember the newest ~300 (this poll's newest page first, then older ones we already had).
    const merged = [...new Set([...page1, ...(w.recentSlugs ?? [])])].slice(0, 300);
    w.recentSlugs = merged;
    w.headSlug = merged[0] ?? w.headSlug;
    store.save();

    stats.lastPollAt = now();
    stats.lastPollFresh = todo.length;
    return { pages, fresh: todo.length };
  }

  // --- 2. sweep (catch-up / daily re-check of recent collections) ---
  async function runSweep() {
    const w = store.state();
    if (!w.sweep) {
      const first = !w.lastSweepDoneAt;
      w.sweep = {
        startedAt: now(),
        days: first ? cfg.backfillDays : cfg.sweepDays,
        cursor: null,
        pages: 0,
        checked: 0,
      };
      store.save();
      log(`${first ? "first-run catch-up" : "daily sweep"} started: going back about ${w.sweep.days} days.`);
    }
    const sw = w.sweep;
    // created_date is a plain date, so allow a day of slack before deciding we've gone far enough.
    const cutoff = sw.startedAt - (sw.days + 1) * DAY;
    let finished = false;
    let consecutiveFailures = 0;
    const t0 = now();
    const discoveredBefore = stats.discoveredNow;

    while (!finished && sw.pages < cfg.maxSweepPages) {
      await waitIfBusy();
      let page;
      try {
        page = await api.listCollectionsPage({ cursor: sw.cursor });
        consecutiveFailures = 0;
      } catch (err) {
        consecutiveFailures++;
        log(`sweep: could not read the collection list (${err.message}); attempt ${consecutiveFailures}/5`);
        if (consecutiveFailures >= 5) {
          log("sweep paused; will resume from the same spot on the next cycle.");
          return { paused: true };
        }
        await sleep(30000);
        continue;
      }

      await checkMany(page.slugs);
      sw.checked += page.slugs.length;
      sw.pages++;
      sw.cursor = page.next;

      if (!page.next || page.slugs.length === 0) {
        finished = true;
      } else {
        // Sample the oldest collection on this page to see whether we've passed the cutoff.
        try {
          const created = await api.getCollectionCreatedAt(page.slugs[page.slugs.length - 1]);
          if (created !== null && created < cutoff) finished = true;
        } catch {
          /* couldn't sample this time; keep going, the next page will try again */
        }
      }
      store.save();

      if (sw.pages % 10 === 0) {
        const secs = Math.max(1, (now() - t0) / 1000);
        log(`sweep progress: ${sw.pages} pages, ${sw.checked} collections checked, ${stats.discoveredNow - discoveredBefore} drops found so far (${(sw.checked / secs).toFixed(1)}/s this session).`);
      }
    }

    if (!finished) log(`sweep stopped at the safety limit of ${cfg.maxSweepPages} pages.`);
    log(`sweep finished: ${sw.pages} pages, ${sw.checked} collections, ${stats.discoveredNow - discoveredBefore} new drop(s) this session.`);
    w.lastSweepDoneAt = now();
    w.sweep = null;
    store.save();
    return { done: true };
  }

  // --- 3. keep discovered drops' stage info fresh (times can change) ---
  async function refreshDiscovered() {
    if (now() - lastRefreshAt < cfg.refreshEveryMs) return;
    lastRefreshAt = now();
    const slugs = Object.keys(store.discovered());
    if (slugs.length === 0) return;
    await mapLimit(slugs, cfg.concurrency, (slug) => checkSlug(slug));
  }

  async function pollLoop() {
    await sleep(cfg.startDelayMs);
    for (;;) {
      try {
        await livePoll();
        await refreshDiscovered();
      } catch (err) {
        stats.lastError = `live poll: ${err.message}`.slice(0, 200);
        log(`live poll failed (will try again): ${err.message}`);
      }
      await sleep(cfg.pollMs);
    }
  }

  async function sweepLoop() {
    await sleep(cfg.startDelayMs + 5000);
    for (;;) {
      const w = store.state();
      const due = w.sweep || now() - (w.lastSweepDoneAt || 0) > cfg.sweepEveryMs;
      if (due) {
        try {
          await runSweep();
        } catch (err) {
          stats.lastError = `sweep: ${err.message}`.slice(0, 200);
          log(`sweep failed (will resume): ${err.message}`);
        }
      }
      await sleep(MIN);
    }
  }

  function start() {
    if (started) return;
    started = true;
    log(`started: live poll every ${Math.round(cfg.pollMs / MIN)} min, sweep every ${Math.round(cfg.sweepEveryMs / HOUR)} h.`);
    pollLoop();
    sweepLoop();
  }

  function status() {
    const w = store.state();
    return {
      headSlug: w.headSlug,
      sweep: w.sweep ? { days: w.sweep.days, pages: w.sweep.pages, checked: w.sweep.checked } : null,
      lastSweepDoneAt: w.lastSweepDoneAt || null,
      discovered: Object.keys(store.discovered()).length,
      stats: { ...stats },
    };
  }

  return { start, status, livePoll, runSweep, checkSlug, refreshDiscovered, stats };
}

// --- real wiring ---

const realStore = {
  state: () => getWatcherState(),
  save: () => saveWatcherState(),
  upsert: (slug, rec) => upsertDiscoveredDrop(slug, rec),
  remove: (slug) => removeDiscoveredDrop(slug),
  discovered: () => getWatcherState().discovered,
};

const num = (v, fallback) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Number(v) : fallback);

const watcher = createWatcher({
  api: { listCollectionsPage, getCollectionCreatedAt, getDropBySlugOrNull },
  store: realStore,
  isBusy: isCheckRunning,
  config: {
    pollMs: num(process.env.WATCHER_POLL_MINUTES, 3) * MIN,
    backfillDays: num(process.env.WATCHER_BACKFILL_DAYS, 10),
    sweepDays: num(process.env.WATCHER_SWEEP_DAYS, 7),
    sweepEveryMs: num(process.env.WATCHER_SWEEP_HOURS, 24) * HOUR,
  },
});

export function startWatcher() {
  if (process.env.WATCHER_ENABLED === "false") {
    console.log("[watcher] disabled (WATCHER_ENABLED=false)");
    return;
  }
  watcher.start();
}

export function getWatcherStatus() {
  return watcher.status();
}

export { getDiscoveredDrops };
