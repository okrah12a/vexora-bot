import cron from "node-cron";
import {
  getAllWallets,
  updateWalletJwt,
  hasNotified,
  markNotified,
  getTrackedDrops,
  getDiscoveredDrops,
  isPaused,
  isHidden,
} from "./db.js";
import { refreshJwtFromPat } from "./openseaAuth.js";
import { listAllCandidateDrops, getDropEligibility, getDropBySlug, sleep } from "./openseaDrops.js";
import { sendDirectMessage } from "./dm.js";

const TIMEZONE = process.env.TIMEZONE || "UTC";
const DEBUG = process.env.DEBUG_ELIGIBILITY === "true";

// Slugs you want the bot to explain in detail (comma separated), e.g. DEBUG_SLUGS=thousandart.
// They are also fetched directly by slug on every run, even if OpenSea's lists don't show them.
// Slugs added with /trackdrop get the same treatment.
const DEBUG_SLUGS = (process.env.DEBUG_SLUGS || "")
  .split(",")
  .map((x) => x.trim().toLowerCase())
  .filter(Boolean);

const watchNotes = []; // filled during a run, appended to the /checknow DM

function isWatched(slug) {
  return !!slug && (DEBUG_SLUGS.includes(slug) || getTrackedDrops().includes(slug));
}

function watchNote(slug, msg) {
  if (!isWatched(slug)) return;
  const line = `${slug}: ${msg}`;
  console.log(`[watch] ${line}`);
  watchNotes.push(line);
}

function describeStages(drop) {
  const stages = drop.stages ?? [drop.active_stage, drop.next_stage].filter(Boolean);
  if (stages.length === 0) return "none listed";
  return stages
    .map((s) => `${s.label ?? "?"} [${s.stage_type ?? "?"}] @ ${s.start_time ?? "no time"}`)
    .join(" | ");
}

// Outer safety net for any single call. openseaDrops.js now aborts and retries individual
// requests itself (20s each, up to 5 attempts), so this only needs to catch something truly
// stuck beyond that.
const REQUEST_TIMEOUT_MS = Number(process.env.REQUEST_TIMEOUT_MS) || 120000;
const HEARTBEAT_MS = 15000;

// How many eligibility checks run at once. Lower = fewer SSL/rate-limit failures, slightly slower.
const CONCURRENCY = Number(process.env.CONCURRENCY) || 4;

// Public stages are open to everyone, so being "eligible" for one says nothing useful about
// your wallet. By default the bot ignores them entirely (no checks, no DMs). Set
// EXCLUDE_PUBLIC_STAGES=false in your env to bring them back.
const EXCLUDE_PUBLIC = process.env.EXCLUDE_PUBLIC_STAGES !== "false";

function isPublicStage(stage) {
  return /public/i.test(stage?.stage_type ?? "") || /^\s*public\b/i.test(stage?.label ?? "");
}

function withTimeout(promise, label, ms = REQUEST_TIMEOUT_MS) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms / 1000}s`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

// Buckets an error message so the end-of-run summary can say *why* checks failed.
function classifyError(msg = "") {
  if (/ssl routines|EPROTO|ECONNRESET|ECONNABORTED|EPIPE|socket hang up/i.test(msg)) return "network/SSL";
  if (/timed out/i.test(msg)) return "timeout";
  if (/429/.test(msg)) return "rate limited (429)";
  const http = msg.match(/failed: (\d{3})/);
  if (http) return `HTTP ${http[1]}`;
  return "other";
}

// A real 4xx from OpenSea (other than 429) won't change on retry, so don't waste a second pass on it.
function isRetryableError(msg = "") {
  const http = msg.match(/failed: (\d{3})/);
  if (!http) return true; // network/timeout/unknown — worth another try
  const code = Number(http[1]);
  return code === 429 || code >= 500;
}

// Makes sure we have a live wallet JWT before calling the eligibility endpoint,
// re-minting it from the stored PAT if it's expired or close to it — no user action needed.
export async function ensureFreshJwt(wallet) {
  const closeToExpiry = !wallet.jwt_expires_at || wallet.jwt_expires_at < Date.now() + 30 * 60 * 1000;
  if (!closeToExpiry) return wallet.jwt;

  if (!wallet.pat || (wallet.pat_expires_at && wallet.pat_expires_at < Date.now())) {
    console.warn(`Wallet ${wallet.address} (user ${wallet.discord_user_id}) needs to re-run /connect — PAT expired.`);
    return null;
  }
  const { jwt, expiresAt } = await withTimeout(refreshJwtFromPat(wallet.pat), "refreshJwtFromPat");
  updateWalletJwt({ walletId: wallet.id, jwt, jwtExpiresAt: expiresAt });
  return jwt;
}

// "Today" means today in the user's own timezone (TIMEZONE env var), not UTC. Otherwise a
// midnight run in a timezone ahead of UTC would look at the day that is just ending in UTC and
// miss everything opening later in the user's new day.
function dayKey(tsMs) {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: TIMEZONE,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(new Date(tsMs));
}

function isSameLocalDay(tsMs, referenceMs = Date.now()) {
  return dayKey(tsMs) === dayKey(referenceMs);
}

// OpenSea's drops-list endpoint gives stage UUIDs with no dashes ("ea04f4def72f...")
// while the eligibility endpoint gives the same UUIDs *with* dashes ("ea04f4de-f72f-...").
// Strip dashes on both sides so we can match them up.
function normalizeUuid(u) {
  return (u || "").replace(/-/g, "");
}

// Stages run in sequence, and the drops list shows a drop's active stage and next stage. Any
// stage that starts today is therefore either one of those two, or comes after them — and if
// the next stage already starts later than today, nothing after it can start today either. So
// a drop can only produce a DM if a visible stage starts today (or within the next hour, so
// reminders across midnight still work). Everything else can be skipped without an API call.
// If a drop has no usable timing info at all, keep it — never risk missing a mint.
function dropTimingRelevance(drop) {
  const stages = drop.stages ?? [drop.active_stage, drop.next_stage].filter(Boolean);
  // No live stage and no upcoming stage means the drop is finished. There is nothing left to
  // mint or remind about, so it never needs an eligibility request.
  if (stages.length === 0) return "ended";
  const relevantStages = EXCLUDE_PUBLIC ? stages.filter((s) => !isPublicStage(s)) : stages;
  if (relevantStages.length === 0) return "publicOnly"; // nothing but public stages — not tracked
  const times = relevantStages.map((s) => new Date(s?.start_time).getTime()).filter(Number.isFinite);
  if (times.length === 0) return "unknown"; // stages exist but no timing — keep, to be safe
  const now = Date.now();
  const relevant = times.some((t) => isSameLocalDay(t) || (t > now && t - now <= 60 * 60 * 1000));
  return relevant ? "relevant" : "skip";
}

// Local time in the user's own timezone, e.g. "16:30 Africa/Lagos".
function formatLocalTime(tsMs) {
  const t = new Date(tsMs).toLocaleTimeString("en-GB", {
    timeZone: TIMEZONE,
    hour: "2-digit",
    minute: "2-digit",
  });
  return `${t} ${TIMEZONE}`;
}

// Discord DMs max out at 2000 characters, so long lists are split into several messages.
function chunkLines(lines, maxLen = 1800) {
  const chunks = [];
  let current = "";
  for (const line of lines) {
    if (current && current.length + line.length + 1 > maxLen) {
      chunks.push(current);
      current = "";
    }
    current += (current ? "\n" : "") + line;
  }
  if (current) chunks.push(current);
  return chunks;
}

function weiToEthString(wei) {
  if (!wei) return null;
  try {
    const asNumber = Number(BigInt(wei)) / 1e18;
    return asNumber.toString();
  } catch {
    return null;
  }
}

// listDrops only exposes a drop's *current* and *next* stage — but a drop can have several
// more stages queued behind those. getDropBySlug returns the full stage list with timing;
// we cache the *promise* per slug per run so concurrent workers share one fetch per drop.
const stageDetailsCache = new Map();

async function loadStageDetails(slug, fallbackDrop) {
  const map = new Map();
  const addStage = (s) => {
    if (s?.uuid) map.set(normalizeUuid(s.uuid), s);
  };

  try {
    const details = await withTimeout(getDropBySlug(slug), `getDropBySlug(${slug})`);
    if (DEBUG) {
      console.log(`--- raw getDropBySlug response for ${slug} ---`);
      console.log(JSON.stringify(details, null, 2));
    }
    const stagesList = details.stages ?? [details.active_stage, details.next_stage].filter(Boolean);
    stagesList.forEach(addStage);
  } catch (err) {
    console.error(`getDropBySlug failed for ${slug}, falling back to active/next stage only:`, err.message);
    addStage(fallbackDrop.active_stage);
    addStage(fallbackDrop.next_stage);
  }
  return map;
}

function getStageDetailsMap(slug, fallbackDrop) {
  if (!stageDetailsCache.has(slug)) {
    stageDetailsCache.set(slug, loadStageDetails(slug, fallbackDrop));
  }
  return stageDetailsCache.get(slug);
}

// Combines OpenSea's list-based candidates with any manually tracked slugs.
async function getCombinedDrops() {
  const listed = await withTimeout(
    listAllCandidateDrops({ limit: 100 }),
    "listAllCandidateDrops",
    REQUEST_TIMEOUT_MS * 3 // paginated, so allow more headroom than a single call
  );
  const bySlug = new Map();
  for (const drop of listed) {
    const slug = drop.collection_slug ?? drop.slug;
    if (slug) bySlug.set(slug, drop);
  }

  const trackedSlugs = [...new Set([...getTrackedDrops(), ...DEBUG_SLUGS])];
  for (const slug of trackedSlugs) {
    // Always fetch the FULL stage list for watched drops, even when the drop is in OpenSea's
    // lists. The lists only show a drop's live stage and next stage, so a later phase (for
    // example an allowlist phase behind a live public one) would otherwise stay invisible.
    const listEntry = bySlug.get(slug);
    try {
      const details = await withTimeout(getDropBySlug(slug), `getDropBySlug(${slug})`);
      bySlug.set(slug, { ...(listEntry ?? {}), ...details, collection_slug: details.collection_slug ?? details.slug ?? slug });
      watchNote(
        slug,
        listEntry
          ? "found in OpenSea's lists; full stage details fetched directly."
          : "NOT in OpenSea's scanned lists, fetched directly by slug instead."
      );
      watchNote(slug, `stages: ${describeStages(bySlug.get(slug))}`);
    } catch (err) {
      watchNote(slug, `direct fetch failed${listEntry ? " (using the list's partial data)" : ""}: ${err.message}`);
      console.error(`Watched drop "${slug}" failed to fetch directly:`, err.message);
    }
  }

  // Drops found by the new-collection watcher (watcher.js). We already hold their full stage
  // list, so no extra request is needed here, and using it means a later allowlist phase behind
  // a live public one is still seen by the timing filter below.
  let discoveredCount = 0;
  for (const found of getDiscoveredDrops()) {
    if (isWatched(found.slug)) continue; // tracked drops were just fetched fresh above; keep those
    const listEntry = bySlug.get(found.slug);
    bySlug.set(found.slug, {
      ...(listEntry ?? {}),
      collection_slug: found.slug,
      collection_name: found.name ?? listEntry?.collection_name,
      stages: found.stages,
    });
    if (!listEntry) discoveredCount++;
  }
  if (discoveredCount > 0) console.log(`Added ${discoveredCount} drop(s) found by the watcher that OpenSea's lists don't show.`);

  return [...bySlug.values()].filter((d) => !isHidden(d.collection_slug ?? d.slug));
}

// Prevents two runs from overlapping — if a previous run is still in progress when the next
// cron tick fires, this run is skipped rather than competing for OpenSea's rate limit.
let isRunning = false;

// The watcher pauses while a check is running so it never slows your reminders down.
export function isCheckRunning() {
  return isRunning;
}

// Summary of the most recent run, shown on the admin page.
const runStatus = { lastStartedAt: null, lastFinishedAt: null, lastDurationMs: null, lastMode: null, lastError: null, skippedCount: 0 };
export function getSchedulerStatus() {
  return { running: isRunning, ...runStatus };
}

// manual: true is for the /checknow command. It lists every eligible mint for today in one
// DM, even ones the bot already told you about, and doesn't touch the "already notified" record.
// discordUserId (optional): when given, only that user's wallets are checked. /checknow uses
// this so each person only triggers a check of their own wallets.
export async function collectEligibleStages(client, { onlyWithinMinutesOf30 = false, manual = false, discordUserId = null } = {}) {
  if (!manual && isPaused()) return { paused: true };
  if (isRunning) {
    console.warn("collectEligibleStages skipped — a previous run is still in progress.");
    runStatus.skippedCount++;
    return { skipped: true };
  }
  isRunning = true;
  runStatus.lastStartedAt = Date.now();
  runStatus.lastMode = manual ? "manual (/checknow)" : onlyWithinMinutesOf30 ? "30-minute reminders" : "midnight summary";
  runStatus.lastError = null;
  try {
    return await runEligibilityCheck(client, { onlyWithinMinutesOf30, manual, discordUserId });
  } catch (err) {
    runStatus.lastError = String(err?.message || err).slice(0, 200);
    throw err;
  } finally {
    isRunning = false;
    runStatus.lastFinishedAt = Date.now();
    runStatus.lastDurationMs = runStatus.lastFinishedAt - runStatus.lastStartedAt;
  }
}

// Runs `fn` over `items` with at most `concurrency` in flight at once.
async function mapWithConcurrency(items, concurrency, fn) {
  let index = 0;
  async function worker() {
    while (index < items.length) {
      const current = index++;
      await fn(items[current], current);
    }
  }
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, worker);
  await Promise.all(workers);
}

async function runEligibilityCheck(client, { onlyWithinMinutesOf30 = false, manual = false, discordUserId = null } = {}) {
  const wallets = getAllWallets().filter((w) => !discordUserId || w.discord_user_id === discordUserId);
  if (wallets.length === 0) return;

  stageDetailsCache.clear(); // fresh cache each run
  watchNotes.length = 0;
  const runStart = Date.now();
  const allDrops = await getCombinedDrops();
  const totalListed = allDrops.length;
  const timing = { relevant: 0, unknown: 0, skip: 0, ended: 0, publicOnly: 0 };
  const drops = allDrops.filter((drop) => {
    const kind = dropTimingRelevance(drop);
    timing[kind]++;
    const dropSlug = drop.collection_slug ?? drop.slug;
    if (kind !== "relevant" && kind !== "unknown") {
      if (isWatched(dropSlug)) {
        watchNote(dropSlug, `would normally be skipped (${kind}) but is watched, so it is checked anyway.`);
      } else {
        // not watched: skipped quietly, as before
      }
    }
    // Watched drops are ALWAYS checked, whatever the timing pre-filter thinks.
    return kind === "relevant" || kind === "unknown" || isWatched(dropSlug);
  });
  console.log(
    `Checking ${drops.length} of ${totalListed} listed drop(s) across ${wallets.length} wallet(s)... ` +
      `(${timing.relevant} open today/soon, ${timing.unknown} with unclear timing kept to be safe; ` +
      `skipped ${timing.ended} finished, ${timing.publicOnly} public-only and ${timing.skip} opening on other days; ` +
      `drop list fetched in ${((Date.now() - runStart) / 1000).toFixed(1)}s)`
  );

  for (const wallet of wallets) {
    let jwt;
    try {
      jwt = await ensureFreshJwt(wallet);
    } catch (err) {
      console.error(`[${wallet.address}] could not refresh JWT, skipping this wallet:`, err.message);
      continue;
    }
    if (!jwt) continue;

    let completedCount = 0;
    let errorCount = 0; // final failures only — checks that succeeded on retry don't count
    let eligibleTodayCount = 0;
    let sentCount = 0;
    let publicIgnoredCount = 0;
    const findings = []; // used only in manual (/checknow) mode
    const errorKinds = new Map();
    const retryQueue = [];

    // Which slugs are being worked on right now, and since when, so the heartbeat can name
    // the exact drop that's stuck.
    const inFlight = new Map();

    const heartbeat = setInterval(() => {
      const now = Date.now();
      const slow = [...inFlight]
        .filter(([, startedAt]) => now - startedAt > HEARTBEAT_MS)
        .map(([slug, startedAt]) => `${slug} (${Math.round((now - startedAt) / 1000)}s)`);
      const elapsed = Math.round((now - runStart) / 1000);
      console.log(
        `[${wallet.address}] heartbeat: ${completedCount}/${drops.length} done, ` +
          `${inFlight.size} in flight, ${errorCount} error(s), ${retryQueue.length} queued for retry, ${elapsed}s elapsed` +
          (slow.length ? `\n   slow: ${slow.join(", ")}` : "")
      );
    }, HEARTBEAT_MS);

    async function processDrop(drop, isRetry = false) {
      const slug = drop.collection_slug ?? drop.slug;
      if (!slug) return;

      let eligibility;
      try {
        eligibility = await withTimeout(getDropEligibility(slug, jwt), `getDropEligibility(${slug})`);
        if (DEBUG) {
          console.log(`--- raw eligibility response for ${slug} / ${wallet.address} ---`);
          console.log(JSON.stringify(eligibility, null, 2));
        }
      } catch (err) {
        // First failure of a retryable kind: park it for a second pass instead of giving up.
        if (!isRetry && isRetryableError(err.message)) {
          retryQueue.push(drop);
          return;
        }
        errorCount++;
        const kind = classifyError(err.message);
        errorKinds.set(kind, (errorKinds.get(kind) ?? 0) + 1);
        console.error(`Eligibility check failed for ${slug} / ${wallet.address}:`, err.message);
        return;
      }

      const eligibleStages = (eligibility.stages ?? []).filter((s) => s.is_eligible);
      watchNote(
        slug,
        `OpenSea eligibility for ${wallet.address.slice(0, 6)}…: ` +
          ((eligibility.stages ?? []).map((s) => `${s.stage_uuid}=${s.is_eligible}`).join(", ") || "no stages returned")
      );
      if (eligibleStages.length === 0) return;

      // The drops list already carries timing for a drop's active/next stage. Use that when it
      // covers every eligible stage, and only make the extra getDropBySlug request when a stage
      // (or its start time) is missing from the list. This roughly halves the requests for drops
      // the wallet is eligible for, which matters because OpenSea is rate limiting us.
      const listedStages = new Map();
      for (const s of drop.stages ?? [drop.active_stage, drop.next_stage].filter(Boolean)) {
        if (s?.uuid && s.start_time) listedStages.set(normalizeUuid(s.uuid), s);
      }
      const coveredByList = eligibleStages.every((s) => listedStages.has(normalizeUuid(s.stage_uuid)));
      const stageDetails = coveredByList ? listedStages : await getStageDetailsMap(slug, drop);

      for (const stage of eligibleStages) {
        const details = stageDetails.get(normalizeUuid(stage.stage_uuid));
        if (!details || !details.start_time) {
          // Eligible, but we can't tell when it opens. Never hide this.
          console.warn(`[${slug}] eligible stage ${stage.stage_uuid} has no matching timing details — cannot schedule it.`);
          watchNote(slug, `ELIGIBLE stage ${stage.stage_uuid} skipped: no matching timing info from OpenSea.`);
          continue;
        }

        if (EXCLUDE_PUBLIC && isPublicStage(details)) {
          publicIgnoredCount++;
          console.log(`[${slug}] ignored public stage: label="${details.label}" type="${details.stage_type}"`);
          watchNote(slug, `eligible stage "${details.label}" [${details.stage_type}] ignored as PUBLIC.`);
          continue;
        }

        const startTime = new Date(details.start_time).getTime();
        if (!startTime) {
          watchNote(slug, `ELIGIBLE stage "${details.label}" skipped: unreadable start time "${details.start_time}".`);
          continue;
        }

        if (onlyWithinMinutesOf30) {
          const minutesUntil = (startTime - Date.now()) / 60000;
          if (minutesUntil < 25 || minutesUntil > 35) {
            watchNote(slug, `eligible stage "${details.label}" opens in ${Math.round(minutesUntil)} min (outside the 25-35 min reminder window).`);
            continue; // fires once inside this ~10min window
          }
        } else {
          if (!isSameLocalDay(startTime)) {
            watchNote(slug, `eligible stage "${details.label}" starts ${formatLocalTime(startTime)} on a different local day.`);
            continue;
          }
        }

        eligibleTodayCount++;

        if (manual) {
          findings.push({
            startTime,
            name: drop.collection_name ?? slug,
            label: details.label ?? "stage",
            eth: weiToEthString(stage.price),
            link: `https://opensea.io/collection/${slug}`,
          });
          continue; // no per-stage DM and no markNotified — the summary below covers it
        }

        const kind = onlyWithinMinutesOf30 ? "reminder" : "midnight";
        const stageId = stage.stage_uuid;
        if (isPaused() || isHidden(slug)) continue; // switched off from the admin page mid-run
        if (hasNotified({ walletId: wallet.id, dropSlug: slug, stageId, kind })) continue;

        const when = new Date(startTime).toUTCString();
        const eth = weiToEthString(stage.price);
        const priceInfo = eth ? ` — price: ${eth} ETH` : "";
        const name = drop.collection_name ?? slug;
        const label = details.label ?? "stage";
        const mintLink = `https://opensea.io/collection/${slug}`;
        const text = onlyWithinMinutesOf30
          ? `⏰ **${name}** (${label}) mint opens for you in ~30 min (at ${when}) on wallet \`${wallet.address}\`${priceInfo}.\n${mintLink}`
          : `🗓️ You're eligible to mint **${name}** today (${label} opens ${when}) with wallet \`${wallet.address}\`${priceInfo}.\n${mintLink}`;

        try {
          await withTimeout(sendDirectMessage(client, wallet.discord_user_id, text), `sendDirectMessage(${slug})`);
          markNotified({ walletId: wallet.id, dropSlug: slug, stageId, kind });
          sentCount++;
        } catch (err) {
          errorCount++;
          console.error(`DM failed for ${slug} / ${wallet.address} (will retry next run):`, err.message);
        }
      }
    }

    // Wraps processDrop so in-flight tracking and completion counting always run.
    async function trackedProcess(drop, isRetry) {
      const slug = drop.collection_slug ?? drop.slug;
      if (slug) inFlight.set(slug, Date.now());
      try {
        await processDrop(drop, isRetry);
      } finally {
        if (slug) inFlight.delete(slug);
      }
    }

    try {
      // First pass
      await mapWithConcurrency(drops, CONCURRENCY, async (drop) => {
        try {
          await trackedProcess(drop, false);
        } finally {
          completedCount++;
          if (completedCount % 20 === 0) {
            const elapsed = ((Date.now() - runStart) / 1000).toFixed(0);
            console.log(`[${wallet.address}] progress: ${completedCount}/${drops.length} checked (${elapsed}s elapsed)`);
          }
        }
      });

      // Second pass: give failed checks another go, more gently, after a short pause.
      if (retryQueue.length > 0) {
        const toRetry = retryQueue.splice(0);
        console.log(`[${wallet.address}] retrying ${toRetry.length} failed check(s) at lower concurrency...`);
        await sleep(3000);
        await mapWithConcurrency(toRetry, 2, (drop) => trackedProcess(drop, true));
      }
    } finally {
      clearInterval(heartbeat);
    }

    console.log(
      `[${wallet.address}] checked ${completedCount} drop(s), ${errorCount} error(s), ` +
        `${eligibleTodayCount} eligible-for-today stage(s) found, ${sentCount} new DM(s) sent` +
        (EXCLUDE_PUBLIC ? `, ${publicIgnoredCount} public stage(s) ignored.` : ".")
    );
    if (errorKinds.size > 0) {
      const breakdown = [...errorKinds].map(([kind, n]) => `${kind}: ${n}`).join(", ");
      console.log(`[${wallet.address}] failure breakdown after retry — ${breakdown}`);
    }

    // Manual /checknow: one DM listing everything eligible today (or saying there is nothing),
    // regardless of what the bot has already notified.
    if (manual) {
      const shortAddr = `${wallet.address.slice(0, 6)}...${wallet.address.slice(-4)}`;
      const errorNote =
        errorCount > 0
          ? `⚠️ ${errorCount} of ${drops.length} checks failed, so this list may be incomplete.`
          : null;

      let lines;
      if (findings.length === 0) {
        lines = [`🗓️ No eligible mints today for wallet \`${shortAddr}\` (checked ${drops.length} drops opening today, out of ${totalListed} listed).`];
      } else {
        findings.sort((a, b) => a.startTime - b.startTime);
        lines = [`🗓️ Eligible mints today for wallet \`${shortAddr}\` (${findings.length}):`];
        for (const f of findings) {
          const verb = f.startTime <= Date.now() ? "opened" : "opens";
          const price = f.eth ? ` — ${f.eth} ETH` : "";
          lines.push(`• **${f.name}** (${f.label}) ${verb} ${formatLocalTime(f.startTime)}${price}\n  ${f.link}`);
        }
      }
      if (errorNote) lines.push(errorNote);
      if (watchNotes.length > 0) {
        lines.push("🔎 Watched drops (why they were or weren't included):");
        for (const n of [...new Set(watchNotes)]) lines.push(`• ${n}`);
      }

      for (const chunk of chunkLines(lines)) {
        try {
          await withTimeout(sendDirectMessage(client, wallet.discord_user_id, chunk), "sendDirectMessage(manual summary)");
        } catch (err) {
          console.error(`Failed to send /checknow DM to ${wallet.discord_user_id}:`, err.message);
          break;
        }
      }
    } else if (!onlyWithinMinutesOf30 && eligibleTodayCount === 0 && !isPaused()) {
      // Midnight summary: always reply, even when nothing qualifies, so silence never has to be
      // guessed at. Skipped for the 5-minute reminder runs, which would otherwise send this
      // every 5 minutes.
      const errorNote =
        errorCount > 0
          ? `\n⚠️ ${errorCount} of ${drops.length} checks failed, so this result may be incomplete.`
          : "";
      const shortAddr = `${wallet.address.slice(0, 6)}...${wallet.address.slice(-4)}`;
      try {
        await withTimeout(
          sendDirectMessage(
            client,
            wallet.discord_user_id,
            `🗓️ No eligible mints today for wallet \`${shortAddr}\` (checked ${drops.length} drops opening today, out of ${totalListed} listed).${errorNote}`
          ),
          "sendDirectMessage(no-eligible summary)"
        );
      } catch (err) {
        console.error(`Failed to send "no eligible mints" DM to ${wallet.discord_user_id}:`, err.message);
      }
    }
  }

  console.log(`Run finished in ${((Date.now() - runStart) / 1000).toFixed(1)}s.`);
}

// --- connection expiry warnings ---
// A wallet connection (the stored OpenSea login) lasts about 90 days. DM each user a heads-up
// 7 days before it ends, again 1 day before, and once when it has ended, so checks never stop
// silently. Each warning is sent once per expiry date (markNotified), so restarts don't repeat
// it, and after a renewal (new expiry date) the cycle starts again.
const DAY_MS = 24 * 60 * 60 * 1000;

async function sendExpiryWarnings(client) {
  const now = Date.now();
  for (const wallet of getAllWallets()) {
    const expiresAt = wallet.pat_expires_at;
    if (!expiresAt) continue;
    const msLeft = expiresAt - now;

    let kind = null;
    let text = null;
    const short = `${wallet.address.slice(0, 6)}...${wallet.address.slice(-4)}`;
    if (msLeft <= 0) {
      kind = "expired";
      text =
        `⚠️ Your wallet connection for \`${short}\` has expired, so the bot can no longer check your mint eligibility.\n` +
        `Run \`/connect\` in the bot's commands channel and sign in again to turn it back on.`;
    } else if (msLeft <= DAY_MS) {
      kind = "expiry-1d";
      text =
        `⏰ Your wallet connection for \`${short}\` expires in less than a day.\n` +
        `Run \`/connect\` in the bot's commands channel and sign in with the same wallet to renew it for another ${Number(process.env.PAT_EXPIRES_IN_DAYS || 90)} days.`;
    } else if (msLeft <= 7 * DAY_MS) {
      const days = Math.ceil(msLeft / DAY_MS);
      kind = "expiry-7d";
      text =
        `⏰ Your wallet connection for \`${short}\` expires in about ${days} day${days === 1 ? "" : "s"}.\n` +
        `Run \`/connect\` in the bot's commands channel and sign in with the same wallet to renew it. Until it's renewed, the bot stops checking this wallet once it expires.`;
    }
    if (!kind) continue;

    const key = { walletId: wallet.id, dropSlug: "_connection", stageId: String(expiresAt), kind };
    if (hasNotified(key)) continue;
    try {
      await sendDirectMessage(client, wallet.discord_user_id, text);
      markNotified(key);
      console.log(`Expiry warning (${kind}) sent for wallet ${wallet.address} (user ${wallet.discord_user_id}).`);
    } catch (err) {
      console.error(`Expiry warning failed for wallet ${wallet.address}:`, err.message);
    }
  }
}

async function runMidnightSummary(client) {
  console.log("[scheduler] midnight summary starting");
  const maxAttempts = 10;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const result = await collectEligibleStages(client, { onlyWithinMinutesOf30: false });
    if (!result?.skipped) {
      console.log("[scheduler] midnight summary done");
      return;
    }
    console.warn(`[scheduler] midnight summary skipped (another run in progress), retry ${attempt}/${maxAttempts} in 60s`);
    await sleep(60 * 1000);
  }
  console.error("[scheduler] midnight summary gave up after 10 attempts");
}

export function startScheduler(client) {
  // Connection expiry warnings: every day at 09:00 in the bot's timezone, plus once shortly
  // after each start (covers restarts and redeploys; already-sent warnings are not repeated).
  cron.schedule("0 9 * * *", () => sendExpiryWarnings(client).catch(console.error), { timezone: TIMEZONE });
  setTimeout(() => sendExpiryWarnings(client).catch(console.error), 2 * 60 * 1000);

  // Midnight summary. If another check is still running when midnight arrives (for example the
  // 5-minute reminder run), the summary is retried every minute instead of being dropped.
  cron.schedule(
    "0 0 * * *",
    () => runMidnightSummary(client).catch(console.error),
    { timezone: TIMEZONE }
  );

  // 30-minutes-before reminder — checked every 5 min so it catches stage start times reliably
  cron.schedule(
    "*/5 * * * *",
    () => collectEligibleStages(client, { onlyWithinMinutesOf30: true }).catch(console.error),
    { timezone: TIMEZONE }
  );

  console.log(`Scheduler started (timezone: ${TIMEZONE})`);
}
