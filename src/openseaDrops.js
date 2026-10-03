import fetch from "node-fetch";
import https from "node:https";

const API_BASE = "https://api.opensea.io";
const API_KEY = process.env.OPENSEA_API_KEY;

// Each request gets its own fresh TLS connection instead of reusing a pooled one. The
// "bad record mac" SSL errors typically show up on reused keep-alive connections when several
// requests run at once (a flaky network or antivirus scanning the traffic corrupts the shared
// stream). One connection per request costs a little extra handshake time but avoids that.
const agent = new https.Agent({ keepAlive: false });

// A single request (including reading its body) is cancelled after this long, then retried.
const REQUEST_TIMEOUT_MS = Number(process.env.OPENSEA_TIMEOUT_MS) || 20000;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Shared pacing for every OpenSea request. Requests start at most one per MIN_INTERVAL_MS, and
// when OpenSea answers 429 the whole bot pauses for the Retry-After time instead of each worker
// hitting the limit and retrying on its own (which just produced walls of 429s in the logs).
const MIN_INTERVAL_MS = Number(process.env.OPENSEA_MIN_INTERVAL_MS) || 250;
let nextSlotAt = 0;

async function throttle() {
  const now = Date.now();
  const slot = Math.max(now, nextSlotAt);
  nextSlotAt = slot + MIN_INTERVAL_MS;
  if (slot > now) await sleep(slot - now);
}

// Exported so the scheduler can reuse it.
export { sleep };

// Transient network/TLS blips (e.g. "bad record mac", ECONNRESET, ETIMEDOUT, EPROTO) are worth
// retrying — they're not real API errors, just a dropped/corrupted connection. A real 4xx/5xx
// from OpenSea (bad slug, auth failure, etc.) is NOT retried since retrying won't fix it.
function isTransientNetworkError(err) {
  const msg = err?.message ?? "";
  return (
    /ssl routines/i.test(msg) ||
    /EPROTO/i.test(msg) ||
    /ECONNRESET/i.test(msg) ||
    /ECONNABORTED/i.test(msg) ||
    /ETIMEDOUT/i.test(msg) ||
    /EPIPE/i.test(msg) ||
    /socket hang up/i.test(msg)
  );
}

async function openseaGet(path, { jwt, retries = 4 } = {}) {
  const headers = { "X-API-KEY": API_KEY };
  if (jwt) headers.Authorization = `Bearer ${jwt}`;

  for (let attempt = 0; attempt <= retries; attempt++) {
    const isLastAttempt = attempt === retries;
    await throttle(); // wait for our turn before starting the timeout clock
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    let retryDelayMs = null;

    try {
      const res = await fetch(`${API_BASE}${path}`, { headers, agent, signal: controller.signal });

      if (res.status === 429) {
        // Rate limited — OpenSea answered, just telling us to slow down. Respect Retry-After.
        await res.text().catch(() => {}); // drain the body
        if (isLastAttempt) {
          const e = new Error(`GET ${path} failed: 429 rate limited after ${retries + 1} attempts`);
          e.noRetry = true;
          throw e;
        }
        const retryAfterHeader = res.headers.get("retry-after");
        retryDelayMs = retryAfterHeader ? Number(retryAfterHeader) * 1000 : 2000 * (attempt + 1);
        nextSlotAt = Math.max(nextSlotAt, Date.now() + retryDelayMs); // pause everyone, not just this request
        console.warn(`Rate limited (429) on GET ${path} (attempt ${attempt + 1}/${retries + 1}), waiting ${retryDelayMs}ms`);
      } else if (!res.ok) {
        const e = new Error(`GET ${path} failed: ${res.status} ${await res.text()}`);
        e.status = res.status;
        e.noRetry = true; // a real HTTP error — retrying won't change it
        throw e;
      } else {
        return await res.json();
      }
    } catch (err) {
      if (err.noRetry) throw err;

      const isAbort = err?.name === "AbortError";
      if ((isAbort || isTransientNetworkError(err)) && !isLastAttempt) {
        retryDelayMs = 1000 * (attempt + 1);
        const why = isAbort ? `timed out after ${REQUEST_TIMEOUT_MS / 1000}s` : err.message;
        console.warn(`Transient error on GET ${path} (attempt ${attempt + 1}/${retries + 1}), retrying in ${retryDelayMs}ms: ${why}`);
      } else if (isAbort) {
        throw new Error(`GET ${path} timed out after ${REQUEST_TIMEOUT_MS / 1000}s (${retries + 1} attempts)`);
      } else {
        throw err;
      }
    } finally {
      clearTimeout(timer);
    }

    await sleep(retryDelayMs);
  }
}

// Fetches ONE page of a given drop type.
export async function listDrops({ type = "upcoming", limit = 100, cursor } = {}) {
  const cursorParam = cursor ? `&cursor=${encodeURIComponent(cursor)}` : "";
  const data = await openseaGet(`/api/v2/drops?type=${type}&limit=${limit}${cursorParam}`);
  return { drops: data.drops ?? data.results ?? [], next: data.next ?? null };
}

// OpenSea's /drops endpoint is cursor-paginated. This walks pages for a given type until the
// "next" cursor comes back null OR maxPages is hit (capped at 5 = 500 drops per category so
// the per-wallet eligibility calls afterward stay manageable).
async function listAllPagesForType(type, { pageLimit = 100, maxPages = 5 } = {}) {
  const all = [];
  let cursor;
  for (let page = 0; page < maxPages; page++) {
    const { drops, next } = await listDrops({ type, limit: pageLimit, cursor });
    all.push(...drops);
    if (!next) break;
    cursor = next;
  }
  return all;
}

// Combines every page of 'upcoming', 'featured', and 'recently_minted', de-duplicated by slug.
export async function listAllCandidateDrops({ limit = 100 } = {}) {
  const types = ["upcoming", "featured", "recently_minted"];
  const results = await Promise.all(
    types.map((type) =>
      listAllPagesForType(type, { pageLimit: limit }).catch((err) => {
        console.error(`listAllPagesForType(${type}) failed:`, err.message);
        return [];
      })
    )
  );

  const bySlug = new Map();
  for (const drop of results.flat()) {
    const slug = drop.collection_slug ?? drop.slug;
    if (slug && !bySlug.has(slug)) bySlug.set(slug, drop);
  }
  return [...bySlug.values()];
}

export async function getDropBySlug(slug) {
  return openseaGet(`/api/v2/drops/${slug}`);
}

// Requires a valid wallet JWT with the read:eligibility scope for this specific wallet.
export async function getDropEligibility(slug, jwt) {
  return openseaGet(`/api/v2/drops/${slug}/eligibility`, { jwt });
}

// --- helpers for the new-collection watcher (watcher.js) ---

// One page of OpenSea's collection list, newest first. Returns just the slugs plus the cursor.
export async function listCollectionsPage({ cursor, limit = 100 } = {}) {
  const cursorParam = cursor ? `&next=${encodeURIComponent(cursor)}` : "";
  const data = await openseaGet(`/api/v2/collections?order_by=created_date&limit=${limit}${cursorParam}`);
  const slugs = (data.collections ?? []).map((c) => c.collection ?? c.slug).filter(Boolean);
  return { slugs, next: data.next ?? null };
}

// When was this collection created? (the list endpoint doesn't include dates, this one does)
export async function getCollectionCreatedAt(slug) {
  const data = await openseaGet(`/api/v2/collections/${slug}`);
  const t = Date.parse(data.created_date ?? "");
  return Number.isFinite(t) ? t : null;
}

// Like getDropBySlug, but returns null when OpenSea says "this collection has no drop"
// (HTTP 404/400) instead of throwing. Any other failure still throws so the caller can retry.
export async function getDropBySlugOrNull(slug) {
  try {
    return await openseaGet(`/api/v2/drops/${slug}`);
  } catch (err) {
    if (err.status === 404 || err.status === 400) return null;
    throw err;
  }
}
