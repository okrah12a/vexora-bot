// Run from your bot folder:   node src/testDiscovery.js      (or  node testDiscovery.js  if not in src)
//
// Question this answers: if the bot scanned OpenSea's newest collections, would it find the
// three mints it currently misses? It only READS from OpenSea's official API and prints
// collection names/slugs and dates. No tokens are printed.
import "dotenv/config";
import fetch from "node-fetch";

const API_BASE = "https://api.opensea.io";
const API_KEY = process.env.OPENSEA_API_KEY;
const TARGETS = ["thousandart", "sc4p3s", "kid-story-760618637"];
const MAX_PAGES = 15; // 15 pages x 100 = up to 1500 newest collections per pass

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function get(path) {
  for (let attempt = 0; attempt < 5; attempt++) {
    const res = await fetch(`${API_BASE}${path}`, { headers: { "X-API-KEY": API_KEY } });
    if (res.status === 429) {
      const wait = Number(res.headers.get("retry-after")) || 3 * (attempt + 1);
      console.log(`  (rate limited, waiting ${wait}s)`);
      await sleep(wait * 1000);
      continue;
    }
    if (!res.ok) throw new Error(`GET ${path} -> ${res.status} ${(await res.text()).slice(0, 200)}`);
    return res.json();
  }
  throw new Error(`GET ${path} kept being rate limited`);
}

// Step 1: when was each target collection created? (tells us how deep a scan must reach)
console.log("=== Step 1: creation dates of your three mints ===");
for (const slug of TARGETS) {
  try {
    const c = await get(`/api/v2/collections/${slug}`);
    console.log(`${slug}: created ${c.created_date ?? "(no date returned)"}, chain info: ${JSON.stringify(c.contracts?.[0]?.chain ?? "n/a")}`);
  } catch (err) {
    console.log(`${slug}: ${err.message}`);
  }
  await sleep(400);
}

// Step 2: walk the newest-first collection list and see where the targets appear.
async function scan(includeHidden) {
  console.log(`\n=== Step 2: scanning newest collections (include_hidden=${includeHidden}) ===`);
  const found = new Map();
  let next = null;
  let total = 0;
  for (let page = 1; page <= MAX_PAGES; page++) {
    const q = `/api/v2/collections?order_by=created_date&limit=100&include_hidden=${includeHidden}` + (next ? `&next=${encodeURIComponent(next)}` : "");
    let data;
    try {
      data = await get(q);
    } catch (err) {
      console.log(`page ${page} failed: ${err.message}`);
      break;
    }
    const list = data.collections ?? [];
    total += list.length;
    for (const c of list) {
      const slug = c.collection ?? c.slug;
      if (TARGETS.includes(slug) && !found.has(slug)) {
        found.set(slug, { page, created: c.created_date });
        console.log(`  FOUND ${slug} on page ${page} (created ${c.created_date ?? "?"})`);
      }
    }
    next = data.next;
    if (!next || found.size === TARGETS.length) break;
    await sleep(400);
  }
  console.log(`Scanned ${total} collections. Found ${found.size} of ${TARGETS.length}.`);
  for (const slug of TARGETS) if (!found.has(slug)) console.log(`  NOT FOUND: ${slug}`);
  return found;
}

const first = await scan(false);
if (first.size < TARGETS.length) await scan(true);
console.log("\nDone.");
