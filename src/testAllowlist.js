// Run from your bot folder (same place as index.js):   node testAllowlist.js
//
// Purpose: find out whether OpenSea's website "You're on the Allowlist" query can be called
// with what the bot ALREADY has (its API key + your wallet's short-lived JWT), so no browser
// session values are needed. It only READS. It prints status codes and a short preview,
// never your tokens.
import "dotenv/config";
import fetch from "node-fetch";
import { getAllWallets } from "./db.js";
import { ensureFreshJwt } from "./scheduler.js";

const HASH = "c540a80fa7d04da0bb810f3b366ac9eef2ddd963e0deacc677bec0ece4450cc0";
const API_KEY = process.env.OPENSEA_API_KEY;

function buildUrl(variables) {
  const v = encodeURIComponent(JSON.stringify(variables));
  const e = encodeURIComponent(JSON.stringify({ persistedQuery: { sha256Hash: HASH, version: 1 } }));
  return `https://gql.opensea.io/graphql?app_id=os2-web&operationName=DropsAllowlistShelfQuery&variables=${v}&extensions=${e}`;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function attempt(label, headers) {
  try {
    const res = await fetch(buildUrl({}), { headers: { "x-app-id": "os2-web", ...headers } });
    const text = await res.text();
    console.log(`\n=== ${label} ===`);
    console.log(`HTTP ${res.status}`);
    // Throttling details, if OpenSea sends any (these are not secrets).
    for (const h of ["retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset"]) {
      if (res.headers.get(h)) console.log(`${h}: ${res.headers.get(h)}`);
    }
    let summary = text.slice(0, 600);
    try {
      const json = JSON.parse(text);
      const list = json?.data?.dropCalendarUserOnAllowlistUpcoming;
      if (Array.isArray(list)) {
        summary =
          `Got ${list.length} allowlisted upcoming drop(s):\n` +
          list
            .map((d) => `  - ${d.collection?.name} (slug: ${d.collection?.slug}) first stage: ${d.stages?.[0]?.startTime}`)
            .join("\n");
      } else if (json.errors) {
        summary = "GraphQL errors: " + JSON.stringify(json.errors).slice(0, 500);
      }
    } catch {
      /* not JSON, keep the raw preview */
    }
    console.log(summary);
  } catch (err) {
    console.log(`\n=== ${label} ===\nrequest failed: ${err.message}`);
  }
}

const wallets = getAllWallets();
if (wallets.length === 0) {
  console.log("No wallets connected in the bot.");
  process.exit(0);
}

for (const wallet of wallets) {
  console.log(`\n##### Wallet ${wallet.address}`);
  let jwt = null;
  try {
    jwt = await ensureFreshJwt(wallet);
  } catch (err) {
    console.log("Could not get a wallet JWT:", err.message);
  }

  // Only ONE request at a time, with a pause, so we don't trip the rate limit ourselves.
  if (jwt) {
    await attempt("B) API key + wallet JWT", { "x-api-key": API_KEY, Authorization: `Bearer ${jwt}` });
    console.log("\n(waiting 20s before the next attempt...)");
    await sleep(20000);
  }
  await attempt("A) API key only", { "x-api-key": API_KEY });
}
