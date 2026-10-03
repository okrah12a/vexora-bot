import fetch from "node-fetch";
import { SiweMessage } from "siwe";
import { getAddress } from "ethers";

const API_BASE = "https://api.opensea.io";
const API_KEY = process.env.OPENSEA_API_KEY;

// --- 1. Get a single-use nonce from OpenSea ---
export async function getNonce() {
  const res = await fetch(`${API_BASE}/api/v2/auth/siwe/nonce`, {
    method: "POST",
    headers: { "X-API-KEY": API_KEY, "Content-Type": "application/json" },
  });
  if (!res.ok) throw new Error(`nonce request failed: ${res.status} ${await res.text()}`);
  const data = await res.json();
  // NOTE: verify the exact field name against the live response the first time you run this
  // (OpenSea's interactive docs don't expose the raw schema) — commonly `nonce`.
  return data.nonce;
}

// --- 2. Build the exact SIWE message the user will sign ---
export function buildSiweMessage({ address, nonce, chainId = 1 }) {
  // OpenSea's manual SIWE flow authenticates the wallet *to OpenSea*, not to your own site —
  // their own documented example hardcodes these to opensea.io regardless of where the
  // signing page is actually hosted. Using your own ngrok/deployed domain here is what
  // triggered "Unexpected SIWE message domain".
  const domain = "opensea.io";
  const origin = "https://opensea.io";
  const message = new SiweMessage({
    domain,
    address: getAddress(address), // wallets/RPCs often return lowercase; siwe requires EIP-55 checksummed form
    statement:
      "Click to sign in and accept the OpenSea Terms of Service (https://opensea.io/tos) and Privacy Policy (https://opensea.io/privacy).",
    uri: origin,
    version: "1",
    chainId,
    nonce,
    accountType: "Ethereum", // required by OpenSea's SIWE endpoint — omitting this causes a 400 even with a valid signature
  });
  return message.prepareMessage();
}

// --- 3. Verify the signed message, capturing the SIWE session cookies ---
// OpenSea's /verify endpoint wants the SIWE message *parsed back into its individual
// fields* (domain, address, nonce, issuedAt, etc.), not the raw signed text — the `siwe`
// library's SiweMessage constructor can parse a raw EIP-4361 string back into that object.
export async function verifySiwe({ message, signature }) {
  const parsed = new SiweMessage(message);
  const res = await fetch(`${API_BASE}/api/v2/auth/siwe/verify`, {
    method: "POST",
    headers: { "X-API-KEY": API_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({
      // OpenSea's own curl example nests the parsed SIWE fields under a "message" object,
      // rather than flat top-level fields or the raw signed string.
      message: {
        domain: parsed.domain,
        address: parsed.address,
        statement: parsed.statement,
        uri: parsed.uri,
        version: parsed.version,
        chainId: parsed.chainId,
        nonce: parsed.nonce,
        issuedAt: parsed.issuedAt,
        accountType: "Ethereum", // OpenSea-specific field; the siwe library won't add this itself
      },
      signature,
      chainArch: "EVM",
    }),
  });
  if (!res.ok) throw new Error(`siwe verify failed: ${res.status} ${await res.text()}`);

  // Collect Set-Cookie headers so we can replay the session on the next call.
  const rawCookies = res.headers.raw()["set-cookie"] || [];
  const cookieHeader = rawCookies.map((c) => c.split(";")[0]).join("; ");
  if (!cookieHeader) throw new Error("siwe verify succeeded but returned no session cookies");
  return cookieHeader;
}

// --- 4. Create a scoped Personal Access Token using the SIWE session ---
export async function createPat({ cookieHeader, scopes = ["read:eligibility"], expiresInDays = 90 }) {
  const res = await fetch(`${API_BASE}/api/v2/auth/tokens`, {
    method: "POST",
    headers: {
      "X-API-KEY": API_KEY,
      "Content-Type": "application/json",
      Cookie: cookieHeader,
    },
    body: JSON.stringify({
      label: "discord-mint-eligibility-bot",
      scopes,
      expiresInDays,
    }),
  });
  if (!res.ok) throw new Error(`create PAT failed: ${res.status} ${await res.text()}`);
  const data = await res.json();
  // The PAT is only ever returned once — this is the value we store (encrypted) in the DB.
  return { pat: data.token ?? data.pat ?? data.value, expiresInDays };
}

// --- 5. Exchange the PAT for a short-lived wallet JWT ---
export async function exchangePatForJwt(pat) {
  const res = await fetch(`${API_BASE}/api/v2/auth/tokens/exchange`, {
    method: "POST",
    headers: { "X-API-KEY": API_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({ subjectToken: pat, subjectTokenType: "ACCESS_TOKEN" }),
  });
  if (!res.ok) throw new Error(`token exchange failed: ${res.status} ${await res.text()}`);
  const data = await res.json();
  const jwt = data.accessToken ?? data.access_token ?? data.token;
  if (!jwt) console.error("!!! exchangePatForJwt: none of the guessed field names matched !!!");
  // Use the real lifetime OpenSea returns (seconds) instead of assuming ~12h — their JWTs
  // are actually short-lived (observed: ~3599s / 1 hour). Refresh 5 min before real expiry.
  const expiresInSeconds = data.expiresIn ?? 3600;
  const expiresAt = Date.now() + (expiresInSeconds - 300) * 1000;
  return { jwt, expiresAt };
}

// Full one-time flow: nonce -> (caller gets message signed) -> verify -> PAT -> JWT
export async function completeConnection({ address, message, signature, expiresInDays }) {
  const cookieHeader = await verifySiwe({ message, signature });
  const { pat } = await createPat({ cookieHeader, expiresInDays });
  const patExpiresAt = Date.now() + expiresInDays * 24 * 60 * 60 * 1000;
  const { jwt, expiresAt: jwtExpiresAt } = await exchangePatForJwt(pat);
  return { pat, patExpiresAt, jwt, jwtExpiresAt };
}

// Called by the scheduler whenever a stored JWT is close to expiring — no user interaction needed,
// this just re-mints a fresh JWT from the long-lived PAT.
export async function refreshJwtFromPat(pat) {
  return exchangePatForJwt(pat);
}
