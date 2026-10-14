import express from "express";
import fetch from "node-fetch";
import path from "path";
import crypto from "crypto";
import { fileURLToPath } from "url";
import {
  getPendingConnect,
  setPendingNonce,
  deletePendingConnect,
  upsertWalletAuth,
  getWalletsForUser,
} from "./db.js";
import { getNonce, buildSiweMessage, completeConnection } from "./openseaAuth.js";
import { mountAdmin } from "./admin.js";
import { sendDirectMessage } from "./dm.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Render's free plan puts a web service to sleep after 15 minutes without incoming web traffic,
// which would take the bot offline. Visiting our own public /health address every 10 minutes
// counts as incoming traffic. This is a workaround, not something Render guarantees, so a free
// uptime monitor pointed at the same address is a good second layer.
function startKeepAlive() {
  if (process.env.KEEP_ALIVE === "false") return;
  const onRender = process.env.RENDER === "true"; // Render sets this automatically
  if (!onRender && process.env.KEEP_ALIVE !== "true") return;

  const base = process.env.KEEP_ALIVE_URL || process.env.RENDER_EXTERNAL_URL || process.env.PUBLIC_BASE_URL;
  if (!base) {
    console.warn("Keep-alive wanted but no public URL is known (set PUBLIC_BASE_URL). Skipping.");
    return;
  }
  const url = `${base.replace(/\/+$/, "")}/health`;
  const everyMs = 10 * 60 * 1000;
  setInterval(async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 20000);
    try {
      const res = await fetch(url, { signal: controller.signal });
      if (!res.ok) console.warn(`Keep-alive ping got HTTP ${res.status}`);
    } catch (err) {
      console.warn("Keep-alive ping failed:", err.message);
    } finally {
      clearTimeout(timer);
    }
  }, everyMs);
  console.log(`Keep-alive: pinging ${url} every 10 minutes.`);
}

// One wallet per Discord user. Signing in again with the SAME address (to renew) is fine;
// a different address is refused until the user removes the old one with /disconnect.
// The bot owner (OWNER_ID in the environment) is exempt and may connect several wallets.
function hasDifferentWallet(discordUserId, address) {
  if (process.env.OWNER_ID && discordUserId === process.env.OWNER_ID) return false;
  const addr = String(address).toLowerCase();
  return getWalletsForUser(discordUserId).some((w) => w.address !== addr);
}
// --- Discord webhook events (tells us when someone installs the app) ---
// Discord signs every event with your app's public key (Ed25519). Anything that doesn't verify is rejected.
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function verifyDiscordSignature(req) {
  try {
    const publicKey = process.env.DISCORD_PUBLIC_KEY;
    const signature = req.get("x-signature-ed25519");
    const timestamp = req.get("x-signature-timestamp");
    if (!publicKey || !signature || !timestamp || !req.rawBody) return false;
    const key = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKey, "hex")]),
      format: "der",
      type: "spki",
    });
    return crypto.verify(null, Buffer.concat([Buffer.from(timestamp), req.rawBody]), key, Buffer.from(signature, "hex"));
  } catch {
    return false;
  }
}

const WELCOME_MESSAGE =
  "👋 Thanks for adding Vexora!\n\n" +
  "I check OpenSea drops and tell you which ones you're eligible to mint today.\n" +
  "1. Run `/connect` and sign in with your wallet (I never see your private key).\n" +
  "2. Run `/checknow` to see today's eligible mints.\n\n" +
  "After that you'll also get a midnight summary and a reminder 30 minutes before each mint.";

const welcomed = new Set(); // Discord can deliver an event twice; this avoids a double welcome

const ONE_WALLET_MESSAGE = "You already have a different wallet connected. Run /disconnect in Discord first, then /connect again.";

export function startWebServer(client) {
  const app = express();
  app.use(express.json({ verify: (req, _res, buf) => { req.rawBody = buf; } }));

  // Owner-only admin page (Log in with Discord).
  mountAdmin(app, client);

  // Tiny address for uptime monitors and the keep-alive ping. Reveals nothing.
  app.get("/health", (req, res) => res.type("text").send("ok"));

  // Short, shareable install links.
  // /add        -> installs the bot to the visitor's own account (no server needed).
  // /add-server -> for server admins who want the bot added to their server.
  app.get("/add", (req, res) => {
    const clientId = process.env.DISCORD_CLIENT_ID;
    if (!clientId) return res.status(500).type("text").send("Install link is not configured yet.");
    res.redirect(
      302,
      `https://discord.com/oauth2/authorize?client_id=${encodeURIComponent(clientId)}&integration_type=1&scope=applications.commands`
    );
  });
  app.get("/add-server", (req, res) => {
    const clientId = process.env.DISCORD_CLIENT_ID;
    if (!clientId) return res.status(500).type("text").send("Install link is not configured yet.");
    let url = `https://discord.com/oauth2/authorize?client_id=${encodeURIComponent(clientId)}&integration_type=0&scope=bot%20applications.commands`;
    if (process.env.BOT_PERMISSIONS) url += `&permissions=${encodeURIComponent(process.env.BOT_PERMISSIONS)}`;
    res.redirect(302, url);
  });
  // Discord posts here when someone installs the app (set this address as the Events URL in the Developer Portal).
  app.post("/discord/events", (req, res) => {
    if (!process.env.DISCORD_PUBLIC_KEY) return res.status(503).type("text").send("Events are not configured yet.");
    if (!verifyDiscordSignature(req)) return res.status(401).type("text").send("Invalid request signature");
    res.status(204).end(); // answer right away; do the work afterwards

    const body = req.body || {};
    if (body.type !== 1) return; // type 0 is Discord's PING, which only needs the 204 above
    const event = body.event || {};
    if (event.type !== "APPLICATION_AUTHORIZED") return;
    const data = event.data || {};
    const userId = data.user?.id;
    if (data.integration_type !== 1 || !userId || !client) return; // welcome only people who installed it to their own account
    if (welcomed.has(userId)) return;
    welcomed.add(userId);
    sendDirectMessage(client, userId, WELCOME_MESSAGE)
      .then(() => console.log(`Welcome DM sent to new user ${userId}.`))
      .catch((err) => console.warn(`Welcome DM to ${userId} failed:`, err.message));
  });

  app.use(express.static(path.join(__dirname, "..", "public")));

  // Serves the connect page itself; the page reads the token from the URL client-side.
  app.get("/connect/:token", (req, res) => {
    const pending = getPendingConnect(req.params.token);
    if (!pending || pending.expires_at < Date.now()) {
      return res.status(410).send("This connect link has expired. Run /connect in Discord again.");
    }
    res.sendFile(path.join(__dirname, "..", "public", "connect.html"));
  });

  // Step A: browser has a wallet address, wants the exact message to sign.
  app.post("/api/connect/:token/start", async (req, res) => {
    try {
      const pending = getPendingConnect(req.params.token);
      if (!pending || pending.expires_at < Date.now()) {
        return res.status(410).json({ error: "expired" });
      }
      const { address } = req.body;
      if (!address) return res.status(400).json({ error: "address required" });
      if (hasDifferentWallet(pending.discord_user_id, address)) {
        return res.status(409).json({ error: ONE_WALLET_MESSAGE });
      }

      const nonce = await getNonce();
      setPendingNonce(req.params.token, nonce);
      const message = buildSiweMessage({ address, nonce });
      res.json({ message });
    } catch (err) {
      console.error(err);
      res.status(500).json({ error: "failed to prepare sign-in message" });
    }
  });

  // Step B: browser posts back the signature produced by the user's wallet.
  app.post("/api/connect/:token/verify", async (req, res) => {
    try {
      const pending = getPendingConnect(req.params.token);
      if (!pending || pending.expires_at < Date.now()) {
        return res.status(410).json({ error: "expired" });
      }
      const { address, message, signature } = req.body;
      if (!address || !message || !signature) {
        return res.status(400).json({ error: "address, message and signature required" });
      }
      if (hasDifferentWallet(pending.discord_user_id, address)) {
        return res.status(409).json({ error: ONE_WALLET_MESSAGE });
      }

      const expiresInDays = Number(process.env.PAT_EXPIRES_IN_DAYS || 90);
      const { pat, patExpiresAt, jwt, jwtExpiresAt } = await completeConnection({
        address,
        message,
        signature,
        expiresInDays,
      });

      upsertWalletAuth({
        discordUserId: pending.discord_user_id,
        address,
        pat,
        patExpiresAt,
        jwt,
        jwtExpiresAt,
      });
      deletePendingConnect(req.params.token);

      res.json({ ok: true });
    } catch (err) {
      console.error(err);
      res.status(500).json({ error: "verification failed — see bot logs" });
    }
  });

  const port = process.env.PORT || 3000;
  app.listen(port, () => {
    console.log(`Connect web server listening on :${port}`);
    startKeepAlive();
  });
}
