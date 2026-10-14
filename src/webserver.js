import express from "express";
import fetch from "node-fetch";
import path from "path";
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
const ONE_WALLET_MESSAGE = "You already have a different wallet connected. Run /disconnect in Discord first, then /connect again.";

export function startWebServer(client) {
  const app = express();
  app.use(express.json());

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
