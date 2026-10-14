import "dotenv/config";
import { createDiscordClient, registerCommands } from "./discordBot.js";
import { startWebServer } from "./webserver.js";
import { startScheduler } from "./scheduler.js";
import { startWatcher } from "./watcher.js";
import { initDb, flushDb } from "./db.js";

const REQUIRED_ENV = ["DISCORD_BOT_TOKEN", "DISCORD_CLIENT_ID", "OPENSEA_API_KEY", "ENCRYPTION_KEY"];
for (const key of REQUIRED_ENV) {
  if (!process.env[key]) {
    console.error(`Missing required env var: ${key} (see .env.example)`);
    process.exit(1);
  }
}

async function main() {
  await initDb(); // loads saved state (from MongoDB if MONGODB_URI is set, otherwise the local file)
  await registerCommands();
  console.log("Slash commands registered.");

  const client = createDiscordClient();
  await client.login(process.env.DISCORD_BOT_TOKEN);
  console.log(`Discord bot logged in as ${client.user.tag}`);

  startWebServer(client);
  startScheduler(client);
  startWatcher();
}

// Hosts like Render stop the bot with SIGTERM on every restart or deploy. Save first.
async function shutdown(signal) {
  console.log(`${signal} received, saving state before exit...`);
  try {
    await flushDb();
  } catch (err) {
    console.error("Could not save state on shutdown:", err.message);
  }
  process.exit(0);
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

// A stray failed request should be logged, not crash a bot that's meant to run 24/7.
process.on("unhandledRejection", (err) => {
  console.error("Unhandled promise rejection (bot keeps running):", err);
});

main().catch((err) => {
  console.error("Fatal startup error:", err);
  process.exit(1);
});
