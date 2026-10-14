import {
  Client,
  GatewayIntentBits,
  REST,
  Routes,
  SlashCommandBuilder,
  EmbedBuilder,
  ApplicationIntegrationType,
  InteractionContextType,
} from "discord.js";
import crypto from "crypto";
import { recordUserActivity, createPendingConnect, getWalletsForUser, removeWallet, addTrackedDrop, removeTrackedDrop, getTrackedDrops, getTrackedDropsForUser, getDiscoveredDrops } from "./db.js";
import { listAllCandidateDrops, getDropBySlug, getDropEligibility } from "./openseaDrops.js";
import { collectEligibleStages, ensureFreshJwt } from "./scheduler.js";
import { getWatcherStatus } from "./watcher.js";

// These commands can be used by anyone who installs the app to their own account: in DMs with the bot,
// in group chats, and in any server (even ones the bot was never added to).
// Every other command stays limited to servers where the bot was added.
const WORKS_EVERYWHERE = new Set(["connect", "mywallets", "disconnect", "checknow"]);

const commands = [
  new SlashCommandBuilder()
    .setName("connect")
    .setDescription("Link a wallet so the bot can check your OpenSea mint eligibility"),
  new SlashCommandBuilder()
    .setName("mywallets")
    .setDescription("List the wallets you've connected"),
  new SlashCommandBuilder()
    .setName("disconnect")
    .setDescription("Stop tracking a wallet")
    .addStringOption((opt) =>
      opt.setName("address").setDescription("Wallet address to remove").setRequired(true)
    ),
  new SlashCommandBuilder()
    .setName("checknow")
    .setDescription("Manually run an eligibility check right now (for testing, instead of waiting for midnight)"),
  new SlashCommandBuilder()
    .setName("debugdrops")
    .setDescription("Dev tool: list raw upcoming drop slugs from OpenSea to sanity-check the API is reachable"),
  new SlashCommandBuilder()
    .setName("checkslug")
    .setDescription("Debug: check one specific collection by slug against your connected wallet(s)")
    .addStringOption((opt) =>
      opt.setName("slug").setDescription("Collection slug, e.g. rowdiesnft").setRequired(true)
    ),
  new SlashCommandBuilder()
    .setName("trackdrop")
    .setDescription("Manually track a collection by slug, in case OpenSea's lists don't surface it")
    .addStringOption((opt) =>
      opt.setName("slug").setDescription("Collection slug, e.g. rowdiesnft").setRequired(true)
    ),
  new SlashCommandBuilder()
    .setName("untrackdrop")
    .setDescription("Stop manually tracking a collection")
    .addStringOption((opt) =>
      opt.setName("slug").setDescription("Collection slug to stop tracking").setRequired(true)
    ),
  new SlashCommandBuilder()
    .setName("watcher")
    .setDescription("Show what the new-collection watcher has scanned and which drops it has found"),
  new SlashCommandBuilder()
    .setName("mytracked")
    .setDescription("List the collections you're manually tracking"),
].map((c) => {
  if (WORKS_EVERYWHERE.has(c.name)) {
    return c
      .setIntegrationTypes(ApplicationIntegrationType.GuildInstall, ApplicationIntegrationType.UserInstall)
      .setContexts(InteractionContextType.Guild, InteractionContextType.BotDM, InteractionContextType.PrivateChannel)
      .toJSON();
  }
  return c
    .setIntegrationTypes(ApplicationIntegrationType.GuildInstall)
    .setContexts(InteractionContextType.Guild)
    .toJSON();
});

// Commands only the bot owner (OWNER_ID in the environment) may run.
const OWNER_ONLY = new Set(["debugdrops", "checkslug", "trackdrop", "untrackdrop"]);

// Optional: BOT_CHANNEL_IDS in the environment (one channel ID, or several separated by commas)
// limits every command to those channels. The owner (OWNER_ID) can still use commands anywhere.
// If the variable is empty or missing, commands work in any channel.
const ALLOWED_CHANNELS = (process.env.BOT_CHANNEL_IDS || "")
  .split(",")
  .map((id) => id.trim())
  .filter(Boolean);

// /checknow is open to everyone but only checks the caller's own wallets, and each person must
// wait this long between uses so nobody can hammer the shared OpenSea API key.
const CHECKNOW_COOLDOWN_MS = 2 * 60 * 1000;
const lastCheckNow = new Map(); // discord user id -> time of last /checknow

// A connected wallet can be re-signed (renewed) once it has less than this long left.
const RENEW_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;

export async function registerCommands() {
  const rest = new REST({ version: "10" }).setToken(process.env.DISCORD_BOT_TOKEN);
  // Always register globally: user-installed apps only see global commands.
  await rest.put(Routes.applicationCommands(process.env.DISCORD_CLIENT_ID), { body: commands });
  // Remove the old server-only copies so commands don't show up twice in your test server.
  if (process.env.DISCORD_GUILD_ID) {
    await rest.put(
      Routes.applicationGuildCommands(process.env.DISCORD_CLIENT_ID, process.env.DISCORD_GUILD_ID),
      { body: [] }
    );
  }
}

export function createDiscordClient() {
  const client = new Client({ intents: [GatewayIntentBits.Guilds] });

  // Without this, a transient gateway/TLS hiccup (e.g. ERR_SSL_DECRYPTION_FAILED_OR_BAD_RECORD_MAC)
  // fires an unhandled 'error' event and crashes the whole process. discord.js normally
  // reconnects on its own — we just need to stop the error from propagating uncaught.
  client.on("error", (err) => {
    console.error("Discord client error (usually transient, will auto-reconnect):", err.message);
  });

  client.on("interactionCreate", async (interaction) => {
    if (!interaction.isChatInputCommand()) return;

    // Remember who used the bot and from where (DM, server, group chat) for the admin page.
    try {
      const owners = interaction.authorizingIntegrationOwners || {};
      recordUserActivity({
        userId: interaction.user.id,
        username: interaction.user.username,
        globalName: interaction.user.globalName ?? null,
        command: interaction.commandName,
        context: interaction.context ?? (interaction.guildId ? 0 : 1),
        guildId: interaction.guildId ?? null,
        guildName: interaction.guild?.name ?? null,
        guildInstall: owners[ApplicationIntegrationType.GuildInstall] != null,
        userInstall: owners[ApplicationIntegrationType.UserInstall] != null,
      });
    } catch (err) {
      console.warn("Could not record user activity:", err.message);
    }

    if (OWNER_ONLY.has(interaction.commandName) && interaction.user.id !== process.env.OWNER_ID) {
      await interaction.reply({ content: "That command is only available to the bot owner.", ephemeral: true });
      return;
    }

    // Only applies inside servers where the bot was added. DMs and user-installed use are never restricted.
    if (
      interaction.guild &&
      ALLOWED_CHANNELS.length > 0 &&
      !ALLOWED_CHANNELS.includes(interaction.channelId) &&
      interaction.user.id !== process.env.OWNER_ID
    ) {
      const here = interaction.guild ? ALLOWED_CHANNELS.filter((id) => interaction.guild.channels.cache.has(id)) : [];
      const where = here.length ? here.map((id) => `<#${id}>`).join(" or ") : "the bot's channel";
      await interaction.reply({ content: `Please use the bot's commands in ${where}.`, ephemeral: true });
      return;
    }

    if (interaction.commandName === "connect") {
      // One wallet per person. Allow /connect again only when the existing connection is about
      // to expire (so it can be renewed); the web server also refuses a different address.
      const existing = getWalletsForUser(interaction.user.id);
      const renewSoon = existing.some((w) => (w.pat_expires_at ?? 0) - Date.now() < RENEW_WINDOW_MS);
      const isOwner = process.env.OWNER_ID && interaction.user.id === process.env.OWNER_ID; // owner may connect several wallets
      if (existing.length > 0 && !renewSoon && !isOwner) {
        await interaction.reply({
          content:
            `You already have a wallet connected: \`${existing[0].address}\`.\n` +
            `Only one wallet per person is allowed. To switch wallets, run \`/disconnect\` with that address first, then \`/connect\` again.`,
          ephemeral: true,
        });
        return;
      }
      const token = crypto.randomBytes(24).toString("hex");
      const expiresAt = Date.now() + 15 * 60 * 1000; // link is only valid 15 min
      createPendingConnect({ token, discordUserId: interaction.user.id, expiresAt });
      const url = `${process.env.PUBLIC_BASE_URL}/connect/${token}`;

      await interaction.reply({
        content:
          `🔗 Connect your wallet here (link expires in 15 min, and only works for you):\n${url}\n\n` +
          `This opens a page where you sign a message with your own wallet — the bot never sees your private key.`,
        ephemeral: true,
      });
      return;
    }

    if (interaction.commandName === "mywallets") {
      const wallets = getWalletsForUser(interaction.user.id);
      if (wallets.length === 0) {
        await interaction.reply({ content: "You haven't connected any wallets yet. Run `/connect`.", ephemeral: true });
        return;
      }
      const embed = new EmbedBuilder()
        .setTitle("Your connected wallets")
        .setDescription(
          wallets
            .map((w) => {
              const daysLeft = Math.max(0, Math.round((w.pat_expires_at - Date.now()) / 86400000));
              return `\`${w.address}\` — re-sign in ~${daysLeft} days`;
            })
            .join("\n")
        );
      await interaction.reply({ embeds: [embed], ephemeral: true });
      return;
    }

    if (interaction.commandName === "disconnect") {
      const address = interaction.options.getString("address").toLowerCase();
      const result = removeWallet({ discordUserId: interaction.user.id, address });
      await interaction.reply({
        content: result.changes > 0 ? `Removed \`${address}\`.` : "Couldn't find that wallet on your account.",
        ephemeral: true,
      });
      return;
    }
    if (interaction.commandName === "checknow") {
      if (getWalletsForUser(interaction.user.id).length === 0) {
        await interaction.reply({ content: "You haven't connected any wallets yet. Run `/connect` first.", ephemeral: true });
        return;
      }
      const waitMs = (lastCheckNow.get(interaction.user.id) ?? 0) + CHECKNOW_COOLDOWN_MS - Date.now();
      if (waitMs > 0) {
        await interaction.reply({ content: `Please wait ${Math.ceil(waitMs / 1000)}s before running /checknow again.`, ephemeral: true });
        return;
      }
      lastCheckNow.set(interaction.user.id, Date.now());
      await interaction.reply({
        content: "Running an eligibility check on your wallet(s) now — you'll get a DM listing everything you're eligible for today. Make sure your DMs are open.",
        ephemeral: true,
      });
      try {
        const result = await collectEligibleStages(client, { onlyWithinMinutesOf30: false, manual: true, discordUserId: interaction.user.id });
        if (result?.skipped) {
          await interaction.followUp({
            content: "⏳ A check was already running (likely the automatic 5-minute reminder cycle) — this run was skipped so it wouldn't compete with that one for OpenSea's rate limit. Try again in a minute or two.",
            ephemeral: true,
          });
        }
      } catch (err) {
        console.error("Manual check failed:", err);
      }
      return;
    }

    if (interaction.commandName === "debugdrops") {
      await interaction.deferReply({ ephemeral: true });
      try {
        const drops = await listAllCandidateDrops({ limit: 10 });
        const lines = drops.map((d) => {
          const slug = d.slug ?? d.collection_slug ?? null;
          if (!slug) return "(no slug field found)";
          return `${slug} — https://opensea.io/collection/${slug}`;
        });
        await interaction.editReply(
          `Found ${drops.length} candidate drop(s) (upcoming + featured, deduped). First few:\n\`\`\`\n${lines.join("\n") || "(none)"}\n\`\`\`` +
            `\nFull raw response logged to the bot's terminal.`
        );
        console.log("--- raw combined drops response ---");
        console.log(JSON.stringify(drops, null, 2));
      } catch (err) {
        console.error(err);
        await interaction.editReply(`Failed to fetch drops: ${err.message}`);
      }
      return;
    }

    if (interaction.commandName === "checkslug") {
      const slug = interaction.options.getString("slug").trim().toLowerCase();
      await interaction.deferReply({ ephemeral: true });

      const report = [];

      // Step 1: does the bot see this drop at all via the combined upcoming+featured list?
      try {
        const candidates = await listAllCandidateDrops({ limit: 100 });
        const found = candidates.some((d) => (d.collection_slug ?? d.slug) === slug);
        report.push(
          found
            ? `✅ Found in the combined upcoming+featured drops list (this is what the scheduler now scans).`
            : `⚠️ NOT in either the "upcoming" or "featured" lists (limit 100 each). It may be too far out, already ended, or outside those two categories entirely.`
        );
      } catch (err) {
        report.push(`❌ Failed to fetch candidate drops list: ${err.message}`);
      }

      // Step 2: pull full drop/stage details directly by slug.
      let dropDetails = null;
      try {
        dropDetails = await getDropBySlug(slug);
        const stages = dropDetails.stages ?? [dropDetails.active_stage, dropDetails.next_stage].filter(Boolean);
        if (stages.length === 0) {
          report.push(`⚠️ getDropBySlug succeeded but returned no stages.`);
        } else {
          const stageLines = stages.map(
            (s) => `  • ${s.label ?? s.stage_type} — starts ${s.start_time ?? "unknown"} (uuid: ${s.uuid})`
          );
          report.push(`✅ Drop found directly by slug. Stages:\n${stageLines.join("\n")}`);
        }
      } catch (err) {
        report.push(`❌ getDropBySlug failed: ${err.message}`);
      }

      // Step 3: check eligibility for each of the user's connected wallets.
      const wallets = getWalletsForUser(interaction.user.id);
      if (wallets.length === 0) {
        report.push(`⚠️ You have no connected wallets — run /connect first.`);
      } else {
        for (const wallet of wallets) {
          const jwt = await ensureFreshJwt(wallet);
          if (!jwt) {
            report.push(`❌ \`${wallet.address}\`: could not get a fresh JWT (PAT likely expired — try /connect again).`);
            continue;
          }
          try {
            const eligibility = await getDropEligibility(slug, jwt);
            const stages = eligibility.stages ?? [];
            if (stages.length === 0) {
              report.push(`⚠️ \`${wallet.address}\`: eligibility check returned no stage data at all for this slug.`);
            } else {
              const lines = stages.map((s) => `  • stage ${s.stage_uuid}: eligible = ${s.is_eligible}`);
              report.push(`ℹ️ \`${wallet.address}\` eligibility:\n${lines.join("\n")}`);
            }
          } catch (err) {
            report.push(`❌ \`${wallet.address}\`: eligibility check failed — ${err.message}`);
          }
        }
      }

      await interaction.editReply(`**Checking \`${slug}\`:**\n\n${report.join("\n\n")}`);
      console.log(`--- /checkslug ${slug} raw dropDetails ---`);
      console.log(JSON.stringify(dropDetails, null, 2));
      return;
    }

    if (interaction.commandName === "trackdrop") {
      const slug = interaction.options.getString("slug").trim().toLowerCase();
      const { alreadyTracked } = addTrackedDrop({ discordUserId: interaction.user.id, slug });
      await interaction.reply({
        content: alreadyTracked
          ? `You're already tracking \`${slug}\`.`
          : `✅ Now tracking \`${slug}\`. The bot will check it directly every run, even if OpenSea's "upcoming"/"featured" lists don't surface it.`,
        ephemeral: true,
      });
      return;
    }

    if (interaction.commandName === "untrackdrop") {
      const slug = interaction.options.getString("slug").trim().toLowerCase();
      const result = removeTrackedDrop({ discordUserId: interaction.user.id, slug });
      await interaction.reply({
        content: result.changes > 0 ? `Stopped tracking \`${slug}\`.` : `You weren't tracking \`${slug}\`.`,
        ephemeral: true,
      });
      return;
    }

    if (interaction.commandName === "watcher") {
      const st = getWatcherStatus();
      const found = getDiscoveredDrops()
        .map((d) => {
          // The next non-public stage that hasn't ended yet (many drops have earlier stages in the past).
          const nowMs = Date.now();
          const first = (d.stages ?? [])
            .filter((s) => !/public/i.test(s.stage_type ?? "") && !/^\s*public\b/i.test(s.label ?? ""))
            .filter((s) => (Date.parse(s.end_time ?? "") || Date.parse(s.start_time ?? "") || Infinity) >= nowMs)
            .map((s) => Date.parse(s.start_time))
            .filter(Number.isFinite)
            .sort((a, b) => a - b)[0];
          return { d, first };
        })
        .sort((a, b) => (a.first ?? Infinity) - (b.first ?? Infinity))
        .slice(0, 15)
        .map(({ d, first }) => `• ${d.name ?? d.slug} (\`${d.slug}\`)${first ? ` — next non-public stage <t:${Math.floor(first / 1000)}:f>` : ""}`);
      const sweep = st.sweep
        ? `running — ${st.sweep.pages} pages, ${st.sweep.checked} collections checked (going back ~${st.sweep.days} days)`
        : st.lastSweepDoneAt
          ? `idle, last finished <t:${Math.floor(st.lastSweepDoneAt / 1000)}:R>`
          : "not started yet";
      const lines = [
        "**New-collection watcher**",
        `Latest collection seen: \`${st.headSlug ?? "none yet"}\``,
        st.stats.lastPollAt
          ? `Last live poll: <t:${Math.floor(st.stats.lastPollAt / 1000)}:R>, ${st.stats.lastPollFresh} new collection(s) checked`
          : "Last live poll: not run yet",
        `Catch-up / daily sweep: ${sweep}`,
        `Drops it has found that still have a non-public stage ahead: **${st.discovered}**`,
        `Since the bot started: ${st.stats.checked} checked, ${st.stats.notDrop} not drops, ${st.stats.discoveredNow} new drops found, ${st.stats.errors} errors` +
          (st.stats.lastError ? `\nLast error: ${st.stats.lastError}` : ""),
      ];
      if (found.length) lines.push("", "**Found drops (soonest first):**", ...found);
      await interaction.reply({ content: lines.join("\n").slice(0, 1990), ephemeral: true });
      return;
    }

    if (interaction.commandName === "mytracked") {
      const slugs = getTrackedDropsForUser(interaction.user.id);
      await interaction.reply({
        content:
          slugs.length === 0
            ? "You're not manually tracking any collections. Use `/trackdrop <slug>` to add one."
            : `You're tracking:\n${slugs.map((s) => `\`${s}\``).join("\n")}`,
        ephemeral: true,
      });
      return;
    }
  });

  return client;
}
