// Small standalone helper so discordBot.js and scheduler.js can both use it
// without importing from each other.
export async function sendDirectMessage(client, discordUserId, content) {
  try {
    const user = await client.users.fetch(discordUserId);
    await user.send(content);
  } catch (err) {
    console.error(`Failed to DM ${discordUserId} (DMs likely closed):`, err.message);
  }
}
