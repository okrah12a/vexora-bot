// Small standalone helper so discordBot.js and scheduler.js can both use it
// without importing from each other.
import { recordDmFailure } from "./db.js";

export async function sendDirectMessage(client, discordUserId, content) {
  try {
    const user = await client.users.fetch(discordUserId);
    await user.send(content);
  } catch (err) {
    recordDmFailure(discordUserId, err.message);
    throw err; // callers log it and must not mark the alert as sent
  }
}
