import {
  randomUUID,
  randomBytes,
  scryptSync,
  timingSafeEqual,
  createHash,
} from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { balances, isInvolved, settle, type Expense, type Ledger } from "./ledger.ts";
import { list, money, object, optional, text, type Check, type Infer } from "./validate.ts";

// ---------------- SPLIT SETTINGS ----------------

const CURRENCY = "GBP";
const MAX_PEOPLE = 20;
const MAX_EXPENSES = 500;
const MAX_AMOUNT = 1_000_000_00;

const NewPerson = object({ name: text({ max: 30 }) });
const NewExpense = object({
  what: text({ max: 80 }),
  amount: money({ max: MAX_AMOUNT }),
  paidBy: text({ max: 30 }),
  split: optional(list(text({ max: 30 }), { min: 1, max: MAX_PEOPLE })),
});

type NewExpense = Infer<typeof NewExpense>;

const FILE = ".data/ledger.json";
const HANGOUT_FILE = ".data/hangout.json";
const CHARACTERS_FILE = ".data/hangout-characters.json";
const port = Number(process.env.PORT ?? 3000);

mkdirSync(".data", { recursive: true });

// ---------------- SPLIT DATABASE ----------------

const ledger: Ledger = load();

function load(): Ledger {
  try {
    return JSON.parse(readFileSync(FILE, "utf8")) as Ledger;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return { people: [], expenses: [] };
    }
    throw err;
  }
}

function save(): void {
  writeFileSync(FILE + ".tmp", JSON.stringify(ledger, null, 2));
  renameSync(FILE + ".tmp", FILE);
}

class HttpError extends Error {
  status: number;
  fields?: Record<string, string>;

  constructor(status: number, message: string, fields?: Record<string, string>) {
    super(message);
    this.status = status;
    this.fields = fields;
  }
}

function snapshot() {
  const totals = balances(ledger);
  return {
    currency: CURRENCY,
    people: ledger.people,
    expenses: ledger.expenses,
    balances: totals,
    settle: settle(totals),
  };
}

// ============================================================
// NOOB'S HANGOUT BACKEND
// ============================================================

type HangoutUser = {
  id: string;
  username: string;
  passwordSalt: string;
  passwordHash: string;
  createdAt: string;
};

type HangoutMessage = {
  id: string;
  userId: string;
  username: string;
  content: string;
  channel: string;
  replyTo: string | null;
  createdAt: string;
};

type HangoutSession = {
  userId: string;
  tokenHash: string;
  expiresAt: number;
};

type HangoutDatabase = {
  users: HangoutUser[];
  sessions: HangoutSession[];
  messages: HangoutMessage[];
  timeouts: Record<string, number>;
  chatBans: string[];
  siteBans: string[];
  moderators: string[];
  headAdmins: string[];
};

const SESSION_LIFETIME = 30 * 24 * 60 * 60 * 1000;
const MAX_CHAT_MESSAGES = 500;
const CHAT_CHANNELS = ["general", "announcements", "gaming"];

const MODERATOR_CODE_HASH =
  "5b5c386aa5815d3134fba1c3fecbff030970d46efc5cb23d02847ca3bd48c262";

const HEAD_ADMIN_CODE_HASH =
  "9c6c679c202b3bc6ef25cde44626a5bc20d35f198fada2b3141800e2ee56cf0a";

function loadHangout(): HangoutDatabase {
  try {
    const data = JSON.parse(readFileSync(HANGOUT_FILE, "utf8")) as Partial<HangoutDatabase>;
    return {
      users: Array.isArray(data.users) ? data.users : [],
      sessions: Array.isArray(data.sessions) ? data.sessions : [],
      messages: Array.isArray(data.messages) ? data.messages : [],
      timeouts: data.timeouts && typeof data.timeouts === "object" ? data.timeouts : {},
      chatBans: Array.isArray(data.chatBans) ? data.chatBans : [],
      siteBans: Array.isArray(data.siteBans) ? data.siteBans : [],
      moderators: Array.isArray(data.moderators)
        ? data.moderators.map((name) => String(name).toLowerCase())
        : [],
      headAdmins: Array.isArray(data.headAdmins)
        ? data.headAdmins.map((name) => String(name).toLowerCase())
        : [],
    };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return {
        users: [], sessions: [], messages: [], timeouts: {},
        chatBans: [], siteBans: [], moderators: [], headAdmins: [],
      };
    }
    throw err;
  }
}

const hangout: HangoutDatabase = load();

function saveHangout(): void {
  writeFileSync(HANGOUT_FILE + ".tmp", JSON.stringify(hangout, null, 2));
  renameSync(HANGOUT_FILE + ".tmp", HANGOUT_FILE);
}

function cleanUsername(value: unknown): string {
  if (typeof value !== "string") throw new HttpError(422, "Enter a username.");
  const username = value.trim();
  if (!/^[A-Za-z0-9_ -]{3,24}$/.test(username)) {
    throw new HttpError(422, "Usernames must be 3–24 characters and use letters, numbers, spaces, _ or -.");
  }
  return username;
}

function passwordValue(value: unknown): string {
  if (typeof value !== "string" || value.length < 8 || value.length > 128) {
    throw new HttpError(422, "Passwords must be 8–128 characters.");
  }
  return value;
}

function hashPassword(password: string, salt: string): string {
  return scryptSync(password, salt, 64).toString("hex");
}

function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

function codeMatches(value: unknown, expectedHash: string): boolean {
  if (typeof value !== "string" || value.length > 256) return false;
  const suppliedHash = createHash("sha256").update(value.trim()).digest();
  const expected = Buffer.from(expectedHash, "hex");
  return suppliedHash.length === expected.length && timingSafeEqual(suppliedHash, expected);
}

function userRoles(username: string): string[] {
  const normal = username.trim().toLowerCase();
  const roles: string[] = [];
  const isHeadAdmin = hangout.headAdmins.includes(normal);
  const isModerator = hangout.moderators.includes(normal);
  if (isModerator || isHeadAdmin) roles.push("moderator");
  if (isHeadAdmin) roles.push("head-admin");
  return roles;
}

function getBearer(req: IncomingMessage): string {
  const header = req.headers.authorization ?? "";
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match) throw new HttpError(401, "Sign in to continue.");
  return match[1];
}

function requireHangoutUser(req: IncomingMessage): { user: HangoutUser; roles: string[] } {
  const tokenHash = hashToken(getBearer(req));
  const now = Date.now();
  hangout.sessions = hangout.sessions.filter((session) => session.expiresAt > now);
  const session = hangout.sessions.find((item) => item.tokenHash === tokenHash);
  if (!session) throw new HttpError(401, "Your session has expired. Sign in again.");
  const user = hangout.users.find((item) => item.id === session.userId);
  if (!user) throw new HttpError(401, "This account no longer exists.");
  if (hangout.siteBans.includes(user.id)) {
    throw new HttpError(403, "This account is blocked from Noob's Hangout.");
  }
  return { user, roles: userRoles(user.username) };
}

function requireModerator(req: IncomingMessage) {
  const auth = requireHangoutUser(req);
  if (!auth.roles.includes("moderator")) throw new HttpError(403, "Moderator permission required.");
  return auth;
}

function requireHeadAdmin(req: IncomingMessage) {
  const auth = requireHangoutUser(req);
  if (!auth.roles.includes("head-admin")) throw new HttpError(403, "Head Admin permission required.");
  return auth;
}

function findTargetUser(value: unknown): HangoutUser {
  if (typeof value !== "string" || !value.trim()) throw new HttpError(422, "Enter the target username.");
  const target = hangout.users.find((user) => user.username.toLowerCase() === value.trim().toLowerCase());
  if (!target) throw new HttpError(404, "That account was not found.");
  return target;
}

function isProtectedAdmin(user: HangoutUser): boolean {
  const name = user.username.trim().toLowerCase();
  return name === "noob" || hangout.headAdmins.includes(name);
}

function makeSession(user: HangoutUser) {
  const token = randomBytes(32).toString("hex");
  const expiresAt = Date.now() + SESSION_LIFETIME;
  hangout.sessions.push({ userId: user.id, tokenHash: hashToken(token), expiresAt });
  saveHangout();
  return { token, expiresAt: new Date(expiresAt).toISOString() };
}

function publicHangoutUser(user: HangoutUser) {
  return { id: user.id, username: user.username, roles: userRoles(user.username) };
}

function validateChannel(value: unknown): string {
  const channel = typeof value === "string" ? value : "general";
  if (!CHAT_CHANNELS.includes(channel)) throw new HttpError(422, "That chat channel does not exist.");
  return channel;
}

// ============================================================
// CHARACTER CHAT SYSTEM
// Separate persistence: does not alter accounts, coins, or
// the existing Hangout database.
// ============================================================

type CharacterId = "noob" | "dummy" | "firebrand" | "miraheze" | "darkheart";
type CharacterLine = { id: string; role: "user" | "character"; text: string; at: string };
type CharacterGift = {
  id: string;
  name: string;
  milestone: number;
  coins: number;
  particleId: string;
  particleName: string;
};

type CharacterPlayerData = {
  histories: Partial<Record<CharacterId, CharacterLine[]>>;
  claimedGifts: string[];
  messageCounts: Partial<Record<CharacterId, number>>;
};

type CharacterDatabase = {
  players: Record<string, CharacterPlayerData>;
};

const CHARACTER_IDS: CharacterId[] = ["noob", "dummy", "firebrand", "miraheze", "darkheart"];
const MAX_CHARACTER_HISTORY = 250;

const CHARACTER_INFO: Record<CharacterId, { name: string; description: string; image: string }> = {
  noob: { name: "Noob", description: "outgoing, casual, and confident", image: "noob.png" },
  dummy: { name: "Dummy", description: "quiet, reserved, and socially awkward", image: "dummy.png" },
  firebrand: { name: "Firebrand", description: "serious, disciplined, and commanding", image: "firebrand.png" },
  miraheze: { name: "Miraheze", description: "social, witty, enthusiastic, and talkative", image: "miraheze.png" },
  darkheart: { name: "Darkheart", description: "mysterious, calculating, and dry-witted", image: "darkheart.png" },
};

const CHARACTER_GIFTS: Record<CharacterId, CharacterGift[]> = {
  noob: [
    { id: "noob_gift_1", name: "welcome badge", milestone: 8, coins: 250, particleId: "particle_noob_spark", particleName: "Noob Spark" },
    { id: "noob_gift_2", name: "blue soda", milestone: 16, coins: 400, particleId: "particle_blue_burst", particleName: "Blue Burst" },
    { id: "noob_gift_3", name: "arcade token", milestone: 24, coins: 650, particleId: "particle_pixel_pop", particleName: "Pixel Pop" },
    { id: "noob_gift_4", name: "lucky cap", milestone: 32, coins: 900, particleId: "particle_lucky_flash", particleName: "Lucky Flash" },
    { id: "noob_gift_5", name: "golden trophy", milestone: 40, coins: 1300, particleId: "particle_victory_glow", particleName: "Victory Glow" },
    { id: "noob_gift_6", name: "hangout crown", milestone: 48, coins: 2000, particleId: "particle_hangout_crown", particleName: "Hangout Crown" },
  ],
  dummy: [
    { id: "dummy_gift_1", name: "folded note", milestone: 8, coins: 250, particleId: "particle_soft_dust", particleName: "Soft Dust" },
    { id: "dummy_gift_2", name: "gray scarf", milestone: 16, coins: 400, particleId: "particle_silver_drift", particleName: "Silver Drift" },
    { id: "dummy_gift_3", name: "paper crane", milestone: 24, coins: 650, particleId: "particle_paper_float", particleName: "Paper Float" },
    { id: "dummy_gift_4", name: "quiet keepsake", milestone: 32, coins: 900, particleId: "particle_quiet_glimmer", particleName: "Quiet Glimmer" },
    { id: "dummy_gift_5", name: "moon pin", milestone: 40, coins: 1300, particleId: "particle_moon_dust", particleName: "Moon Dust" },
    { id: "dummy_gift_6", name: "friendship charm", milestone: 48, coins: 2000, particleId: "particle_gentle_orbit", particleName: "Gentle Orbit" },
  ],
  firebrand: [
    { id: "firebrand_gift_1", name: "field report", milestone: 8, coins: 250, particleId: "particle_ember_mark", particleName: "Ember Mark" },
    { id: "firebrand_gift_2", name: "brass insignia", milestone: 16, coins: 400, particleId: "particle_brass_spark", particleName: "Brass Spark" },
    { id: "firebrand_gift_3", name: "command pennant", milestone: 24, coins: 650, particleId: "particle_banner_flare", particleName: "Banner Flare" },
    { id: "firebrand_gift_4", name: "training medal", milestone: 32, coins: 900, particleId: "particle_ember_ring", particleName: "Ember Ring" },
    { id: "firebrand_gift_5", name: "marshal crest", milestone: 40, coins: 1300, particleId: "particle_marshal_aura", particleName: "Marshal Aura" },
    { id: "firebrand_gift_6", name: "victory standard", milestone: 48, coins: 2000, particleId: "particle_victory_standard", particleName: "Victory Standard" },
  ],
  miraheze: [
    { id: "miraheze_gift_1", name: "party invite", milestone: 8, coins: 250, particleId: "particle_confetti_dot", particleName: "Confetti Dot" },
    { id: "miraheze_gift_2", name: "colorful pin", milestone: 16, coins: 400, particleId: "particle_color_splash", particleName: "Color Splash" },
    { id: "miraheze_gift_3", name: "festival ticket", milestone: 24, coins: 650, particleId: "particle_party_wave", particleName: "Party Wave" },
    { id: "miraheze_gift_4", name: "comet sticker", milestone: 32, coins: 900, particleId: "particle_comet_confetti", particleName: "Comet Confetti" },
    { id: "miraheze_gift_5", name: "neon bouquet", milestone: 40, coins: 1300, particleId: "particle_neon_bloom", particleName: "Neon Bloom" },
    { id: "miraheze_gift_6", name: "grand celebration", milestone: 48, coins: 2000, particleId: "particle_mega_celebrate", particleName: "Mega Celebrate" },
  ],
  darkheart: [
    { id: "darkheart_gift_1", name: "black envelope", milestone: 8, coins: 250, particleId: "particle_shadow_speck", particleName: "Shadow Speck" },
    { id: "darkheart_gift_2", name: "green chess piece", milestone: 16, coins: 400, particleId: "particle_checkmate", particleName: "Checkmate" },
    { id: "darkheart_gift_3", name: "sealed journal", milestone: 24, coins: 650, particleId: "particle_ink_drift", particleName: "Ink Drift" },
    { id: "darkheart_gift_4", name: "obsidian token", milestone: 32, coins: 900, particleId: "particle_emerald_shade", particleName: "Emerald Shade" },
    { id: "darkheart_gift_5", name: "masked emblem", milestone: 40, coins: 1300, particleId: "particle_dark_orbit", particleName: "Dark Orbit" },
    { id: "darkheart_gift_6", name: "unknown artifact", milestone: 48, coins: 2000, particleId: "particle_void_crown", particleName: "Void Crown" },
  ],
};

function loadCharacters(): CharacterDatabase {
  try {
    const data = JSON.parse(readFileSync(CHARACTERS_FILE, "utf8")) as Partial<CharacterDatabase>;
    return data && data.players && typeof data.players === "object" ? { players: data.players } : { players: {} };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return { players: {} };
    throw err;
  }
}

const characterDb = loadCharacters();

function saveCharacters(): void {
  writeFileSync(CHARACTERS_FILE + ".tmp", JSON.stringify(characterDb, null, 2));
  renameSync(CHARACTERS_FILE + ".tmp", CHARACTERS_FILE);
}

function characterId(value: unknown): CharacterId {
  if (typeof value !== "string" || !CHARACTER_IDS.includes(value as CharacterId)) {
    throw new HttpError(422, "Choose a valid character.");
  }
  return value as CharacterId;
}

function playerCharacterData(userId: string): CharacterPlayerData {
  if (!characterDb.players[userId]) {
    characterDb.players[userId] = { histories: {}, claimedGifts: [], messageCounts: {} };
  }
  const player = characterDb.players[userId];
  if (!player.histories || typeof player.histories !== "object") player.histories = {};
  if (!Array.isArray(player.claimedGifts)) player.claimedGifts = [];
  if (!player.messageCounts || typeof player.messageCounts !== "object") player.messageCounts = {};
  return player;
}

function characterReply(id: CharacterId, input: string, count: number): string {
  const message = input.toLowerCase();
  const has = (...words: string[]) => words.some((word) => message.includes(word));

  const replies: Record<CharacterId, Record<string, string[]>> = {
    noob: {
      greeting: ["yo! what's up?", "hey, welcome back!", "sup! got anything interesting going on?"],
      game: ["games are the best way to kill some time. what have you been playing?", "i'm always up for a challenge.", "we should see what's new in the games section."],
      help: ["sure, tell me what you're stuck on.", "i can try to help. what's the problem?", "let's figure it out together."],
      thanks: ["no problem!", "anytime. that's what the hangout is for.", "you got it!"],
      question: ["that's a good question. what's your best guess?", "hmm, let's think about it.", "i'm not totally sure, but we can work it out."],
      joke: ["i'd tell you a joke about lag, but it might take a while to load.", "why did the player bring a ladder? to reach the high score.", "that one deserves at least a pity laugh."],
      bored: ["then let's find something fun to do.", "there's always a game or a conversation waiting.", "we can make our own entertainment."],
      compliment: ["haha, thanks! you're pretty cool too.", "i'll take that compliment.", "appreciate it!"],
      default: ["interesting. tell me more.", "okay, i'm listening.", "so what's the story behind that?"],
    },
    dummy: {
      greeting: ["oh... hi. i wasn't expecting anyone.", "hello. um, how have you been?", "hi. it's nice that you stopped by."],
      game: ["i sometimes watch people play. it seems fun.", "i like games that give you time to think.", "maybe i'll try one later."],
      help: ["i can try. could you explain a little more?", "let me think... i don't want to give you the wrong answer.", "maybe we can work through it slowly."],
      thanks: ["you're welcome. i'm glad i could help.", "oh, it was nothing.", "no problem... really."],
      question: ["i'm not sure. maybe there's another way to look at it.", "that's something i've wondered about too.", "i'll think about that."],
      joke: ["i know a joke, but... never mind. it's probably not very funny.", "that was actually kind of funny.", "i'm still deciding whether to laugh."],
      bored: ["quiet days can be nice, sometimes.", "maybe a small change of scenery would help.", "we could talk for a while, if you want."],
      compliment: ["oh. thank you. that's kind of you to say.", "i... appreciate that.", "that's nice. thank you."],
      default: ["i see. go on, i'm listening.", "oh, really?", "i'm not sure what to say, but i'm listening."],
    },
    firebrand: {
      greeting: ["At ease. State your business.", "Good to see you. What requires attention?", "Greetings. Report."],
      game: ["A sound strategy wins more often than reckless action.", "Choose your objective, then commit to it.", "A challenge is useful when it tests discipline."],
      help: ["Describe the issue clearly. We will address it.", "Start with the facts. Leave assumptions aside.", "Understood. Identify the first obstacle."],
      thanks: ["Acknowledged. Carry on.", "You are welcome. Maintain your standards.", "No thanks necessary. The task is complete."],
      question: ["An answer requires evidence. What do we know?", "Consider the options before making a decision.", "A useful question. Examine it carefully."],
      joke: ["Morale is important. That attempt was... acceptable.", "I have heard worse jokes during inspections.", "Noted. I will record that as an attempt at humor."],
      bored: ["Idle time can be put to productive use.", "Set a small objective and complete it.", "There is always something worth improving."],
      compliment: ["Your assessment is noted.", "Results matter more than praise. Still, thank you.", "A disciplined effort deserves recognition."],
      default: ["Continue. I am listening.", "Be precise. What happened next?", "Understood. What is the objective?"],
    },
    miraheze: {
      greeting: ["Heyyy! Great timing. What's happening?", "Oh, hi! I was just looking for someone to talk to.", "There you are! Tell me what's new."],
      game: ["Ooh, game talk! What have you been playing lately?", "I love finding a new favorite game.", "We should compare high scores sometime."],
      help: ["Absolutely! Tell me everything and we'll sort it out.", "I'm in. What's going wrong?", "Let's investigate. I love a good mystery, especially one with a solution."],
      thanks: ["Of course! Happy to help.", "You're so welcome!", "Anytime. What are friends and fellow hangout members for?"],
      question: ["Ooh, interesting question!", "I have a few thoughts on that. What's your take?", "Let's unpack that. There's probably more to it."],
      joke: ["Okay, that got a laugh out of me.", "I appreciate a good joke. Got another?", "That was delightfully ridiculous."],
      bored: ["Boredom is just an invitation to do something unexpected.", "Let's find a topic neither of us has talked about yet.", "We could start a completely unnecessary debate. Those are the best."],
      compliment: ["Aw, thank you! You're making my day.", "That's genuinely sweet of you to say.", "I'll happily accept that compliment!"],
      default: ["Wait, tell me more. I'm curious now.", "That's interesting! What happened after that?", "I have questions, and they're all good ones."],
    },
    darkheart: {
      greeting: ["You have arrived. How... predictable.", "Hello. I was beginning to enjoy the silence.", "Speak. I may find it interesting."],
      game: ["Games reveal more about people than they realize.", "A clever move is more satisfying than a loud victory.", "I prefer games with consequences. Metaphorical ones, preferably."],
      help: ["Explain the problem. I dislike incomplete information.", "Perhaps. Be specific.", "Let's see whether the solution is as hidden as you think."],
      thanks: ["Acknowledgment is sufficient.", "You're welcome. Don't make a habit of being surprised.", "Consider the matter settled."],
      question: ["The obvious answer is rarely the useful one.", "Interesting. What do you suspect?", "There are usually several explanations. Most are boring."],
      joke: ["I almost smiled. Don't expect it again.", "A predictable punchline. Effective, unfortunately.", "Humor. A curious human habit."],
      bored: ["Then find something worth your attention.", "Boredom is a failure of imagination. Usually.", "I could offer a puzzle. You may regret asking."],
      compliment: ["Flattery is a transparent tool. Continue.", "Noted. I will pretend that was unexpected.", "An unusual observation. I will allow it."],
      default: ["Go on. This may become interesting.", "I am considering that.", "And what do you expect to happen?"],
    },
  };

  let topic = "default";
  if (has("hello", "hi", "hey", "sup", "yo")) topic = "greeting";
  else if (has("game", "play", "gaming", "score")) topic = "game";
  else if (has("help", "stuck", "problem", "error", "broken")) topic = "help";
  else if (has("thanks", "thank you", "thx")) topic = "thanks";
  else if (has("?", "how", "why", "what", "when", "where", "who")) topic = "question";
  else if (has("joke", "funny", "laugh")) topic = "joke";
  else if (has("bored", "nothing to do", "nothing")) topic = "bored";
  else if (has("cool", "awesome", "great", "nice", "good job")) topic = "compliment";

  const options = replies[id][topic];
  const selected = options[count % options.length];
  return id === "noob" ? selected.toLowerCase() : selected;
}

function characterSummary(userId: string, id: CharacterId) {
  const player = playerCharacterData(userId);
  const count = player.messageCounts[id] ?? 0;
  const claimed = new Set(player.claimedGifts);
  const gifts = CHARACTER_GIFTS[id].map((gift) => ({
    ...gift,
    unlocked: count >= gift.milestone,
    claimed: claimed.has(gift.id),
  }));
  return {
    id,
    ...CHARACTER_INFO[id],
    messageCount: count,
    history: player.histories[id] ?? [],
    gifts,
  };
}

function characterRoute(req: IncomingMessage, params: string[]) {
  const { user } = requireHangoutUser(req);

  if (req.method === "GET") {
    const url = new URL(req.url ?? "/", "http://localhost");
    const requested = url.searchParams.get("character");
    const characters = CHARACTER_IDS.map((id) => characterSummary(user.id, id));
    if (requested) {
      const id = characterId(requested);
      return { ok: true, characters, selected: characterSummary(user.id, id) };
    }
    return { ok: true, characters };
  }

  // The POST handler reads JSON in the route wrapper below.
  throw new HttpError(405, "Method not allowed.");
}

async function characterPostRoute(req: IncomingMessage, params: string[]) {
  const { user } = requireHangoutUser(req);
  const body = await readJson(req) as Record<string, unknown>;
  const id = characterId(body.character ?? body.characterId ?? params[0]);
  const action = params[0] ?? (typeof body.action === "string" ? body.action : "chat");
  const player = playerCharacterData(user.id);

  if (action === "chat") {
    const message = typeof body.message === "string"
      ? body.message.trim()
      : typeof body.content === "string" ? body.content.trim() : "";

    if (!message || message.length > 1000) {
      throw new HttpError(422, "Messages must be 1–1,000 characters.");
    }

    const history = player.histories[id] ?? [];
    const count = player.messageCounts[id] ?? 0;
    const userLine: CharacterLine = {
      id: randomUUID(), role: "user", text: message, at: new Date().toISOString(),
    };
    const replyLine: CharacterLine = {
      id: randomUUID(), role: "character",
      text: characterReply(id, message, count),
      at: new Date().toISOString(),
    };

    history.push(userLine, replyLine);
    player.histories[id] = history.slice(-MAX_CHARACTER_HISTORY);
    player.messageCounts[id] = count + 1;
    saveCharacters();

    return {
      ok: true,
      character: id,
      reply: replyLine.text,
      message: replyLine,
      history: player.histories[id],
      messageCount: player.messageCounts[id],
      gifts: CHARACTER_GIFTS[id].map((gift) => ({
        ...gift,
        unlocked: (player.messageCounts[id] ?? 0) >= gift.milestone,
        claimed: player.claimedGifts.includes(gift.id),
      })),
    };
  }

  if (action === "gift") {
    const giftId = typeof body.giftId === "string" ? body.giftId : "";
    const gift = CHARACTER_GIFTS[id].find((item) => item.id === giftId);
    if (!gift) throw new HttpError(404, "That character gift does not exist.");
    if ((player.messageCounts[id] ?? 0) < gift.milestone) {
      throw new HttpError(403, "Chat with this character more to unlock that gift.");
    }
    if (player.claimedGifts.includes(gift.id)) {
      throw new HttpError(409, "You have already claimed this gift.");
    }

    // Claim is recorded server-side exactly once. The actual Hangout coin
    // and particle grant must be connected to the existing Apps Script
    // economy before this can be treated as a delivered reward.
    player.claimedGifts.push(gift.id);
    saveCharacters();

    return {
      ok: true,
      claimed: true,
      rewardStatus: "pending_apps_script",
      reward: {
        coins: gift.coins,
        particleId: gift.particleId,
        particleName: gift.particleName,
      },
      message: "Gift claimed. The coin and particle grant still needs the Apps Script economy bridge.",
      character: id,
      giftId: gift.id,
    };
  }

  throw new HttpError(422, "Unknown character action.");
}

// ============================================================
// SPLIT EXPENSE HELPERS
// ============================================================

function addExpense(input: NewExpense): Expense {
  const split = [...new Set(input.split ?? ledger.people)];
  const unknownPerson = [input.paidBy, ...split].find((person) => !ledger.people.includes(person));
  if (unknownPerson !== undefined) {
    throw new HttpError(422, String(unknownPerson) + " isn't in this ledger. Add them first.");
  }
  if (!split.length) throw new HttpError(422, "Add the people sharing this first.");
  if (ledger.expenses.length >= MAX_EXPENSES) {
    throw new HttpError(409, "This ledger is full at " + MAX_EXPENSES + " expenses. Delete some, or raise MAX_EXPENSES in server.ts.");
  }
  const expense: Expense = {
    id: randomUUID().slice(0, 8),
    what: input.what,
    amount: input.amount,
    paidBy: input.paidBy,
    split,
    at: new Date().toISOString(),
  };
  ledger.expenses.push(expense);
  return expense;
}

type Route = (req: IncomingMessage, params: string[]) => Promise<unknown> | unknown;

// ============================================================
// API ROUTES
// ============================================================

const routes: Array<[string, RegExp, Route]> = [
  // ---------------- HANGOUT ACCOUNT ROUTES ----------------

  ["POST", /^\/api\/hangout\/register$/, async (req) => {
    const body = await readJson(req) as Record<string, unknown>;
    const username = cleanUsername(body.username);
    const password = passwordValue(body.password);

    if (hangout.users.some((user) => user.username.toLowerCase() === username.toLowerCase())) {
      throw new HttpError(409, "That username is already taken.");
    }

    const salt = randomBytes(16).toString("hex");
    const user: HangoutUser = {
      id: randomUUID(), username, passwordSalt: salt,
      passwordHash: hashPassword(password, salt),
      createdAt: new Date().toISOString(),
    };
    hangout.users.push(user);
    const session = makeSession(user);
    saveHangout();
    return { ok: true, user: publicHangoutUser(user), ...session };
  }],

  ["POST", /^\/api\/hangout\/login$/, async (req) => {
    const body = await readJson(req) as Record<string, unknown>;
    const username = cleanUsername(body.username);
    const password = passwordValue(body.password);
    const user = hangout.users.find((item) => item.username.toLowerCase() === username.toLowerCase());
    if (!user) throw new HttpError(401, "Username or password is incorrect.");

    const supplied = Buffer.from(hashPassword(password, user.passwordSalt), "hex");
    const stored = Buffer.from(user.passwordHash, "hex");
    if (supplied.length !== stored.length || !timingSafeEqual(supplied, stored)) {
      throw new HttpError(401, "Username or password is incorrect.");
    }
    if (hangout.siteBans.includes(user.id)) throw new HttpError(403, "This account is blocked from Noob's Hangout.");
    const session = makeSession(user);
    return { ok: true, user: publicHangoutUser(user), ...session };
  }],

  ["GET", /^\/api\/hangout\/session$/, (req) => {
    const { user, roles } = requireHangoutUser(req);
    return { ok: true, user: { ...publicHangoutUser(user), roles } };
  }],

  ["POST", /^\/api\/hangout\/logout$/, (req) => {
    const tokenHash = hashToken(getBearer(req));
    hangout.sessions = hangout.sessions.filter((session) => session.tokenHash !== tokenHash);
    saveHangout();
    return { ok: true };
  }],

  // ---------------- PERMANENT ROLE VERIFICATION ----------------

  ["POST", /^\/api\/hangout\/verify-moderator$/, async (req) => {
    const { user } = requireHangoutUser(req);
    const body = await readJson(req) as Record<string, unknown>;
    if (!codeMatches(body.code, MODERATOR_CODE_HASH)) throw new HttpError(403, "The moderator code is incorrect.");
    const username = user.username.toLowerCase();
    if (!hangout.moderators.includes(username)) hangout.moderators.push(username);
    saveHangout();
    return { ok: true, permanent: true, user: publicHangoutUser(user) };
  }],

  ["POST", /^\/api\/hangout\/verify-head-admin$/, async (req) => {
    const { user } = requireHangoutUser(req);
    const body = await readJson(req) as Record<string, unknown>;
    if (!codeMatches(body.code, HEAD_ADMIN_CODE_HASH)) throw new HttpError(403, "The Supreme Admin code is incorrect.");
    const username = user.username.toLowerCase();
    if (!hangout.headAdmins.includes(username)) hangout.headAdmins.push(username);
    if (!hangout.moderators.includes(username)) hangout.moderators.push(username);
    saveHangout();
    return { ok: true, permanent: true, user: publicHangoutUser(user) };
  }],

  ["GET", /^\/api\/hangout\/moderator-status$/, (req) => {
    const { user } = requireHangoutUser(req);
    const roles = userRoles(user.username);
    return { ok: true, moderator: roles.includes("moderator"), headAdmin: roles.includes("head-admin"), user: publicHangoutUser(user) };
  }],

  ["POST", /^\/api\/hangout\/remove-moderator$/, async (req) => {
    const actor = requireHeadAdmin(req);
    const body = await readJson(req) as Record<string, unknown>;
    const target = findTargetUser(body.username);
    if (target.id === actor.user.id) throw new HttpError(422, "You cannot remove your own moderator role.");
    if (hangout.headAdmins.includes(target.username.toLowerCase())) throw new HttpError(403, "A Head Admin cannot be removed as a moderator.");
    hangout.moderators = hangout.moderators.filter((name) => name !== target.username.toLowerCase());
    saveHangout();
    return { ok: true, username: target.username, user: publicHangoutUser(target) };
  }],

  // ---------------- CHARACTER ROUTES ----------------

  ["GET", /^\/api\/hangout\/characters$/, characterRoute],
  ["POST", /^\/api\/hangout\/characters\/(chat|gift)$/, characterPostRoute],

  // ---------------- CHAT ROUTES ----------------

  ["GET", /^\/api\/hangout\/chat$/, (req) => {
    requireHangoutUser(req);
    const url = new URL(req.url ?? "/", "http://localhost");
    const channel = validateChannel(url.searchParams.get("channel") ?? "general");
    return { ok: true, messages: hangout.messages.filter((message) => message.channel === channel).slice(-100) };
  }],

  ["POST", /^\/api\/hangout\/chat$/, async (req) => {
    const { user } = requireHangoutUser(req);
    const body = await readJson(req) as Record<string, unknown>;
    const content = typeof body.content === "string" ? body.content.trim() : "";
    const channel = validateChannel(body.channel);
    const replyTo = typeof body.replyTo === "string" ? body.replyTo : null;
    if (!content || content.length > 2000) throw new HttpError(422, "Messages must be 1–2,000 characters.");
    const timeoutUntil = hangout.timeouts[user.id] ?? 0;
    if (timeoutUntil > Date.now()) throw new HttpError(403, "You are timed out until " + new Date(timeoutUntil).toISOString() + ".");
    if (hangout.chatBans.includes(user.id)) throw new HttpError(403, "This account is banned from chat.");
    if (replyTo && !hangout.messages.some((message) => message.id === replyTo)) {
      throw new HttpError(422, "The message you are replying to could not be found.");
    }
    const message: HangoutMessage = {
      id: randomUUID(), userId: user.id, username: user.username,
      content, channel, replyTo, createdAt: new Date().toISOString(),
    };
    hangout.messages.push(message);
    if (hangout.messages.length > MAX_CHAT_MESSAGES) {
      hangout.messages.splice(0, hangout.messages.length - MAX_CHAT_MESSAGES);
    }
    saveHangout();
    return { ok: true, message };
  }],

  // ---------------- MODERATION ROUTES ----------------

  ["POST", /^\/api\/hangout\/mod\/timeout$/, async (req) => {
    const actor = requireModerator(req);
    const body = await readJson(req) as Record<string, unknown>;
    const target = findTargetUser(body.username);
    const minutes = Number(body.minutes);
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > 10080) {
      throw new HttpError(422, "Timeout duration must be between 1 and 10,080 minutes.");
    }
    if (target.id === actor.user.id) throw new HttpError(422, "You cannot timeout your own account.");
    if (isProtectedAdmin(target)) throw new HttpError(403, "Noob and Supreme Admin accounts cannot be timed out.");
    hangout.timeouts[target.id] = Date.now() + minutes * 60_000;
    saveHangout();
    return { ok: true, username: target.username, until: new Date(hangout.timeouts[target.id]).toISOString() };
  }],

  ["POST", /^\/api\/hangout\/mod\/chat-ban$/, async (req) => {
    const actor = requireHeadAdmin(req);
    const body = await readJson(req) as Record<string, unknown>;
    const target = findTargetUser(body.username);
    if (target.id === actor.user.id) throw new HttpError(422, "You cannot chat-ban your own account.");
    if (isProtectedAdmin(target)) throw new HttpError(403, "Noob and Supreme Admin accounts cannot be chat-banned.");
    if (!hangout.chatBans.includes(target.id)) hangout.chatBans.push(target.id);
    saveHangout();
    return { ok: true, username: target.username };
  }],

  ["POST", /^\/api\/hangout\/mod\/site-ban$/, async (req) => {
    const actor = requireHeadAdmin(req);
    const body = await readJson(req) as Record<string, unknown>;
    const target = findTargetUser(body.username);
    if (target.id === actor.user.id) throw new HttpError(422, "You cannot site-ban your own account.");
    if (target.username.toLowerCase() === "noob") throw new HttpError(403, "The Noob account is protected.");
    if (hangout.headAdmins.includes(target.username.toLowerCase())) throw new HttpError(403, "You cannot site-ban another Head Admin.");
    if (!hangout.siteBans.includes(target.id)) hangout.siteBans.push(target.id);
    hangout.sessions = hangout.sessions.filter((session) => session.userId !== target.id);
    saveHangout();
    return { ok: true, username: target.username };
  }],

  ["DELETE", /^\/api\/hangout\/mod\/site-ban$/, async (req) => {
    requireHeadAdmin(req);
    const body = await readJson(req) as Record<string, unknown>;
    const target = findTargetUser(body.username);
    hangout.siteBans = hangout.siteBans.filter((id) => id !== target.id);
    saveHangout();
    return { ok: true, username: target.username };
  }],

  // ---------------- SPLIT LEDGER ROUTES ----------------

  ["GET", /^\/api\/ledger$/, () => snapshot()],

  ["POST", /^\/api\/people$/, async (req) => {
    const { name } = parse(NewPerson, await readJson(req));
    if (ledger.people.some((person) => person.toLowerCase() === name.toLowerCase())) {
      throw new HttpError(409, name + " is already here.", { name: "Already in the ledger." });
    }
    if (ledger.people.length >= MAX_PEOPLE) throw new HttpError(409, MAX_PEOPLE + " people is the most one ledger holds.");
    ledger.people.push(name);
    save();
    return snapshot();
  }],

  ["DELETE", /^\/api\/people\/([^/]+)$/, (_req, [name]) => {
    if (!ledger.people.includes(name)) throw new HttpError(404, "No one called " + name + " here.");
    if (isInvolved(ledger, name)) throw new HttpError(409, name + " is on some expenses. Delete those first.");
    ledger.people = ledger.people.filter((person) => person !== name);
    save();
    return snapshot();
  }],

  ["POST", /^\/api\/expenses$/, async (req) => {
    addExpense(parse(NewExpense, await readJson(req)));
    save();
    return snapshot();
  }],

  ["DELETE", /^\/api\/expenses\/([\w-]+)$/, (_req, [id]) => {
    const before = ledger.expenses.length;
    ledger.expenses = ledger.expenses.filter((expense) => expense.id !== id);
    if (ledger.expenses.length === before) throw new HttpError(404, "No expense with that id.");
    save();
    return snapshot();
  }],
];

// ============================================================
// SHARED REQUEST HELPERS
// ============================================================

function parse<T>(check: Check<T>, input: unknown): T {
  const result = check(input, "body");
  if (!result.ok) throw new HttpError(422, "Some fields need fixing.", result.errors);
  return result.value;
}

async function readJson(req: IncomingMessage): Promise<unknown> {
  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 16_000) throw new HttpError(413, "The request body is too large.");
  }
  try {
    return JSON.parse(raw);
  } catch {
    throw new HttpError(400, "The request body isn't valid JSON.");
  }
}

function decode(part: string): string {
  try {
    return decodeURIComponent(part);
  } catch {
    throw new HttpError(400, "That address isn't encoded properly.");
  }
}

// ============================================================
// STATIC FILES
// ============================================================

const STATIC: Record<string, [string, string]> = {
  "/": ["public/index.html", "text/html; charset=utf-8"],
  "/app.js": ["public/app.js", "text/javascript; charset=utf-8"],
  "/style.css": ["public/style.css", "text/css; charset=utf-8"],
  "/hangout/characters/characters.js": ["public/hangout/characters/characters.js", "text/javascript; charset=utf-8"],
  "/hangout/characters/characters.css": ["public/hangout/characters/characters.css", "text/css; charset=utf-8"],
  "/hangout/characters/images/noob.png": ["public/hangout/characters/images/noob.png", "image/png"],
  "/hangout/characters/images/dummy.png": ["public/hangout/characters/images/dummy.png", "image/png"],
  "/hangout/characters/images/firebrand.png": ["public/hangout/characters/images/firebrand.png", "image/png"],
  "/hangout/characters/images/miraheze.png": ["public/hangout/characters/images/miraheze.png", "image/png"],
  "/hangout/characters/images/darkheart.png": ["public/hangout/characters/images/darkheart.png", "image/png"],
};

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body, null, 2));
}

// ============================================================
// SERVER
// ============================================================

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");

  if (
    req.method === "GET" &&
    (url.pathname === "/hangout" || url.pathname === "/hangout/" || url.pathname === "/hangout/Index.html")
  ) {
    try {
      let html = readFileSync("public/hangout/Index.html", "utf8");
      html = html.replace(/<\?!=\s*libraryData\s*\?>/g, "[]");
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      return res.end(html);
    } catch (err) {
      console.error(err);
      return send(res, 500, { error: "Could not load Noob's Hangout." });
    }
  }

  const asset = STATIC[url.pathname];
  if (asset && req.method === "GET") {
    try {
      res.writeHead(200, { "content-type": asset[1] });
      return res.end(readFileSync(asset[0]));
    } catch (err) {
      console.error(err);
      return send(res, 404, { error: "That static file could not be found." });
    }
  }

  try {
    for (const [method, path, handler] of routes) {
      const match = url.pathname.match(path);
      if (!match || req.method !== method) continue;
      const params = match.slice(1).map(decode);
      return send(res, req.method === "POST" ? 201 : 200, await handler(req, params));
    }
    throw new HttpError(404, "No route for " + req.method + " " + url.pathname + ".");
  } catch (err) {
    if (err instanceof HttpError) {
      return send(res, err.status, { error: err.message, fields: err.fields });
    }
    console.error(err);
    return send(res, 500, { error: "Something went wrong on the server." });
  }
}).listen(port, () => {
  console.log(
    "NOOBS_HANGOUT_BUILD_2026_12_19 | Split, Noob's Hangout, and character chat running on port " +
      port
  );
});
