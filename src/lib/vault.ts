/**
 * Password Vault — local, encrypted with WebCrypto.
 *
 * Master password → PBKDF2-HMAC-SHA256 (210,000 iterations, random 16-byte
 * salt) → AES-GCM-256 key (random 12-byte IV per save). Only the encrypted
 * blob {salt, iv, ciphertext, iterations} is stored (localStorage).
 * Plaintext entries and the master password are never persisted.
 * If the master password is forgotten, the vault cannot be recovered —
 * that is the honest trade-off of real encryption, and the UI says so.
 *
 * Breach check uses Have I Been Pwned k-anonymity: only the first 5 hex
 * chars of the SHA-1 hash leave the device (api.pwnedpasswords.com/range).
 */

export interface VaultEntry {
  id: string;
  site: string;
  username: string;
  password: string;
  notes?: string;
  updatedAt: string;
}

export interface VaultBlob {
  v: 1;
  kdf: "PBKDF2-SHA256";
  iterations: number;
  salt: string; // base64
  iv: string; // base64
  ciphertext: string; // base64
  createdAt: string;
}

export const VAULT_ITERATIONS = 210_000;
export const VAULT_STORAGE_KEY = "suraksha.vault.blob";

const enc = new TextEncoder();
const dec = new TextDecoder();

export function bytesToBase64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function base64ToBytes(b64: string): Uint8Array {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

function subtle(): SubtleCrypto {
  const c = globalThis.crypto;
  if (!c?.subtle) throw new Error("WebCrypto is device/browser me available nahi hai — vault nahi khul sakta.");
  return c.subtle;
}

async function deriveKey(masterPassword: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const base = await subtle().importKey("raw", enc.encode(masterPassword), "PBKDF2", false, ["deriveKey"]);
  return subtle().deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: salt as BufferSource, iterations },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function encryptVault(
  masterPassword: string,
  entries: VaultEntry[],
  iterations: number = VAULT_ITERATIONS,
  existing?: VaultBlob,
): Promise<VaultBlob> {
  if (masterPassword.length < 10)
    throw new Error("Master password kam se kam 10 characters ka rakho — yahi pure vault ki chaabi hai.");
  const salt = existing ? base64ToBytes(existing.salt) : crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(masterPassword, salt, iterations);
  const plaintext = enc.encode(JSON.stringify({ entries }));
  const ciphertext = new Uint8Array(
    await subtle().encrypt({ name: "AES-GCM", iv: iv as BufferSource }, key, plaintext as BufferSource),
  );
  return {
    v: 1,
    kdf: "PBKDF2-SHA256",
    iterations,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ciphertext),
    createdAt: existing?.createdAt ?? new Date().toISOString(),
  };
}

export async function decryptVault(blob: VaultBlob, masterPassword: string): Promise<VaultEntry[]> {
  const key = await deriveKey(masterPassword, base64ToBytes(blob.salt), blob.iterations);
  let plaintext: ArrayBuffer;
  try {
    plaintext = await subtle().decrypt(
      { name: "AES-GCM", iv: base64ToBytes(blob.iv) as BufferSource },
      key,
      base64ToBytes(blob.ciphertext) as BufferSource,
    );
  } catch {
    throw new Error("Master password galat hai (ya vault data kharab hai). Password bhool gaye to vault wapas nahi khulega — yahi asal encryption hai.");
  }
  const parsed = JSON.parse(dec.decode(plaintext)) as { entries?: VaultEntry[] };
  return Array.isArray(parsed.entries) ? parsed.entries : [];
}

/* ---------------- password generator ---------------- */

export interface GeneratorOptions {
  length?: number;
  lowercase?: boolean;
  uppercase?: boolean;
  digits?: boolean;
  symbols?: boolean;
}

function randomIndex(max: number): number {
  // Rejection sampling — no modulo bias.
  const limit = Math.floor(256 / max) * max;
  const buf = new Uint8Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % max;
  }
}

export function generatePassword(opts: GeneratorOptions = {}): string {
  const length = Math.min(64, Math.max(8, opts.length ?? 16));
  const sets: string[] = [];
  if (opts.lowercase !== false) sets.push("abcdefghjkmnpqrstuvwxyz");
  if (opts.uppercase !== false) sets.push("ABCDEFGHJKMNPQRSTUVWXYZ");
  if (opts.digits !== false) sets.push("23456789");
  if (opts.symbols !== false) sets.push("!@#$%^&*()-_=+[]{}<>?");
  if (sets.length === 0) sets.push("abcdefghjkmnpqrstuvwxyz");
  const all = sets.join("");
  const chars: string[] = sets.map((s) => s[randomIndex(s.length)]); // one of each class
  while (chars.length < length) chars.push(all[randomIndex(all.length)]);
  // Fisher–Yates shuffle with crypto randomness.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.slice(0, length).join("");
}

/* ---------------- HIBP k-anonymity breach check ---------------- */

export async function sha1Hex(text: string): Promise<string> {
  const digest = await subtle().digest("SHA-1", enc.encode(text) as BufferSource);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

/** Parse a /range response body; return count for our suffix, else 0. */
export function parseRangeResponse(body: string, suffix: string): number {
  const target = suffix.toUpperCase();
  for (const line of body.split(/\r?\n/)) {
    const [hash, count] = line.trim().split(":");
    if (hash?.toUpperCase() === target) return Number.parseInt(count, 10) || 0;
  }
  return 0;
}

export type BreachResult =
  | { status: "found"; count: number }
  | { status: "not-found"; count: 0 }
  | { status: "error"; message: string };

/**
 * Only the 5-char hash prefix is sent; the password and full hash never
 * leave the device. Offline/API failure is reported honestly as "error",
 * never as "safe".
 */
export async function checkPasswordBreach(
  password: string,
  fetchFn: typeof fetch = fetch,
): Promise<BreachResult> {
  if (!password) return { status: "error", message: "Password khali hai." };
  try {
    const hash = await sha1Hex(password);
    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5);
    const res = await fetchFn(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { "Add-Padding": "true" },
    });
    if (!res.ok) return { status: "error", message: `Breach service ne jawab nahi diya (HTTP ${res.status}) — check nahi ho paya, isse 'safe' mat samjho.` };
    const count = parseRangeResponse(await res.text(), suffix);
    return count > 0 ? { status: "found", count } : { status: "not-found", count: 0 };
  } catch {
    return { status: "error", message: "Internet/service tak pahuncha nahi gaya — breach check nahi ho paya. Offline hone par ye check kaam nahi karta." };
  }
}
