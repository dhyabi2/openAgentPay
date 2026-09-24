/**
 * Nano primitives — addresses, keys, raw amounts and state blocks.
 * ============================================================================
 *
 * Nano's identity and money model, implemented from the protocol spec with no
 * runtime dependency beyond @noble:
 *
 *   - **Address**: `nano_` + base32(4 zero bits ‖ pubkey[32]) (52 chars) +
 *     base32(reverse(blake2b(pubkey, 5))) (8 chars) = 65 chars. The base32
 *     alphabet is Nano's own (`13456789abcdefghijkmnopqrstuwxyz`), not RFC 4648.
 *   - **Keys**: `privateKey = blake2b(seed[32] ‖ index_be32, 32)`, then the
 *     account public key is the ed25519-blake2b public key of that scalar.
 *   - **Money**: 1 XNO = 10^30 raw. Raw is the chain's integer unit and the
 *     only unit this package does arithmetic in — `bigint` throughout, never a
 *     float. Decimal XNO strings are parsed digit-by-digit (`parseXnoToRaw`),
 *     and a fraction finer than 10^-30 is rejected rather than rounded away.
 *   - **State block**: hash = blake2b(preamble ‖ account ‖ previous ‖
 *     representative ‖ balance_be128 ‖ link, 32) where preamble is 31 zero
 *     bytes followed by `0x06`.
 *
 * @license Apache-2.0
 */

import { blake2b } from "@noble/hashes/blake2b";

import { blake2b256, ed25519Blake2b } from "./ed25519-blake2b.js";

// ============================================================================
//  Units
// ============================================================================

/** Raw units in one XNO. Nano's atomic unit — 1 XNO = 10^30 raw. */
export const RAW_PER_XNO = BigInt(10) ** BigInt(30);

/** Decimal places of XNO when denominated in raw. */
export const XNO_DECIMALS = 30;

/** A Nano account balance is encoded in a state block as a 128-bit big-endian integer. */
const BALANCE_BYTES = 16;
const MAX_BALANCE = (BigInt(1) << BigInt(BALANCE_BYTES * 8)) - BigInt(1);

// ============================================================================
//  Address codec
// ============================================================================

/** Nano's base32 alphabet — deliberately omits 0, 2, l and v. */
const ALPHABET = "13456789abcdefghijkmnopqrstuwxyz";

const ADDRESS_PREFIXES = ["nano_", "xrb_"] as const;
const ACCOUNT_CHARS = 52;
const CHECKSUM_CHARS = 8;
const PUBKEY_LEN = 32;
const CHECKSUM_LEN = 5;

function encodeBase32(bytes: Uint8Array, bitLength: number): string {
  let acc = BigInt(0);
  for (const b of bytes) acc = (acc << BigInt(8)) | BigInt(b);
  let out = "";
  for (let i = bitLength / 5 - 1; i >= 0; i--) {
    out += ALPHABET[Number((acc >> BigInt(i * 5)) & BigInt(31))];
  }
  return out;
}

function decodeBase32(chars: string, byteLength: number): Uint8Array {
  let acc = BigInt(0);
  for (const c of chars) {
    const v = ALPHABET.indexOf(c);
    if (v < 0) throw new Error(`Invalid Nano address character: ${c}`);
    acc = (acc << BigInt(5)) | BigInt(v);
  }
  const out = new Uint8Array(byteLength);
  for (let i = byteLength - 1; i >= 0; i--) {
    out[i] = Number(acc & BigInt(255));
    acc >>= BigInt(8);
  }
  return out;
}

/**
 * Five-byte account checksum: blake2b(pubkey, 5) in reverse byte order.
 * Note the 5-byte digest — distinct from the 32-byte block digest.
 */
function checksumOf(pubkey: Uint8Array): Uint8Array {
  return blake2b(pubkey, { dkLen: CHECKSUM_LEN }).reverse();
}

/**
 * Encode a 32-byte account public key as a canonical `nano_` address.
 * The 256-bit key is left-padded to 260 bits so it maps onto exactly 52
 * base32 characters.
 */
export function encodeNanoAddress(pubkey: Uint8Array): string {
  if (pubkey.length !== PUBKEY_LEN) {
    throw new Error(`Nano public key must be 32 bytes, got ${pubkey.length}`);
  }
  return (
    "nano_" +
    encodeBase32(pubkey, 260) +
    encodeBase32(checksumOf(pubkey), CHECKSUM_LEN * 8)
  );
}

/**
 * Decode and validate a `nano_` (or legacy `xrb_`) address back to its 32-byte
 * public key. Throws on a bad prefix, bad length, an out-of-alphabet character
 * or a checksum mismatch.
 */
export function decodeNanoAddress(address: string): Uint8Array {
  const prefix = ADDRESS_PREFIXES.find((p) => address.startsWith(p));
  if (!prefix) {
    throw new Error(
      `Nano address must start with ${ADDRESS_PREFIXES.join(" or ")}: ${address}`
    );
  }
  const body = address.slice(prefix.length);
  if (body.length !== ACCOUNT_CHARS + CHECKSUM_CHARS) {
    throw new Error(
      `Nano address body must be ${ACCOUNT_CHARS + CHECKSUM_CHARS} chars, got ${body.length}`
    );
  }
  // 52 chars = 260 bits = 32 bytes plus 4 leading pad bits, which must be zero.
  const padded = decodeBase32(body.slice(0, ACCOUNT_CHARS), 33);
  if (padded[0] !== 0) {
    throw new Error("Nano address has non-zero padding bits");
  }
  const pubkey = padded.slice(1);
  const expected = checksumOf(pubkey);
  const actual = decodeBase32(body.slice(ACCOUNT_CHARS), CHECKSUM_LEN);
  for (let i = 0; i < CHECKSUM_LEN; i++) {
    if (expected[i] !== actual[i]) {
      throw new Error(`Nano address checksum mismatch: ${address}`);
    }
  }
  return pubkey;
}

/** True iff `address` is a structurally valid Nano address. */
export function isValidNanoAddress(address: string): boolean {
  try {
    decodeNanoAddress(address);
    return true;
  } catch {
    return false;
  }
}

// ============================================================================
//  Keys
// ============================================================================

export interface NanoKeypair {
  /** 32-byte account private key (hex, uppercase, no 0x). */
  readonly privateKeyHex: string;
  /** 32-byte account public key (hex, uppercase, no 0x). */
  readonly publicKeyHex: string;
  /** Canonical 65-char `nano_` address. */
  readonly address: string;
}

/**
 * Derive the account key at `index` from a 32-byte Nano seed:
 * `privateKey = blake2b(seed ‖ uint32_be(index), 32)`.
 */
export function deriveKeypair(seed: Uint8Array, index = 0): NanoKeypair {
  if (seed.length !== 32) {
    throw new Error(`Nano seed must be 32 bytes, got ${seed.length}`);
  }
  if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) {
    throw new Error(`Nano account index must be a uint32, got ${index}`);
  }
  const input = new Uint8Array(36);
  input.set(seed, 0);
  new DataView(input.buffer).setUint32(32, index, false); // big-endian
  return keypairFromPrivateKey(blake2b256(input));
}

/** Build a keypair from a raw 32-byte account private key. */
export function keypairFromPrivateKey(privateKey: Uint8Array): NanoKeypair {
  if (privateKey.length !== 32) {
    throw new Error(
      `Nano private key must be 32 bytes, got ${privateKey.length}`
    );
  }
  const publicKey = ed25519Blake2b.getPublicKey(privateKey);
  return {
    privateKeyHex: toHex(privateKey),
    publicKeyHex: toHex(publicKey),
    address: encodeNanoAddress(publicKey),
  };
}

/** Generate a fresh random Nano seed and return its index-0 account. */
export function generateKeypair(): NanoKeypair {
  return deriveKeypair(ed25519Blake2b.utils.randomPrivateKey(), 0);
}

// ============================================================================
//  Raw amount arithmetic — integers only, never a float
// ============================================================================

/**
 * Parse a decimal XNO string into raw (`bigint`). Digits are shifted, never
 * multiplied through a float, so no precision is lost. A fraction finer than
 * 10^-30 raw throws rather than being silently rounded.
 */
export function parseXnoToRaw(xno: string): bigint {
  const text = xno.trim();
  if (!/^\d+(\.\d+)?$/.test(text)) {
    throw new Error(`Not a non-negative decimal XNO amount: ${xno}`);
  }
  const [whole, fraction = ""] = text.split(".");
  if (fraction.length > XNO_DECIMALS) {
    throw new Error(
      `XNO amount has more than ${XNO_DECIMALS} decimal places (sub-raw precision): ${xno}`
    );
  }
  return BigInt(whole + fraction.padEnd(XNO_DECIMALS, "0"));
}

/** Format a raw amount as a decimal XNO string, trimming trailing zeros. */
export function formatRawToXno(raw: bigint | string): string {
  const value = typeof raw === "bigint" ? raw : BigInt(raw);
  if (value < BigInt(0)) throw new Error(`Raw amount must not be negative: ${raw}`);
  const whole = value / RAW_PER_XNO;
  const fraction = (value % RAW_PER_XNO)
    .toString()
    .padStart(XNO_DECIMALS, "0")
    .replace(/0+$/, "");
  return fraction ? `${whole}.${fraction}` : whole.toString();
}

/**
 * Parse a raw amount that arrived as a string (an x402 `maxAmountRequired`, an
 * RPC `balance`, a `Money.amountAtomic`). Rejects anything that is not a
 * non-negative integer literal — notably `1e30`, `1.5` and `-1`, each of which
 * `BigInt()` alone would either accept wrongly or throw opaquely on.
 */
export function parseRaw(amountAtomic: string): bigint {
  if (!/^\d+$/.test(amountAtomic.trim())) {
    throw new Error(
      `Nano amounts must be integer raw strings (1 XNO = 10^30 raw), got: ${amountAtomic}`
    );
  }
  return BigInt(amountAtomic.trim());
}

// ============================================================================
//  State blocks
// ============================================================================

/** Every Nano state block is hashed under this 32-byte preamble. */
export const STATE_BLOCK_PREAMBLE: Uint8Array = (() => {
  const p = new Uint8Array(32);
  p[31] = 6;
  return p;
})();

export interface NanoStateBlock {
  /** Account the block belongs to — `nano_` address. */
  readonly account: string;
  /** Previous block hash (64 hex chars); all zeros for an account's first block. */
  readonly previous: string;
  /** Representative — `nano_` address. */
  readonly representative: string;
  /** Account balance *after* this block, in raw (decimal string). */
  readonly balance: string;
  /**
   * For a send, the destination account's public key (64 hex chars).
   * For a receive, the source block hash.
   */
  readonly link: string;
}

/** All-zero previous hash — marks an account's first ("open") block. */
export const ZERO_HASH = "0".repeat(64);

/**
 * Compute a state block's hash: the 32 bytes a Nano node signs and indexes by.
 *
 * Validated against Nano mainnet in `tests/crypto.test.ts`.
 */
export function hashStateBlock(block: NanoStateBlock): Uint8Array {
  const balance = parseRaw(block.balance);
  if (balance > MAX_BALANCE) {
    throw new Error(
      `Nano balance exceeds the 128-bit state-block field: ${block.balance}`
    );
  }
  const buf = new Uint8Array(32 * 5 + BALANCE_BYTES);
  let at = 0;
  const put = (bytes: Uint8Array) => {
    buf.set(bytes, at);
    at += bytes.length;
  };
  put(STATE_BLOCK_PREAMBLE);
  put(decodeNanoAddress(block.account));
  put(hexToBytes(block.previous, 32, "previous"));
  put(decodeNanoAddress(block.representative));
  put(bigintToBytesBE(balance, BALANCE_BYTES));
  put(hexToBytes(block.link, 32, "link"));
  return blake2b256(buf);
}

/** The `link` field of a send block: the destination account's public key. */
export function linkFromAddress(address: string): string {
  return toHex(decodeNanoAddress(address));
}

// ============================================================================
//  Byte helpers
// ============================================================================

export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out.toUpperCase();
}

export function hexToBytes(hex: string, expectedLen: number, label: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length !== expectedLen * 2 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error(
      `${label} must be ${expectedLen * 2} hex characters, got: ${hex}`
    );
  }
  const out = new Uint8Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bigintToBytesBE(value: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & BigInt(255));
    v >>= BigInt(8);
  }
  return out;
}
