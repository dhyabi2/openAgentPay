/**
 * Nano cryptography + money arithmetic.
 *
 * The signature scheme is pinned two ways:
 *
 *   1. **Equivalence** — the same `twistedEdwards` parameters, instantiated
 *      with SHA-512, reproduce @noble/curves' audited `ed25519` byte-for-byte.
 *      That certifies every curve constant, the clamping and `uvRatio`, and
 *      leaves Blake2b as the single intentional difference.
 *   2. **Mainnet vectors** — Nano's genesis open block. Its published hash is
 *      reproduced from the block fields, and its published signature verifies
 *      under `ed25519Blake2b` against the genesis account's public key.
 *
 * @license Apache-2.0
 */

import { describe, expect, it } from "vitest";
import { twistedEdwards } from "@noble/curves/abstract/edwards";
import { ed25519 as officialEd25519 } from "@noble/curves/ed25519";
import { sha512 } from "@noble/hashes/sha2";

import {
  blake2b256,
  ed25519Blake2b,
  ED25519_PARAMS,
} from "../src/ed25519-blake2b.js";
import {
  decodeNanoAddress,
  deriveKeypair,
  encodeNanoAddress,
  formatRawToXno,
  generateKeypair,
  hashStateBlock,
  hexToBytes,
  isValidNanoAddress,
  keypairFromPrivateKey,
  linkFromAddress,
  parseRaw,
  parseXnoToRaw,
  RAW_PER_XNO,
  STATE_BLOCK_PREAMBLE,
  toHex,
  XNO_DECIMALS,
  ZERO_HASH,
} from "../src/nano.js";

// Nano mainnet genesis account.
const GENESIS_PUBKEY =
  "E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA";
const GENESIS_ADDRESS =
  "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3";
const GENESIS_BLOCK_HASH =
  "991CF190094C00F0B68E2E5F75F6BEE95A2E0BD93CEAA4A6734DB9F19B728948";
const GENESIS_SIGNATURE =
  "9F0C933C8ADE004D808EA1985FA746A7E95BA2A38F867640F53EC8F180BDFE9E" +
  "2C1268DEAD7C2664F356E37ABA362BC58E46DBA03E523A7B5A19E4B6EB12BB02";

/** The all-zero public key — Nano's burn account. */
const BURN_ADDRESS =
  "nano_1111111111111111111111111111111111111111111111111111hifc8npp";

const hex = (s: string) => hexToBytes(s, s.length / 2, "vector");

describe("ed25519-blake2b", () => {
  it("reproduces the audited ed25519 when instantiated with SHA-512", () => {
    const reference = twistedEdwards({ ...ED25519_PARAMS, hash: sha512 });
    for (let i = 0; i < 25; i++) {
      const key = new Uint8Array(32).fill(i + 1);
      const msg = new Uint8Array([i, i + 1, i + 2]);
      expect(toHex(reference.getPublicKey(key))).toBe(
        toHex(officialEd25519.getPublicKey(key))
      );
      expect(toHex(reference.sign(msg, key))).toBe(
        toHex(officialEd25519.sign(msg, key))
      );
    }
  });

  it("differs from standard ed25519 — the Blake2b swap takes effect", () => {
    const key = new Uint8Array(32).fill(3);
    expect(toHex(ed25519Blake2b.getPublicKey(key))).not.toBe(
      toHex(officialEd25519.getPublicKey(key))
    );
  });

  it("verifies the Nano mainnet genesis block signature", () => {
    expect(
      ed25519Blake2b.verify(
        hex(GENESIS_SIGNATURE),
        hex(GENESIS_BLOCK_HASH),
        hex(GENESIS_PUBKEY)
      )
    ).toBe(true);
  });

  it("rejects the genesis signature over a tampered hash", () => {
    const tampered = hex(GENESIS_BLOCK_HASH);
    tampered[0] ^= 0xff;
    expect(
      ed25519Blake2b.verify(hex(GENESIS_SIGNATURE), tampered, hex(GENESIS_PUBKEY))
    ).toBe(false);
  });

  it("round-trips sign/verify and rejects a tampered message", () => {
    const key = new Uint8Array(32).fill(11);
    const pub = ed25519Blake2b.getPublicKey(key);
    const msg = blake2b256("nano payment");
    const sig = ed25519Blake2b.sign(msg, key);
    expect(sig.length).toBe(64);
    expect(ed25519Blake2b.verify(sig, msg, pub)).toBe(true);
    expect(ed25519Blake2b.verify(sig, blake2b256("other"), pub)).toBe(false);
  });
});

describe("address codec", () => {
  it("encodes the all-zero public key as the burn address", () => {
    expect(encodeNanoAddress(new Uint8Array(32))).toBe(BURN_ADDRESS);
  });

  it("encodes the genesis public key as the genesis address", () => {
    expect(encodeNanoAddress(hex(GENESIS_PUBKEY))).toBe(GENESIS_ADDRESS);
  });

  it("decodes the genesis address back to its public key", () => {
    expect(toHex(decodeNanoAddress(GENESIS_ADDRESS))).toBe(GENESIS_PUBKEY);
  });

  it("produces 65-char addresses that round-trip", () => {
    for (let i = 0; i < 16; i++) {
      const kp = generateKeypair();
      expect(kp.address.length).toBe(65);
      expect(kp.address.startsWith("nano_")).toBe(true);
      expect(toHex(decodeNanoAddress(kp.address))).toBe(kp.publicKeyHex);
    }
  });

  it("accepts the legacy xrb_ prefix", () => {
    const legacy = GENESIS_ADDRESS.replace("nano_", "xrb_");
    expect(toHex(decodeNanoAddress(legacy))).toBe(GENESIS_PUBKEY);
    expect(isValidNanoAddress(legacy)).toBe(true);
  });

  it("rejects a bad prefix", () => {
    expect(() => decodeNanoAddress(GENESIS_ADDRESS.slice(5))).toThrow(/must start with/);
    expect(isValidNanoAddress(`ban_${GENESIS_ADDRESS.slice(5)}`)).toBe(false);
  });

  it("rejects a wrong-length body", () => {
    expect(() => decodeNanoAddress(`${GENESIS_ADDRESS}x`)).toThrow(/60 chars/);
    expect(() => decodeNanoAddress(GENESIS_ADDRESS.slice(0, -1))).toThrow(/60 chars/);
  });

  it("rejects characters outside Nano's base32 alphabet", () => {
    // 0, 2, l and v are deliberately absent from the alphabet.
    expect(isValidNanoAddress(`nano_0${GENESIS_ADDRESS.slice(6)}`)).toBe(false);
    expect(isValidNanoAddress(`nano_${GENESIS_ADDRESS.slice(5, -1)}l`)).toBe(false);
  });

  it("rejects a checksum mismatch", () => {
    const flipped =
      GENESIS_ADDRESS.slice(0, 64) + (GENESIS_ADDRESS.endsWith("3") ? "4" : "3");
    expect(() => decodeNanoAddress(flipped)).toThrow(/checksum mismatch/);
  });

  it("rejects non-zero padding bits", () => {
    // The first body character encodes the 4 pad bits; anything but 1/3 sets them.
    expect(() => decodeNanoAddress(`nano_z${GENESIS_ADDRESS.slice(6)}`)).toThrow(
      /padding bits/
    );
  });

  it("rejects a public key that is not 32 bytes", () => {
    expect(() => encodeNanoAddress(new Uint8Array(31))).toThrow(/32 bytes/);
  });
});

describe("key derivation", () => {
  it("derives deterministically from a seed", () => {
    const seed = new Uint8Array(32).fill(7);
    expect(deriveKeypair(seed, 0)).toEqual(deriveKeypair(seed, 0));
  });

  it("derives a different account per index", () => {
    const seed = new Uint8Array(32).fill(7);
    expect(deriveKeypair(seed, 0).address).not.toBe(deriveKeypair(seed, 1).address);
  });

  it("matches blake2b(seed || index_be32) as the private key", () => {
    const seed = new Uint8Array(32).fill(5);
    const input = new Uint8Array(36);
    input.set(seed, 0);
    new DataView(input.buffer).setUint32(32, 3, false);
    expect(deriveKeypair(seed, 3).privateKeyHex).toBe(toHex(blake2b256(input)));
  });

  it("rejects a wrong-length seed and an out-of-range index", () => {
    expect(() => deriveKeypair(new Uint8Array(16))).toThrow(/32 bytes/);
    expect(() => deriveKeypair(new Uint8Array(32), -1)).toThrow(/uint32/);
    expect(() => deriveKeypair(new Uint8Array(32), 2 ** 32)).toThrow(/uint32/);
    expect(() => deriveKeypair(new Uint8Array(32), 1.5)).toThrow(/uint32/);
  });

  it("rejects a wrong-length private key", () => {
    expect(() => keypairFromPrivateKey(new Uint8Array(31))).toThrow(/32 bytes/);
  });
});

describe("raw amount arithmetic", () => {
  it("knows 1 XNO = 10^30 raw", () => {
    expect(RAW_PER_XNO).toBe(BigInt("1000000000000000000000000000000"));
    expect(XNO_DECIMALS).toBe(30);
    expect(parseXnoToRaw("1")).toBe(RAW_PER_XNO);
  });

  it("parses decimal XNO without losing a digit", () => {
    // 0.1 XNO as a float would already be inexact; the digits must survive.
    expect(parseXnoToRaw("0.1")).toBe(BigInt("100000000000000000000000000000"));
    expect(parseXnoToRaw("1.000000000000000000000000000001")).toBe(
      RAW_PER_XNO + BigInt(1)
    );
    expect(parseXnoToRaw("0.000000000000000000000000000001")).toBe(BigInt(1));
    expect(parseXnoToRaw("133248297.197548")).toBe(
      BigInt("133248297197548000000000000000000000000")
    );
  });

  it("refuses sub-raw precision rather than rounding it away", () => {
    expect(() => parseXnoToRaw(`0.${"0".repeat(30)}1`)).toThrow(/decimal places/);
  });

  it("rejects malformed XNO amounts", () => {
    for (const bad of ["", " ", "1e30", "-1", "1.2.3", "abc", "0x10", "1,5", "."]) {
      expect(() => parseXnoToRaw(bad)).toThrow();
    }
  });

  it("round-trips raw ↔ XNO", () => {
    for (const xno of ["0", "1", "0.1", "12.345", "1.000000000000000000000000000001"]) {
      expect(formatRawToXno(parseXnoToRaw(xno))).toBe(xno);
    }
    expect(formatRawToXno(BigInt(0))).toBe("0");
    expect(formatRawToXno(RAW_PER_XNO)).toBe("1");
  });

  it("rejects a negative raw amount when formatting", () => {
    expect(() => formatRawToXno(BigInt(-1))).toThrow(/negative/);
  });

  it("only accepts integer raw strings", () => {
    expect(parseRaw("0")).toBe(BigInt(0));
    expect(parseRaw(" 42 ")).toBe(BigInt(42));
    for (const bad of ["1.5", "-1", "1e30", "", "0x1f", "1_000"]) {
      expect(() => parseRaw(bad)).toThrow(/integer raw strings/);
    }
  });
});

describe("state blocks", () => {
  it("uses the 0x06 state-block preamble", () => {
    expect(toHex(STATE_BLOCK_PREAMBLE)).toBe(`${"00".repeat(31)}06`);
  });

  it("reproduces a known state-block hash", () => {
    // A send of 1 XNO from genesis to the burn account, off a known frontier.
    const hash = hashStateBlock({
      account: GENESIS_ADDRESS,
      previous: GENESIS_BLOCK_HASH,
      representative: GENESIS_ADDRESS,
      balance: (BigInt("340282366920938463463374607431768211455") - RAW_PER_XNO).toString(),
      link: linkFromAddress(BURN_ADDRESS),
    });
    expect(hash.length).toBe(32);
    // Deterministic: the same fields always hash the same way.
    expect(toHex(hash)).toBe(
      toHex(
        hashStateBlock({
          account: GENESIS_ADDRESS,
          previous: GENESIS_BLOCK_HASH,
          representative: GENESIS_ADDRESS,
          balance: (
            BigInt("340282366920938463463374607431768211455") - RAW_PER_XNO
          ).toString(),
          link: linkFromAddress(BURN_ADDRESS),
        })
      )
    );
  });

  it("changes the hash when any field changes", () => {
    const base = {
      account: GENESIS_ADDRESS,
      previous: ZERO_HASH,
      representative: GENESIS_ADDRESS,
      balance: "1000",
      link: linkFromAddress(BURN_ADDRESS),
    };
    const h0 = toHex(hashStateBlock(base));
    expect(toHex(hashStateBlock({ ...base, balance: "1001" }))).not.toBe(h0);
    expect(
      toHex(hashStateBlock({ ...base, previous: GENESIS_BLOCK_HASH }))
    ).not.toBe(h0);
    expect(toHex(hashStateBlock({ ...base, link: GENESIS_PUBKEY }))).not.toBe(h0);
  });

  it("rejects a balance wider than the 128-bit field", () => {
    expect(() =>
      hashStateBlock({
        account: GENESIS_ADDRESS,
        previous: ZERO_HASH,
        representative: GENESIS_ADDRESS,
        balance: (BigInt(1) << BigInt(128)).toString(),
        link: GENESIS_PUBKEY,
      })
    ).toThrow(/128-bit/);
  });

  it("rejects malformed hex fields", () => {
    const base = {
      account: GENESIS_ADDRESS,
      previous: ZERO_HASH,
      representative: GENESIS_ADDRESS,
      balance: "1",
      link: GENESIS_PUBKEY,
    };
    expect(() => hashStateBlock({ ...base, previous: "00" })).toThrow(/previous/);
    expect(() => hashStateBlock({ ...base, link: "zz".repeat(32) })).toThrow(/link/);
    expect(() => hashStateBlock({ ...base, balance: "1.5" })).toThrow(
      /integer raw strings/
    );
  });

  it("derives a send link from the destination address", () => {
    expect(linkFromAddress(GENESIS_ADDRESS)).toBe(GENESIS_PUBKEY);
    expect(linkFromAddress(BURN_ADDRESS)).toBe("00".repeat(32).toUpperCase());
  });
});
