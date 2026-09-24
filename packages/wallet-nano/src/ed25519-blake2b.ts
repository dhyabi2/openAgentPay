/**
 * ed25519-blake2b — the signature scheme Nano actually uses.
 * ============================================================================
 *
 * Nano is Ed25519 over Curve25519 with **Blake2b-512 substituted for SHA-512**
 * as the internal hash (key expansion, nonce derivation and the challenge).
 * Everything else — curve parameters, scalar clamping, the R‖S encoding — is
 * stock RFC 8032. Standard `ed25519` from @noble/curves therefore produces
 * signatures Nano nodes reject, so the curve is re-instantiated here with the
 * one hash swapped.
 *
 * The construction is deliberately parameter-identical to @noble/curves'
 * audited `ed25519`: `tests/crypto.test.ts` instantiates this same
 * `twistedEdwards` config with SHA-512 and asserts it reproduces the official
 * `ed25519` byte-for-byte over 25 keypairs/messages. That pins every constant
 * below — Blake2b is then the single, intentional difference.
 *
 * Cross-checked against Nano mainnet: the genesis open block's published
 * signature verifies under `ed25519Blake2b` (see tests/crypto.test.ts).
 *
 * @license Apache-2.0
 */

import { type CurveFn, twistedEdwards } from "@noble/curves/abstract/edwards";
import { Field, isNegativeLE, mod, pow2 } from "@noble/curves/abstract/modular";
import { blake2b } from "@noble/hashes/blake2b";
import { randomBytes } from "@noble/hashes/utils";

// ============================================================================
//  Curve25519 field constants (RFC 8032 §5.1)
// ============================================================================

/** 2^255 - 19 */
const ED25519_P = BigInt(
  "57896044618658097711785492504343953926634992332820282019728792003956564819949"
);

/** √(-1) mod p, a.k.a. 2^((p-1)/4) */
const ED25519_SQRT_M1 = BigInt(
  "19681161376707505956807079304988542015446066515923890162744021073123829784752"
);

const Fp = /* @__PURE__ */ Field(ED25519_P, undefined, true);

/**
 * x^((p-5)/8) mod p — the exponentiation chain RFC 8032 §5.1.3 uses to combine
 * inversion and square root into one pass. Same chain as @noble/curves.
 */
function ed25519Pow2_252_3(x: bigint): bigint {
  const _1n = BigInt(1);
  const _2n = BigInt(2);
  const _5n = BigInt(5);
  const _10n = BigInt(10);
  const _20n = BigInt(20);
  const _40n = BigInt(40);
  const _80n = BigInt(80);
  const P = ED25519_P;
  const x2 = (x * x) % P;
  const b2 = (x2 * x) % P; // x^3
  const b4 = (pow2(b2, _2n, P) * b2) % P; // x^15
  const b5 = (pow2(b4, _1n, P) * x) % P; // x^31
  const b10 = (pow2(b5, _5n, P) * b5) % P;
  const b20 = (pow2(b10, _10n, P) * b10) % P;
  const b40 = (pow2(b20, _20n, P) * b20) % P;
  const b80 = (pow2(b40, _40n, P) * b40) % P;
  const b160 = (pow2(b80, _80n, P) * b80) % P;
  const b240 = (pow2(b160, _80n, P) * b80) % P;
  const b250 = (pow2(b240, _10n, P) * b10) % P;
  return (pow2(b250, _2n, P) * x) % P;
}

/** Constant-time u/√v used for point decompression (RFC 8032 §5.1.3). */
function uvRatio(u: bigint, v: bigint): { isValid: boolean; value: bigint } {
  const P = ED25519_P;
  const v3 = mod(v * v * v, P);
  const v7 = mod(v3 * v3 * v, P);
  const pow = ed25519Pow2_252_3(u * v7);
  let x = mod(u * v3 * pow, P);
  const vx2 = mod(v * x * x, P);
  const root1 = x;
  const root2 = mod(x * ED25519_SQRT_M1, P);
  const useRoot1 = vx2 === u;
  const useRoot2 = vx2 === mod(-u, P);
  const noRoot = vx2 === mod(-u * ED25519_SQRT_M1, P);
  if (useRoot1) x = root1;
  if (useRoot2 || noRoot) x = root2; // returned anyway, for const-time
  if (isNegativeLE(x, P)) x = mod(-x, P);
  return { isValid: useRoot1 || useRoot2, value: x };
}

/** Standard Ed25519 scalar clamping (RFC 8032 §5.1.5). */
function adjustScalarBytes(bytes: Uint8Array): Uint8Array {
  const first = bytes[0] ?? 0;
  const last = bytes[31] ?? 0;
  bytes[0] = first & 248; // clear the three low bits
  bytes[31] = (last & 127) | 64; // clear the top bit, set the next one
  return bytes;
}

// ============================================================================
//  Hashes
// ============================================================================

/** Blake2b-512 — Nano's replacement for SHA-512 inside EdDSA. */
export function blake2b512(msg: Uint8Array | string): Uint8Array {
  return blake2b(msg, { dkLen: 64 });
}

/** Blake2b-256 — Nano's block hash and seed→key derivation digest. */
export function blake2b256(msg: Uint8Array | string): Uint8Array {
  return blake2b(msg, { dkLen: 32 });
}

// ============================================================================
//  The curve
// ============================================================================

/**
 * Shared `twistedEdwards` parameters. Exported so the test suite can
 * re-instantiate them with SHA-512 and prove equivalence with the audited
 * `ed25519` — that is what certifies these constants.
 */
export const ED25519_PARAMS = {
  a: Fp.create(BigInt(-1)),
  d: BigInt(
    "37095705934669439343138083508754565189542113879843219016388785533085940283555"
  ),
  Fp,
  n: BigInt(
    "7237005577332262213973186563042994240857116359379907606001950938285454250989"
  ),
  h: BigInt(8),
  Gx: BigInt(
    "15112221349535400772501151409588531511454012693041857206046113283949847762202"
  ),
  Gy: BigInt(
    "46316835694926478169428394003475163141307993866256225615783033603165251855960"
  ),
  randomBytes,
  adjustScalarBytes,
  uvRatio,
} as const;

/**
 * Ed25519 with Blake2b-512 — Nano's signature scheme.
 *
 * `getPublicKey(privateKey)` takes a raw 32-byte Nano private key and returns
 * the 32-byte account public key. `sign(blockHash, privateKey)` returns the
 * 64-byte R‖S signature a Nano node expects in a block's `signature` field.
 */
export const ed25519Blake2b: CurveFn = /* @__PURE__ */ twistedEdwards({
  ...ED25519_PARAMS,
  hash: blake2b512,
});
