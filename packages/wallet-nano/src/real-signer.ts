/**
 * RealNanoSigner — ed25519-blake2b signer + the Nano RPC settlement leg.
 * ============================================================================
 *
 * Identity is real: a 32-byte Nano seed, `blake2b(seed ‖ index)` key
 * derivation and a canonical `nano_` address, exactly as Natrium or Nault
 * would derive and display them.
 *
 * Two signing paths, deliberately kept apart:
 *
 *   - **`signStateBlock(block)`** — the real thing. Hashes a Nano state block
 *     and signs the hash with ed25519-blake2b. This is what a node accepts.
 *     `createNanoRpcSubmit` uses it to settle on-chain.
 *   - **offline `signAndSubmit`** — with no submit hook wired, there is no
 *     frontier or balance to build a state block from, so the signer signs a
 *     canonical transfer descriptor instead. The signature is real and
 *     verifiable; only the broadcast is deferred. Conformance and unit tests
 *     run entirely on this path, with no network.
 *
 * Why no `nanocurrency`/`nano-rpc` dependency: the conformance suite must run
 * offline with zero heavyweight deps, and the cryptography here (keypair →
 * address → block hash → signature) is complete on its own. Only proof-of-work
 * and the broadcast need a node, and both sit behind the submit hook.
 *
 * @license Apache-2.0
 */

import { blake2b256, ed25519Blake2b } from "./ed25519-blake2b.js";
import type { NanoSigner } from "./connector.js";
import {
  deriveKeypair,
  hashStateBlock,
  hexToBytes,
  keypairFromPrivateKey,
  linkFromAddress,
  type NanoKeypair,
  type NanoStateBlock,
  parseRaw,
  toHex,
  ZERO_HASH,
} from "./nano.js";

// ============================================================================
//  Submit hook
// ============================================================================

export interface NanoSubmitContext {
  /** Agent account — `nano_` address. */
  readonly from: string;
  /** Agent account public key (64 hex chars). */
  readonly publicKeyHex: string;
  /** Destination — `nano_` address. */
  readonly recipient: string;
  /** Amount to send, in raw (integer string). */
  readonly amountRaw: string;
  readonly note?: string;
  /** Hash and sign a state block with the agent's key. Both values are hex. */
  signBlock(block: NanoStateBlock): { signature: string; hash: string };
}

export type NanoSubmitHook = (ctx: NanoSubmitContext) => Promise<{
  readonly signature: string;
  readonly blockHash?: string;
  readonly height?: number;
}>;

// ============================================================================
//  RealNanoSigner
// ============================================================================

export interface RealNanoSignerConfig {
  /** A raw 32-byte Nano seed. */
  readonly seed?: Uint8Array;
  /** Or a 32-byte seed as hex. */
  readonly seedHex?: string;
  /** Or an account private key directly (32 bytes, hex). */
  readonly privateKeyHex?: string;
  /** Account index to derive from the seed (default 0). */
  readonly index?: number;
  /**
   * Confirmed-balance reader, wired to the `account_balance` RPC in
   * production. Returns raw. Defaults to 0 (offline-safe).
   */
  readonly balanceReader?: (address: string) => Promise<bigint>;
  /**
   * Broadcast hook. `createNanoRpcSubmit` builds, signs and `process`es a real
   * state block. Omitted: `signAndSubmit` signs the canonical descriptor
   * locally and defers the broadcast.
   */
  readonly submit?: NanoSubmitHook;
}

export class RealNanoSigner implements NanoSigner {
  readonly address: string;
  readonly publicKeyHex: string;
  private readonly privateKey: Uint8Array;
  private readonly cfg: RealNanoSignerConfig;

  constructor(cfg: RealNanoSignerConfig = {}) {
    let kp: NanoKeypair;
    if (cfg.privateKeyHex) {
      kp = keypairFromPrivateKey(hexToBytes(cfg.privateKeyHex, 32, "privateKeyHex"));
    } else if (cfg.seed) {
      kp = deriveKeypair(cfg.seed, cfg.index ?? 0);
    } else if (cfg.seedHex) {
      kp = deriveKeypair(hexToBytes(cfg.seedHex, 32, "seedHex"), cfg.index ?? 0);
    } else {
      kp = deriveKeypair(ed25519Blake2b.utils.randomPrivateKey(), cfg.index ?? 0);
    }
    this.privateKey = hexToBytes(kp.privateKeyHex, 32, "privateKey");
    this.publicKeyHex = kp.publicKeyHex;
    this.address = kp.address;
    this.cfg = cfg;
  }

  /**
   * Hash a Nano state block and sign the hash with ed25519-blake2b — the
   * signature a node validates against the account's public key.
   */
  signStateBlock(block: NanoStateBlock): { signature: string; hash: string } {
    const hash = hashStateBlock(block);
    return {
      signature: toHex(ed25519Blake2b.sign(hash, this.privateKey)),
      hash: toHex(hash),
    };
  }

  async signAndSubmit(input: {
    recipient: string;
    amountRaw: string;
    note?: string;
  }): Promise<{ signature: string; blockHash?: string; height?: number }> {
    // Reject anything that is not integer raw before it reaches a block.
    const amountRaw = parseRaw(input.amountRaw).toString();

    if (this.cfg.submit) {
      return this.cfg.submit({
        from: this.address,
        publicKeyHex: this.publicKeyHex,
        recipient: input.recipient,
        amountRaw,
        ...(input.note !== undefined ? { note: input.note } : {}),
        signBlock: (block) => this.signStateBlock(block),
      });
    }

    // Offline-safe path: the signature is real, the broadcast is deferred.
    const descriptor = canonicalTransferDescriptor({
      from: this.address,
      to: input.recipient,
      amountRaw,
      ...(input.note !== undefined ? { note: input.note } : {}),
    });
    const signature = toHex(
      ed25519Blake2b.sign(digestOf(descriptor), this.privateKey)
    );
    return { signature, blockHash: deferredRef(signature), height: 0 };
  }

  async getBalance(): Promise<bigint> {
    if (this.cfg.balanceReader) return this.cfg.balanceReader(this.address);
    return BigInt(0);
  }

  /**
   * Verify one of this signer's hex signatures over a canonical descriptor.
   * Returns false on any malformed input.
   */
  verifyDescriptor(signatureHex: string, descriptor: string): boolean {
    return this.verifyDigest(signatureHex, toHex(digestOf(descriptor)));
  }

  /** Verify a hex signature over a 32-byte hex digest (e.g. a block hash). */
  verifyDigest(signatureHex: string, digestHex: string): boolean {
    try {
      return ed25519Blake2b.verify(
        hexToBytes(signatureHex, 64, "signature"),
        hexToBytes(digestHex, 32, "digest"),
        hexToBytes(this.publicKeyHex, 32, "publicKey")
      );
    } catch {
      return false;
    }
  }
}

// ============================================================================
//  Canonical transfer descriptor — the offline signed message
// ============================================================================

/**
 * Deterministic representation of a Nano transfer, with stable field order so
 * the same intent always yields the same signature.
 *
 * This is the *offline* stand-in for a state block: building a real one needs
 * the account's frontier and balance, which only a node can supply. Wire a
 * submit hook and `signStateBlock` signs the real block instead.
 */
export function canonicalTransferDescriptor(fields: {
  from: string;
  to: string;
  amountRaw: string;
  note?: string;
}): string {
  return [
    "nano-transfer/v1",
    `from=${fields.from}`,
    `to=${fields.to}`,
    `amount_raw=${fields.amountRaw}`,
    `note=${fields.note ?? ""}`,
  ].join("\n");
}

function digestOf(descriptor: string): Uint8Array {
  return blake2b256(new TextEncoder().encode(descriptor));
}

/** Deterministic 64-hex reference for a signature whose broadcast is deferred. */
function deferredRef(signatureHex: string): string {
  return toHex(blake2b256(new TextEncoder().encode(signatureHex)));
}

// ============================================================================
//  L5 settlement — build, sign and broadcast a real state block
// ============================================================================

export interface NanoRpcSubmitConfig {
  /** Node RPC endpoint, e.g. https://rainstorm.city/api. */
  readonly rpcUrl: string;
  /** Injected for tests; defaults to global `fetch`. */
  readonly fetchImpl?: typeof globalThis.fetch;
  /** Extra headers (API key, auth). */
  readonly headers?: Readonly<Record<string, string>>;
  /**
   * Representative for an account that has not set one yet. Accounts with a
   * frontier keep the representative the node reports.
   */
  readonly defaultRepresentative?: string;
  /**
   * Proof-of-work provider. Defaults to the node's `work_generate` RPC, which
   * most public nodes disable — wire a work server or a DPoW service here.
   */
  readonly workProvider?: (hash: string) => Promise<string>;
}

/**
 * Build a submit hook that settles on Nano for real:
 *
 *   1. `account_info` — frontier, confirmed balance, representative.
 *   2. `balanceAfter = balance - amount`, in `bigint`. A send larger than the
 *      balance throws before anything is signed.
 *   3. Build the send state block, hash it, sign it with ed25519-blake2b.
 *   4. Generate proof-of-work over the frontier (or the public key, for an
 *      account's first block).
 *   5. `process` the block; the node returns its hash once accepted.
 */
export function createNanoRpcSubmit(cfg: NanoRpcSubmitConfig): NanoSubmitHook {
  const doFetch = cfg.fetchImpl ?? globalThis.fetch;

  async function rpc(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    const res = await doFetch(cfg.rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json", ...(cfg.headers ?? {}) },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      throw new Error(
        `Nano RPC ${String(payload["action"])} failed: HTTP ${res.status}`
      );
    }
    const body = (await res.json()) as Record<string, unknown>;
    if (typeof body["error"] === "string") {
      throw new Error(`Nano RPC ${String(payload["action"])} failed: ${body["error"]}`);
    }
    return body;
  }

  // Public nodes commonly refuse `work_generate` (not allowed, a dead upstream
  // work peer, or a paywall), so a refusal names the setting that fixes it.
  async function nodeWork(hash: string): Promise<string> {
    let body: Record<string, unknown>;
    try {
      body = await rpc({ action: "work_generate", hash });
    } catch (err) {
      throw new Error(
        `Nano proof-of-work: ${cfg.rpcUrl} did not generate work ` +
          `(${err instanceof Error ? err.message : String(err)}). Most public ` +
          "nodes disable work_generate; point rpcUrl at a node with work " +
          "generation enabled or pass workProvider (a work server or DPoW)."
      );
    }
    return body["work"] as string;
  }

  return async (ctx) => {
    const info = await rpc({
      action: "account_info",
      account: ctx.from,
      representative: "true",
    });

    const balance = parseRaw(String(info["balance"] ?? ""));
    const amount = parseRaw(ctx.amountRaw);
    if (amount > balance) {
      throw new Error(
        `insufficient_funds: ${ctx.from} holds ${balance} raw, send needs ${amount} raw`
      );
    }

    const representative =
      (info["representative"] as string | undefined) ?? cfg.defaultRepresentative;
    if (!representative) {
      throw new Error(
        `No representative for ${ctx.from} — set NanoRpcSubmitConfig.defaultRepresentative`
      );
    }

    const previous = (info["frontier"] as string | undefined) ?? ZERO_HASH;
    const block: NanoStateBlock = {
      account: ctx.from,
      previous,
      representative,
      balance: (balance - amount).toString(),
      link: linkFromAddress(ctx.recipient),
    };
    const { signature, hash } = ctx.signBlock(block);

    // An account's first block has no frontier, so work is done over its key.
    const workHash = previous === ZERO_HASH ? ctx.publicKeyHex : previous;
    const work = cfg.workProvider
      ? await cfg.workProvider(workHash)
      : await nodeWork(workHash);
    if (typeof work !== "string" || !/^[0-9a-fA-F]{16}$/.test(work)) {
      throw new Error(
        `Nano proof-of-work must be 16 hex characters, got ${JSON.stringify(work)}`
      );
    }

    const processed = await rpc({
      action: "process",
      json_block: "true",
      subtype: "send",
      block: { type: "state", ...block, signature, work },
    });

    const height = Number(info["block_count"] ?? NaN) + 1;
    return {
      signature,
      blockHash: (processed["hash"] as string | undefined) ?? hash,
      ...(Number.isFinite(height) ? { height } : {}),
    };
  };
}
