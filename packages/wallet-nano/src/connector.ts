/**
 * Nano (XNO) WalletConnector
 * ==========================
 *
 * The x402 `exact` scheme on a feeless rail. Nano settles in well under a
 * second, costs nothing to send, is self-custodied and has no gas floor — the
 * cheapest network in the wallet matrix to move an agent-sized payment over.
 *
 *   - Crypto: **ed25519-blake2b** — Ed25519 with Blake2b-512 in place of
 *     SHA-512. Standard Ed25519 signatures are rejected by Nano nodes, so the
 *     curve is re-instantiated in `ed25519-blake2b.ts`.
 *   - Address: `nano_` + 52 base32 chars + an 8-char blake2b checksum.
 *   - Assets: native XNO only — Nano carries no tokens.
 *   - Money: **raw**, the chain's integer unit. 1 XNO = 10^30 raw, so
 *     `Money.decimals` is 30 and `amountAtomic` is the raw integer verbatim.
 *     Every amount is a `bigint`; nothing here multiplies through a float.
 *   - Settlement: a state block broadcast via the `process` RPC, kept behind a
 *     pluggable submit hook (`createNanoRpcSubmit`) so the connector stays
 *     offline-safe by default.
 *
 * Protocol: `x402-v1` on network `nano:mainnet`, the (scheme, network) pair a
 * live facilitator already advertises for the exact scheme.
 *
 * @license Apache-2.0
 */

import {
  type Asset,
  type Balance,
  type CreateInstrumentInput,
  type Instrument,
  type InstrumentId,
  type ProtocolId,
  type SettlementResult,
  type SignAuthorizationInput,
  type SignedAuthorization,
  type TransactionRef,
  type UserId,
  type WalletCapabilities,
  type WalletConnector,
  type WalletProviderId,
} from "@openagentpay/core";

import { isValidNanoAddress, parseRaw, XNO_DECIMALS } from "./nano.js";
import { canonicalTransferDescriptor } from "./real-signer.js";

// ============================================================================
//  Constants
// ============================================================================

/** OpenAgentPay's canonical protocol id for x402 flows (same as wallet-hashkey). */
export const PROTOCOL_ID = "x402-v1" as ProtocolId;
export const WALLET_PROVIDER_ID = "nano" as WalletProviderId;

/** x402 network identifier, as advertised by Nano exact-scheme facilitators. */
export const NANO_NETWORK = "nano:mainnet";

/** x402 scheme this rail implements. */
export const NANO_SCHEME = "exact";

/** Nano has one asset: XNO, denominated in raw (10^30 per XNO). */
export const XNO_ASSET: Asset = { symbol: "XNO", decimals: XNO_DECIMALS };

const SUPPORTED_ASSETS: readonly Asset[] = [XNO_ASSET];

export type NanoNetwork = "mainnet" | "betanet" | "testnet";

/**
 * x402 (CAIP-2) network id per Nano network: `nano:mainnet`, `nano:betanet`,
 * `nano:testnet`, as in the x402 `exact` scheme on Nano. Anything else throws:
 * a Nano block carries no network id, so an unknown network must never fall
 * back to mainnet.
 */
const X402_NETWORK_IDS: Readonly<Record<NanoNetwork, string>> = {
  mainnet: "nano:mainnet",
  betanet: "nano:betanet",
  testnet: "nano:testnet",
};

export function x402NetworkFor(network: NanoNetwork): string {
  const id = Object.prototype.hasOwnProperty.call(X402_NETWORK_IDS, network)
    ? X402_NETWORK_IDS[network]
    : undefined;
  if (id === undefined) {
    throw new Error(`Unknown Nano network: ${String(network)}`);
  }
  return id;
}

// ============================================================================
//  Signer abstraction (pluggable)
// ============================================================================

export interface NanoSigner {
  /** 65-char `nano_` address of the agent account. */
  readonly address: string;
  /**
   * Sign — and, when a submit hook is wired, broadcast — a Nano send.
   * `amountRaw` is an integer raw string; it is never converted to a Number.
   */
  signAndSubmit(input: {
    readonly recipient: string;
    readonly amountRaw: string;
    readonly note?: string;
  }): Promise<{
    readonly signature: string;
    readonly blockHash?: string;
    readonly height?: number;
  }>;
  /** Confirmed account balance in raw. */
  getBalance(): Promise<bigint>;
}

// ============================================================================
//  InstrumentStore
// ============================================================================

export interface InstrumentStore {
  get(userId: UserId): Promise<Instrument | undefined>;
  put(instrument: Instrument): Promise<void>;
  getById(id: InstrumentId): Promise<Instrument | undefined>;
}

export class MemoryInstrumentStore implements InstrumentStore {
  private byUser = new Map<string, Instrument>();
  private byId = new Map<string, Instrument>();
  async get(userId: UserId) {
    return this.byUser.get(userId);
  }
  async put(instrument: Instrument) {
    this.byUser.set(instrument.userId, instrument);
    this.byId.set(instrument.id, instrument);
  }
  async getById(id: InstrumentId) {
    return this.byId.get(id);
  }
}

// ============================================================================
//  WalletConnector
// ============================================================================

export interface NanoConnectorConfig {
  readonly signer: NanoSigner;
  readonly instrumentStore: InstrumentStore;
  readonly network?: NanoNetwork;
  readonly now?: () => number;
}

export class NanoConnector implements WalletConnector {
  private readonly signer: NanoSigner;
  private readonly store: InstrumentStore;
  private readonly network: NanoNetwork;
  private readonly now: () => number;

  constructor(cfg: NanoConnectorConfig) {
    this.signer = cfg.signer;
    this.store = cfg.instrumentStore;
    this.network = cfg.network ?? "mainnet";
    x402NetworkFor(this.network); // refuse an unknown network at construction
    this.now = cfg.now ?? Date.now;
  }

  getCapabilities(): WalletCapabilities {
    return {
      walletProvider: WALLET_PROVIDER_ID,
      displayName: `Nano (${this.network})`,
      supportedAssets: SUPPORTED_ASSETS,
      supportedProtocols: [PROTOCOL_ID],
      requiresUserApproval: false, // server-side signer
      settlesOnChain: true,
      typicalLatencyMs: 500, // sub-second confirmation on Nano
      features: {
        nonEvm: true,
        ed25519Blake2b: true,
        feeless: true,
        scheme: NANO_SCHEME,
        network: x402NetworkFor(this.network),
        rawPerXno: "1000000000000000000000000000000", // 10^30
      },
    };
  }

  async createInstrument(input: CreateInstrumentInput): Promise<Instrument> {
    if (!input.userId) {
      throw new Error("createInstrument: userId is required");
    }
    const existing = await this.store.get(input.userId);
    if (existing) return existing;
    const id = `payment-instrument-nano-${input.userId}` as InstrumentId;
    const instrument: Instrument = {
      id,
      userId: input.userId,
      walletProvider: WALLET_PROVIDER_ID,
      publicHandle: this.signer.address,
      createdAt: nowIso(this.now()),
      providerMetadata: {
        network: x402NetworkFor(this.network),
        ...input.metadata,
      },
    };
    await this.store.put(instrument);
    return instrument;
  }

  async getBalance(instrumentId: InstrumentId): Promise<Balance> {
    const inst = await this.requireInstrument(instrumentId);
    const raw = await this.signer.getBalance();
    return {
      instrumentId: inst.id,
      asset: XNO_ASSET,
      money: {
        amountAtomic: raw.toString(),
        decimals: XNO_DECIMALS,
        currency: "XNO",
      },
      fetchedAt: nowIso(this.now()),
    };
  }

  /**
   * Produce a real ed25519-blake2b authorization for a Nano send.
   *
   * Like Solana and Algorand, Nano settlement is single-shot at the chain
   * layer; the 5-method interface splits it into sign + settle.
   * `signAuthorization()` signs (and, when a submit hook is present,
   * broadcasts); `settle()` adapts the outcome into a SettlementResult.
   */
  async signAuthorization(
    input: SignAuthorizationInput
  ): Promise<SignedAuthorization> {
    const { request } = input;
    if (request.protocol !== PROTOCOL_ID) {
      throw new Error(
        `NanoConnector only supports ${PROTOCOL_ID}, got ${request.protocol}`
      );
    }
    const inst = await this.requireInstrument(input.instrumentId);
    if (inst.publicHandle !== this.signer.address) {
      throw new Error(
        `Instrument publicHandle ${inst.publicHandle} does not match signer ${this.signer.address}`
      );
    }
    if (!isValidNanoAddress(request.recipient)) {
      throw new Error(`Not a valid Nano recipient address: ${request.recipient}`);
    }
    if (request.asset.symbol !== "XNO") {
      throw new Error(
        `NanoConnector settles XNO only, got asset ${request.asset.symbol}`
      );
    }
    // The signer's node decides which ledger the block lands on; a request
    // priced on another network (nano:testnet while this is mainnet, or an id
    // that is not a Nano network at all) must not be signed here.
    const ownNetwork = x402NetworkFor(this.network);
    if (request.asset.chain !== undefined && request.asset.chain !== ownNetwork) {
      throw new Error(
        `NanoConnector is configured for ${ownNetwork}, request is on ${request.asset.chain}`
      );
    }
    // Guard the unit itself: a request denominated in anything but raw would
    // silently move the wrong amount by a factor of 10^(30-decimals).
    if (request.amount.decimals !== XNO_DECIMALS) {
      throw new Error(
        `Nano amounts must be in raw (decimals ${XNO_DECIMALS}), got ${request.amount.decimals}`
      );
    }
    const amountRaw = parseRaw(request.amount.amountAtomic);
    if (amountRaw <= BigInt(0)) {
      throw new Error(`Nano send amount must be positive, got ${amountRaw} raw`);
    }

    const result = await this.signer.signAndSubmit({
      recipient: request.recipient,
      amountRaw: amountRaw.toString(),
      ...(request.description !== undefined ? { note: request.description } : {}),
    });

    return {
      request,
      signer: this.signer.address,
      signature: result.signature,
      extra: {
        // protocol-x402's buildRetry reads these to emit the X-PAYMENT header.
        scheme: NANO_SCHEME,
        network: x402NetworkFor(this.network),
        ...(result.blockHash !== undefined ? { blockHash: result.blockHash } : {}),
        height: result.height ?? 0,
      },
    };
  }

  async settle(signed: SignedAuthorization): Promise<SettlementResult> {
    const network = x402NetworkFor(this.network);
    if (!signed.signature) {
      return {
        success: false,
        network,
        settledAt: nowIso(this.now()),
        errorCode: "signature_invalid",
        errorMessage: "Missing ed25519-blake2b signature",
      };
    }
    const e = (signed.extra ?? {}) as Record<string, unknown>;
    const blockHash =
      typeof e["blockHash"] === "string" ? (e["blockHash"] as string) : undefined;
    return {
      success: true,
      transactionRef: (blockHash ?? signed.signature) as TransactionRef,
      network,
      settledAt: nowIso(this.now()),
      settledAmount: signed.request.amount,
      raw: {
        ...(blockHash !== undefined ? { blockHash } : {}),
        height: e["height"],
      },
    };
  }

  // ---- Helpers -------------------------------------------------------------

  /** Reconstruct the canonical descriptor a SignedAuthorization signed over. */
  descriptorFor(signed: SignedAuthorization): string {
    const r = signed.request;
    return canonicalTransferDescriptor({
      from: signed.signer,
      to: r.recipient,
      amountRaw: r.amount.amountAtomic,
      ...(r.description !== undefined ? { note: r.description } : {}),
    });
  }

  private async requireInstrument(id: InstrumentId): Promise<Instrument> {
    const i = await this.store.getById(id);
    if (!i) throw new Error(`Instrument not found: ${id}`);
    return i;
  }
}

// ============================================================================
//  Helpers
// ============================================================================

function nowIso(t: number): string {
  return new Date(t).toISOString();
}
