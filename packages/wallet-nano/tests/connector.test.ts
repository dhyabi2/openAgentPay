/**
 * NanoConnector — the 5-method contract, the money guards, and the real
 * state-block settlement leg driven through an injected `fetch`.
 *
 * @license Apache-2.0
 */

import { describe, expect, it, vi } from "vitest";
import type {
  InstrumentId,
  PaymentRequest,
  ProtocolId,
  Session,
  SessionId,
  SignedAuthorization,
  UserId,
} from "@openagentpay/core";

import { blake2b256, ed25519Blake2b } from "../src/ed25519-blake2b.js";
import {
  MemoryInstrumentStore,
  NanoConnector,
  NANO_SCHEME,
  PROTOCOL_ID,
  WALLET_PROVIDER_ID,
  x402NetworkFor,
  type NanoNetwork,
} from "../src/connector.js";
import {
  canonicalTransferDescriptor,
  createNanoRpcSubmit,
  RealNanoSigner,
} from "../src/real-signer.js";
import {
  decodeNanoAddress,
  deriveKeypair,
  generateKeypair,
  hashStateBlock,
  hexToBytes,
  linkFromAddress,
  parseXnoToRaw,
  RAW_PER_XNO,
  toHex,
  XNO_DECIMALS,
  ZERO_HASH,
  type NanoStateBlock,
} from "../src/nano.js";

const SEED = new Uint8Array(32).fill(7);
const RECIPIENT = generateKeypair().address;
const REPRESENTATIVE = generateKeypair().address;

function makeConnector(signer = new RealNanoSigner({ seed: SEED })) {
  return {
    signer,
    connector: new NanoConnector({
      signer,
      instrumentStore: new MemoryInstrumentStore(),
      network: "mainnet",
    }),
  };
}

function session(userId: UserId): Session {
  const now = new Date();
  return {
    id: `payment-session-${userId}` as SessionId,
    userId,
    budget: { amountAtomic: "1000", decimals: XNO_DECIMALS, currency: "XNO" },
    spent: { amountAtomic: "0", decimals: XNO_DECIMALS, currency: "XNO" },
    expiresAt: new Date(now.getTime() + 600_000).toISOString(),
    createdAt: now.toISOString(),
    updatedAt: now.toISOString(),
    status: "active",
  };
}

function request(overrides: Partial<PaymentRequest> = {}): PaymentRequest {
  return {
    protocol: PROTOCOL_ID,
    amount: {
      amountAtomic: parseXnoToRaw("0.001").toString(),
      decimals: XNO_DECIMALS,
      currency: "XNO",
    },
    recipient: RECIPIENT,
    asset: { symbol: "XNO", decimals: XNO_DECIMALS },
    validAfter: 0,
    validBefore: Math.floor(Date.now() / 1000) + 600,
    nonce: "0xfeed",
    rawPayload: {},
    ...overrides,
  };
}

async function signOnce(
  overrides: Partial<PaymentRequest> = {},
  fixture = makeConnector()
): Promise<SignedAuthorization> {
  const userId = "nano-user" as UserId;
  const inst = await fixture.connector.createInstrument({ userId });
  return fixture.connector.signAuthorization({
    instrumentId: inst.id,
    request: request(overrides),
    session: session(userId),
  });
}

// ============================================================================

describe("getCapabilities()", () => {
  it("reports the Nano provider, XNO in raw, and the x402 protocol", () => {
    const caps = makeConnector().connector.getCapabilities();
    expect(caps.walletProvider).toBe(WALLET_PROVIDER_ID);
    expect(caps.supportedProtocols).toEqual([PROTOCOL_ID]);
    expect(caps.supportedAssets).toEqual([{ symbol: "XNO", decimals: 30 }]);
    expect(caps.settlesOnChain).toBe(true);
    expect(caps.requiresUserApproval).toBe(false);
  });

  it("advertises the exact scheme on nano:mainnet", () => {
    const caps = makeConnector().connector.getCapabilities();
    expect(caps.features?.["scheme"]).toBe(NANO_SCHEME);
    expect(caps.features?.["network"]).toBe("nano:mainnet");
    expect(caps.features?.["feeless"]).toBe(true);
    expect(caps.features?.["rawPerXno"]).toBe(RAW_PER_XNO.toString());
  });

  it("is pure", () => {
    const { connector } = makeConnector();
    expect(connector.getCapabilities()).toEqual(connector.getCapabilities());
  });
});

describe("createInstrument()", () => {
  it("binds the instrument to the signer's nano_ address", async () => {
    const { connector, signer } = makeConnector();
    const inst = await connector.createInstrument({ userId: "u1" as UserId });
    expect(inst.publicHandle).toBe(signer.address);
    expect(inst.publicHandle.startsWith("nano_")).toBe(true);
    expect(inst.walletProvider).toBe(WALLET_PROVIDER_ID);
  });

  it("is idempotent per user", async () => {
    const { connector } = makeConnector();
    const a = await connector.createInstrument({ userId: "u2" as UserId });
    const b = await connector.createInstrument({ userId: "u2" as UserId });
    expect(a.id).toBe(b.id);
  });

  it("rejects an empty userId", async () => {
    const { connector } = makeConnector();
    await expect(
      connector.createInstrument({ userId: "" as UserId })
    ).rejects.toThrow(/userId is required/);
  });
});

describe("getBalance()", () => {
  it("returns the confirmed balance in raw", async () => {
    const signer = new RealNanoSigner({
      seed: SEED,
      balanceReader: async () => parseXnoToRaw("2.5"),
    });
    const { connector } = makeConnector(signer);
    const inst = await connector.createInstrument({ userId: "u3" as UserId });
    const bal = await connector.getBalance(inst.id);
    expect(bal.money.amountAtomic).toBe("2500000000000000000000000000000");
    expect(bal.money.decimals).toBe(XNO_DECIMALS);
    expect(bal.money.currency).toBe("XNO");
    expect(bal.fetchedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it("defaults to zero when no balance reader is wired", async () => {
    const { connector } = makeConnector();
    const inst = await connector.createInstrument({ userId: "u4" as UserId });
    expect((await connector.getBalance(inst.id)).money.amountAtomic).toBe("0");
  });

  it("throws on an unknown instrument", async () => {
    const { connector } = makeConnector();
    await expect(
      connector.getBalance("payment-instrument-nope" as InstrumentId)
    ).rejects.toThrow(/Instrument not found/);
  });
});

describe("signAuthorization()", () => {
  it("produces a signature that verifies over the canonical descriptor", async () => {
    const fixture = makeConnector();
    const signed = await signOnce({}, fixture);
    expect(signed.signature).toMatch(/^[0-9A-F]{128}$/);
    const descriptor = fixture.connector.descriptorFor(signed);
    expect(fixture.signer.verifyDescriptor(signed.signature, descriptor)).toBe(true);
    expect(
      ed25519Blake2b.verify(
        hexToBytes(signed.signature, 64, "sig"),
        blake2b256(descriptor),
        decodeNanoAddress(signed.signer)
      )
    ).toBe(true);
  });

  it("carries the x402 scheme and network for buildRetry", async () => {
    const signed = await signOnce();
    expect(signed.extra?.["scheme"]).toBe("exact");
    expect(signed.extra?.["network"]).toBe("nano:mainnet");
  });

  it("names its network with the Nano CAIP-2 ids", () => {
    expect(x402NetworkFor("mainnet")).toBe("nano:mainnet");
    expect(x402NetworkFor("betanet")).toBe("nano:betanet");
    expect(x402NetworkFor("testnet")).toBe("nano:testnet");
    for (const bad of ["beta", "test", "live", "Mainnet", ""]) {
      expect(() => x402NetworkFor(bad as NanoNetwork)).toThrow(/Unknown Nano network/);
      expect(
        () =>
          new NanoConnector({
            signer: new RealNanoSigner({ seed: SEED }),
            instrumentStore: new MemoryInstrumentStore(),
            network: bad as NanoNetwork,
          })
      ).toThrow(/Unknown Nano network/);
    }
  });

  it("refuses a request priced on another network", async () => {
    for (const chain of ["nano:testnet", "nano:live", "eip155:8453"]) {
      await expect(
        signOnce({ asset: { symbol: "XNO", decimals: XNO_DECIMALS, chain } })
      ).rejects.toThrow(/configured for nano:mainnet/);
    }
    const signed = await signOnce({
      asset: { symbol: "XNO", decimals: XNO_DECIMALS, chain: "nano:mainnet" },
    });
    expect(signed.extra?.["network"]).toBe("nano:mainnet");
  });

  it("echoes the request unchanged", async () => {
    const signed = await signOnce();
    expect(signed.request.amount.amountAtomic).toBe(
      parseXnoToRaw("0.001").toString()
    );
    expect(signed.signer.startsWith("nano_")).toBe(true);
  });

  it("rejects a foreign protocol", async () => {
    await expect(
      signOnce({ protocol: "solana-pay-v1" as ProtocolId })
    ).rejects.toThrow(/only supports x402-v1/);
  });

  it("rejects an unknown instrument", async () => {
    const { connector } = makeConnector();
    await expect(
      connector.signAuthorization({
        instrumentId: "bogus" as InstrumentId,
        request: request(),
        session: session("u" as UserId),
      })
    ).rejects.toThrow(/Instrument not found/);
  });

  it("rejects a recipient that is not a Nano address", async () => {
    for (const bad of ["0x1234", "nano_short", `${RECIPIENT.slice(0, -1)}x`, ""]) {
      await expect(signOnce({ recipient: bad })).rejects.toThrow(
        /valid Nano recipient/
      );
    }
  });

  it("rejects a non-XNO asset", async () => {
    await expect(
      signOnce({ asset: { symbol: "USDC", decimals: 6 } })
    ).rejects.toThrow(/settles XNO only/);
  });

  it("rejects an amount that is not denominated in raw", async () => {
    // The whole class of 10^(30-n) errors: a 6-decimal amount on a 30-decimal
    // rail would move a million-million-millionth of what was intended.
    await expect(
      signOnce({
        amount: { amountAtomic: "1000", decimals: 6, currency: "XNO" },
      })
    ).rejects.toThrow(/must be in raw \(decimals 30\)/);
  });

  it("rejects a non-integer or scientific amount", async () => {
    for (const bad of ["1.5", "1e30", "-1", "", "0x10"]) {
      await expect(
        signOnce({
          amount: { amountAtomic: bad, decimals: XNO_DECIMALS, currency: "XNO" },
        })
      ).rejects.toThrow(/integer raw strings/);
    }
  });

  it("rejects a zero amount", async () => {
    await expect(
      signOnce({
        amount: { amountAtomic: "0", decimals: XNO_DECIMALS, currency: "XNO" },
      })
    ).rejects.toThrow(/must be positive/);
  });

  it("rejects an instrument whose handle is not the signer's account", async () => {
    const store = new MemoryInstrumentStore();
    const signer = new RealNanoSigner({ seed: SEED });
    const connector = new NanoConnector({ signer, instrumentStore: store });
    const userId = "drift" as UserId;
    const inst = await connector.createInstrument({ userId });
    await store.put({ ...inst, publicHandle: RECIPIENT });
    await expect(
      connector.signAuthorization({
        instrumentId: inst.id,
        request: request(),
        session: session(userId),
      })
    ).rejects.toThrow(/does not match signer/);
  });

  it("signs a different message when the note changes", async () => {
    const a = await signOnce({ description: "invoice-1" });
    const b = await signOnce({ description: "invoice-2" });
    expect(a.signature).not.toBe(b.signature);
  });
});

describe("settle()", () => {
  it("reports success and a block reference", async () => {
    const { connector } = makeConnector();
    const signed = await signOnce();
    const result = await connector.settle(signed);
    expect(result.success).toBe(true);
    expect(result.network).toBe("nano:mainnet");
    expect(result.transactionRef).toBe(signed.extra?.["blockHash"]);
    expect(result.settledAmount).toEqual(signed.request.amount);
    expect(result.settledAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it("fails with signature_invalid when the signature is missing", async () => {
    const { connector } = makeConnector();
    const signed = await signOnce();
    const result = await connector.settle({ ...signed, signature: "" });
    expect(result.success).toBe(false);
    expect(result.errorCode).toBe("signature_invalid");
  });
});

// ============================================================================
//  L5 — real state-block settlement over the Nano RPC
// ============================================================================

interface RpcStub {
  readonly calls: Array<Record<string, unknown>>;
  readonly fetchImpl: typeof globalThis.fetch;
}

function rpcStub(
  responses: Record<string, unknown>,
  opts: { status?: number } = {}
): RpcStub {
  const calls: Array<Record<string, unknown>> = [];
  const fetchImpl = vi.fn(async (_url: unknown, init?: { body?: unknown }) => {
    const payload = JSON.parse(String(init?.body)) as Record<string, unknown>;
    calls.push(payload);
    const action = String(payload["action"]);
    return {
      ok: (opts.status ?? 200) < 400,
      status: opts.status ?? 200,
      json: async () => responses[action] ?? {},
    };
  });
  return { calls, fetchImpl: fetchImpl as unknown as typeof globalThis.fetch };
}

const FRONTIER = "A".repeat(64);

function fundedNode(balanceRaw: bigint, extra: Record<string, unknown> = {}) {
  return {
    account_info: {
      frontier: FRONTIER,
      balance: balanceRaw.toString(),
      representative: REPRESENTATIVE,
      block_count: "12",
      ...extra,
    },
    work_generate: { work: "0000000000000000" },
    process: { hash: "B".repeat(64) },
  };
}

describe("createNanoRpcSubmit()", () => {
  it("builds, signs and processes a real send block", async () => {
    const stub = rpcStub(fundedNode(parseXnoToRaw("5")));
    const signer = new RealNanoSigner({
      seed: SEED,
      submit: createNanoRpcSubmit({
        rpcUrl: "https://node.example/rpc",
        fetchImpl: stub.fetchImpl,
      }),
    });
    const { connector } = makeConnector(signer);
    const signed = await signOnce({}, { signer, connector });

    expect(stub.calls.map((c) => c["action"])).toEqual([
      "account_info",
      "work_generate",
      "process",
    ]);

    const block = (stub.calls[2] as { block: NanoStateBlock & { type: string; signature: string; work: string } })
      .block;
    expect(block.type).toBe("state");
    expect(block.account).toBe(signer.address);
    expect(block.previous).toBe(FRONTIER);
    expect(block.representative).toBe(REPRESENTATIVE);
    // 5 XNO held, 0.001 XNO sent → the block's balance is what remains.
    expect(block.balance).toBe(parseXnoToRaw("4.999").toString());
    expect(block.link).toBe(linkFromAddress(RECIPIENT));

    // The signature is over this exact block's hash, under the account key.
    const hash = hashStateBlock(block);
    expect(signer.verifyDigest(block.signature, toHex(hash))).toBe(true);
    expect(signed.signature).toBe(block.signature);
    expect(signed.extra?.["blockHash"]).toBe("B".repeat(64));
    expect(signed.extra?.["height"]).toBe(13);
  });

  it("refuses to sign a send larger than the balance", async () => {
    const stub = rpcStub(fundedNode(parseXnoToRaw("0.0005")));
    const signer = new RealNanoSigner({
      seed: SEED,
      submit: createNanoRpcSubmit({
        rpcUrl: "https://node.example/rpc",
        fetchImpl: stub.fetchImpl,
      }),
    });
    await expect(signOnce({}, makeConnector(signer))).rejects.toThrow(
      /insufficient_funds/
    );
    // Nothing was broadcast.
    expect(stub.calls.map((c) => c["action"])).toEqual(["account_info"]);
  });

  it("surfaces a node-level error", async () => {
    const stub = rpcStub({ account_info: { error: "Account not found" } });
    const signer = new RealNanoSigner({
      seed: SEED,
      submit: createNanoRpcSubmit({
        rpcUrl: "https://node.example/rpc",
        fetchImpl: stub.fetchImpl,
      }),
    });
    await expect(signOnce({}, makeConnector(signer))).rejects.toThrow(
      /account_info failed: Account not found/
    );
  });

  it("surfaces an HTTP error", async () => {
    const stub = rpcStub(fundedNode(parseXnoToRaw("5")), { status: 502 });
    const signer = new RealNanoSigner({
      seed: SEED,
      submit: createNanoRpcSubmit({
        rpcUrl: "https://node.example/rpc",
        fetchImpl: stub.fetchImpl,
      }),
    });
    await expect(signOnce({}, makeConnector(signer))).rejects.toThrow(/HTTP 502/);
  });

  it("names workProvider when the node refuses work_generate, and broadcasts nothing", async () => {
    const node = fundedNode(parseXnoToRaw("5"), {});
    (node as Record<string, unknown>)["work_generate"] = {
      error: "Action work_generate not allowed",
    };
    const stub = rpcStub(node);
    const signer = new RealNanoSigner({
      seed: SEED,
      submit: createNanoRpcSubmit({
        rpcUrl: "https://node.example/rpc",
        fetchImpl: stub.fetchImpl,
      }),
    });
    await expect(signOnce({}, makeConnector(signer))).rejects.toThrow(
      /did not generate work \(Nano RPC work_generate failed: Action work_generate not allowed\).*workProvider/
    );
    expect(stub.calls.map((c) => c["action"])).toEqual(["account_info", "work_generate"]);
  });

  it("refuses a work_generate answer without 16-hex work instead of publishing it", async () => {
    const node = fundedNode(parseXnoToRaw("5"));
    (node as Record<string, unknown>)["work_generate"] = {};
    const stub = rpcStub(node);
    const signer = new RealNanoSigner({
      seed: SEED,
      submit: createNanoRpcSubmit({
        rpcUrl: "https://node.example/rpc",
        fetchImpl: stub.fetchImpl,
      }),
    });
    await expect(signOnce({}, makeConnector(signer))).rejects.toThrow(/16 hex characters/);
    expect(stub.calls.map((c) => c["action"])).not.toContain("process");
  });

  it("uses an injected work provider instead of work_generate", async () => {
    const stub = rpcStub(fundedNode(parseXnoToRaw("5")));
    const workProvider = vi.fn(async () => "feedfacefeedface");
    const signer = new RealNanoSigner({
      seed: SEED,
      submit: createNanoRpcSubmit({
        rpcUrl: "https://node.example/rpc",
        fetchImpl: stub.fetchImpl,
        workProvider,
      }),
    });
    await signOnce({}, makeConnector(signer));
    expect(workProvider).toHaveBeenCalledWith(FRONTIER);
    expect(stub.calls.map((c) => c["action"])).toEqual(["account_info", "process"]);
  });

  it("works over the public key when the account has no frontier yet", async () => {
    const node = fundedNode(parseXnoToRaw("5"));
    delete (node.account_info as Record<string, unknown>)["frontier"];
    delete (node.account_info as Record<string, unknown>)["representative"];
    const stub = rpcStub(node);
    const signer = new RealNanoSigner({
      seed: SEED,
      submit: createNanoRpcSubmit({
        rpcUrl: "https://node.example/rpc",
        fetchImpl: stub.fetchImpl,
        defaultRepresentative: REPRESENTATIVE,
      }),
    });
    await signOnce({}, makeConnector(signer));
    expect(stub.calls[1]?.["hash"]).toBe(signer.publicKeyHex);
    const block = (stub.calls[2] as { block: NanoStateBlock }).block;
    expect(block.previous).toBe(ZERO_HASH);
    expect(block.representative).toBe(REPRESENTATIVE);
  });

  it("refuses to build a block with no representative", async () => {
    const node = fundedNode(parseXnoToRaw("5"));
    delete (node.account_info as Record<string, unknown>)["representative"];
    const stub = rpcStub(node);
    const signer = new RealNanoSigner({
      seed: SEED,
      submit: createNanoRpcSubmit({
        rpcUrl: "https://node.example/rpc",
        fetchImpl: stub.fetchImpl,
      }),
    });
    await expect(signOnce({}, makeConnector(signer))).rejects.toThrow(
      /No representative/
    );
  });
});

describe("RealNanoSigner", () => {
  it("derives the same account from a seed, hex seed and private key", () => {
    const expected = deriveKeypair(SEED, 0);
    const fromSeed = new RealNanoSigner({ seed: SEED });
    const fromHex = new RealNanoSigner({ seedHex: toHex(SEED) });
    const fromKey = new RealNanoSigner({ privateKeyHex: expected.privateKeyHex });
    expect(fromSeed.address).toBe(expected.address);
    expect(fromHex.address).toBe(expected.address);
    expect(fromKey.address).toBe(expected.address);
    expect(fromSeed.publicKeyHex).toBe(expected.publicKeyHex);
  });

  it("derives a distinct account per index", () => {
    expect(new RealNanoSigner({ seed: SEED, index: 0 }).address).not.toBe(
      new RealNanoSigner({ seed: SEED, index: 1 }).address
    );
  });

  it("generates a fresh account when given nothing", () => {
    expect(new RealNanoSigner().address).not.toBe(new RealNanoSigner().address);
  });

  it("rejects a malformed signature or digest in verification", () => {
    const signer = new RealNanoSigner({ seed: SEED });
    expect(signer.verifyDigest("beef", "00".repeat(32))).toBe(false);
    expect(signer.verifyDigest("AB".repeat(64), "short")).toBe(false);
  });

  it("rejects a non-integer raw amount before it reaches a block", async () => {
    const signer = new RealNanoSigner({ seed: SEED });
    await expect(
      signer.signAndSubmit({ recipient: RECIPIENT, amountRaw: "1.5" })
    ).rejects.toThrow(/integer raw strings/);
  });

  it("builds a stable canonical descriptor", () => {
    const d = canonicalTransferDescriptor({
      from: RECIPIENT,
      to: RECIPIENT,
      amountRaw: "1000",
    });
    expect(d.split("\n")[0]).toBe("nano-transfer/v1");
    expect(d).toContain("amount_raw=1000");
    expect(d).toContain("note=");
  });
});
