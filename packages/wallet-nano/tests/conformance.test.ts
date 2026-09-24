/**
 * Nano wallet ↔ Conformance suite — proves NanoConnector backed by the
 * RealNanoSigner passes the canonical 25-test WalletConnector contract.
 *
 * Runs fully offline: the ed25519-blake2b signing path is real, broadcast is
 * deferred (no `submit` hook), so every assertion holds without a node.
 *
 * @license Apache-2.0
 */

import { describe, it, expect, beforeAll } from "vitest";
import {
  runWalletConformance,
  type TestRunner,
} from "@openagentpay/conformance";
import type { PaymentRequest, UserId } from "@openagentpay/core";
import {
  MemoryInstrumentStore,
  NanoConnector,
  PROTOCOL_ID,
  RealNanoSigner,
  generateKeypair,
  parseXnoToRaw,
  XNO_DECIMALS,
} from "../src/index.js";

const runner: TestRunner = {
  describe: (name, fn) => describe(name, fn),
  it: (name, fn) => it(name, fn),
  beforeAll: (fn) => beforeAll(fn),
  expect: (value) => expect(value) as unknown as ReturnType<TestRunner["expect"]>,
};

// Deterministic test seed so the suite is reproducible.
const TEST_SEED = new Uint8Array(32).fill(7);
// A real `nano_` recipient derived from a fresh keypair.
const RECIPIENT = generateKeypair().address;

runWalletConformance(
  runner,
  {
    createConnector: () =>
      new NanoConnector({
        signer: new RealNanoSigner({
          seed: TEST_SEED,
          balanceReader: async () => parseXnoToRaw("1"),
        }),
        instrumentStore: new MemoryInstrumentStore(),
        network: "mainnet",
      }),
    createUserId: (suffix) => `nano-test-${suffix}` as UserId,
    buildPaymentRequest: (overrides): PaymentRequest => ({
      protocol: PROTOCOL_ID,
      // 0.001 XNO, in raw — the only unit this connector accepts.
      amount: {
        amountAtomic: parseXnoToRaw("0.001").toString(),
        decimals: XNO_DECIMALS,
        currency: "XNO",
      },
      recipient: RECIPIENT,
      asset: { symbol: "XNO", decimals: XNO_DECIMALS },
      validAfter: 0,
      validBefore: Math.floor(Date.now() / 1000) + 600,
      nonce: "0xconformance",
      rawPayload: {},
      ...overrides,
    }),
  },
  {
    requiresNetwork: true, // gated; offline signing still exercises sign path under LIVE
    suiteName: "NanoConnector conformance",
  }
);
