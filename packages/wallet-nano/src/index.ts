/**
 * @openagentpay/wallet-nano public entrypoint.
 *
 * Nano (XNO) WalletConnector — the x402 `exact` scheme on a feeless,
 * sub-second, self-custodied rail. Real ed25519-blake2b signing offline; real
 * state-block settlement through the Nano RPC when a submit hook is wired.
 *
 * @license Apache-2.0
 */

export {
  // Wallet layer
  NanoConnector,
  MemoryInstrumentStore,
  // Constants
  PROTOCOL_ID,
  WALLET_PROVIDER_ID,
  NANO_NETWORK,
  NANO_SCHEME,
  XNO_ASSET,
  x402NetworkFor,
  // Types
  type NanoConnectorConfig,
  type NanoNetwork,
  type NanoSigner,
  type InstrumentStore,
} from "./connector.js";

export {
  // Real ed25519-blake2b signer + the RPC settlement leg
  RealNanoSigner,
  createNanoRpcSubmit,
  canonicalTransferDescriptor,
  type NanoRpcSubmitConfig,
  type NanoSubmitContext,
  type NanoSubmitHook,
  type RealNanoSignerConfig,
} from "./real-signer.js";

export {
  // Units — 1 XNO = 10^30 raw
  RAW_PER_XNO,
  XNO_DECIMALS,
  parseRaw,
  parseXnoToRaw,
  formatRawToXno,
  // Address codec
  encodeNanoAddress,
  decodeNanoAddress,
  isValidNanoAddress,
  // Keys
  deriveKeypair,
  generateKeypair,
  keypairFromPrivateKey,
  type NanoKeypair,
  // State blocks
  hashStateBlock,
  linkFromAddress,
  STATE_BLOCK_PREAMBLE,
  ZERO_HASH,
  type NanoStateBlock,
} from "./nano.js";

export { ed25519Blake2b, blake2b256, blake2b512 } from "./ed25519-blake2b.js";
