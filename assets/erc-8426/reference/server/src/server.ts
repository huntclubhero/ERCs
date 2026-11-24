import { createPublicClient, http, getAddress, isAddressEqual, parseGwei, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";

import { defaultConfig, MINT_LINE_TIMER_SECONDS, mintPendingBoundSeconds, type ManifestMode } from "./config.js";
import { createNonceStore } from "./nonceStore.js";
import { publicClientSignatureVerifier, type SignatureVerifier } from "./verifiers.js";
import { publicClientBalanceReader, publicClientChainReader, type ChainReader } from "./chainReader.js";
import { createPassStore } from "./passStore.js";
import { publicClientMintChain } from "./mintChain.js";
import { createMintStore } from "./mintStore.js";
import { advanceLine } from "./mint.js";
import { checkHoldings, createAccountPassStore } from "./erc1155.js";
import { createApp, type AppDeps } from "./app.js";

/// Bootstrap for running the reference server locally. It wires the production
///  collaborators: a viem public client provides both the ERC-1271-capable
///  signature verifier and the fresh `ownerOf` reader. Configuration comes from
///  the environment, falling back to the values in the spec's worked example.
///
///  Set RPC_URL to a node for the configured chain so that ownership reads and
///  contract-account signature checks resolve. Without it, challenge issuance
///  and public manifests still work; action authorization and gated manifests
///  fail only when they reach the chain, with a message saying to set RPC_URL.
///
///  Two parts are served only when asked for, and both need RPC_URL:
///   - MINTER_KEY (the private key of the account that owns the Contract's
///     `mint`) turns on the mint endpoint of First issuance at mint. Its
///     eligibility rule is one mint per account for the accounts listed in
///     MINT_ALLOWLIST (comma separated); without the list every account is
///     admitted, which is fit for a test network only.
///   - ERC1155_CONTRACT turns on the ERC-1155 binding for that Contract, with
///     ERC1155_MINIMUM as the minimum holding (1 when unset).
function main(): void {
  const config = defaultConfig({
    domain: process.env.DOMAIN ?? undefined,
    chainId: process.env.CHAIN_ID ? Number(process.env.CHAIN_ID) : undefined,
    contract: process.env.CONTRACT ? getAddress(process.env.CONTRACT) : undefined,
    manifestMode: (process.env.MANIFEST_MODE as ManifestMode | undefined) ?? undefined,
    capabilityActions: process.env.CAPABILITY_ACTIONS ? process.env.CAPABILITY_ACTIONS.split(",") : undefined,
  });

  let verifier: SignatureVerifier;
  let chain: ChainReader;
  let mint: AppDeps["mint"];
  let erc1155: AppDeps["erc1155"];
  if (process.env.RPC_URL) {
    const client = createPublicClient({ transport: http(process.env.RPC_URL) });
    verifier = publicClientSignatureVerifier(client);
    chain = publicClientChainReader(client);
    if (process.env.MINTER_KEY) {
      const minter = privateKeyToAccount(process.env.MINTER_KEY as Hex);
      const allowlist = process.env.MINT_ALLOWLIST?.split(",").map((entry) => getAddress(entry.trim()));
      if (!allowlist) {
        console.warn("MINT_ALLOWLIST is not set: the mint endpoint mints once for any account that asks.");
      }
      mint = {
        chain: publicClientMintChain(client, minter, config.contract, config.chainId, parseGwei(String(config.mintFeeCeilingGwei))),
        store: createMintStore(),
        eligible: allowlist && ((account: Address) => allowlist.some((entry) => isAddressEqual(entry, account))),
      };
    }
    if (process.env.ERC1155_CONTRACT) {
      erc1155 = {
        contract: getAddress(process.env.ERC1155_CONTRACT),
        minimumHolding: BigInt(process.env.ERC1155_MINIMUM ?? "1"),
        reader: publicClientBalanceReader(client),
        passes: createAccountPassStore(config),
      };
    }
  } else {
    console.warn("RPC_URL is not set: action authorization and gated manifests will fail until it is.");
    verifier = { verify: () => rpcRequired() };
    chain = { ownerOf: () => rpcRequired() };
  }

  const passStore = createPassStore(config);
  const app = createApp({ config, nonces: createNonceStore(), verifier, chain, passStore, mint, erc1155 });

  // Pending ends within the documented time only if something carries the
  // minter's line forward when no holder asks: a mint that does not land is
  // cancelled, and its outcome is taken from the chain, on this timer. Two of
  // its intervals plus one block gap fit in `mintFirstCancellationSeconds`,
  // which the documented time assumes (config.ts).
  if (mint) {
    const mintDeps = { config, verifier, chain, passStore, mintChain: mint.chain, mintStore: mint.store, eligible: mint.eligible };
    setInterval(() => void advanceLine(mintDeps).catch(() => undefined), MINT_LINE_TIMER_SECONDS * 1000);
  }
  // The holdings check: a fresh read over the accounts passes were issued to.
  if (erc1155) {
    const binding = erc1155;
    setInterval(() => void checkHoldings(binding), 60_000);
  }

  const port = Number(process.env.PORT ?? 8787);
  app.listen(port, () => {
    console.log(`wallet-pass reference server listening on :${port}`);
    console.log(`  domain=${config.domain} chainId=${config.chainId} manifestMode=${config.manifestMode}`);
    if (mint) {
      // The documented time within which pending ends (config.ts).
      console.log(`  mint: pending ends within ${mintPendingBoundSeconds(config)} s (depth ${config.mintDepthBlocks} blocks, fee ceiling ${config.mintFeeCeilingGwei} gwei)`);
    }
  });
}

/// Fail an on-chain operation with a clear reason when no node is configured.
function rpcRequired(): never {
  throw new Error("RPC_URL is required for on-chain reads and contract-account signature checks");
}

main();
