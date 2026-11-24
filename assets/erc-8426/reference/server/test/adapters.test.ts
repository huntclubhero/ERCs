import { describe, it, expect } from "vitest";
import { createPublicClient, custom, getAddress, http, HttpRequestError, parseGwei, parseTransaction, TimeoutError, type PublicClient } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";

import { MAX_CANCELLATIONS, MAX_FEE_NONCES_HELD, publicClientMintChain, SendAnswered, SendRefused } from "../src/mintChain.js";
import { publicClientChainReader } from "../src/chainReader.js";
import { publicClientSignatureVerifier, VerifierUnavailable } from "../src/verifiers.js";

/// The production adapters, held to what the fakes promise. The rest of the
///  suite runs against fakes that throw `SendRefused` and
///  `VerifierUnavailable` themselves and answer null only for "no owner" or
///  "the Contract would refuse". These tests put the viem adapters in front
///  of a transport that answers the way nodes answer, and check that they
///  classify the same way: an error from a node is never read as an answer.
///
///  With ANVIL_URL set to a local anvil node, the last group repeats the
///  essentials against a real node; without it that group is skipped.
const CONTRACT = getAddress("0x5F9B5a1cdED9d6B3f5E8a2C47B0e13d6A8F4c2e1");
const minter = privateKeyToAccount(generatePrivateKey());
const holder = privateKeyToAccount(generatePrivateKey());

/// A JSON-RPC error object, as a node returns it.
const rpcError = (code: number, message: string) => Object.assign(new Error(message), { code });

/// A client whose node answers the bookkeeping calls and answers the named
///  methods with the given failure (thrown) or value.
function clientAnswering(answers: Record<string, unknown>): PublicClient {
  return createPublicClient({
    transport: custom(
      {
        async request({ method }: { method: string }) {
          if (method in answers) {
            const answer = answers[method];
            if (answer instanceof Error) {
              throw answer;
            }
            return answer;
          }
          switch (method) {
            case "eth_chainId":
              return "0x1";
            case "eth_blockNumber":
              return "0x64";
            case "eth_getBlockByNumber":
              return { number: "0x64", baseFeePerGas: "0x3b9aca00", timestamp: "0x1", hash: `0x${"11".repeat(32)}`, transactions: [] };
            case "eth_maxPriorityFeePerGas":
            case "eth_gasPrice":
              return "0x3b9aca00";
            case "eth_getTransactionCount":
              return "0x0";
            default:
              throw rpcError(-32601, `unexpected ${method}`);
          }
        },
      },
      { retryCount: 0 },
    ),
  });
}

const thrown = async (run: () => Promise<unknown>): Promise<unknown> => {
  try {
    return { returned: await run() };
  } catch (error) {
    return error;
  }
};

describe("the production mint chain: a send the node refused, in the words nodes use", () => {
  const send = async (answer: unknown) => {
    const chain = publicClientMintChain(clientAnswering({ eth_sendRawTransaction: answer }), minter, CONTRACT, 1);
    const signed = await chain.signMint(holder.address, 0n, 100_000n);
    return thrown(() => chain.send(signed.raw));
  };

  it("raises SendRefused for lack of funds, in geth's wording and in anvil's", async () => {
    expect(await send(rpcError(-32000, "insufficient funds for gas * price + value: balance 0, tx cost 2000000000000000, overshot 2000000000000000"))).toBeInstanceOf(SendRefused);
    expect(await send(rpcError(-32003, "Insufficient funds for gas * price + value"))).toBeInstanceOf(SendRefused);
  });

  it("raises SendRefused for a fee below the block's base fee and for a gas limit no block can hold, and says which was the fee", async () => {
    const fee = await send(rpcError(-32000, "max fee per gas less than block base fee: address 0x00, maxFeePerGas: 1, baseFee: 7"));
    expect(fee).toBeInstanceOf(SendRefused);
    expect((fee as SendRefused).fee).toBe(true);
    const gas = await send(rpcError(-32000, "exceeds block gas limit"));
    expect(gas).toBeInstanceOf(SendRefused);
    expect((gas as SendRefused).fee).toBe(false);
    expect(((await send(rpcError(-32000, "insufficient funds for gas * price + value"))) as SendRefused).fee).toBe(false);
  });

  it("does not call a node error or a lost answer a refusal: it is not known whether a node took the transaction", async () => {
    for (const unknown of [rpcError(-32603, "Internal error"), new HttpRequestError({ url: "http://node", details: "fetch failed" })]) {
      const outcome = await send(unknown);
      expect(outcome).toBeInstanceOf(Error);
      expect(outcome).not.toBeInstanceOf(SendRefused);
      expect(outcome).not.toBeInstanceOf(SendAnswered);
    }
  });

  it("raises SendAnswered where the node answered that it holds or has mined something at that nonce: an answer, never a lost one", async () => {
    for (const words of ["nonce too low: next nonce 5, tx nonce 4", "replacement transaction underpriced", "transaction underpriced"]) {
      const outcome = await send(rpcError(-32000, words));
      expect(outcome).toBeInstanceOf(SendAnswered);
      expect(outcome).not.toBeInstanceOf(SendRefused);
    }
  });

  it("takes a node that already has the transaction as sent", async () => {
    expect(await send(rpcError(-32000, "already known"))).toEqual({ returned: undefined });
  });
});

describe("the production mint chain: the fee ceiling stated as a number", () => {
  // The node estimates a base fee of 1 gwei and a tip of 1 gwei, so a mint
  // offers a little over 2 gwei and each cancellation twice the one before.
  const ceiling = parseGwei("3");
  const chain = publicClientMintChain(clientAnswering({}), minter, CONTRACT, 1, ceiling);
  const fee = async (signed: Promise<{ raw: `0x${string}` }>) => {
    const tx = parseTransaction((await signed).raw);
    return { maxFeePerGas: tx.maxFeePerGas!, maxPriorityFeePerGas: tx.maxPriorityFeePerGas! };
  };

  it("never signs a fee above the ceiling, and signs the last cancellation at the ceiling", async () => {
    const mint = await fee(chain.signMint(holder.address, 0n, 100_000n));
    expect(mint.maxFeePerGas < ceiling).toBe(true);
    for (let attempt = 0; attempt < MAX_CANCELLATIONS; attempt += 1) {
      const cancel = await fee(chain.signCancel(0n, attempt));
      expect(cancel.maxFeePerGas <= ceiling).toBe(true);
      expect(cancel.maxPriorityFeePerGas <= cancel.maxFeePerGas).toBe(true);
    }
    expect((await fee(chain.signCancel(0n, MAX_CANCELLATIONS - 1))).maxFeePerGas).toBe(ceiling);
  });
});

describe("the production mint chain: the head block, read for two stated conditions", () => {
  it("reads the newest block's number, its own time in milliseconds and its base fee in one call, and throws on a node error", async () => {
    const chain = publicClientMintChain(clientAnswering({}), minter, CONTRACT, 1);
    expect(await chain.latestBlock()).toEqual({ number: 100n, timestampMs: 1_000, baseFeePerGas: 1_000_000_000n });
    const failing = publicClientMintChain(clientAnswering({ eth_getBlockByNumber: rpcError(-32603, "Internal error") }), minter, CONTRACT, 1);
    expect(await thrown(() => failing.latestBlock())).toBeInstanceOf(Error);
  });
});

describe("the production mint chain: a later transaction at a nonce outbids what was signed there", () => {
  /// A node whose base fee the test moves.
  function clientWithBaseFee(gwei: { base: bigint }): PublicClient {
    return createPublicClient({
      transport: custom(
        {
          async request({ method }: { method: string }) {
            switch (method) {
              case "eth_chainId":
                return "0x1";
              case "eth_blockNumber":
                return "0x64";
              case "eth_getBlockByNumber":
                return { number: "0x64", baseFeePerGas: `0x${gwei.base.toString(16)}`, timestamp: "0x1", hash: `0x${"11".repeat(32)}`, transactions: [] };
              case "eth_maxPriorityFeePerGas":
              case "eth_gasPrice":
                return "0x3b9aca00";
              default:
                throw rpcError(-32601, `unexpected ${method}`);
            }
          },
        },
        { retryCount: 0 },
      ),
    });
  }
  const fees = (signed: { raw: `0x${string}` }) => {
    const tx = parseTransaction(signed.raw);
    return { maxFeePerGas: tx.maxFeePerGas!, maxPriorityFeePerGas: tx.maxPriorityFeePerGas! };
  };
  const atLeastTenPercentOver = (later: bigint, earlier: bigint) => later * 10n >= earlier * 11n;

  it("offers at least 110% of the mint's fee and tip in the first cancellation after the base fee falls, and records what it signed", async () => {
    const node = { base: parseGwei("20") };
    const chain = publicClientMintChain(clientWithBaseFee(node), minter, CONTRACT, 1, parseGwei("200"));
    const mintSigned = await chain.signMint(holder.address, 0n, 100_000n);
    const mint = fees(mintSigned);
    expect(mintSigned.fees).toEqual(mint);
    node.base = parseGwei("2");
    const cancelSigned = await chain.signCancel(0n, 0);
    const cancel = fees(cancelSigned);
    expect(cancelSigned.fees).toEqual(cancel);
    expect(atLeastTenPercentOver(cancel.maxFeePerGas, mint.maxFeePerGas)).toBe(true);
    expect(atLeastTenPercentOver(cancel.maxPriorityFeePerGas, mint.maxPriorityFeePerGas)).toBe(true);
    // And each later cancellation outbids the one before it.
    node.base = parseGwei("1");
    const next = fees(await chain.signCancel(0n, 1));
    expect(atLeastTenPercentOver(next.maxFeePerGas, cancel.maxFeePerGas)).toBe(true);
  });

  it("signs the mint and every cancellation before the last at no more than ten elevenths of the ceiling, so the last, at the ceiling, outbids every one of them by 10%", async () => {
    // The node's estimate is within 10% of the ceiling (base fee 160 gwei,
    // ceiling 200): a mint at the estimate could not be replaced by a
    // cancellation at the ceiling under a node's 10% price bump.
    const ceiling = parseGwei("200");
    const cap = (ceiling * 10n) / 11n;
    const chain = publicClientMintChain(clientWithBaseFee({ base: parseGwei("160") }), minter, CONTRACT, 1, ceiling);
    const signed = [fees(await chain.signMint(holder.address, 0n, 100_000n))];
    for (let attempt = 0; attempt < MAX_CANCELLATIONS - 1; attempt += 1) {
      signed.push(fees(await chain.signCancel(0n, attempt, signed[signed.length - 1])));
    }
    for (const earlier of signed) {
      expect(earlier.maxFeePerGas <= cap && earlier.maxPriorityFeePerGas <= earlier.maxFeePerGas).toBe(true);
    }
    const last = fees(await chain.signCancel(0n, MAX_CANCELLATIONS - 1, signed[signed.length - 1]));
    expect(last.maxFeePerGas).toBe(ceiling);
    for (const earlier of signed) {
      expect(atLeastTenPercentOver(last.maxFeePerGas, earlier.maxFeePerGas)).toBe(true);
      expect(atLeastTenPercentOver(last.maxPriorityFeePerGas, earlier.maxPriorityFeePerGas)).toBe(true);
    }
  });

  it("keeps the fees it signed at a nonce only until that nonce is decided, and never more than a bounded number of nonces", async () => {
    const chain = publicClientMintChain(clientWithBaseFee({ base: parseGwei("2") }), minter, CONTRACT, 1, parseGwei("200"));
    await chain.signMint(holder.address, 0n, 100_000n);
    await chain.signCancel(0n, 0);
    await chain.signMint(holder.address, 1n, 100_000n);
    expect(chain.feesHeld()).toBe(2);
    chain.settled!(0n);
    expect(chain.feesHeld()).toBe(1);
    chain.settled!(1n);
    expect(chain.feesHeld()).toBe(0);
    // Nonces never reported decided (a restart lost them) are bounded too:
    // the oldest are dropped first, and the record still carries their fees.
    // The bound is the chain's own parameter, MAX_FEE_NONCES_HELD unless
    // given; a small one here keeps the test to a few dozen signatures, so
    // it is fast and never at the mercy of a loaded machine's timeout.
    expect(chain.feeNoncesLimit()).toBe(MAX_FEE_NONCES_HELD);
    const bounded = publicClientMintChain(clientWithBaseFee({ base: parseGwei("2") }), minter, CONTRACT, 1, parseGwei("200"), 1_000n, 8);
    for (let nonce = 0n; nonce < 8n + 50n; nonce += 1n) {
      await bounded.signMint(holder.address, nonce, 100_000n);
      expect(bounded.feesHeld()).toBe(Math.min(Number(nonce) + 1, 8));
    }
    expect([bounded.feeNoncesLimit(), bounded.feesHeld()]).toEqual([8, 8]);
  });

  it("takes the floor from what the record says was signed, so a restarted server still outbids, and never goes over the ceiling", async () => {
    const node = { base: parseGwei("2") };
    const ceiling = parseGwei("50");
    const restarted = publicClientMintChain(clientWithBaseFee(node), minter, CONTRACT, 1, ceiling);
    const signedBefore = { maxFeePerGas: parseGwei("41"), maxPriorityFeePerGas: parseGwei("3") };
    const cancel = fees(await restarted.signCancel(0n, 0, signedBefore));
    expect(atLeastTenPercentOver(cancel.maxFeePerGas, signedBefore.maxFeePerGas)).toBe(true);
    expect(atLeastTenPercentOver(cancel.maxPriorityFeePerGas, signedBefore.maxPriorityFeePerGas)).toBe(true);
    // A cancellation before the last stops at ten elevenths of the ceiling;
    // only the last offers the ceiling itself. A floor of 48 gwei under a
    // ceiling of 50 cannot come from this server's own signing (it never
    // signs more than ten elevenths of the ceiling before the last): it
    // arises only where the ceiling was lowered between restarts, and what
    // the record says was signed under the higher one is the floor.
    const capped = fees(await restarted.signCancel(0n, 1, { maxFeePerGas: parseGwei("48"), maxPriorityFeePerGas: parseGwei("3") }));
    expect(capped.maxFeePerGas).toBe((ceiling * 10n) / 11n);
    expect(fees(await restarted.signCancel(0n, MAX_CANCELLATIONS - 1, { maxFeePerGas: parseGwei("48"), maxPriorityFeePerGas: parseGwei("3") })).maxFeePerGas).toBe(ceiling);
  });
});

describe("the production mint chain: the search of the mint logs under a provider's block range cap", () => {
  it("searches a long range in pieces no wider than the cap, so a long pending record is never 'no answer' for ever", async () => {
    const asked: Array<[bigint, bigint]> = [];
    const client = createPublicClient({
      transport: custom(
        {
          async request({ method, params }: { method: string; params?: unknown }) {
            if (method === "eth_getLogs") {
              const [filter] = params as [{ fromBlock: `0x${string}`; toBlock: `0x${string}` }];
              const from = BigInt(filter.fromBlock);
              const to = BigInt(filter.toBlock);
              // A provider that serves at most 1,000 blocks per call.
              if (to - from + 1n > 1_000n) {
                throw rpcError(-32005, "query exceeds max block range 1000");
              }
              asked.push([from, to]);
              return [];
            }
            if (method === "eth_chainId") {
              return "0x1";
            }
            throw rpcError(-32601, `unexpected ${method}`);
          },
        },
        { retryCount: 0 },
      ),
    });
    const chain = publicClientMintChain(client, minter, CONTRACT, 1);
    expect(await chain.mintsTo(holder.address, 10n, 4_321n)).toEqual([]);
    // Contiguous, covering every block once, none wider than the cap.
    expect(asked[0]![0]).toBe(10n);
    expect(asked[asked.length - 1]![1]).toBe(4_321n);
    for (let i = 0; i < asked.length; i += 1) {
      expect(asked[i]![1] - asked[i]![0] + 1n <= 1_000n).toBe(true);
      if (i > 0) {
        expect(asked[i]![0]).toBe(asked[i - 1]![1] + 1n);
      }
    }
  });
});

describe("the production adapters: a node error is never read as an answer", () => {
  const failures = [rpcError(-32603, "Internal error"), rpcError(-32603, "upstream request timeout"), rpcError(-32000, "header not found"), rpcError(-32005, "rate limit exceeded")];
  const revert = Object.assign(rpcError(3, "execution reverted"), { data: "0x" });

  it("throws from the gas estimate on a node error, and answers null only when the node says the Contract reverted", async () => {
    for (const failure of failures) {
      const chain = publicClientMintChain(clientAnswering({ eth_estimateGas: failure }), minter, CONTRACT, 1);
      expect(await thrown(() => chain.estimateMintGas(holder.address))).toBeInstanceOf(Error);
    }
    for (const reverted of [revert, rpcError(-32000, "execution reverted: sold out")]) {
      const chain = publicClientMintChain(clientAnswering({ eth_estimateGas: reverted }), minter, CONTRACT, 1);
      expect(await chain.estimateMintGas(holder.address)).toBeNull();
    }
  });

  it("throws from the ownership read on a node error, and answers null only when the node says ownerOf reverted", async () => {
    for (const failure of failures) {
      const reader = publicClientChainReader(clientAnswering({ eth_call: failure }));
      expect(await thrown(() => reader.ownerOf(CONTRACT, "1", 100n))).toBeInstanceOf(Error);
    }
    expect(await publicClientChainReader(clientAnswering({ eth_call: revert })).ownerOf(CONTRACT, "1", 100n)).toBeNull();
  });

  it("names the sender and the transaction nonce of every mint it finds in the Contract's logs, and throws where the transaction cannot be read", async () => {
    const word = (value: string | bigint) => `0x${BigInt(value).toString(16).padStart(64, "0")}`;
    const hash = `0x${"33".repeat(32)}`;
    const log = {
      address: CONTRACT,
      topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", word(0n), word(holder.address), word(7n)],
      data: "0x",
      blockNumber: "0x5",
      blockHash: `0x${"44".repeat(32)}`,
      transactionHash: hash,
      transactionIndex: "0x0",
      logIndex: "0x0",
      removed: false,
    };
    const tx = { hash, from: minter.address, nonce: "0x9", to: CONTRACT, blockNumber: "0x5", blockHash: log.blockHash, transactionIndex: "0x0", input: "0x", value: "0x0", gas: "0x5208", gasPrice: "0x1", type: "0x0", v: "0x1b", r: word(1n), s: word(1n) };
    const found = publicClientMintChain(clientAnswering({ eth_getLogs: [log], eth_getTransactionByHash: tx }), minter, CONTRACT, 1);
    expect(await found.mintsTo(holder.address, 1n, 5n)).toEqual([{ tokenId: "7", blockNumber: 5n, transactionHash: hash, from: minter.address, nonce: 9n }]);
    const failing = publicClientMintChain(clientAnswering({ eth_getLogs: [log], eth_getTransactionByHash: rpcError(-32603, "Internal error") }), minter, CONTRACT, 1);
    expect(await thrown(() => failing.mintsTo(holder.address, 1n, 5n))).toBeInstanceOf(Error);
  });

  it("throws from the receipt read on a node error, and answers null only when the node says there is no receipt", async () => {
    const hash = `0x${"22".repeat(32)}` as const;
    const failing = publicClientMintChain(clientAnswering({ eth_getTransactionReceipt: rpcError(-32603, "Internal error") }), minter, CONTRACT, 1);
    expect(await thrown(() => failing.receipt(hash))).toBeInstanceOf(Error);
    const none = publicClientMintChain(clientAnswering({ eth_getTransactionReceipt: null }), minter, CONTRACT, 1);
    expect(await none.receipt(hash)).toBeNull();
  });
});

describe("the production verifier: a check that could not be taken is not a signature that did not verify", () => {
  const message = "hello";
  const contractSignature = `0x${"ab".repeat(96)}` as const;
  const verify = (answers: Record<string, unknown>, signature: `0x${string}` = contractSignature) =>
    thrown(() => publicClientSignatureVerifier(clientAnswering(answers)).verify({ address: holder.address, message, signature }));

  it("raises VerifierUnavailable when the validation call gets no answer, times out, or meets a node error", async () => {
    for (const failure of [
      new HttpRequestError({ url: "http://node", details: "fetch failed" }),
      new TimeoutError({ body: {}, url: "http://node" }),
      rpcError(-32603, "Internal error"),
      rpcError(-32005, "rate limit exceeded"),
    ]) {
      expect(await verify({ eth_call: failure })).toBeInstanceOf(VerifierUnavailable);
    }
  });

  it("answers false when the chain answered and the answer is no", async () => {
    expect(await verify({ eth_call: "0x00" })).toEqual({ returned: false });
    expect(await verify({ eth_call: Object.assign(rpcError(3, "execution reverted"), { data: "0x" }) })).toEqual({ returned: false });
  });

  it("answers true when the chain answered yes", async () => {
    expect(await verify({ eth_call: "0x01" })).toEqual({ returned: true });
  });

  it("accepts a signature the account's own key produced without asking the chain", async () => {
    const signature = await holder.signMessage({ message });
    expect(await verify({ eth_call: rpcError(-32603, "Internal error") }, signature)).toEqual({ returned: true });
  });
});

describe.skipIf(!process.env.ANVIL_URL)("the production adapters against a real anvil node (ANVIL_URL)", () => {
  const client = () => createPublicClient({ transport: http(process.env.ANVIL_URL, { retryCount: 0 }) });

  it("reads the head block with a time near the wall clock and a base fee", async () => {
    const chain = publicClientMintChain(client(), privateKeyToAccount(generatePrivateKey()), CONTRACT, await client().getChainId());
    const head = await chain.latestBlock();
    expect(head.number >= 0n && head.baseFeePerGas !== undefined).toBe(true);
    expect(Math.abs(Date.now() - head.timestampMs) < 24 * 3600 * 1000).toBe(true);
  });

  it("raises SendRefused for a mint sent from a minter with no funds", async () => {
    const chain = publicClientMintChain(client(), minter, CONTRACT, await client().getChainId());
    const signed = await chain.signMint(holder.address, 0n, 100_000n);
    expect(await thrown(() => chain.send(signed.raw))).toBeInstanceOf(SendRefused);
  });

  it("answers null for the owner of a token that does not exist, and for a mint the Contract refuses (ANVIL_CONTRACT)", async () => {
    const contract = getAddress(process.env.ANVIL_CONTRACT ?? CONTRACT);
    expect(await publicClientChainReader(client()).ownerOf(contract, "999999")).toBeNull();
    // The reference Contract mints for its owner only, and this minter is not it.
    const chain = publicClientMintChain(client(), minter, contract, await client().getChainId());
    expect(await chain.estimateMintGas(holder.address)).toBeNull();
  });

  it("answers false for a signature a deployed contract does not validate", async () => {
    const contract = getAddress(process.env.ANVIL_CONTRACT ?? CONTRACT);
    const verifier = publicClientSignatureVerifier(client());
    expect(await verifier.verify({ address: contract, message: "hello", signature: `0x${"ab".repeat(65)}` })).toBe(false);
  });
});
