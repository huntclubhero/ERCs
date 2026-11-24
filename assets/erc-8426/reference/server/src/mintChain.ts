import {
  encodeFunctionData,
  getAddress,
  keccak256,
  parseAbiItem,
  parseGwei,
  TransactionReceiptNotFoundError,
  zeroAddress,
  type Address,
  type Hex,
  type LocalAccount,
  type PublicClient,
} from "viem";

import { isRevert } from "./chainReader.js";
import { defaultConfig, MAX_CANCELLATIONS } from "./config.js";

/// The chain as the mint endpoint sees it (First issuance at mint).
///
///  The exchange exists only where the Pass Issuer itself sends the mint, so
///  the server needs a way to sign one, send it, and read what became of it.
///  This interface is that way and nothing more, isolated like `ChainReader`
///  so the suite runs against a fake chain and no node. Everything that
///  decides anything lives in mint.ts: which transaction nonce a mint takes,
///  that every hash is on record before it is sent, when a mint is cancelled,
///  and what the chain shows the outcome to be.
///
///  It is written for an externally owned minter account, whose transactions
///  are numbered by one transaction nonce. A smart account behind a bundler
///  fits the same shape (the nonce is the sequence under its key, the hash is
///  the UserOperation hash, and `receipt` returns the logs of its own
///  UserOperation), and is not built here.
export interface SignedTransaction {
  /// The hash the transaction is found by once sent.
  hash: Hex;
  /// The signed bytes, kept so the very same transaction can be sent again.
  raw: Hex;
  /// The fee per gas and the tip the transaction offers, where the signer
  ///  sets them. Kept on the record, so that whatever is signed later at the
  ///  same transaction nonce outbids it, after a restart too.
  fees?: Fees;
}

/// What a transaction offers per gas (EIP-1559).
export interface Fees {
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

export interface MintLog {
  address: Address;
  topics: readonly Hex[];
}

/// What became of one transaction of the minter's: the logs are those of the
///  server's own call and nothing else.
export interface MintReceipt {
  status: "success" | "reverted";
  blockNumber: bigint;
  logs: readonly MintLog[];
}

export interface MintChain {
  /// The account every mint is sent from.
  readonly minter: Address;
  /// The newest block the node has.
  head(): Promise<bigint>;
  /// The newest block the node has, with the time it was made (its own
  ///  timestamp, in milliseconds) and its base fee per gas where the chain
  ///  has one: what tells, directly, whether the chain is making blocks and
  ///  whether the fee is above the ceiling.
  latestBlock(): Promise<LatestBlock>;
  /// How many of the minter's transactions are mined as of `block`: the next
  ///  transaction nonce to be consumed. This is the only count of the
  ///  minter's nonce there is; the server stores none.
  nonceAt(block: bigint): Promise<bigint>;
  /// The gas a mint to `to` would use as the chain stands, or null when the
  ///  Contract would refuse it (sold out, paused). Throws when it could not
  ///  be told.
  estimateMintGas(to: Address): Promise<bigint | null>;
  /// Sign the mint of one token to `to` at this transaction nonce with this
  ///  gas limit. Sends nothing.
  signMint(to: Address, txNonce: bigint, gas: bigint): Promise<SignedTransaction>;
  /// Sign a transaction at this transaction nonce that mints nothing and only
  ///  uses the nonce up. `attempt` counts the cancellations already signed for
  ///  it; each one offers a higher fee than the last. `floor` is the highest
  ///  fee and tip the record says were signed at this nonce: the
  ///  cancellation offers at least 110% of each (what a node asks of a
  ///  replacement), and never more than the fee ceiling; every one but the
  ///  last, like the mint, never more than ten elevenths of it, so the last,
  ///  at the ceiling, outbids all of them. Where a floor is already at that
  ///  cap, a cancellation before the last cannot outbid it and the node
  ///  answers "replacement transaction underpriced"; the last still can.
  ///  Sends nothing.
  signCancel(txNonce: bigint, attempt: number, floor?: Fees): Promise<SignedTransaction>;
  /// The outcome at this transaction nonce is decided: nothing kept for it
  ///  (the fees signed there) is needed any more. Optional.
  settled?(txNonce: bigint): void;
  /// Hand the signed bytes to the node. Sending bytes the node already has is
  ///  harmless. Throws `SendRefused` when the node definitely did not take
  ///  them, `SendAnswered` when it answered that it holds or has mined
  ///  another transaction at that nonce; any other throw means the node did
  ///  not answer, and it is not known whether a node took them.
  send(raw: Hex): Promise<void>;
  /// The outcome of the transaction with this hash, or null while it is not
  ///  mined. Null is an answer: the node was asked and has no receipt. A read
  ///  that could not be taken throws, and is never reported as null.
  receipt(hash: Hex): Promise<MintReceipt | null>;
  /// Every mint the Contract made to `account` (an ERC-721 `Transfer` from
  ///  the zero address) in the blocks `fromBlock` to `toBlock`, both included,
  ///  whoever sent it, each with the transaction that made it: its hash, its
  ///  sender and its transaction nonce, so the caller can take only a mint
  ///  sent by the minting account at the nonce it is looking for. Asked only
  ///  where the mint's transaction nonce was consumed and no transaction on
  ///  the record is found to have consumed it. Throws when the logs, or the
  ///  transaction behind one of them, cannot be read.
  mintsTo(account: Address, fromBlock: bigint, toBlock: bigint): Promise<MintFound[]>;
}

/// The newest block, as `latestBlock` reads it.
export interface LatestBlock {
  number: bigint;
  timestampMs: number;
  baseFeePerGas?: bigint;
}

/// A mint found in the Contract's logs, with the transaction that made it.
export interface MintFound {
  tokenId: string;
  blockNumber: bigint;
  transactionHash: Hex;
  from: Address;
  nonce: bigint;
}

/// Thrown by `send` when the node definitely refused the transaction, for
///  example because the minter cannot pay for it. Nothing was sent, but that
///  node has seen the signed bytes and may pass them on, so the mint stays
///  pending and its documented time runs: once the minter can send, what is
///  on record at that transaction nonce goes out (the mint, or once its time
///  has come a cancellation). An empty minter is not a stated
///  condition of the documented time; the issuer keeps its minter funded.
///  `fee` says the node refused it for offering less than the block's base
///  fee: where what was refused already offers the fee ceiling, the fee is
///  above the ceiling, which is a stated condition.
export class SendRefused extends Error {
  constructor(
    message: string,
    readonly fee = false,
  ) {
    super(message);
    this.name = "SendRefused";
  }
}

/// Thrown by `send` when the node answered that it did not take the bytes
///  because it holds, or has mined, another transaction at that nonce: "nonce
///  too low" (the nonce is consumed), "replacement transaction underpriced"
///  (something of ours offering more is on its way). The node answered, so
///  this is no stated condition of the documented time and never makes the
///  pending answer say `delayed`; what consumed the nonce is read from the
///  chain as always. ("already known" says the node has these very bytes:
///  `send` takes that as sent.)
export class SendAnswered extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SendAnswered";
  }
}

/// The words of a node that answered a send without taking it, for a reason
///  that is an answer: it holds or has mined something at that nonce, or it
///  has these very bytes.
const ANSWERED = /nonce too low|transaction underpriced|already known|known transaction|already imported/i;

/// Whether a send that threw was answered by the node (`SendAnswered`, or a
///  thrown error in the words a node uses for it), as against a send that got
///  no answer. A `SendRefused` is an answer too, and is told apart first.
export function sendWasAnswered(error: unknown): boolean {
  return error instanceof SendAnswered || ANSWERED.test(nodeSaid(error));
}

/// Most transaction nonces whose signed fees the production mint chain keeps
///  in process. The record carries the same fees, so dropping the oldest
///  (a nonce whose decision this process never heard of, after a restart for
///  example) loses nothing a cancellation needs.
export const MAX_FEE_NONCES_HELD = 1024;

/// Most cancellations ever signed for one transaction nonce (config.ts).
export { MAX_CANCELLATIONS };

/// topic0 of ERC-721 `Transfer(address,address,uint256)`.
const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const ZERO_TOPIC = `0x${"0".repeat(64)}`;

/// Every token id a receipt shows was minted to `account`: "A mint is an
///  ERC-721 `Transfer` from the zero address, from the Contract the challenge
///  names, to the account stored with the challenge nonce." None is
///  `not_minted`; exactly one is the token of the request; more than one
///  resolves nothing and is `already_minted` with every one of them. Only the
///  logs of the server's own call are in the receipt, so nothing another
///  party minted is counted. A revert minted nothing.
export function mintedTokenIds(receipt: MintReceipt, contract: Address, account: Address): string[] {
  if (receipt.status !== "success") {
    return [];
  }
  const to = `0x${account.slice(2).toLowerCase().padStart(64, "0")}`;
  const mints = receipt.logs.filter(
    (log) =>
      getAddress(log.address) === getAddress(contract) &&
      log.topics.length === 4 &&
      log.topics[0] === TRANSFER_TOPIC &&
      log.topics[1] === ZERO_TOPIC &&
      log.topics[2]?.toLowerCase() === to,
  );
  return mints.map((log) => BigInt(log.topics[3]!).toString());
}

const TRANSFER_EVENT = parseAbiItem("event Transfer(address indexed from, address indexed to, uint256 indexed tokenId)");

/// What a node says when it refuses a transaction outright, so that nothing
///  was sent: the minter cannot pay for it, it offers less than the block's
///  base fee, or it asks for more gas than a block holds. These are the
///  words of geth and of anvil; viem gives a raw send no class of its own for
///  them, so the words are what there is to go by. "nonce too low" and
///  "replacement transaction underpriced" are deliberately not here: they do
///  not say that nothing of ours is on its way (they are `SendAnswered`).
const REFUSED = /insufficient funds|max fee per gas less than block base fee|fee cap less than block base fee|intrinsic gas too low|exceeds block gas limit/i;

/// Of those, the words that say the fee offered is below the block's base fee.
const UNDER_BASE_FEE = /max fee per gas less than block base fee|fee cap less than block base fee/i;

/// What a node says when it already holds the very transaction: it is sent.
const ALREADY_HAS_IT = /already known|known transaction|already imported/i;

/// The node's own words in an error from viem: the innermost message.
function nodeSaid(error: unknown): string {
  let e: unknown = error;
  while (e instanceof Error && e.cause instanceof Error) {
    e = e.cause;
  }
  return e instanceof Error ? e.message : String(e);
}

const MINT_ABI = [
  {
    type: "function",
    name: "mint",
    stateMutability: "nonpayable",
    inputs: [{ name: "to", type: "address" }],
    outputs: [{ name: "tokenId", type: "uint256" }],
  },
] as const;

/// Production mint chain: an externally owned minter over a viem public
///  client, calling `mint(address)` as the reference Contract defines it.
///  Transactions are signed locally and sent raw, so the bytes on record are
///  the bytes that were sent. `test/adapters.test.ts` holds its error
///  handling to what nodes actually answer; the rest of the suite runs
///  against a fake chain.
///
///  Fees: a mint offers what the node estimates at signing time. A
///  cancellation offers twice that, doubled again for each earlier attempt,
///  and never less than 110% of the highest fee and tip already signed at its
///  nonce (from the record, and from what this process signed), so that it
///  outbids what it replaces even after the base fee falls. No transaction
///  ever offers more per gas than `feeCeiling` (the documented
///  `mintFeeCeilingGwei`), and the last cancellation offers exactly that. The
///  mint and every cancellation before the last offer at most ten elevenths
///  of it, so the last always outbids them by the 10% a node asks of a
///  replacement: once it is on its way and still not included, the fee
///  stays above the ceiling or the chain is not including transactions, the
///  two stated conditions it can fail on.
///
///  Logs: the search of the Contract's mint logs asks for at most
///  `logRangeBlocks` blocks at a time (1,000 by default, under the cap common
///  providers put on one query).
export function publicClientMintChain(
  client: PublicClient,
  account: LocalAccount,
  contract: Address,
  chainId: number,
  feeCeiling: bigint = parseGwei(String(defaultConfig().mintFeeCeilingGwei)),
  logRangeBlocks = 1_000n,
  feeNoncesHeld = MAX_FEE_NONCES_HELD,
): MintChain & { feesHeld(): number; feeNoncesLimit(): number } {
  // The highest fee and tip this process has signed at each transaction
  // nonce. The record carries the same (`floor`), which is what counts after
  // a restart. An entry goes once its nonce is decided (`settled`), and the
  // map never holds more than `feeNoncesHeld` nonces (MAX_FEE_NONCES_HELD
  // unless given).
  const signedAt = new Map<bigint, Fees>();
  const lower = (a: bigint, b: bigint) => (a < b ? a : b);
  const higher = (a: bigint, b: bigint) => (a > b ? a : b);
  // 110% of what was signed, rounded up: what a node asks of a replacement.
  const outbid = (fee: bigint) => (fee * 11n + 9n) / 10n;
  // What the mint and every cancellation before the last offer at most: ten
  // elevenths of the ceiling, rounded down, so that the last, at the ceiling
  // itself, is at least 110% of anything signed before it at its nonce, fee
  // and tip alike, and a node that asks that of a replacement takes it.
  const belowLast = (feeCeiling * 10n) / 11n;

  const sign = async (
    tx: { to: Address; data?: Hex; gas: bigint; nonce: bigint },
    feeMultiple: bigint,
    atCeiling = false,
    floor?: Fees,
  ): Promise<SignedTransaction> => {
    const estimate = await client.estimateFeesPerGas();
    const before = [floor, signedAt.get(tx.nonce)].filter((f): f is Fees => f !== undefined);
    const floorFee = before.reduce((most, f) => higher(most, outbid(f.maxFeePerGas)), 0n);
    const floorTip = before.reduce((most, f) => higher(most, outbid(f.maxPriorityFeePerGas)), 0n);
    const maxFeePerGas = atCeiling ? feeCeiling : lower(higher(estimate.maxFeePerGas * feeMultiple, floorFee), belowLast);
    const maxPriorityFeePerGas = lower(higher(estimate.maxPriorityFeePerGas * feeMultiple, floorTip), maxFeePerGas);
    const raw = await account.signTransaction({
      type: "eip1559",
      chainId,
      to: tx.to,
      data: tx.data,
      gas: tx.gas,
      nonce: Number(tx.nonce),
      maxFeePerGas,
      maxPriorityFeePerGas,
    });
    const fees = { maxFeePerGas, maxPriorityFeePerGas };
    const held = signedAt.get(tx.nonce);
    signedAt.set(tx.nonce, held ? { maxFeePerGas: higher(held.maxFeePerGas, maxFeePerGas), maxPriorityFeePerGas: higher(held.maxPriorityFeePerGas, maxPriorityFeePerGas) } : fees);
    while (signedAt.size > feeNoncesHeld) {
      let oldest = tx.nonce;
      for (const nonce of signedAt.keys()) {
        oldest = nonce < oldest ? nonce : oldest;
      }
      signedAt.delete(oldest);
    }
    return { hash: keccak256(raw), raw, fees };
  };

  return {
    minter: account.address,

    settled(txNonce) {
      signedAt.delete(txNonce);
    },

    /// How many nonces' fees are kept in process (for the tests).
    feesHeld() {
      return signedAt.size;
    },

    /// The most nonces whose fees are kept in process (for the tests).
    feeNoncesLimit() {
      return feeNoncesHeld;
    },

    head() {
      return client.getBlockNumber({ cacheTime: 0 });
    },

    async latestBlock() {
      const block = await client.getBlock({ blockTag: "latest" });
      return { number: block.number, timestampMs: Number(block.timestamp) * 1000, baseFeePerGas: block.baseFeePerGas ?? undefined };
    },

    async nonceAt(block) {
      return BigInt(await client.getTransactionCount({ address: account.address, blockNumber: block }));
    },

    async estimateMintGas(to) {
      try {
        return await client.estimateContractGas({
          address: contract,
          abi: MINT_ABI,
          functionName: "mint",
          args: [to],
          account: account.address,
        });
      } catch (error) {
        // A revert is an answer (the Contract would refuse); anything else is
        // a read that could not be taken, and is rethrown (see isRevert).
        if (isRevert(error)) {
          return null;
        }
        throw error;
      }
    },

    signMint(to, txNonce, gas) {
      const data = encodeFunctionData({ abi: MINT_ABI, functionName: "mint", args: [to] });
      return sign({ to: contract, data, gas, nonce: txNonce }, 1n);
    },

    signCancel(txNonce, attempt, floor) {
      // A transfer of nothing to the minter itself.
      return sign({ to: account.address, gas: 21_000n, nonce: txNonce }, 2n ** BigInt(attempt + 1), attempt >= MAX_CANCELLATIONS - 1, floor);
    },

    async send(raw) {
      try {
        await client.sendRawTransaction({ serializedTransaction: raw });
      } catch (error) {
        const said = nodeSaid(error);
        if (ALREADY_HAS_IT.test(said)) {
          return;
        }
        if (REFUSED.test(said)) {
          throw new SendRefused(said, UNDER_BASE_FEE.test(said));
        }
        if (ANSWERED.test(said)) {
          throw new SendAnswered(said);
        }
        throw error;
      }
    },

    async mintsTo(account, fromBlock, toBlock) {
      // In pieces of at most `logRangeBlocks` blocks: providers cap the range
      // of one log query, and the range here grows for as long as the record
      // is pending, so one query over all of it would at some point never be
      // answered, and the mint would stay pending for ever.
      const logs = [];
      for (let from = fromBlock; from <= toBlock; from += logRangeBlocks) {
        const to = from + logRangeBlocks - 1n < toBlock ? from + logRangeBlocks - 1n : toBlock;
        logs.push(
          ...(await client.getLogs({
            address: contract,
            event: TRANSFER_EVENT,
            args: { from: zeroAddress, to: account },
            fromBlock: from,
            toBlock: to,
          })),
        );
      }
      const senders = new Map<Hex, { from: Address; nonce: bigint }>();
      for (const hash of new Set(logs.map((log) => log.transactionHash))) {
        const tx = await client.getTransaction({ hash });
        senders.set(hash, { from: tx.from, nonce: BigInt(tx.nonce) });
      }
      return logs.map((log) => ({
        tokenId: log.args.tokenId!.toString(),
        blockNumber: log.blockNumber,
        transactionHash: log.transactionHash,
        ...senders.get(log.transactionHash)!,
      }));
    },

    async receipt(hash) {
      try {
        const receipt = await client.getTransactionReceipt({ hash });
        return { status: receipt.status, blockNumber: receipt.blockNumber, logs: receipt.logs };
      } catch (error) {
        if (error instanceof TransactionReceiptNotFoundError) {
          return null;
        }
        throw error;
      }
    },
  };
}
