import { getAddress, keccak256, toHex, type Address, type Hex } from "viem";

import type { ChainReader } from "../src/chainReader.js";
import { SendRefused, type Fees, type MintChain, type MintFound, type MintReceipt, type SignedTransaction } from "../src/mintChain.js";
import type { CommitInput, MintRecord, MintStore } from "../src/mintStore.js";

/// A chain small enough to read in one sitting, standing in for a node behind
///  both the mint chain and the ownership reader. It keeps blocks of
///  transactions and derives everything else (who owns what, which nonces are
///  consumed, every receipt) by replaying them, so a reorganization is just a
///  different list of blocks.
///
///  What a test can make it do:
///   - `holdMints`: a mint sent while this is on stays pending (it offers too
///     little to be included); a cancellation at the same nonce still lands.
///   - `dropPool()`: the node forgets what it was holding.
///   - `revertMints`: mints included while this is on revert.
///   - `soldOut`: the Contract would refuse a mint, and the estimate says so.
///   - `reorganize(depth, reorder)`: the last `depth` blocks are replaced by
///     blocks holding the same transactions in another order.
///   - `lag`: the node answers this many blocks behind the head.
///   - `keepState`: the node answers state reads only this many blocks back.
///   - `failReads(true)`: every call throws.
///   - `failReceipts`: only the receipt read throws.
///   - `hideReceipts`: the receipt read answers "none" for everything, as a
///     receipt index that trails the chain does.
///   - `failLogs`: the search of the Contract's mint logs throws.
///   - `holdCancels`: a cancellation sent while this is on stays pending too.
///   - `refuseSends`: the node definitely refuses every transaction (the
///     minter cannot pay).
///   - `mintFromElsewhere`, `useMinterNonce`, `transfer`: things that happen
///     on the chain outside this server's record.
///   - `baseFeePerGas`: the base fee of every block (1 gwei unless set).
///   - a clock, passed to the constructor: every block is stamped with the
///     time it is made, so a test can have the chain stop making blocks.
///     Without one, blocks carry no time and the head always reads as new.

interface FakeTx {
  hash: Hex;
  raw: Hex;
  from: Address;
  nonce: bigint;
  kind: "mint" | "cancel" | "other" | "transfer";
  to?: Address;
  tokenId?: string;
  gas: bigint;
  attempt?: number;
  held?: boolean;
  reverts?: boolean;
  doubles?: boolean;
}

interface State {
  counts: Map<Address, bigint>;
  owners: Map<string, Address>;
  receipts: Map<Hex, MintReceipt>;
  mints: Array<MintFound & { to: Address }>;
  nextId: bigint;
}

const TRANSFER_TOPIC: Hex = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const word = (value: bigint | Address): Hex => `0x${BigInt(value).toString(16).padStart(64, "0")}`;

/// The first mint in a block initializes storage the later ones reuse, so it
///  costs more. This is what makes an estimate depend on the order of a block.
export const GAS_FIRST_MINT = 90_000n;
export const GAS_LATER_MINT = 60_000n;

export class FakeMintChain implements MintChain, ChainReader {
  readonly minter = getAddress("0x00000000000000000000000000000000000000a1");
  readonly otherMinter = getAddress("0x00000000000000000000000000000000000000b2");

  holdMints = false;
  revertMints = false;
  /// Mints included while this is on mint two tokens to the account in one
  ///  call, as a Contract whose mint runs code that mints again would.
  doubleMints = false;
  soldOut = false;
  failReceipts = false;
  hideReceipts = false;
  failLogs = false;
  holdCancels = false;
  refuseSends = false;
  /// The node refuses every transaction for offering less than the block's
  ///  base fee.
  refuseFees = false;
  lag = 0;
  keepState = Number.MAX_SAFE_INTEGER;
  /// Every transaction handed to `send`, in order, repeats included.
  sends: FakeTx[] = [];
  /// Called as a transaction is handed over, before the node has it.
  onSend: ((hash: Hex) => Promise<void>) | undefined;
  /// Every block a state read was asked at.
  stateReadsAt: bigint[] = [];
  /// The fees a mint is signed with, and the floor each cancellation was
  ///  asked to outbid.
  feesOffered: Fees = { maxFeePerGas: 25_000_000_000n, maxPriorityFeePerGas: 2_000_000_000n };
  cancelFloors: Array<Fees | undefined> = [];
  /// Every transaction nonce the server said is decided.
  settledNonces: bigint[] = [];
  baseFeePerGas = 1_000_000_000n;

  // blocks[0] is the empty genesis block; blocks[n] holds block n, made at
  // stamps[n] by the clock.
  private blocks: FakeTx[][] = [[]];
  private stamps: number[];
  private pool: FakeTx[] = [];
  private failing = false;
  private elsewhereNonce = 0n;

  constructor(
    private readonly contract: Address,
    private readonly clock?: () => number,
  ) {
    this.stamps = [clock?.() ?? 0];
  }

  // What the server calls.

  async head(): Promise<bigint> {
    return this.nodeHead();
  }

  async latestBlock(): Promise<{ number: bigint; timestampMs: number; baseFeePerGas: bigint }> {
    const head = this.nodeHead();
    return { number: head, timestampMs: this.clock ? this.stamps[Number(head)]! : Number.MAX_SAFE_INTEGER, baseFeePerGas: this.baseFeePerGas };
  }

  async nonceAt(block: bigint): Promise<bigint> {
    return this.stateRead(block).counts.get(this.minter) ?? 0n;
  }

  async ownerOf(_contract: Address, tokenId: string, block?: bigint): Promise<Address | null> {
    return this.stateRead(block ?? this.nodeHead()).owners.get(tokenId) ?? null;
  }

  async estimateMintGas(_to: Address): Promise<bigint | null> {
    this.nodeHead();
    if (this.soldOut) {
      return null;
    }
    // Estimated behind whatever is already waiting to be included.
    return this.pool.some((tx) => tx.kind === "mint" && !tx.held) ? GAS_LATER_MINT : GAS_FIRST_MINT;
  }

  async signMint(to: Address, txNonce: bigint, gas: bigint): Promise<SignedTransaction> {
    return { ...this.sign({ from: this.minter, nonce: txNonce, kind: "mint", to, gas }), fees: this.feesOffered };
  }

  async signCancel(txNonce: bigint, attempt: number, floor?: Fees): Promise<SignedTransaction> {
    this.cancelFloors.push(floor);
    return this.sign({ from: this.minter, nonce: txNonce, kind: "cancel", gas: 21_000n, attempt });
  }

  settled(txNonce: bigint): void {
    this.settledNonces.push(txNonce);
  }

  async send(raw: Hex): Promise<void> {
    this.nodeHead();
    const tx = this.decode(raw);
    if (this.refuseSends) {
      throw new SendRefused("insufficient funds for gas * price + value");
    }
    if (this.refuseFees) {
      throw new SendRefused("max fee per gas less than block base fee", true);
    }
    this.sends.push(tx);
    await this.onSend?.(tx.hash);
    const consumed = this.replay(this.realHead()).counts.get(tx.from) ?? 0n;
    if (this.replay(this.realHead()).receipts.has(tx.hash) || this.pool.some((p) => p.hash === tx.hash)) {
      return;
    }
    if (tx.nonce < consumed) {
      throw new Error("nonce too low");
    }
    this.pool.push({ ...tx, held: (tx.kind === "mint" && this.holdMints) || (tx.kind === "cancel" && this.holdCancels) });
  }

  async receipt(hash: Hex): Promise<MintReceipt | null> {
    if (this.failReceipts) {
      throw new Error("receipt read failed");
    }
    if (this.hideReceipts) {
      return null;
    }
    return this.replay(this.nodeHead()).receipts.get(hash) ?? null;
  }

  async mintsTo(account: Address, fromBlock: bigint, toBlock: bigint): Promise<MintFound[]> {
    if (this.failLogs || toBlock > this.nodeHead()) {
      throw new Error("logs could not be read");
    }
    return this.replay(toBlock)
      .mints.filter((mint) => mint.to === account && mint.blockNumber >= fromBlock)
      .map(({ to: _to, ...found }) => found);
  }

  // What a test calls.

  failReads(failing: boolean): void {
    this.failing = failing;
  }

  realHead(): bigint {
    return BigInt(this.blocks.length - 1);
  }

  /// Mine `count` blocks. Each takes every waiting transaction that can be
  ///  included: its sender's nonces in order, and where two wait at one nonce
  ///  the one sent last (the higher fee), unless `oldestFirst`.
  mine(count = 1, oldestFirst = false): void {
    for (let i = 0; i < count; i += 1) {
      const block: FakeTx[] = [];
      const counts = new Map(this.replay(this.realHead()).counts);
      for (;;) {
        const ready = (tx: FakeTx) => !tx.held && tx.nonce === (counts.get(tx.from) ?? 0n);
        const first = this.pool.find(ready);
        if (!first) {
          break;
        }
        const rivals = this.pool.filter((tx) => ready(tx) && tx.from === first.from);
        const tx = oldestFirst ? first : rivals[rivals.length - 1]!;
        block.push({ ...tx, reverts: tx.kind === "mint" && this.revertMints, doubles: tx.kind === "mint" && this.doubleMints });
        counts.set(tx.from, tx.nonce + 1n);
        // Everything else waiting at that nonce can never be included now.
        this.pool = this.pool.filter((p) => !(p.from === tx.from && p.nonce === tx.nonce));
      }
      this.pushBlock(block);
    }
  }

  private pushBlock(txs: FakeTx[]): void {
    this.blocks.push(txs);
    this.stamps.push(this.clock?.() ?? 0);
  }

  dropPool(): void {
    this.pool = [];
  }

  /// Let a held mint be included after all.
  release(): void {
    this.pool = this.pool.map((tx) => ({ ...tx, held: false }));
  }

  /// Replace the last `depth` blocks: the same transactions, in the order
  ///  `reorder` gives, in the first of the new blocks. The head stays where
  ///  it was.
  reorganize(depth: number, reorder: (txs: FakeTx[]) => FakeTx[]): void {
    const removed = this.blocks.splice(this.blocks.length - depth, depth);
    this.stamps.splice(this.stamps.length - depth, depth);
    this.pushBlock(reorder(removed.flat()));
    for (let i = 1; i < depth; i += 1) {
      this.pushBlock([]);
    }
  }

  /// Another minter, sharing the Contract's counter, mints to `to`. The
  ///  transaction waits to be included like any other.
  mintFromElsewhere(to: Address): void {
    const tx = this.decode(this.sign({ from: this.otherMinter, nonce: this.elsewhereNonce, kind: "mint", to, gas: 200_000n }).raw);
    this.elsewhereNonce += 1n;
    this.pool.push(tx);
  }

  /// The minter account sends `count` transactions that this server never
  ///  recorded (an operator's own), and they are mined. With `mintTo`, each
  ///  is a mint to that account, sent by hand.
  useMinterNonce(count: number, mintTo?: Address): void {
    let nonce = this.replay(this.realHead()).counts.get(this.minter) ?? 0n;
    for (let i = 0; i < count; i += 1) {
      const tx = mintTo === undefined ? { kind: "other" as const, gas: 21_000n } : { kind: "mint" as const, to: mintTo, gas: 200_000n };
      this.pool.push(this.decode(this.sign({ from: this.minter, nonce, ...tx }).raw));
      nonce += 1n;
    }
    this.mine();
  }

  /// The token changes hands, in a block of its own.
  transfer(tokenId: string, to: Address): void {
    this.pushBlock([this.decode(this.sign({ from: to, nonce: 0n, kind: "transfer", to, tokenId, gas: 0n }).raw)]);
  }

  /// The mints the minter account has handed to the node, each counted once.
  mintsSent(): FakeTx[] {
    const seen = new Set<Hex>();
    return this.sends.filter((tx) => tx.kind === "mint" && !seen.has(tx.hash) && seen.add(tx.hash));
  }

  // The node's view.

  private nodeHead(): bigint {
    if (this.failing) {
      throw new Error("rpc unavailable");
    }
    const head = this.realHead() - BigInt(this.lag);
    return head < 0n ? 0n : head;
  }

  private stateRead(block: bigint): State {
    const head = this.nodeHead();
    this.stateReadsAt.push(block);
    if (block > head) {
      throw new Error("header not found");
    }
    if (head - block > BigInt(this.keepState)) {
      throw new Error("missing trie node");
    }
    return this.replay(block);
  }

  private replay(upTo: bigint): State {
    const state: State = { counts: new Map(), owners: new Map(), receipts: new Map(), mints: [], nextId: 0n };
    for (let n = 1; n <= Number(upTo); n += 1) {
      let mintsInBlock = 0;
      for (const tx of this.blocks[n] ?? []) {
        if (tx.kind === "transfer") {
          state.owners.set(tx.tokenId!, tx.to!);
          continue;
        }
        state.counts.set(tx.from, tx.nonce + 1n);
        const receipt: MintReceipt = { status: "success", blockNumber: BigInt(n), logs: [] };
        if (tx.kind === "mint") {
          const needed = mintsInBlock === 0 ? GAS_FIRST_MINT : GAS_LATER_MINT;
          if (tx.reverts || tx.gas < needed) {
            receipt.status = "reverted";
          } else {
            mintsInBlock += 1;
            for (let minted = 0; minted < (tx.doubles ? 2 : 1); minted += 1) {
              state.nextId += 1n;
              state.owners.set(state.nextId.toString(), tx.to!);
              state.mints.push({ to: tx.to!, tokenId: state.nextId.toString(), blockNumber: BigInt(n), transactionHash: tx.hash, from: tx.from, nonce: tx.nonce });
              receipt.logs = [...receipt.logs, { address: this.contract, topics: [TRANSFER_TOPIC, word(0n), word(tx.to!), word(state.nextId)] }];
            }
          }
        }
        state.receipts.set(tx.hash, receipt);
      }
    }
    return state;
  }

  // "Signed bytes" are the transaction's own fields: signing the same thing
  // twice gives the same bytes and the same hash, as a real signer does.
  private sign(tx: Omit<FakeTx, "hash" | "raw">): SignedTransaction {
    const raw = toHex(JSON.stringify({ ...tx, nonce: tx.nonce.toString(), gas: tx.gas.toString() }));
    return { hash: keccak256(raw), raw };
  }

  private decode(raw: Hex): FakeTx {
    const fields = JSON.parse(Buffer.from(raw.slice(2), "hex").toString("utf8")) as Record<string, string | number>;
    return {
      ...(fields as unknown as FakeTx),
      nonce: BigInt(fields.nonce as string),
      gas: BigInt(fields.gas as string),
      hash: keccak256(raw),
      raw,
    };
  }
}

/// A mint store that can be made to fail the ways a real one does.
///   - `throwCommits`, `throwUpdates`: the next so many writes throw, as a
///     store that is down, or a server that dies at that write, would.
///   - `throwOnUpdate`: the update with this number, counted from 1 over the
///     life of the store, throws, and no other does.
///   - `silentUpdates`: every update answers "nothing written" and writes
///     nothing.
///   - `throwReads`: the next so many reads of the records (`get`,
///     `byAccount`) throw.
///
///  `refusedUpdates` counts every update answered "nothing written", silent or
///  honest. A caller that puts the same refused write again and again is cut
///  off with a throw at the fiftieth time, so that it shows up as a count in
///  a failed test, by name, and not as a suite that hangs.
export interface FlakyMintStore extends MintStore {
  throwCommits: number;
  throwUpdates: number;
  throwOnUpdate: number;
  silentUpdates: boolean;
  throwReads: number;
  refusedUpdates: number;
  commits: CommitInput[];
  all(): Promise<MintRecord[]>;
}

export function flaky(inner: MintStore): FlakyMintStore {
  const nonces = new Set<string>();
  const refused = new Map<string, number>();
  let updates = 0;
  const store: FlakyMintStore = {
    ...inner,
    throwCommits: 0,
    throwUpdates: 0,
    throwOnUpdate: 0,
    silentUpdates: false,
    throwReads: 0,
    refusedUpdates: 0,
    commits: [],
    async commit(input) {
      if (store.throwCommits > 0) {
        store.throwCommits -= 1;
        throw new Error("store unavailable");
      }
      store.commits.push(input);
      nonces.add(input.nonce);
      return inner.commit(input);
    },
    async update(nonce, version, patch) {
      updates += 1;
      if (updates === store.throwOnUpdate) {
        throw new Error("store unavailable");
      }
      if (store.throwUpdates > 0) {
        store.throwUpdates -= 1;
        throw new Error("store unavailable");
      }
      const written = store.silentUpdates ? false : await inner.update(nonce, version, patch);
      if (!written) {
        store.refusedUpdates += 1;
        const write = `${nonce}:${version}`;
        refused.set(write, (refused.get(write) ?? 0) + 1);
        if (refused.get(write)! >= 50) {
          throw new Error("the same refused write was put again and again");
        }
      }
      return written;
    },
    async get(nonce) {
      if (store.throwReads > 0) {
        store.throwReads -= 1;
        throw new Error("store unavailable");
      }
      return inner.get(nonce);
    },
    async byAccount(account) {
      if (store.throwReads > 0) {
        store.throwReads -= 1;
        throw new Error("store unavailable");
      }
      return inner.byAccount(account);
    },
    async all() {
      const records: MintRecord[] = [];
      for (const nonce of nonces) {
        const record = await inner.get(nonce);
        if (record) {
          records.push(record);
        }
      }
      return records;
    },
  };
  return store;
}
