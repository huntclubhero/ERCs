import { randomBytes } from "node:crypto";
import { getAddress, type Address } from "viem";

import type { ServerConfig } from "./config.js";
import type { BalanceReader } from "./chainReader.js";
import type { PassFormat, PassManifest } from "./passStore.js";
import type { Outcome } from "./repeatStore.js";
import { normalizeTokenId } from "./caip.js";

/// The ERC-1155 binding: what changes when the token is an id with many
///  holders and balances. Everything not restated here applies as it does to
///  an ERC-721 token: the manifest, the challenge, the refusal codes.
///
///   - A pass is bound to a pair, a token id and an account. Two accounts that
///     hold the same id hold two passes, with two sets of acquisition URLs.
///   - An account is entitled when a fresh `balanceOf(account, id)` is at
///     least the minimum holding, for the account the proof names.
///   - An account loses entitlement when its balance of the id falls below
///     the minimum. That is the trigger, and a transfer may or may not cause
///     it: selling one of three at a minimum of one retires nothing.
///   - A pass is dated with the newest block at which its account was read
///     as entitled, by any request. A loss is acted on only when it is read
///     at a block at or after that date. A node that lags answers from the past, and gives the
///     same answer however often it is asked; what it cannot do is answer for
///     a block it has not reached.
///   - The block of the read that retired a pair's pass stays held for the
///     pair. A claim read at an older block is from before a state this
///     server has seen: it issues nothing, and is no verdict on the account.
///
///  Only the gated configuration is built, with one pass per pair and no
///  action links. Per unit passes, delegates, a minimum per id and a
///  transfer watcher are left out.
export interface Erc1155Binding {
  /// The ERC-1155 Contract this server issues passes for, on the configured
  ///  chain.
  contract: Address;
  /// The documented minimum holding: the balance at or above which an
  ///  account is entitled to the pass of an id. One minimum for every id.
  minimumHolding: bigint;
  reader: BalanceReader;
  passes: AccountPassStore;
}

/// What an acquisition URL of this binding resolves to.
export interface AccountPassBinding {
  tokenId: string;
  account: Address;
  format: PassFormat;
}

/// Acquisition URLs issued per pair, and the set of pairs they are issued to.
export interface AccountPassStore {
  /// The manifest of the pair, read as entitled at `block`. An account not in
  ///  the issued set is making its first claim and is issued URLs of its own,
  ///  dated with that block. An account already in the set keeps its URLs,
  ///  and the date moves forward to the newer read. Null, with nothing
  ///  issued, where the account is not in the set and the read is older than
  ///  the read that retired its last pass (`lostAt`).
  claim(tokenId: string, account: Address, block: bigint): PassManifest | null;
  resolve(token: string): AccountPassBinding | null;
  /// The block the pair's pass is dated with, or undefined when the account
  ///  is not in the issued set.
  issuedAt(tokenId: string, account: Address): bigint | undefined;
  /// A later read found the account still entitled: the pass's date moves
  ///  forward to that read's block. Every such read does this, a download as
  ///  well as a claim, so the date is always the newest block at which the
  ///  account was found entitled.
  foundEntitled(tokenId: string, account: Address, block: bigint): void;
  /// Act on a loss of entitlement read at `block`. The pair's URLs are
  ///  retired and the account leaves the issued set only when `block` is at
  ///  or after the block its pass is dated with; an older read changes
  ///  nothing. Returns whether the pass was retired.
  lost(tokenId: string, account: Address, block: bigint): boolean;
  /// The newest block at which a read retired a pass of the pair (`lost`), or
  ///  undefined where none ever did. Kept after the retirement, when the
  ///  account is no longer in the issued set and no other block is held for
  ///  the pair. It only moves forward.
  lostAt(tokenId: string, account: Address): bigint | undefined;
  /// The issued set: every pair with a live pass.
  issued(): Array<{ tokenId: string; account: Address }>;
}

interface AccountPass {
  apple: string;
  google: string;
  issuedAtBlock: bigint;
  updatedAt: number;
}

/// In-memory store, on the same footing as passStore.ts: the URLs are opaque
///  capability handles that resolve on this server, not signed pass files.
export function createAccountPassStore(config: ServerConfig, now: () => number = Date.now): AccountPassStore {
  // "<id>:<account>" -> the pair's live pass. Membership is the issued set.
  const passes = new Map<string, AccountPass>();
  const bindings = new Map<string, AccountPassBinding>();
  // "<id>:<account>" -> the newest block at which a read retired the pair's pass.
  const lostAt = new Map<string, bigint>();
  const key = (tokenId: string, account: Address) => `${normalizeTokenId(tokenId)}:${getAddress(account)}`;

  return {
    claim(tokenId, account, block) {
      const pair = key(tokenId, account);
      let pass = passes.get(pair);
      if (!pass) {
        const retired = lostAt.get(pair);
        if (retired !== undefined && block < retired) {
          return null;
        }
        pass = {
          apple: randomBytes(32).toString("base64url"),
          google: randomBytes(32).toString("base64url"),
          issuedAtBlock: block,
          updatedAt: Math.floor(now() / 1000),
        };
        passes.set(pair, pass);
        bindings.set(pass.apple, { tokenId: normalizeTokenId(tokenId), account: getAddress(account), format: "apple" });
        bindings.set(pass.google, { tokenId: normalizeTokenId(tokenId), account: getAddress(account), format: "google" });
      } else if (block > pass.issuedAtBlock) {
        pass.issuedAtBlock = block;
      }
      return {
        version: 1,
        formats: {
          apple: `${config.baseUrl}/erc1155/passes/apple/${pass.apple}`,
          google: `${config.baseUrl}/erc1155/passes/google/${pass.google}`,
        },
        updatedAt: pass.updatedAt,
      };
    },

    resolve(token) {
      return bindings.get(token) ?? null;
    },

    issuedAt(tokenId, account) {
      return passes.get(key(tokenId, account))?.issuedAtBlock;
    },

    foundEntitled(tokenId, account, block) {
      const pass = passes.get(key(tokenId, account));
      if (pass && block > pass.issuedAtBlock) {
        pass.issuedAtBlock = block;
      }
    },

    lost(tokenId, account, block) {
      const pair = key(tokenId, account);
      const pass = passes.get(pair);
      if (!pass || block < pass.issuedAtBlock) {
        return false;
      }
      // The account held at the block the pass is dated with and does not
      // hold at this later one: the loss happened. Its URLs stop resolving,
      // and if it holds again its next acquisition is a first claim with new
      // URLs, never these.
      bindings.delete(pass.apple);
      bindings.delete(pass.google);
      passes.delete(pair);
      const kept = lostAt.get(pair);
      if (kept === undefined || block > kept) {
        lostAt.set(pair, block);
      }
      return true;
    },

    lostAt(tokenId, account) {
      return lostAt.get(key(tokenId, account));
    },

    issued() {
      return [...passes.keys()].map((pair) => {
        const [tokenId = "", account = ""] = pair.split(":");
        return { tokenId, account: getAddress(account) };
      });
    },
  };
}

/// The fresh entitlement read of this binding: the head is named, the balance
///  is read at it, and the one answer both judges the account and says how
///  new the judgment is. Throws when the read could not be taken.
export async function readHolding(
  binding: Erc1155Binding,
  tokenId: string,
  account: Address,
): Promise<{ entitled: boolean; block: bigint }> {
  const block = await binding.reader.head();
  const balance = await binding.reader.balanceOf(binding.contract, account, tokenId, block);
  return { entitled: balance >= binding.minimumHolding, block };
}

/// Resolve an acquisition URL to its pass, behind the fresh read: "a Pass
///  Issuer in the gated configuration SHOULD take the same read when
///  resolving an acquisition URL to a pass file". The moment a loss is acted
///  on is the read that finds it, whichever request took it.
export async function resolveAccountPass(binding: Erc1155Binding, format: string, token: string): Promise<Outcome> {
  const found = binding.passes.resolve(token);
  if (!found || found.format !== format) {
    return { status: 404, body: { error: "unknown_capability" } };
  }
  let holding: { entitled: boolean; block: bigint };
  try {
    holding = await readHolding(binding, found.tokenId, found.account);
  } catch {
    return { status: 503, body: { error: "read_failed" } };
  }
  // The read was awaited, and another request's read can have retired the
  // pass while it was in flight: the URL is looked up again, and one that is
  // gone answers as any retired URL does.
  if (binding.passes.resolve(token) === null) {
    return { status: 404, body: { error: "unknown_capability" } };
  }
  if (holding.entitled) {
    binding.passes.foundEntitled(found.tokenId, found.account, holding.block);
    return { status: 200, body: { stub: true, format: found.format, tokenId: found.tokenId, account: found.account } };
  }
  // Below the minimum. If the read is at or after the block the pass is dated
  // with, the account lost entitlement and the pass is retired on this very
  // request. If the read is older than the pass, it comes from a node behind
  // the one that admitted the claim, or from a chain that a reorganization
  // cut back: it says nothing about now, retires nothing, and is answered as
  // a read that could not be taken.
  return binding.passes.lost(found.tokenId, found.account, holding.block)
    ? { status: 403, body: { error: "not_owner" } }
    : { status: 503, body: { error: "read_failed" } };
}

/// The holdings check: a fresh read over the accounts passes were issued to.
///  It needs no index of the chain's holders or transfers and survives a
///  missed event. A deployment runs it on a timer, and may run it for the two
///  accounts a `TransferSingle` or `TransferBatch` names. A read that cannot
///  be taken, or that is older than the pass, changes nothing.
export async function checkHoldings(binding: Erc1155Binding): Promise<void> {
  for (const { tokenId, account } of binding.passes.issued()) {
    try {
      const holding = await readHolding(binding, tokenId, account);
      if (holding.entitled) {
        binding.passes.foundEntitled(tokenId, account, holding.block);
      } else {
        binding.passes.lost(tokenId, account, holding.block);
      }
    } catch {
      // Tried again at the next check.
    }
  }
}
