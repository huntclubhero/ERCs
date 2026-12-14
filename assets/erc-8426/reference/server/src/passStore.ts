import { randomBytes } from "node:crypto";
import { getAddress, isAddressEqual, type Address } from "viem";

import type { ServerConfig } from "./config.js";
import { normalizeTokenId } from "./caip.js";

/// The pass manifest, exactly the shape the standard defines under "Pass
///  manifest": a REQUIRED `version` (the integer 1 for this shape), a
///  REQUIRED `formats` map with at least one platform entry, and an OPTIONAL
///  `updatedAt` Unix timestamp (integer seconds) of the last content change.
export interface PassManifest {
  version: 1;
  formats: {
    apple: string;
    google: string;
  };
  updatedAt: number;
}

/// The platform an acquisition URL delivers a pass for.
export type PassFormat = "apple" | "google";

/// What a capability token currently resolves to, or null once it has rotated
///  away and been invalidated.
export interface CapabilityBinding {
  tokenId: string;
  format: PassFormat;
}

/// What an action capability (a link embedded in an installed pass) resolves
///  to. The capability configuration requires the URL to be "bound to the
///  specific token and action it reaches"; `issuedTo` is the account passes
///  were last issued to when the link was minted, which the fresh entitlement
///  read is compared against when the link is followed.
export interface ActionBinding {
  tokenId: string;
  action: string;
  issuedTo: Address | undefined;
}

export interface PassStore {
  getManifest(tokenId: string): PassManifest;
  resolveCapability(token: string): CapabilityBinding | null;
  /// The action links a pass generator embeds in this token's pass, keyed by
  ///  action: one capability URL per configured action. Minted alongside the
  ///  download capabilities and rotated with them.
  actionLinks(tokenId: string): Record<string, string>;
  resolveActionCapability(token: string): ActionBinding | null;
  /// Rotate every capability for the token (download and action links alike)
  ///  because a transfer was observed, whether by a transfer watcher or at the
  ///  new owner's first claim. The Pass Issuer "MUST rotate acquisition URLs
  ///  upon observing a transfer that leaves the previous owner no longer
  ///  entitled, or upon the new owner's first claim where that claim finds the
  ///  previous owner no longer entitled under the test Gated acquisition
  ///  states, whichever comes first" (Acquisition URLs).
  rotateOnTransfer(tokenId: string): PassManifest;
  /// The same rotation on explicit request of the account the URLs were
  ///  issued to, which under bare `ownerOf` is the owner ("in the capability
  ///  configuration ... it MUST"). Different
  ///  trigger, same effect: a link that leaked while ownership was unchanged,
  ///  the case rotation on transfer cannot reach, stops resolving.
  rotateOnOwnerRequest(tokenId: string): PassManifest;
  /// The account the implementation last issued passes to for this token, or
  ///  undefined before the first issuance. Gated acquisition defines a claim
  ///  by a proven account other than this one as that account's first claim,
  ///  which is what triggers rotation there.
  lastIssuedTo(tokenId: string): Address | undefined;
  /// Record that passes are issued to `account`, on a fresh read that found
  ///  it entitled. `block` is the block of that read, where the reader names
  ///  one: it dates the pass. Where passes are already issued to the same
  ///  account and dated, the date only moves forward, as on any read that
  ///  finds that account entitled (`foundEntitled`): a repeat claim through a
  ///  node behind never makes the pass look older than a read already seen.
  ///  For the same reason the first issuance after a retirement is dated with
  ///  the block kept (`retiredAt`) where its read is from before that block:
  ///  such a read is only acted on where it finds the owner kept with that
  ///  block (`olderThanHeld`), and the pass starts at the newest block at
  ///  which this server has seen that account the owner.
  ///  `byMint` marks the one issuance that is made on a mint proof (First
  ///  issuance at mint) and not on the account's own acquire or rotate proof.
  recordIssuance(tokenId: string, account: Address, read?: { block?: bigint; byMint?: boolean }): void;
  /// Whether passes for the token were ever issued or rotated on this
  ///  account's own acquire or rotate proof. Once they were, a repeat of the
  ///  account's mint request carries no manifest.
  issuedOnProof(tokenId: string, account: Address): boolean;
  /// The block of the read on which the account passes are issued to was last
  ///  found entitled, or undefined where the pass was never dated (issued on a
  ///  read that named no block) or none is issued.
  datedAt(tokenId: string): bigint | undefined;
  /// A later read found the account the passes are issued to still entitled:
  ///  the pass's date moves forward to that read's block.
  foundEntitled(tokenId: string, account: Address, block: bigint): void;
  /// Act on a loss of entitlement that the issuer's own fresh read found at
  ///  `block`: "a read that finds an account in the set no longer entitled to
  ///  the pass is an observation, unless ... the read reflects an earlier
  ///  state of the chain than the one in which it last found that account
  ///  entitled" (Gated acquisition). If the token's passes are issued to
  ///  `account` and the read is at or after the block they are dated with,
  ///  every URL and link of the token is retired and the account leaves the
  ///  record: if it holds again, its next acquisition is a first claim with
  ///  new URLs. The block of the read is kept (`retiredAt`), and with it
  ///  `owner`, the owner that the read found in the account's place (null: it
  ///  found none). A read older than the pass, or a pass that was never
  ///  dated, changes nothing. Returns whether anything was retired.
  retireOnLoss(tokenId: string, account: Address, block: bigint, owner?: Address | null): boolean;
  /// The block kept for the token after a retirement, or undefined where no
  ///  read ever retired its URLs: the block of the read that retired
  ///  (`retireOnLoss`) or, where a later read was kept in its place while the
  ///  passes were issued to no one (`foundAfterRetirement`), the block of
  ///  that read. It is kept when the passes are issued to no one and no other
  ///  block is held for the token, and it only moves forward.
  retiredAt(tokenId: string): bigint | undefined;
  /// The owner that the read at `retiredAt` found: null where it found none,
  ///  undefined where no read ever retired. It is kept with that block and
  ///  moves with it: a read at a later block, or at that very block, is the
  ///  newer one, and what it found replaces what was kept.
  ownerAtRetirement(tokenId: string): Address | null | undefined;
  /// Keep a later read in place of the one kept. While the token's passes
  ///  are issued to no one after a retirement, the block kept and the owner
  ///  kept are the newest state of the chain this server holds for the token,
  ///  and a read at `block` that is not from before the block kept is a newer
  ///  one: its block and `owner`, the owner it found (null: none), are kept
  ///  in their place, whichever request the read was taken for and whichever
  ///  owner it found. Without this the owner that the retiring read found
  ///  would still be served on an earlier read after this server has read a
  ///  later block and found another owner, and an account that held the token
  ///  in between would be served behind a later read that found that owner
  ///  again. A read from before the block kept changes nothing, and nothing
  ///  changes while passes are issued or where no read ever retired.
  foundAfterRetirement(tokenId: string, owner: Address | null, block: bigint): void;
}

/// Whether `block`, the block of a read, is before the block the store holds
///  for the token. The store holds one block for a token, and the account
///  that the read at that block found the owner:
///
///   - Where the token's passes are issued to an account and dated: the date
///     of the pass, and that account. It is the state of the chain "in which
///     it last found that account entitled" (Gated acquisition).
///   - Where they are issued to no one after a retirement: the block kept
///     and the owner kept (`retiredAt`, `ownerAtRetirement`). They are those
///     of the read that retired, or of a later read kept in their place
///     (`foundAfterRetirement`). That block is a state of the chain this
///     server has seen, in which the retired account was no longer the owner.
///
///  A read from before that block was taken at an earlier block than one
///  this server holds, whatever owner it finds, and this server can tell. It
///  comes from a node behind the one the server last read through, or from a
///  chain that a reorganization cut back below that block, and the two are
///  not told apart. A refusal that rests on such a read is no verdict: the
///  account it refuses may have become the owner since (see `observe` in
///  app.ts, and `mintedFor` in mint.ts for the mint challenge endpoint's
///  list).
///
///  False where the two cannot be compared: the read names no block, the
///  pass was never dated, or nothing is issued and nothing was ever retired.
export function beforeHeld(passStore: PassStore, tokenId: string, block: bigint | undefined): boolean {
  if (block === undefined) {
    return false;
  }
  const held = passStore.lastIssuedTo(tokenId) === undefined ? passStore.retiredAt(tokenId) : passStore.datedAt(tokenId);
  return held !== undefined && block < held;
}

/// Whether a read that found `owner` the token's owner at `block` (null: no
///  owner) is older than the block the store holds, and says otherwise than
///  was found there: it is from before that block (`beforeHeld`) and finds
///  another owner than the account held with it, or no owner.
///
///  This server cannot exclude that such a read "reflects an earlier state
///  of the chain" than one it has seen (Gated acquisition): an earlier owner,
///  or the retired account itself, still the owner behind a node that lags.
///  Such a read is no observation of a loss and no verdict on any account.
///  No account is refused on it as `not_owner`, and the account it finds the
///  owner is admitted to nothing on it: the request is answered
///  `read_failed`, as a read that could not be taken is.
///
///  A read from before that block that still finds that account the owner
///  agrees with what was found there, and is not older in this sense. The
///  account is served on it: the holder of a live pass, and after a
///  retirement the owner kept, which would otherwise wait behind every
///  backend one block under the read that is kept. It serves no one else,
///  and is no verdict on anyone else either (`beforeHeld`). A read that
///  finds no owner agrees with nothing, also where the read that is kept
///  found none.
export function olderThanHeld(passStore: PassStore, tokenId: string, owner: Address | null, block: bigint | undefined): boolean {
  if (!beforeHeld(passStore, tokenId, block)) {
    return false;
  }
  const last = passStore.lastIssuedTo(tokenId);
  // The account that the read at the block held found the owner.
  const found = last === undefined ? (passStore.ownerAtRetirement(tokenId) ?? null) : last;
  return owner === null || found === null || !isAddressEqual(owner, found);
}

/// What `observeRead` says of the read it applied, as the store was before
///  the read was applied to it.
export interface Observed {
  /// The read is older than the block held (`olderThanHeld`). Nothing was
  ///  changed on it, and the request that rests on it is answered
  ///  `read_failed`.
  older: boolean;
  /// The read is from before the block held (`beforeHeld`), whether it is
  ///  older or agrees. A refusal that rests on it is no verdict.
  before: boolean;
}

/// Apply what a fresh ownership read found to the token's passes. Every
///  dated ownership read of this server passes through here, whoever's
///  request it was taken for: the proof or link of the account the passes
///  are issued to, another account's proof, a download, the mint answer, or
///  the mint challenge endpoint's read of what an account still holds.
///  Gated acquisition: "a read that finds an account in the set no longer
///  entitled to the pass is an observation", and the sentence does not ask
///  who asked. (Two reads name no block and observe nothing: the one that
///  only keys the repeat store, and the public configuration's read of
///  whether a token exists.)
///
///   - The read finds the account the passes are issued to still the owner:
///     the date of its pass moves forward to the read's block.
///   - It finds another owner, or none, at a block at or after the one held
///     for that account: the loss happened, and the account's URLs and links
///     are retired here, on this very request (`retireOnLoss`). The block
///     and the owner found are kept.
///   - It finds another owner, or none, at a block before the one held
///     (`olderThanHeld`): nothing changes.
///   - The passes are issued to no one: there is no pass to date or retire.
///     After a retirement a read from before the block kept is older than
///     it, unless it finds the owner kept, and changes nothing either way. A
///     read at or after the block kept is the newest state this server has
///     seen for the token: its block and the owner it found are kept in
///     place of the block and the owner kept (`foundAfterRetirement`).
///
///  A read that names no block, and a pass that was never dated, cannot be
///  compared, and change nothing. Returns what the request that rests on the
///  read needs to know of it (`Observed`).
export function observeRead(passStore: PassStore, tokenId: string, owner: Address | null, block: bigint | undefined): Observed {
  // Both are asked of the store as it is before this read is applied to it:
  // a read that the store takes as an observation is at or after the block
  // held then, and a refusal that rests on it is a verdict.
  const observed: Observed = { older: olderThanHeld(passStore, tokenId, owner, block), before: beforeHeld(passStore, tokenId, block) };
  if (observed.older || block === undefined) {
    return observed;
  }
  const last = passStore.lastIssuedTo(tokenId);
  if (last === undefined) {
    passStore.foundAfterRetirement(tokenId, owner, block);
  } else if (owner !== null && isAddressEqual(owner, last)) {
    passStore.foundEntitled(tokenId, last, block);
  } else {
    passStore.retireOnLoss(tokenId, last, block, owner);
  }
  return observed;
}

interface TokenPasses {
  apple: string;
  google: string;
  /// action -> its current capability token.
  actions: Record<string, string>;
  updatedAt: number;
}

/// High-entropy, URL-safe capability token. Unguessable and not derivable from
///  the token id or any public data, per the standard's guidance on capability
///  URLs.
function newCapabilityToken(): string {
  return randomBytes(32).toString("base64url");
}

/// In-memory pass store.
///
///  This is where the standard's platform plumbing is deliberately stubbed. The
///  acquisition URLs are opaque capability handles mapped back to a token on
///  this server; they do NOT point at real signed artifacts. A production store
///  swaps `getManifest` for one that mints a signed Apple `.pkpass` (served as
///  application/vnd.apple.pkpass) and a Save to Google Wallet JWT on demand, and
///  backs the capability map with durable storage. The standard scopes that
///  generation, signing, and delivery out; only discovery and rotation live
///  here.
export function createPassStore(config: ServerConfig, now: () => number = Date.now): PassStore {
  // The acquire and rotate actions always take a signed proof; a capability
  // link for either would let a bearer URL stand in where the standard
  // requires a signature.
  for (const reserved of [config.acquireAction, config.rotateAction]) {
    if (config.capabilityActions.includes(reserved)) {
      throw new Error(`capabilityActions must not include the reserved action "${reserved}"`);
    }
  }

  // tokenId -> its current capability tokens.
  const passesByToken = new Map<string, TokenPasses>();
  // capability token -> what it resolves to. Rotation deletes the old entries,
  // which is what makes a previous owner's URL stop resolving.
  const bindings = new Map<string, CapabilityBinding>();
  // action capability token -> what it resolves to. Rotated with the above.
  const actionBindings = new Map<string, ActionBinding>();
  // tokenId -> the account passes were last issued to (gated configuration).
  const issuedTo = new Map<string, Address>();
  // tokenId -> the block of the newest read that found that account entitled.
  const datedAt = new Map<string, bigint>();
  // tokenId -> the block kept after a retirement: the block of the read that
  // retired, or of a later read kept in its place while nothing was issued.
  const retiredAt = new Map<string, bigint>();
  // tokenId -> the owner that read found (null: none). Set with the block.
  const ownerAtRetirement = new Map<string, Address | null>();
  // "<tokenId>:<account>" for every issuance made on the account's own proof.
  const onProof = new Set<string>();
  // tokenId -> the manifest's `updatedAt`, kept apart from the URLs: it
  // outlives their rotation and their retirement.
  const contentUpdatedAt = new Map<string, number>();

  // Mint fresh capability tokens. `updatedAt` is the manifest's content
  // freshness timestamp and says nothing about acquisition URL validity, so
  // only the first mint for a token stamps the current time: a rotation, and
  // the first claim after a retirement, carry the same value. Action links
  // are bound to the account passes are issued to at this moment, so a link
  // outlives its holder's ownership only until the fresh read notices.
  function mint(tokenId: string): TokenPasses {
    const updatedAt = contentUpdatedAt.get(tokenId) ?? Math.floor(now() / 1000);
    contentUpdatedAt.set(tokenId, updatedAt);
    const apple = newCapabilityToken();
    const google = newCapabilityToken();
    bindings.set(apple, { tokenId, format: "apple" });
    bindings.set(google, { tokenId, format: "google" });
    const actions: Record<string, string> = {};
    for (const action of config.capabilityActions) {
      const token = newCapabilityToken();
      actionBindings.set(token, { tokenId, action, issuedTo: issuedTo.get(tokenId) });
      actions[action] = token;
    }
    const passes: TokenPasses = { apple, google, actions, updatedAt };
    passesByToken.set(tokenId, passes);
    return passes;
  }

  function toManifest(passes: TokenPasses): PassManifest {
    return {
      version: 1,
      formats: {
        apple: `${config.baseUrl}/passes/apple/${passes.apple}`,
        google: `${config.baseUrl}/passes/google/${passes.google}`,
      },
      updatedAt: passes.updatedAt,
    };
  }

  // Invalidate every capability the token currently has, download and action
  // links alike, and mint replacements. A pass held by the previous owner, or
  // a link that leaked, stops resolving. The standard requires this in the
  // gated configuration and RECOMMENDS it wherever a pass exposes action links.
  function rotate(tokenId: string): PassManifest {
    const id = normalizeTokenId(tokenId);
    const previous = passesByToken.get(id);
    if (previous) {
      bindings.delete(previous.apple);
      bindings.delete(previous.google);
      for (const token of Object.values(previous.actions)) {
        actionBindings.delete(token);
      }
    }
    return toManifest(mint(id));
  }

  return {
    getManifest(tokenId) {
      const id = normalizeTokenId(tokenId);
      const passes = passesByToken.get(id) ?? mint(id);
      return toManifest(passes);
    },

    resolveCapability(token) {
      return bindings.get(token) ?? null;
    },

    actionLinks(tokenId) {
      const id = normalizeTokenId(tokenId);
      const passes = passesByToken.get(id) ?? mint(id);
      const links: Record<string, string> = {};
      for (const [action, token] of Object.entries(passes.actions)) {
        links[action] = `${config.baseUrl}/links/${token}`;
      }
      return links;
    },

    resolveActionCapability(token) {
      return actionBindings.get(token) ?? null;
    },

    rotateOnTransfer(tokenId) {
      return rotate(tokenId);
    },

    rotateOnOwnerRequest(tokenId) {
      return rotate(tokenId);
    },

    lastIssuedTo(tokenId) {
      return issuedTo.get(normalizeTokenId(tokenId));
    },

    recordIssuance(tokenId, account, read = {}) {
      const id = normalizeTokenId(tokenId);
      const dated = datedAt.get(id);
      const previous = issuedTo.get(id);
      const same = previous === getAddress(account);
      issuedTo.set(id, getAddress(account));
      if (same && dated !== undefined) {
        if (read.block !== undefined && read.block > dated) {
          datedAt.set(id, read.block);
        }
      } else if (read.block === undefined) {
        datedAt.delete(id);
      } else {
        // The first issuance after a retirement, on a read from before the
        // block that retired: the pass is dated with the block kept, never
        // with the earlier one. What a read older than the block kept was
        // refused before, a read older than this pass is refused now.
        const kept = previous === undefined ? retiredAt.get(id) : undefined;
        datedAt.set(id, kept !== undefined && kept > read.block ? kept : read.block);
      }
      if (!read.byMint) {
        onProof.add(`${id}:${getAddress(account)}`);
      }
    },

    issuedOnProof(tokenId, account) {
      return onProof.has(`${normalizeTokenId(tokenId)}:${getAddress(account)}`);
    },

    datedAt(tokenId) {
      return datedAt.get(normalizeTokenId(tokenId));
    },

    foundEntitled(tokenId, account, block) {
      const id = normalizeTokenId(tokenId);
      const dated = datedAt.get(id);
      if (issuedTo.get(id) === getAddress(account) && dated !== undefined && block > dated) {
        datedAt.set(id, block);
      }
    },

    retireOnLoss(tokenId, account, block, owner = null) {
      const id = normalizeTokenId(tokenId);
      const dated = datedAt.get(id);
      if (issuedTo.get(id) !== getAddress(account) || dated === undefined || block < dated) {
        return false;
      }
      // The account held at the block the pass is dated with and does not
      // hold at this later one: the loss happened. Nothing is minted in
      // place of what is retired; the next claim does that.
      const passes = passesByToken.get(id);
      if (passes) {
        bindings.delete(passes.apple);
        bindings.delete(passes.google);
        for (const token of Object.values(passes.actions)) {
          actionBindings.delete(token);
        }
        passesByToken.delete(id);
      }
      issuedTo.delete(id);
      datedAt.delete(id);
      // The block of this read stays held for the token, with the owner the
      // read found: an earlier owner, or this account, behind a node that has
      // not reached it must not be issued URLs as though nothing had been
      // seen. Only ever forward, the two together. A read at the very block
      // kept is the newer of the two, and what it found replaces what was
      // kept: the account it retires is no longer the one to serve.
      const kept = retiredAt.get(id);
      if (kept === undefined || block >= kept) {
        retiredAt.set(id, block);
        ownerAtRetirement.set(id, owner === null ? null : getAddress(owner));
      }
      return true;
    },

    retiredAt(tokenId) {
      return retiredAt.get(normalizeTokenId(tokenId));
    },

    ownerAtRetirement(tokenId) {
      return ownerAtRetirement.get(normalizeTokenId(tokenId));
    },

    foundAfterRetirement(tokenId, owner, block) {
      const id = normalizeTokenId(tokenId);
      const kept = retiredAt.get(id);
      if (issuedTo.has(id) || kept === undefined || block < kept) {
        return;
      }
      retiredAt.set(id, block);
      ownerAtRetirement.set(id, owner === null ? null : getAddress(owner));
    },
  };
}
