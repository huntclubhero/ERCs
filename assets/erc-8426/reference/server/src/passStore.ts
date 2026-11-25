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
  ///  new URLs. A read older than the pass, or a pass that was never dated,
  ///  changes nothing. Returns whether anything was retired.
  retireOnLoss(tokenId: string, account: Address, block: bigint): boolean;
}

/// Whether a read taken at `block` is older than the block the store holds
///  for `account`: the token's passes are issued to that account, they are
///  dated, and the read is from before that date. Such a read "reflects an
///  earlier state of the chain than the one in which it last found that
///  account entitled" (Gated acquisition): where it finds the account not
///  entitled it is no observation of a loss and no verdict on the account,
///  so the request behind it is answered `read_failed`, as a read that could
///  not be taken is, and never `not_owner`. False where no block is held for
///  the account (nothing is issued to it, or its pass was never dated).
export function olderThanHeld(passStore: PassStore, tokenId: string, account: Address, block: bigint): boolean {
  const last = passStore.lastIssuedTo(tokenId);
  const held = passStore.datedAt(tokenId);
  return last !== undefined && isAddressEqual(last, account) && held !== undefined && block < held;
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
  // "<tokenId>:<account>" for every issuance made on the account's own proof.
  const onProof = new Set<string>();

  // Mint fresh capability tokens. `updatedAt` is the manifest's content
  // freshness timestamp and says nothing about acquisition URL validity, so a
  // rotation passes the previous value through unchanged; only a first mint
  // stamps the current time. Action links are bound to the account passes are
  // issued to at this moment, so a link outlives its holder's ownership only
  // until the fresh read notices.
  function mint(tokenId: string, updatedAt: number = Math.floor(now() / 1000)): TokenPasses {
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
    return toManifest(mint(id, previous?.updatedAt));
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
      const same = issuedTo.get(id) === getAddress(account);
      issuedTo.set(id, getAddress(account));
      if (same && dated !== undefined) {
        if (read.block !== undefined && read.block > dated) {
          datedAt.set(id, read.block);
        }
      } else if (read.block === undefined) {
        datedAt.delete(id);
      } else {
        datedAt.set(id, read.block);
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

    retireOnLoss(tokenId, account, block) {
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
      return true;
    },
  };
}
