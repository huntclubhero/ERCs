import { isAddressEqual, type Address } from "viem";

import type { ServerConfig } from "./config.js";
import { readOwner, type ChainReader } from "./chainReader.js";
import { observeRead, type PassStore, type ActionBinding } from "./passStore.js";

/// One rejection reason per condition of "The capability configuration" that
///  a followed link can fail, plus the fresh read that could not be taken. As
///  with `AuthError`, each maps to a sentence in the standard.
export type CapabilityError =
  | "unknown_capability" // no live link (never minted, rotated away, or not this configuration)
  | "binding_mismatch" // the request names an action other than the one the link is bound to
  | "not_owner" // the fresh read does not name the account the link was issued to
  | "read_failed"; // the fresh ownership read could not be taken, or is older than the block held for the account

export interface CapabilityDeps {
  config: ServerConfig;
  chain: ChainReader;
  passStore: PassStore;
}

export type CapabilityResult =
  | { ok: true; binding: ActionBinding; owner: Address }
  | { ok: false; error: CapabilityError };

/// Map each rejection reason to an HTTP status, on the same footing as
///  `statusFor` for the signed path: a link that does not resolve is a 404, a
///  mis-scoped request is a 400, a refused account is a 403 (reserved for the
///  entitlement refusal, as in Gated acquisition), and a read that could not
///  be taken is a 503.
export function capabilityStatusFor(error: CapabilityError): number {
  switch (error) {
    case "unknown_capability":
      return 404;
    case "binding_mismatch":
      return 400;
    case "not_owner":
      return 403;
    case "read_failed":
      return 503;
  }
}

/// Resolve an action link without side effects. Condition (1) of the
///  capability configuration: "the deployment operates the gated
///  configuration". In the public configuration the manifest is public data,
///  so a link derived from it could never carry the possession role; no action
///  link exists there and every capability is unknown. Conditions (2) and (4)
///  fall out of resolution itself: a token that was never minted here, or that
///  rotated away, has no binding.
export function resolveActionLink(capability: string, deps: CapabilityDeps): ActionBinding | null {
  if (deps.config.manifestMode !== "gated") {
    return null;
  }
  return deps.passStore.resolveActionCapability(capability);
}

/// The fresh read behind a capability URL of the gated configuration, an
///  action link or an acquisition URL alike: the current owner must be the
///  account the URL was issued to. The read fails closed either way, and the
///  two failures are told apart as on the signed path: a read that could not
///  be taken is retryable, never a verdict on ownership.
///
///  `issued` looks the capability up: the account its URL is issued to, or
///  null once it no longer resolves. It is asked after the read is back, and
///  never before: the read is awaited, and while it is in flight the token
///  can be sold and the buyer's claim can retire the URL. A request that
///  took its account from before the read would then be served on an answer
///  from before the sale. A URL that is gone by then is `unknown_capability`.
///
///  The read is the observation (`observeRead`). Where it is dated and not
///  older than the pass, and finds the account no longer the owner, that
///  account's URLs and links are retired on this very request. Otherwise the
///  URL that was just refused would answer again if the token came back, with
///  nobody having done anything: the holder stopped guarding the pass when
///  the token left. A read older than the block held is at a lower block
///  than one this server has already read at (a node behind the one it last
///  read through, or a chain that a reorganization cut back): it is no
///  observation and no verdict, so nothing is retired and the answer is
///  `read_failed`, as under the ERC-1155 binding, never `not_owner`, and
///  never a success either, whatever account it finds the owner. A URL
///  issued to no one (minted before any proven claim) authorizes no one.
export async function readForIssuedTo(
  deps: CapabilityDeps,
  tokenId: string,
  issued: () => { issuedTo: Address | undefined } | null,
): Promise<{ ok: true; owner: Address } | { ok: false; error: "unknown_capability" | "not_owner" | "read_failed" }> {
  let owner: Address | null;
  let block: bigint | undefined;
  try {
    ({ owner, block } = await readOwner(deps.chain, deps.config.contract, tokenId));
  } catch {
    return { ok: false, error: "read_failed" };
  }
  // Looked up before this read is applied: a URL that this very read retires
  // is refused as `not_owner`, and only one that was gone already as unknown.
  const live = issued();
  const { older } = observeRead(deps.passStore, tokenId, owner, block);
  if (live === null) {
    return { ok: false, error: "unknown_capability" };
  }
  if (older) {
    return { ok: false, error: "read_failed" };
  }
  if (owner === null || live.issuedTo === undefined || !isAddressEqual(owner, live.issuedTo)) {
    return { ok: false, error: "not_owner" };
  }
  return { ok: true, owner };
}

/// Authorize an action reached through a capability link. This is the weaker
///  configuration the standard permits where the product does not prompt for
///  a per-action signature: the capability URL "MAY stand in for check (1)",
///  and check (2), the fresh entitlement read, "remains in force
///  unconditionally".
///  The steps mirror `authorize` for the signed path, condition by condition.
export async function authorizeCapabilityAction(
  input: { capability: string; requestedAction?: string },
  deps: CapabilityDeps,
): Promise<CapabilityResult> {
  // 1. The link resolves: gated configuration, minted here, not rotated away.
  const binding = resolveActionLink(input.capability, deps);
  if (!binding) {
    return { ok: false, error: "unknown_capability" };
  }

  // 2. Condition (3): "the URL is bound to the specific token and action it
  //    reaches". The binding decides both; a request that names some other
  //    action is refused rather than honored, exactly as a signed proof for
  //    action A cannot be redeemed for action B.
  if (input.requestedAction !== undefined && input.requestedAction !== binding.action) {
    return { ok: false, error: "binding_mismatch" };
  }

  // 3. Condition (5): the fresh on-chain read, at the time of the request.
  //    "Check (2) is never substitutable." The current owner must be the
  //    account the link was issued to. This is what closes the transfer
  //    window for a bearer link: a token sold behind a still-live link stops
  //    acting immediately, before rotation catches up. What this does NOT
  //    close is forwarding under an unchanged owner; that is the residual the
  //    configuration accepts, and rotation on owner request is the holder's
  //    remedy.
  const read = await readForIssuedTo(deps, binding.tokenId, () => resolveActionLink(input.capability, deps));
  if (!read.ok) {
    return read;
  }

  return { ok: true, binding, owner: read.owner };
}
