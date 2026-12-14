import { isAddressEqual, type Address, type Hex } from "viem";

import type { ServerConfig } from "./config.js";
import type { NonceStore } from "./nonceStore.js";
import { VerifierUnavailable, type SignatureVerifier } from "./verifiers.js";
import { readOwner, type ChainReader } from "./chainReader.js";
import { assetId, actionUrn, normalizeTokenId, type AssetNamespace } from "./caip.js";
import { parseSiweMessage } from "./siwe.js";

/// One rejection reason per hole the standard's authorization model closes.
///  Each is distinct so a caller (and these tests) can tell exactly which check
///  failed, and so the model stays legible: every reason maps to a sentence in
///  "Authorization of pass-reachable actions".
export type AuthError =
  | "invalid_message" // not a parseable SIWE challenge
  | "domain_mismatch" // verifier identity is not this server
  | "nonce_invalid" // unknown, already spent, or evicted nonce
  | "challenge_expired" // Expiration Time missing or in the past
  | "binding_mismatch" // resources do not bind this exact token and action
  | "signature_invalid" // signature not valid for the claimed account
  | "not_owner" // claimed account is not the current owner (fresh read)
  | "read_failed"; // a read the answer needs (the ownership read, or an ERC-1271 or ERC-6492 signature check) could not be taken

/// What the caller intends to execute, declared independently of the message.
///  The whole point of the binding check is that this target must match what
///  the signed message authorizes: a proof obtained for one action or token
///  cannot be redeemed for another.
export interface AuthorizeTarget {
  chainId: number;
  contract: Address;
  tokenId: string;
  action: string;
  /// The CAIP-19 namespace the token is named under; ERC-721 when omitted.
  namespace?: AssetNamespace;
}

export interface AuthorizeInput {
  message: string;
  signature: Hex;
  target: AuthorizeTarget;
  /// The documented entitlement, where it is not bare `ownerOf` equality
  ///  (Extended entitlement; the ERC-1155 binding, whose entitlement is a
  ///  balance). It takes the place of the `ownerOf` read in step 7 and is held
  ///  to the same rule: read at the time of the request, and thrown from only
  ///  when no answer could be obtained.
  entitled?: (account: Address) => Promise<boolean>;
}

export interface AuthorizeDeps {
  config: ServerConfig;
  nonces: NonceStore;
  verifier: SignatureVerifier;
  chain: ChainReader;
  /// Present when this server serves the mint endpoint of First issuance at
  ///  mint. Only then is `mint` the name of that action; without it the name
  ///  is an issuer's to use like any other.
  mint?: object;
  /// Injectable clock (epoch milliseconds) so tests can advance time.
  now?: () => number;
}

/// `block` is the block the fresh read was taken at, where the reader names
///  one. A `not_owner` refusal of the `ownerOf` read carries the claimed
///  account, the owner the read found (null: none) and that block too, so
///  the caller can act on what the read observed, about the claimed account
///  or about any other.
export type AuthorizeResult =
  | { ok: true; account: Address; block?: bigint }
  | { ok: false; error: AuthError; account?: Address; owner?: Address | null; block?: bigint };

/// Map each rejection reason to an HTTP status: malformed or mis-scoped input
///  is a 400, a failed possession or freshness check is 401, a valid proof
///  from someone who is not the owner is a 403, and a fresh read that could
///  not be taken is a 503. The 403 is reserved for the entitlement refusal
///  (Gated acquisition), so a read failure never borrows it.
export function statusFor(error: AuthError): number {
  switch (error) {
    case "invalid_message":
    case "domain_mismatch":
    case "binding_mismatch":
      return 400;
    case "nonce_invalid":
    case "challenge_expired":
    case "signature_invalid":
      return 401;
    case "not_owner":
      return 403;
    case "read_failed":
      return 503;
  }
}

/// Run the standard's two-check authorization, in the order the specification
///  lists. The nonce is consumed before the later checks run, so a single
///  presentation spends it whether or not the rest succeeds: a failed attempt
///  cannot be retried with the same nonce.
/// Hard ceiling on a presented message, in characters, checked before parsing.
export const MAX_MESSAGE_CHARS = 4096;

export async function authorize(input: AuthorizeInput, deps: AuthorizeDeps): Promise<AuthorizeResult> {
  const nowMs = (deps.now ?? Date.now)();
  const { config } = deps;
  const target: AuthorizeTarget = { ...input.target, tokenId: normalizeTokenId(input.target.tokenId) };

  // 0. Size before parse. The SIWE parser is quadratic on a message made of
  //    repeated "URI: " with no newline, and it runs before the nonce is looked
  //    up, so an anonymous caller could spend that CPU. A challenge this server
  //    issues is under 2 KiB; anything past the cap is refused unread.
  if (input.message.length > MAX_MESSAGE_CHARS) return { ok: false, error: "invalid_message" };

  // 1. The message parses as a SIWE challenge carrying the fields the standard
  //    mandates. Expiration is checked in step 4, where the spec orders it.
  const parsed = parseSiweMessage(input.message);
  const resources = parsed.resources ?? [];
  if (!parsed.domain || !parsed.address || !parsed.nonce || parsed.chainId === undefined || resources.length === 0) {
    return { ok: false, error: "invalid_message" };
  }

  // 2. The verifier identity (the SIWE domain) is this server. This keeps a
  //    challenge signed for one issuer from being redeemed at another.
  if (parsed.domain !== config.domain) {
    return { ok: false, error: "domain_mismatch" };
  }

  //    Where this server serves a mint endpoint, a proof for the mint action
  //    names an action no token endpoint serves, and is never matched to a
  //    token, whatever token the request names: "every endpoint that serves a
  //    token, the manifest endpoint and every action endpoint, MUST refuse it,
  //    as `binding_mismatch`" (First issuance at mint). It is refused here,
  //    before the nonce store, so the refusal is the listed one.
  if (deps.mint && resources[1] === actionUrn(config.mintAction)) {
    return { ok: false, error: "binding_mismatch" };
  }

  // 3. The nonce exists, is unexpired, and is consumed atomically. A replay
  //    finds the nonce already spent.
  if (!deps.nonces.consume(parsed.nonce, nowMs)) {
    return { ok: false, error: "nonce_invalid" };
  }

  // 4. The message itself has not expired.
  const expirationMs = parsed.expirationTime ? parsed.expirationTime.getTime() : undefined;
  if (expirationMs === undefined || expirationMs <= nowMs) {
    return { ok: false, error: "challenge_expired" };
  }

  // 5. The resources bind exactly the chain, contract, token, and action being
  //    executed. The CAIP-19 asset id ties the first three together; the action
  //    URN names the fourth. Each has a fixed place in the message (Example
  //    challenge: the token is the first resource, the action the second), so
  //    they are read by position, not searched for: a message that also lists
  //    the expected action somewhere else is a proof for whatever sits in the
  //    action's place. The SIWE Chain ID must agree as well.
  const expectedAsset = assetId(target.chainId, target.contract, target.tokenId, target.namespace);
  const expectedAction = actionUrn(target.action);
  const bound =
    parsed.chainId === target.chainId &&
    resources[0] === expectedAsset &&
    resources[1] === expectedAction;
  if (!bound) {
    return { ok: false, error: "binding_mismatch" };
  }

  // 6. The signature is valid for the claimed account, through a verifier that
  //    supports both EOA and ERC-1271 contract-account signatures. "An
  //    ERC-1271 or ERC-6492 validation is a chain read": a check that could
  //    not be taken (`VerifierUnavailable`) is no verdict, and is refused as
  //    `read_failed`, as the ownership read below is. Any other throw (a
  //    signature of the wrong length, an unrecoverable point) is a signature
  //    the verifier could not decode, refused as a bad signature rather than
  //    surfacing as a crash.
  let signatureValid: boolean;
  try {
    signatureValid = await deps.verifier.verify({
      address: parsed.address,
      message: input.message,
      signature: input.signature,
    });
  } catch (error) {
    if (error instanceof VerifierUnavailable) {
      return { ok: false, error: "read_failed" };
    }
    signatureValid = false;
  }
  if (!signatureValid) {
    return { ok: false, error: "signature_invalid" };
  }

  // 7. A fresh read of ownership at this moment. This is what closes the
  //    transfer window: a token sold after the challenge was issued stops
  //    acting immediately, however many valid-looking passes remain installed.
  //    The read fails closed either way, but the two failures are told apart:
  //    a token with no owner (never minted, or burned) is a refusal of the
  //    claimant, while a read that could not be taken is refused as retryable
  //    and never as "not the owner". No cached or last-known owner is ever
  //    consulted in its place.
  if (input.entitled) {
    try {
      return (await input.entitled(parsed.address)) ? { ok: true, account: parsed.address } : { ok: false, error: "not_owner" };
    } catch {
      return { ok: false, error: "read_failed" };
    }
  }
  let read: { owner: Address | null; block?: bigint };
  try {
    read = await readOwner(deps.chain, target.contract, target.tokenId);
  } catch {
    return { ok: false, error: "read_failed" };
  }
  if (read.owner === null || !isAddressEqual(read.owner, parsed.address)) {
    return { ok: false, error: "not_owner", account: parsed.address, owner: read.owner, block: read.block };
  }

  return { ok: true, account: parsed.address, block: read.block };
}
