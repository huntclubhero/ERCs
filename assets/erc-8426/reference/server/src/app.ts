import express, { type Express, type Request, type Response, type NextFunction } from "express";
import { getAddress, isAddressEqual, isHex, type Address } from "viem";

import { assertMintTiming, type ServerConfig } from "./config.js";
import type { NonceStore } from "./nonceStore.js";
import type { SignatureVerifier } from "./verifiers.js";
import type { ChainReader } from "./chainReader.js";
import { observeRead, olderThanHeld, type PassStore, type PassFormat } from "./passStore.js";
import { buildChallengeMessage, generateSiweNonce } from "./siwe.js";
import { normalizeTokenId, type AssetNamespace } from "./caip.js";
import { authorize, statusFor, type AuthorizeResult, type AuthorizeTarget } from "./authorize.js";
import { authorizeCapabilityAction, capabilityStatusFor, readForIssuedTo, resolveActionLink } from "./capability.js";
import { executeAction } from "./actions.js";
import { createRepeatStore, requestKey, type Outcome, type RepeatStore } from "./repeatStore.js";
import type { MintChain } from "./mintChain.js";
import type { MintStore } from "./mintStore.js";
import { mintChallenge, mintRequest, type MintDeps } from "./mint.js";
import { readHolding, resolveAccountPass, type Erc1155Binding } from "./erc1155.js";

export interface AppDeps {
  config: ServerConfig;
  nonces: NonceStore;
  verifier: SignatureVerifier;
  chain: ChainReader;
  passStore: PassStore;
  /// Recent outcomes, so an identical repeat is answered with the first
  ///  outcome (see repeatStore.ts). Built from the config window when omitted.
  repeats?: RepeatStore;
  /// First issuance at mint. The subsection is OPTIONAL in the standard, so
  ///  the mint endpoint is served only when a mint chain and a mint store are
  ///  supplied (see mint.ts).
  mint?: { chain: MintChain; store: MintStore; eligible?: MintDeps["eligible"] };
  /// The ERC-1155 binding. Its routes are served only when it is supplied
  ///  (see erc1155.ts).
  erc1155?: Erc1155Binding;
  /// Injectable clock (epoch milliseconds), shared with `authorize` so the
  ///  whole request sees one consistent notion of "now".
  now?: () => number;
}

/// Wrap an async handler so a rejected promise becomes a 500 rather than an
///  unhandled rejection. Express 4 does not await handlers itself.
function wrap(handler: (req: Request, res: Response) => Promise<void>) {
  return (req: Request, res: Response, next: NextFunction) => handler(req, res).catch(next);
}

/// Send a refusal. A 503 means the fresh read could not be taken: the client
///  may retry, and the server never answers from a cached owner instead, so
///  every such refusal carries Retry-After.
function refuse(res: Response, status: number, body: Record<string, unknown>): void {
  if (status === 503) {
    res.set("Retry-After", "5");
  }
  res.status(status).json(body);
}

/// The entitlement a repeat is judged against. A repeat is identical only if
///  the world it would execute in is the same: the fresh read is taken before
///  the repeat store is consulted and its result is part of the key, so a
///  repeat that arrives after an ownership change is a new request and meets
///  the fresh read instead of a recorded success. A read that cannot be taken
///  gets its own tag; the handler then answers read_failed as usual, and the
///  repeat store never records a read_failed outcome (see repeatStore.ts), so
///  no retry can inherit one under this tag.
async function entitlementTag(deps: AppDeps, tokenId: string): Promise<string> {
  try {
    const owner = await deps.chain.ownerOf(deps.config.contract, tokenId);
    return owner === null ? "none" : owner.toLowerCase();
  } catch {
    return "read_failed";
  }
}

/// Apply what the fresh ownership read behind a signed proof found to the
///  token's passes (`observeRead`), whichever account the proof is from. A
///  read that finds the account the passes are issued to still the owner
///  moves its pass's date forward. A read that finds it no longer the owner
///  is the observation of a loss of entitlement (Gated acquisition), and
///  retires the URLs and links issued to that account on this very request:
///  on its own refused proof, on the new owner's proof, on a third account's
///  refused one. Not where the read is older than the block held (see
///  `olderThanHeld`): such a read retires nothing.
///
///  A refusal is no verdict where the read behind it is from before the
///  block held (`beforeHeld`), whatever owner that read finds: also where it
///  agrees with what is held, and the account it finds the owner is served
///  on it. Such a read is at a lower block than one this server has already
///  read at (a node behind the one it last read through, or a chain that a
///  reorganization cut back), and the account it refuses may have become the
///  owner since. So a `not_owner` that rests on it (which says do not retry)
///  becomes `read_failed`, as the ERC-1155 path answers the same read:
///  "Where it can tell that the read is older than that one, it SHOULD answer
///  the request as `read_failed` and not as `not_owner`" (Gated acquisition).
///  That holds for the account the passes are issued to and for any other,
///  and only a refusal on a read at or after the block held is `not_owner`.
///  The nonce is spent either way, before the read, so the retry is a fresh
///  challenge. An account that a read older than the block held finds the
///  owner is admitted to nothing on it: each route tests that where it acts
///  (`olderThanHeld` again). Returns the result to answer with.
///
///  This is the only way this server learns of a loss: it takes no transfer
///  events. A server that does keeps, for each account, the block of the read
///  on which it issued that account's URLs: a transfer at or before that
///  block retires nothing, and a transfer out of the account at a later block
///  that left it no longer entitled at the transfer's block retires its URLs,
///  even where a later read finds it entitled again. Under bare `ownerOf`
///  every transfer out to another account does that; under an extension, or the ERC-1155
///  binding's balance, a read at the transfer's block decides, and where that
///  read cannot be taken the transfer retires nothing.
function observe(passStore: PassStore, tokenId: string, result: AuthorizeResult): AuthorizeResult {
  // Only a result that rests on the ownership read says who the owner is: the
  // proven account where the proof was admitted, and whoever the read found
  // where it was refused as `not_owner`.
  let owner: Address | null;
  if (result.ok) {
    owner = result.account;
  } else if (result.error === "not_owner" && result.owner !== undefined) {
    owner = result.owner;
  } else {
    return result;
  }
  const { before } = observeRead(passStore, tokenId, owner, result.block);
  if (before && !result.ok) {
    return { ok: false, error: "read_failed" };
  }
  return result;
}

/// Build the reference server. Every collaborator is injected so a test can
///  supply an EOA-only verifier and a fake chain reader, and a deployment can
///  supply viem-backed ones, without touching the routes.
export function createApp(deps: AppDeps): Express {
  const { config, passStore } = deps;
  const now = deps.now ?? Date.now;
  const repeats = deps.repeats ?? createRepeatStore(config.repeatWindowSeconds * 1000, now);
  if (deps.mint) {
    // In the public configuration the manifest is served to anyone, so the
    // depth a mint answer waits for and the pickup value that guards it
    // would guard nothing: the URLs they hold back are one GET away.
    if (config.manifestMode !== "gated") {
      throw new Error('the mint endpoint is served only in the gated configuration: set manifestMode to "gated"');
    }
    // The documented time holds only where two steps of the line's timer plus
    // one block gap fit in the time of the first cancellation (config.ts).
    assertMintTiming(config);
    // With a mint endpoint, `mint` names its action and nothing else.
    if (config.capabilityActions.includes(config.mintAction)) {
      throw new Error(`capabilityActions must not include the reserved action "${config.mintAction}"`);
    }
  }
  const app = express();
  // Every answer on a capability link, a refusal included, is served so that
  // the link does not leak: no `Referer` from anything the answer loads or
  // links to, no index entry if it leaks all the same, no copy in a shared
  // cache (Pass Issuer requirements). The three headers are set before the
  // body is read, so that a request whose body cannot be read is answered
  // with them too.
  app.use("/links", (_req, res, next) => {
    res.set({ "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex", "Cache-Control": "no-store" });
    next();
  });
  // An acquisition URL of the gated configuration is a possession proof, and
  // what it yields is the pass of one account: no answer on one, a refusal
  // included, is kept by a cache. Under the ERC-1155 binding every
  // acquisition URL is gated. In the public configuration the URLs of an
  // ERC-721 token are public data, and its answers are left as they are.
  const noStore = (_req: Request, res: Response, next: NextFunction): void => {
    res.set("Cache-Control", "no-store");
    next();
  };
  if (config.manifestMode === "gated") {
    app.use("/passes", noStore);
  }
  app.use("/erc1155/passes", noStore);
  // A proof body carries a short SIWE message and a signature; nothing larger
  // is legitimate, and authorize() caps the message again before parsing. A
  // compressed body is not accepted either: nothing this server reads needs
  // one, inflating is work done for a caller not yet authenticated, and with
  // it off every refusal of the parser carries one of its own types (see
  // `unreadable`).
  app.use(express.json({ limit: "16kb", inflate: false }));

  // Issue a challenge for one (account, token, action) with a fresh single-use
  // nonce and a short expiry. Shared by POST /challenge and the gated
  // manifest's challenge endpoint.
  const issueChallenge = (input: {
    account: Address;
    contract: Address;
    chainId: number;
    tokenId: string;
    namespace?: AssetNamespace;
    action: string;
  }) => {
    const nonce = generateSiweNonce();
    const issuedAt = new Date(now());
    const expirationTime = new Date(now() + config.challengeTtlSeconds * 1000);
    deps.nonces.issue(nonce, now() + config.nonceTtlSeconds * 1000, now());
    const message = buildChallengeMessage({
      domain: config.domain,
      uri: config.uri,
      ...input,
      nonce,
      issuedAt,
      expirationTime,
    });
    return { message, nonce, expiresAt: expirationTime.toISOString() };
  };

  // POST /challenge: issue a Sign-In with Ethereum challenge that binds a
  // token and an action, with a fresh single-use nonce and a short expiry.
  app.post(
    "/challenge",
    wrap(async (req, res) => {
      let account: Address;
      let contract: Address;
      let chainId: number;
      let tokenId: string;
      let action: string;
      try {
        account = getAddress(req.body?.account);
        contract = getAddress(req.body?.contract);
        chainId = Number(req.body?.chainId);
        tokenId = normalizeTokenId(req.body?.tokenId);
        action = String(req.body?.action ?? "");
        if (!Number.isInteger(chainId) || chainId <= 0 || action.length === 0) {
          throw new Error("bad challenge request");
        }
      } catch {
        res.status(400).json({ error: "invalid_request" });
        return;
      }

      res.status(200).json(issueChallenge({ account, contract, chainId, tokenId, action }));
    }),
  );

  // POST /action: redeem a signed challenge to execute an action. The target
  // (what the caller intends to run) is declared here and checked against what
  // the signed message authorizes.
  // Note that the generic challenge endpoint above issues a challenge for any
  // chain, contract, token, and action it is asked for. The floor is enforced
  // where a proof is redeemed, never where a challenge is issued: /action and
  // the gated manifest path check the chain id and contract against this
  // server's configuration, so a challenge for a token this server does not
  // serve is refused when presented, whoever issued it.
  app.post(
    "/action",
    wrap(async (req, res) => {
      const message = req.body?.message;
      const signature = req.body?.signature;
      // The signature must at least be a hex string before it reaches a
      // verifier; its length is the verifier's call (see SignatureVerifier).
      if (typeof message !== "string" || typeof signature !== "string" || !isHex(signature)) {
        res.status(400).json({ error: "invalid_request" });
        return;
      }

      let target: AuthorizeTarget;
      try {
        target = {
          chainId: Number(req.body?.chainId),
          contract: getAddress(req.body?.contract),
          tokenId: normalizeTokenId(req.body?.tokenId),
          action: String(req.body?.action ?? ""),
        };
        if (!Number.isInteger(target.chainId) || target.action.length === 0) {
          throw new Error("bad action request");
        }
      } catch {
        res.status(400).json({ error: "invalid_request" });
        return;
      }

      // The floor's chain id and contract are checked against the verifier's
      // own configuration, never against the request: a caller who could name
      // the chain and contract would have the message verified against values
      // it chose, while the ownership read only ever answers for the token
      // this server serves. The acquire action is reserved for gated manifest
      // resolution ("an acquire proof MUST NOT authorize any other action"),
      // and the rotate action for the rotation route, so both are refused
      // here before they could reach executeAction. Where this server serves
      // a mint endpoint the mint action is reserved for it in the same way;
      // where it does not, `mint` is an action name like any other.
      if (
        target.chainId !== config.chainId ||
        getAddress(target.contract) !== getAddress(config.contract) ||
        target.action === config.acquireAction ||
        target.action === config.rotateAction ||
        (deps.mint !== undefined && target.action === config.mintAction)
      ) {
        res.status(400).json({ error: "invalid_request" });
        return;
      }

      // An identical repeat (same message, signature and declared target) is
      // the same request: a device that abandoned its POST and sent it again
      // gets the first outcome, and the nonce is consumed once. A request that
      // differs in any field has its own key and meets the nonce store.
      //
      // A read_failed (503) is never recorded, so a retry is judged afresh.
      // This server keeps the specification's check order, in which the nonce
      // is consumed before the fresh ownership read, so the presentation that
      // met the failed read has already spent its nonce: the retry after
      // Retry-After needs a fresh challenge, and the same proof presented
      // again is refused as nonce_invalid (401).
      const key = requestKey(
        "action",
        message,
        signature,
        String(target.chainId),
        target.contract,
        target.tokenId,
        target.action,
        await entitlementTag(deps, target.tokenId),
      );
      const outcome = await repeats.join(key, now(), async (): Promise<Outcome> => {
        const result = observe(passStore, target.tokenId, await authorize({ message, signature, target }, deps));
        if (!result.ok) {
          return { status: statusFor(result.error), body: { error: result.error } };
        }
        // The proven account is the owner at the read's block. Where that
        // block is before the one held for the account the passes are issued
        // to, the read is of an earlier state of the chain: an earlier owner
        // behind a node that has not seen the sale. Nothing runs on it.
        if (olderThanHeld(passStore, target.tokenId, result.account, result.block)) {
          return { status: 503, body: { error: "read_failed" } };
        }
        return { status: 200, body: { ok: true, ...executeAction(target, result.account) } };
      });
      if (outcome.status === 200) {
        res.status(200).json(outcome.body);
      } else {
        refuse(res, outcome.status, outcome.body);
      }
    }),
  );

  // GET /manifest/:tokenId/challenge?address=<account>: the challenge endpoint
  // a gated manifest's 401 response points at (Gated acquisition). It issues
  // the acquire challenge for this token, bound to the server's chain and
  // contract, for the claimed account. With `action=rotate` it issues the
  // rotation challenge instead (the rotation route's 401 points here with
  // that query); no other action is issued from this endpoint.
  app.get(
    "/manifest/:tokenId/challenge",
    wrap(async (req, res) => {
      let tokenId: string;
      let account: Address;
      const action = req.query.action === undefined ? config.acquireAction : String(req.query.action);
      try {
        tokenId = normalizeTokenId(String(req.params.tokenId));
        account = getAddress(String(req.query.address ?? ""));
        if (action !== config.acquireAction && action !== config.rotateAction) {
          throw new Error("bad challenge action");
        }
      } catch {
        res.status(400).json({ error: "invalid_request" });
        return;
      }
      res.setHeader("Cache-Control", "no-store");
      res.status(200).json(
        issueChallenge({
          account,
          contract: config.contract,
          chainId: config.chainId,
          tokenId,
          action,
        }),
      );
    }),
  );

  // GET /manifest/:tokenId: serve the pass manifest. In the public
  // configuration it is served to anyone; in the gated configuration it
  // requires a verified control proof for the acquire action, carried in
  // request headers (see the gated-proof note below).
  app.get(
    "/manifest/:tokenId",
    wrap(async (req, res) => {
      let tokenId: string;
      try {
        tokenId = normalizeTokenId(String(req.params.tokenId));
      } catch {
        res.status(400).json({ error: "invalid_request" });
        return;
      }

      // The identical-repeat rule covers state-changing actions only: a
      // repeated manifest request is never answered from a record, so every
      // acquire proof meets the nonce store and the fresh read on its own.
      if (config.manifestMode === "gated") {
        const gate = await checkGatedProof(readProofHeaders(req), tokenId, deps, config.acquireAction);
        if (!gate.ok) {
          refuse(res, gate.status, gate.challenge ? { error: gate.error, challenge: gate.challenge } : { error: gate.error });
          return;
        }
        // Gated acquisition: rotation is keyed by entitled account. This
        // server's entitlement is bare ownerOf, so at most one account is
        // entitled at a time and the per-account rule reduces to: a proven
        // account that is not the account passes were last issued to is
        // making its first claim, and the read behind it finds the previous
        // account no longer entitled, so the previous account's URLs are
        // retired before the manifest is returned, under the same test as
        // this server's own read: where the claim's read is older than the
        // block on which the previous account was last found entitled, it may
        // reflect an earlier state of the chain, so the claim is answered
        // read_failed and nothing is retired or issued. Where the previous
        // account's pass holds no block, or the claim's read names none, the
        // two cannot be compared, and the claim is served. (Where they can be
        // compared and the read is not older, the read was the observation,
        // and the previous account's URLs are retired already: see
        // `observe`.) The test is made here, in the step that issues. The very
        // first claim for a token rotates too: links a pass generator minted
        // before any claim were issued to no one (issuedTo undefined) and
        // would refuse the owner's own tap as not_owner, so they are re-minted
        // bound to the proven account. Links are always minted bound to the
        // account last recorded, so comparing against that record (undefined
        // included) compares against the live links' issuedTo. The account is
        // recorded before rotating so the fresh links are issued to it. A
        // server that extends entitlement (ERC-4907 users, delegates) keeps a
        // set of issued-to accounts per token and retires only the URLs of
        // the account whose entitlement ended.
        if (olderThanHeld(passStore, tokenId, gate.account, gate.block)) {
          refuse(res, 503, { error: "read_failed" });
          return;
        }
        const last = passStore.lastIssuedTo(tokenId);
        passStore.recordIssuance(tokenId, gate.account, { block: gate.block });
        if (last === undefined || !isAddressEqual(last, gate.account)) {
          passStore.rotateOnTransfer(tokenId);
        }
      } else {
        // Public configuration: anyone may ask about any id, so nothing is
        // kept for an id until the chain says it is a token. One that has
        // no owner (never minted, or burned) has no manifest: 404, and no
        // capability is minted for it. A read that cannot be taken says
        // nothing, and is retryable.
        let owner: Address | null;
        try {
          owner = await deps.chain.ownerOf(config.contract, tokenId);
        } catch {
          refuse(res, 503, { error: "read_failed" });
          return;
        }
        if (owner === null) {
          res.setHeader("Cache-Control", "no-store");
          refuse(res, 404, { error: "unknown_token" });
          return;
        }
      }

      // Clients MUST NOT durably cache acquisition URLs (Client requirements).
      res.setHeader("Cache-Control", "no-store");
      res.status(200).json(passStore.getManifest(tokenId));
    }),
  );

  // GET /passes/:format/:token: resolve a capability token. This stands in for
  // the endpoint that would stream a signed Apple .pkpass or redirect to a Save
  // to Google Wallet link; here it only proves the capability mapping and its
  // rotation. A token that has rotated away no longer resolves.
  //
  // In the gated configuration the URL is a possession proof, so it is
  // resolved behind the fresh read, as an action link is: "a Pass Issuer in
  // the gated configuration SHOULD take the same read when resolving an
  // acquisition URL to a pass file, so that a sold token's pass stops
  // downloading as well" (Acquisition URLs). The account read for is the one
  // the token's URLs are issued to. In the public configuration the URLs are
  // public data, issued to no account, and no read is taken.
  app.get(
    "/passes/:format/:token",
    wrap(async (req, res) => {
      const format = req.params.format as PassFormat;
      const token = String(req.params.token);
      const binding = passStore.resolveCapability(token);
      if (!binding || binding.format !== format) {
        res.status(404).json({ error: "unknown_capability" });
        return;
      }
      if (config.manifestMode === "gated") {
        // The URL and the account it is issued to are looked up again once
        // the read is back (see `readForIssuedTo`).
        const issued = () => (passStore.resolveCapability(token) ? { issuedTo: passStore.lastIssuedTo(binding.tokenId) } : null);
        const read = await readForIssuedTo(deps, binding.tokenId, issued);
        if (!read.ok) {
          refuse(res, capabilityStatusFor(read.error), { error: read.error });
          return;
        }
        // That test was made inside `readForIssuedTo`, a step before this
        // one, and another request's read that came back in the same turn can
        // have retired the URL in between. It is looked up once more here, in
        // the step that answers, and nothing is served on a URL that is gone.
        if (passStore.resolveCapability(token) === null) {
          refuse(res, capabilityStatusFor("unknown_capability"), { error: "unknown_capability" });
          return;
        }
      }
      // Stub: a real server would set Content-Type application/vnd.apple.pkpass
      // and stream the signed bundle, or redirect to the Google save link.
      res.status(200).json({ stub: true, format: binding.format, tokenId: binding.tokenId });
    }),
  );

  // POST /manifest/:tokenId/rotate: rotate every capability URL for the token
  // on the owner's explicit request ("Implementations SHOULD rotate
  // acquisition URLs on explicit owner request"). This is the holder's remedy
  // for the residual the capability configuration accepts: a link forwarded
  // while ownership is unchanged keeps working until the owner rotates it.
  // The request is guarded like the gated manifest, by a signed proof carried
  // in the same headers, but for the rotate action: an acquire proof cannot
  // rotate, and a rotate proof cannot acquire or act. The proof's fresh read
  // means only the current owner can rotate. A rotation issues, so it is held
  // to the same test as a claim: an account other than the one the passes
  // are issued to, found the owner on a read older than the block held, is
  // refused as read_failed, with nothing retired or issued. The account the
  // passes are issued to is served on such a read where it still finds that
  // account the owner. Every read that finds it the owner moves the date of
  // its pass forward, whoever asked, so a rule that held its own rotation to
  // the newest of those reads would let whoever follows a leaked link keep
  // the rotation failing, and rotation on request is its only remedy for
  // that link.
  //
  // Rotation changes state, so it takes the same repeat treatment as /action:
  // an identical repeat (same proof headers, same fresh read) gets the first
  // outcome instead of nonce_invalid, and the rotation runs once. The fresh
  // read's tag is part of the key, so a repeat after the token changed hands
  // is a new request. A request without a complete proof pair changes nothing
  // and is answered directly.
  app.post(
    "/manifest/:tokenId/rotate",
    wrap(async (req, res) => {
      let tokenId: string;
      try {
        tokenId = normalizeTokenId(String(req.params.tokenId));
      } catch {
        res.status(400).json({ error: "invalid_request" });
        return;
      }

      const proof = readProofHeaders(req);
      const run = async (): Promise<Outcome> => {
        const gate = await checkGatedProof(proof, tokenId, deps, config.rotateAction);
        if (!gate.ok) {
          return {
            status: gate.status,
            body: gate.challenge ? { error: gate.error, challenge: gate.challenge } : { error: gate.error },
          };
        }
        // The same test as a claim by another account, made in the step that
        // issues: an earlier owner behind a node that has not seen the sale
        // is the owner at that node's head, and rotates nothing there.
        if (olderThanHeld(passStore, tokenId, gate.account, gate.block)) {
          return { status: 503, body: { error: "read_failed" } };
        }
        // The proven owner is who the fresh links are issued to. The response
        // carries no acquisition URL: "a proof for any other action MUST NOT
        // resolve the manifest" (Gated acquisition), so the owner acquires the
        // new pass through the manifest route with an acquire proof.
        passStore.recordIssuance(tokenId, gate.account, { block: gate.block });
        passStore.rotateOnOwnerRequest(tokenId);
        return { status: 200, body: { ok: true, rotated: true } };
      };
      const outcome =
        proof.kind === "proof"
          ? await repeats.join(
              requestKey("rotate", tokenId, proof.encoded, proof.signature, await entitlementTag(deps, tokenId)),
              now(),
              run,
            )
          : await run();
      if (outcome.status === 200) {
        res.setHeader("Cache-Control", "no-store");
        res.status(200).json(outcome.body);
      } else {
        refuse(res, outcome.status, outcome.body);
      }
    }),
  );

  // GET /links/:capability: describe an action link without performing it.
  // A link embedded in an installed pass is followed by devices, previewers,
  // and crawlers that prefetch it, so the GET MUST NOT perform the action
  // (the specification's Pass Issuer requirements for capability links);
  // only the POST below performs it. The
  // description carries nothing a bearer could not already learn from the
  // pass, and in the public configuration no action link exists at all.
  app.get(
    "/links/:capability",
    wrap(async (req, res) => {
      const binding = resolveActionLink(String(req.params.capability), deps);
      if (!binding) {
        res.status(404).json({ error: "unknown_capability" });
        return;
      }
      res.status(200).json({ tokenId: binding.tokenId, action: binding.action, method: "POST", executed: false });
    }),
  );

  // POST /links/:capability: perform the action a capability link is bound
  // to. This is the capability configuration: the unguessable URL stands in
  // for the signed proof of check (1), and the fresh entitlement read of check
  // (2) is taken exactly as on /action. The body MAY name the action; a body
  // that names a different one is refused, since the link decides.
  app.post(
    "/links/:capability",
    wrap(async (req, res) => {
      const requested = req.body?.action;
      if (requested !== undefined && typeof requested !== "string") {
        res.status(400).json({ error: "invalid_request" });
        return;
      }

      // Same rule as /action: one tap can arrive as two identical POSTs, and
      // the second is the same request, not a second action.
      const capability = String(req.params.capability);
      // Rotation wins over the repeat window: a link that has rotated away
      // resolves to nothing, and is refused before the repeat store is
      // consulted. The binding is part of the key, so a recorded outcome is
      // only ever returned for the link as it was when the action ran.
      const binding = resolveActionLink(capability, deps);
      if (!binding) {
        refuse(res, capabilityStatusFor("unknown_capability"), { error: "unknown_capability" });
        return;
      }
      const key = requestKey("capability", capability, requested ?? "", JSON.stringify(binding), await entitlementTag(deps, binding.tokenId));
      const outcome = await repeats.join(key, now(), async (): Promise<Outcome> => {
        const result = await authorizeCapabilityAction({ capability, requestedAction: requested }, deps);
        if (!result.ok) {
          return { status: capabilityStatusFor(result.error), body: { error: result.error } };
        }
        const target: AuthorizeTarget = {
          chainId: config.chainId,
          contract: config.contract,
          tokenId: result.binding.tokenId,
          action: result.binding.action,
        };
        // The read was tested inside `authorizeCapabilityAction`, two steps
        // before this one, and another request's read that came back in the
        // same turn can have retired the link in between: the buyer's claim,
        // for one. The link is looked up once more here, in the very step
        // that runs the action, and nothing runs on a link that is gone.
        if (resolveActionLink(capability, deps) === null) {
          return { status: capabilityStatusFor("unknown_capability"), body: { error: "unknown_capability" } };
        }
        return { status: 200, body: { ok: true, ...executeAction(target, result.owner) } };
      });
      if (outcome.status === 200) {
        res.status(200).json(outcome.body);
      } else {
        refuse(res, outcome.status, outcome.body);
      }
    }),
  );

  if (deps.mint) {
    const mintDeps: MintDeps = {
      config,
      verifier: deps.verifier,
      chain: deps.chain,
      passStore,
      mintChain: deps.mint.chain,
      mintStore: deps.mint.store,
      eligible: deps.mint.eligible,
      now,
    };
    const mintChallengeUrl = `${config.baseUrl}/mint/challenge`;
    // Every answer the two mint routes give through here: never cached, a
    // pending answer (202), an `already_minted` that says `pending` (409) and
    // a failed read (503) say when to come back, and a 401 points at the mint
    // challenge endpoint. A pending answer that says `delayed` carries a
    // `Retry-After` that reflects the longer wait. One answer of the two
    // routes does not pass through here, and carries no `Cache-Control`: the
    // mint challenge endpoint's 400 for a query it cannot read (no address
    // that parses, or a pickup hash that is not one).
    const answer = (res: Response, outcome: Outcome): void => {
      res.setHeader("Cache-Control", "no-store");
      if (outcome.status === 202 || outcome.body.pending === true) {
        res.set("Retry-After", outcome.body.delayed === true ? "60" : "5");
      }
      refuse(res, outcome.status, outcome.status === 401 ? { ...outcome.body, challenge: mintChallengeUrl } : outcome.body);
    };
    // A read or a write of the mint store that throws concludes nothing, as a
    // chain read that throws concludes nothing: the answer is `read_failed`
    // (503, Retry-After, JSON as every answer of the two endpoints), and the
    // retry is the same request. Where the throw comes before the commit,
    // nothing is spent; after it, the record stands and the retry is a repeat.
    const answering = async (res: Response, outcome: () => Promise<Outcome>): Promise<void> => {
      let answered: Outcome;
      try {
        answered = await outcome();
      } catch {
        answered = { status: 503, body: { error: "read_failed" } };
      }
      answer(res, answered);
    };

    // GET /mint/challenge?address=<account>&pickupHash=<hash>: the mint
    // challenge endpoint. It issues a mint challenge for the claimed account,
    // or says what this server has already minted for it (First issuance at
    // mint, "An account the Pass Issuer has minted for").
    app.get(
      "/mint/challenge",
      wrap(async (req, res) => {
        let account: Address;
        const pickupHash = req.query.pickupHash === undefined ? undefined : String(req.query.pickupHash);
        try {
          account = getAddress(String(req.query.address ?? ""));
          if (pickupHash !== undefined && !/^[0-9a-f]{64}$/.test(pickupHash)) {
            throw new Error("bad pickup hash");
          }
        } catch {
          res.status(400).json({ error: "invalid_request" });
          return;
        }
        await answering(res, () => mintChallenge({ account, pickupHash }, mintDeps));
      }),
    );

    // POST /mint: the mint endpoint. A mint proof in the two proof headers and
    // a pickup value in `Wallet-Pass-Pickup`: one signature that mints a token
    // and resolves its manifest. No token id is read from the request; there
    // is none to read.
    app.post(
      "/mint",
      wrap(async (req, res) => {
        const proof = readProofHeaders(req);
        if (proof.kind === "missing") {
          answer(res, { status: 401, body: { error: "proof_required" } });
          return;
        }
        if (proof.kind === "mixed" || !isHex(proof.signature)) {
          answer(res, { status: 400, body: { error: "invalid_request" } });
          return;
        }
        if (!isBase64Url(proof.encoded)) {
          answer(res, { status: 400, body: { error: "invalid_message" } });
          return;
        }
        const message = Buffer.from(proof.encoded, "base64url").toString("utf8");
        const pickup = req.get("wallet-pass-pickup") ?? "";
        const signature = proof.signature;
        await answering(res, () => mintRequest({ message, signature, pickup }, mintDeps));
      }),
    );
  }

  if (deps.erc1155) {
    const binding = deps.erc1155;

    // GET /erc1155/manifest/:tokenId/challenge?address=<account>: the acquire
    // challenge for one id of the ERC-1155 Contract. The token is named under
    // the `erc1155` namespace, and the claimed account is always named: the
    // pass is the pair's.
    app.get(
      "/erc1155/manifest/:tokenId/challenge",
      wrap(async (req, res) => {
        let tokenId: string;
        let account: Address;
        try {
          tokenId = normalizeTokenId(String(req.params.tokenId));
          account = getAddress(String(req.query.address ?? ""));
        } catch {
          res.status(400).json({ error: "invalid_request" });
          return;
        }
        res.setHeader("Cache-Control", "no-store");
        res.status(200).json(
          issueChallenge({
            account,
            contract: binding.contract,
            chainId: config.chainId,
            tokenId,
            namespace: "erc1155",
            action: config.acquireAction,
          }),
        );
      }),
    );

    // GET /erc1155/manifest/:tokenId: the gated manifest of the pair (this id,
    // the proven account). The entitlement read is the balance at a head the
    // node has just named, and that one read both admits the claim and dates
    // the pass. Each entitled account is issued URLs of its own, and no
    // claim retires the URLs of another account.
    app.get(
      "/erc1155/manifest/:tokenId",
      wrap(async (req, res) => {
        let tokenId: string;
        try {
          tokenId = normalizeTokenId(String(req.params.tokenId));
        } catch {
          res.status(400).json({ error: "invalid_request" });
          return;
        }
        let block = 0n;
        const gate = await checkGatedProof(readProofHeaders(req), tokenId, deps, config.acquireAction, async (account) => {
          const holding = await readHolding(binding, tokenId, account);
          block = holding.block;
          if (!holding.entitled) {
            // A "below the minimum" older than the block held for the pair
            // (the date of its pass or, once that pass is retired, the block
            // of the read that retired it) comes from a node behind the one
            // this server read through, or from a chain that a reorganization
            // cut back: no verdict, so it is thrown as a read that could not
            // be taken. Otherwise the loss is real, and it is acted on here,
            // on the request that found it.
            const held = binding.passes.issuedAt(tokenId, account) ?? binding.passes.lostAt(tokenId, account);
            if (held !== undefined && block < held) {
              throw new Error("read older than the block held for the pair");
            }
            binding.passes.lost(tokenId, account, block);
          }
          return holding.entitled;
        });
        if (!gate.ok) {
          refuse(res, gate.status, gate.challenge ? { error: gate.error, challenge: gate.challenge } : { error: gate.error });
          return;
        }
        // Made in the step that issues: a claim read at a block older than
        // the read that retired the pair's last pass issues nothing.
        const manifest = binding.passes.claim(tokenId, gate.account, block);
        if (manifest === null) {
          refuse(res, 503, { error: "read_failed" });
          return;
        }
        res.setHeader("Cache-Control", "no-store");
        res.status(200).json(manifest);
      }),
    );

    // GET /erc1155/passes/:format/:token: resolve one account's acquisition
    // URL, behind the fresh balance read.
    app.get(
      "/erc1155/passes/:format/:token",
      wrap(async (req, res) => {
        const token = String(req.params.token);
        const outcome = await resolveAccountPass(binding, String(req.params.format), token);
        // The pass was found live a step before this one, and another
        // request's read that came back in the same turn can have retired it
        // in between: looked up once more here, in the step that answers.
        if (outcome.status === 200 && binding.passes.resolve(token) === null) {
          refuse(res, 404, { error: "unknown_capability" });
          return;
        }
        refuse(res, outcome.status, outcome.body);
      }),
    );
  }

  // Last: a request no route answered, because it never reached one or
  // because the route threw. Express would answer either with an HTML page
  // that prints the error and its stack. A request the server could not read
  // (a body that is not JSON, is over the size limit, is compressed or is in
  // a charset that is not UTF, a path that does not decode) is malformed, and
  // is refused as one: `invalid_request`, as JSON
  // like every other refusal. Anything else is this server's own fault: it is
  // logged here and answered `internal_error`, a code of this server's own
  // (Refusal responses allows one for a condition the list does not cover),
  // with nothing of the error in the answer. Never cached, as no answer of
  // a capability link is, and none of the mint endpoints but the mint
  // challenge endpoint's own 400 (see `answer` above).
  app.use((error: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) {
      next(error);
      return;
    }
    res.setHeader("Cache-Control", "no-store");
    if (unreadable(error)) {
      res.status(400).json({ error: "invalid_request" });
      return;
    }
    console.error(error);
    res.status(500).json({ error: "internal_error" });
  });

  return app;
}

/// The errors body-parser documents for a request it could not read, of
///  those that can occur with the parser as it is set up here:
///   - `entity.parse.failed`: the body is not JSON;
///   - `entity.too.large`: the body is over the size limit;
///   - `charset.unsupported`: the body is in a charset that is not UTF;
///   - `encoding.unsupported`: the body is compressed (`inflate` is off);
///   - `request.size.invalid`: the body's length is not its Content-Length;
///   - `request.aborted`: the client gave up while the body was read.
///  Its other types are not a caller's doing and are left out:
///  `entity.verify.failed` and `parameters.too.many` belong to options and
///  to a parser this server does not use, and `stream.encoding.set` and
///  `stream.not.readable` are faults of the server's own.
const UNREADABLE_BODY = new Set([
  "entity.parse.failed",
  "entity.too.large",
  "charset.unsupported",
  "encoding.unsupported",
  "request.size.invalid",
  "request.aborted",
]);

/// Whether Express itself refused the request as one it could not read: its
///  body parser, with one of the types above, or its router, which throws a
///  URIError that it marks with status 400 for a path that does not decode.
///  Told by exactly these marks. An error that a collaborator threw can
///  carry another type and a status of its own (that of an RPC answer, for
///  example), or be a URIError without that mark: such an error is not the
///  caller's doing, and is answered as the server's own fault.
function unreadable(error: unknown): boolean {
  const { type, status } = (error ?? {}) as { type?: unknown; status?: unknown };
  if (error instanceof URIError) {
    return status === 400;
  }
  return typeof type === "string" && UNREADABLE_BODY.has(type);
}

/// The proof headers as presented. Each name form is a pair: both unprefixed
///  (`Wallet-Pass-Proof` and `Wallet-Pass-Signature`) or both `X-` prefixed.
///  A complete unprefixed pair wins when both complete pairs are present, and
///  a complete legacy pair is used otherwise. A proof under one form with a
///  signature under the other is a mixed pair: it is refused as
///  invalid_request, never stitched together. Anything short of one complete
///  pair is a missing proof.
type ProofHeaders =
  | { kind: "proof"; encoded: string; signature: string }
  | { kind: "missing" }
  | { kind: "mixed" };

function readProofHeaders(req: Request): ProofHeaders {
  const proof = req.get("wallet-pass-proof");
  const signature = req.get("wallet-pass-signature");
  const legacyProof = req.get("x-wallet-pass-proof");
  const legacySignature = req.get("x-wallet-pass-signature");
  if (proof && signature) {
    return { kind: "proof", encoded: proof, signature };
  }
  if (legacyProof && legacySignature) {
    return { kind: "proof", encoded: legacyProof, signature: legacySignature };
  }
  if ((proof || signature) && (legacyProof || legacySignature)) {
    return { kind: "mixed" };
  }
  return { kind: "missing" };
}

interface GateOk {
  ok: true;
  /// The proven account, so the manifest handler can tell a first claim by a
  ///  new owner from a repeat claim by the account passes were last issued to.
  account: Address;
  /// The block of the fresh read that admitted it, where the reader names one.
  block?: bigint;
}
interface GateFail {
  ok: false;
  status: number;
  error: string;
  /// Present on every 401: the URI of the challenge endpoint for the token.
  ///  Whether the proof was missing, expired, replayed, or badly signed, the
  ///  client's next step is the same fresh challenge.
  challenge?: string;
}

/// Verify the control proof required to resolve a gated manifest, or to rotate
///  on owner request. The proof reuses the challenge flow with the given action
///  (acquire or rotate) for this token, bound to the server's configured chain
///  and contract.
///
///  A SIWE message contains line breaks, which HTTP headers cannot carry, so
///  the message is passed base64url-encoded in `Wallet-Pass-Proof` and the
///  signature in `Wallet-Pass-Signature`. This keeps manifest resolution a
///  GET while still carrying a full challenge. The `X-` prefixed names that
///  earlier drafts used are still accepted (the spec says a Pass Issuer MAY);
///  see readProofHeaders for how the two forms combine.
///
///  With `erc1155Entitled`, the proof is for an id of the ERC-1155 binding:
///  the token is named under the `erc1155` namespace of that binding's
///  Contract, and the given entitlement (a balance) takes the place of the
///  `ownerOf` read.
async function checkGatedProof(
  proof: ProofHeaders,
  tokenId: string,
  deps: AppDeps,
  action: string,
  erc1155Entitled?: (account: Address) => Promise<boolean>,
): Promise<GateOk | GateFail> {
  const query = action === deps.config.acquireAction ? "" : `?action=${action}`;
  const base = erc1155Entitled ? `${deps.config.baseUrl}/erc1155` : deps.config.baseUrl;
  const challenge = `${base}/manifest/${tokenId}/challenge${query}`;
  if (proof.kind === "missing") {
    // Gated acquisition: point the client at the challenge endpoint for this token.
    return { ok: false, status: 401, error: "proof_required", challenge };
  }
  if (proof.kind === "mixed") {
    return { ok: false, status: 400, error: "invalid_request" };
  }
  const { encoded, signature } = proof;
  // As on /action: hex or nothing, with the length left to the verifier.
  if (!isHex(signature)) {
    return { ok: false, status: 400, error: "invalid_request" };
  }

  // base64url (RFC 4648 section 5). Clients omit padding; a padded value is
  // still accepted. Buffer.from never throws and would also take the standard
  // alphabet, so the shape is checked first.
  if (!isBase64Url(encoded)) {
    return { ok: false, status: 400, error: "invalid_message" };
  }
  const message = Buffer.from(encoded, "base64url").toString("utf8");

  const target: AuthorizeTarget = {
    chainId: deps.config.chainId,
    contract: erc1155Entitled && deps.erc1155 ? deps.erc1155.contract : deps.config.contract,
    tokenId,
    action,
    namespace: erc1155Entitled ? "erc1155" : "erc721",
  };
  let result = await authorize({ message, signature, target, entitled: erc1155Entitled }, deps);
  if (!erc1155Entitled) {
    result = observe(deps.passStore, tokenId, result);
  }
  if (!result.ok) {
    const status = statusFor(result.error);
    return status === 401
      ? { ok: false, status, error: result.error, challenge }
      : { ok: false, status, error: result.error };
  }
  return { ok: true, account: result.account, block: result.block };
}

/// base64url without padding, or with the one or two `=` that complete the last group.
function isBase64Url(value: string): boolean {
  const m = /^([A-Za-z0-9_-]+)(={0,2})$/.exec(value);
  if (!m) return false;
  const body = m[1] ?? "";
  const pad = m[2] ?? "";
  if (pad.length === 0) return body.length % 4 !== 1;
  return (body.length + pad.length) % 4 === 0 && body.length % 4 === 4 - pad.length;
}
