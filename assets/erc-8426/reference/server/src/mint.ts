import { createHash } from "node:crypto";
import { isAddressEqual, type Address, type Hex } from "viem";

import type { ServerConfig } from "./config.js";
import { VerifierUnavailable, type SignatureVerifier } from "./verifiers.js";
import type { ChainReader } from "./chainReader.js";
import type { PassStore } from "./passStore.js";
import { mintedTokenId, SendRefused, type MintChain } from "./mintChain.js";
import { countsAsMint, type MintRecord, type MintStore, type SentTransaction } from "./mintStore.js";
import { MAX_MESSAGE_CHARS } from "./authorize.js";
import { actionUrn, assetType } from "./caip.js";
import { buildMintChallengeMessage, generateSiweNonce, parseSiweMessage } from "./siwe.js";
import { requestKey, type Outcome } from "./repeatStore.js";

/// First issuance at mint: the one exchange in which a single signature both
///  mints a token and resolves its manifest.
///
///  The shape of the whole flow, in the order the specification states it:
///
///   1. `mintChallenge` issues a challenge that names the Contract and the
///      claimed account, and no token. It answers from the record of this
///      server's mints, never from what the account holds.
///   2. `mintRequest` verifies the proof, then commits: one atomic step in
///      the store spends the nonce, applies the eligibility limit and writes
///      the record of the mint (mintStore.ts).
///   3. `advanceLine` carries every pending record forward: it signs, records
///      the hash, and only then sends; it cancels a mint that will not land;
///      and it takes the outcome from the chain once that outcome is
///      `mintDepthBlocks` deep.
///   4. The answer follows where the mint stands: pending (202), not minted
///      (409), or, after a fresh ownership read, the token id and manifest.
export interface MintDeps {
  config: ServerConfig;
  verifier: SignatureVerifier;
  /// The fresh ownership read, as everywhere else in the server.
  chain: ChainReader;
  passStore: PassStore;
  mintChain: MintChain;
  mintStore: MintStore;
  /// The documented eligibility rule, beyond the per-account limit: whether
  ///  this server mints for the account at all. "Each mint costs the Pass
  ///  Issuer a transaction, so the rule SHOULD bound mints by something a
  ///  newly generated key does not have": a deployment supplies that here (an
  ///  allowlist, a purchase, an invitation). When omitted every account is
  ///  admitted and only the limit applies, which is fit for a test network
  ///  and nothing else. The function only reads. A rule that consumes
  ///  something (an invite code) consumes it inside the store's commit, the
  ///  one step in which the limit is applied and the record written.
  eligible?: (account: Address) => boolean | Promise<boolean>;
  now?: () => number;
}

/// Gas headroom over the estimate, as a fraction: half as much again. An
///  estimate is taken against one ordering of the block. A reorganization can
///  land a mint that was estimated second first, where it pays for storage
///  the other mint was going to initialize, and a mint signed with the bare
///  estimate then runs out of gas (Security Considerations).
const GAS_HEADROOM = { times: 3n, over: 2n };

/// Most cancellations ever signed for one transaction nonce. Each offers a
///  higher fee than the last; past this the newest one is sent again.
const MAX_CANCELLATIONS = 6;

/// A pickup value is at least 22 characters of the base64url alphabet (128
///  bits). Anything shorter, or with any other character, is not one. The
///  upper bound only keeps a header from being used as storage.
const PICKUP_VALUE = /^[A-Za-z0-9_-]{22,512}$/;

/// Check a signature for the claimed account. "unknown" is a check that
///  could not be taken, which is no verdict: an error is never an answer.
async function checkSignature(deps: MintDeps, address: Address, message: string, signature: Hex): Promise<"valid" | "invalid" | "unknown"> {
  try {
    return (await deps.verifier.verify({ address, message, signature })) ? "valid" : "invalid";
  } catch (error) {
    // Any other throw is a signature the verifier could not decode.
    return error instanceof VerifierUnavailable ? "unknown" : "invalid";
  }
}

const PENDING: Outcome = { status: 202, body: { pending: true } };

function refusal(status: number, error: string, more: Record<string, unknown> = {}): Outcome {
  return { status, body: { error, ...more } };
}

/// SHA-256 of the string's octets as 64 lowercase hexadecimal characters:
///  the form `pickupHash` takes.
export function pickupHashOf(pickup: string): string {
  return createHash("sha256").update(pickup, "utf8").digest("hex");
}

/// What the server has minted for the account, as every answer of the mint
///  challenge endpoint names it: `tokenIds` lists each token minted for the
///  account that the account still holds (a fresh read each), and `pending`
///  says a mint for it is not yet decided, with no id for it.
async function mintedFor(records: MintRecord[], deps: MintDeps): Promise<{ tokenIds: string[]; pending?: true }> {
  const tokenIds: string[] = [];
  for (const record of records) {
    if (record.state === "minted" && record.tokenId !== undefined) {
      const owner = await deps.chain.ownerOf(deps.config.contract, record.tokenId);
      if (owner !== null && isAddressEqual(owner, record.account)) {
        tokenIds.push(record.tokenId);
      }
    }
  }
  return records.some((r) => r.state === "open") ? { tokenIds, pending: true } : { tokenIds };
}

/// GET of the mint challenge endpoint.
///
///  Anyone can ask for a challenge for any account, so nothing here reserves
///  a token id, counts against a limit, or uses up eligibility: the only
///  write is the nonce with the claimed account and the pickup hash.
///
///  The eligibility function is not consulted here. Its answer would tell
///  anyone whether an address may mint, so this server gives it only after
///  the proof verifies (Security Considerations allows either).
export async function mintChallenge(input: { account: Address; pickupHash?: string }, deps: MintDeps): Promise<Outcome> {
  const { config, mintStore: store } = deps;
  const now = deps.now ?? Date.now;

  // "A Pass Issuer MAY refuse, as `invalid_request`, a mint challenge request
  // that carries no hash": without one, whoever presents the proof first sets
  // its pickup value.
  if (config.mintRequirePickupHash && input.pickupHash === undefined) {
    return refusal(400, "invalid_request");
  }

  let records = await store.byAccount(input.account);
  const places = records.filter((r) => r.state === "open").map((r) => r.txNonce!);
  if (places.length > 0) {
    // Say where the account's mints stand now, not where they stood when
    // someone last asked.
    await advanceLine(deps, places.reduce((a, b) => (a > b ? a : b)));
    records = await store.byAccount(input.account);
  }

  let names: { tokenIds: string[]; pending?: true };
  try {
    names = await mintedFor(records, deps);
  } catch {
    return refusal(503, "read_failed");
  }

  // "While a mint for the claimed account is pending and the rule admits no
  // other, it MUST NOT issue a challenge": a challenge issued then leads to a
  // second mint. Counted from the record, never from a balance.
  if (records.filter(countsAsMint).length >= config.mintsPerAccount) {
    return names.pending ? { status: 202, body: names } : refusal(409, "already_minted", names);
  }

  const nonce = generateSiweNonce();
  const issuedAt = new Date(now());
  const expirationTime = new Date(now() + config.challengeTtlSeconds * 1000);
  await store.issue(nonce, {
    account: input.account,
    pickupHash: input.pickupHash,
    expiresAtMs: now() + config.nonceTtlSeconds * 1000,
  });
  const message = buildMintChallengeMessage({
    domain: config.domain,
    uri: config.mintUri,
    account: input.account,
    chainId: config.chainId,
    contract: config.contract,
    action: config.mintAction,
    nonce,
    issuedAt,
    expirationTime,
  });
  return { status: 200, body: { message, nonce, expiresAt: expirationTime.toISOString(), ...names } };
}

/// POST to the mint endpoint: a mint proof and a pickup value.
///
///  The checks before the commit refuse without spending anything. From the
///  commit on, the answer is only ever where the mint of this proof stands.
export async function mintRequest(input: { message: string; signature: Hex; pickup: string }, deps: MintDeps): Promise<Outcome> {
  const { config, mintStore: store, mintChain } = deps;
  const nowMs = (deps.now ?? Date.now)();

  // "A mint request that carries no pickup value is refused in the same way."
  if (!PICKUP_VALUE.test(input.pickup)) {
    return refusal(400, "invalid_request");
  }
  if (input.message.length > MAX_MESSAGE_CHARS) {
    return refusal(400, "invalid_message");
  }
  const parsed = parseSiweMessage(input.message);
  const resources = parsed.resources ?? [];
  if (!parsed.domain || !parsed.address || !parsed.nonce || parsed.chainId === undefined || resources.length === 0) {
    return refusal(400, "invalid_message");
  }
  if (parsed.domain !== config.domain) {
    return refusal(400, "domain_mismatch");
  }
  // The mint endpoint refuses a proof for any action other than mint, so an
  // acquire proof never causes a mint. The Contract is checked against the one
  // this endpoint serves, never against anything the request names. An
  // acquire or action proof is refused here, before any nonce is looked up.
  if (
    parsed.chainId !== config.chainId ||
    resources[0] !== assetType(config.chainId, config.contract) ||
    resources[1] !== actionUrn(config.mintAction)
  ) {
    return refusal(400, "binding_mismatch");
  }

  const pickupHash = pickupHashOf(input.pickup);
  const messageDigest = requestKey(input.message);
  const proofDigest = requestKey(input.message, input.signature);
  let verified = false;

  let record = await store.get(parsed.nonce);
  if (!record) {
    // First presentation. The nonce is looked up and not yet spent: the one
    // step that spends it is the commit below.
    const issued = await store.challenge(parsed.nonce, nowMs);
    if (!issued) {
      return refusal(401, "nonce_invalid");
    }
    // "A proof whose challenge was issued with a hash MUST be refused as
    // `invalid_request`, before its nonce is spent and without a mint, at
    // every presentation that does not carry the matching value."
    if (issued.pickupHash !== undefined && issued.pickupHash !== pickupHash) {
      return refusal(400, "invalid_request");
    }
    const expirationMs = parsed.expirationTime ? parsed.expirationTime.getTime() : undefined;
    if (expirationMs === undefined || expirationMs <= nowMs) {
      return refusal(401, "challenge_expired");
    }
    // The claimed account is checked against the one stored with the nonce.
    if (!isAddressEqual(issued.account, parsed.address)) {
      return refusal(400, "binding_mismatch");
    }
    // A presentation that does not verify spends nothing, and a check that
    // could not be taken leaves the proof as good as it was.
    const signature = await checkSignature(deps, parsed.address, input.message, input.signature);
    if (signature !== "valid") {
      return signature === "invalid" ? refusal(401, "signature_invalid") : refusal(503, "read_failed");
    }
    verified = true;

    // Eligibility, by the server's own rule. Before the mint there is no
    // owner to read, so check (2) cannot decide this.
    const admitted = deps.eligible ? await deps.eligible(issued.account) : true;
    let gas = 0n;
    let chainNonce = 0n;
    let declined = false;
    if (admitted) {
      try {
        const estimate = await mintChain.estimateMintGas(issued.account);
        declined = estimate === null;
        gas = ((estimate ?? 0n) * GAS_HEADROOM.times) / GAS_HEADROOM.over;
        // The minter's nonce is read from the chain for every mint. The
        // record adds the places of mints still in flight (see commit).
        chainNonce = await mintChain.nonceAt(await mintChain.head());
      } catch {
        // Nothing is recorded and the nonce is unspent: the same proof can be
        // presented again.
        return refusal(503, "read_failed");
      }
    }
    // The atomic step: the nonce is spent, the limit applied and the record
    // written together. A proof the rule does not admit spends its nonce too.
    record = await store.commit({
      nonce: parsed.nonce,
      account: issued.account,
      messageDigest,
      proofDigest,
      pickupHash,
      nowMs,
      mintsPerAccount: config.mintsPerAccount,
      refused: !admitted ? "not_eligible" : declined ? "not_minted" : undefined,
      minter: mintChain.minter,
      gas,
      chainNonce,
    });
  }

  // Whoever committed, the record decides what this presentation is. The
  // same nonce under another message is a spent nonce. The same message
  // without the proof's pickup value is a copy, and gets nothing.
  if (record.messageDigest !== messageDigest) {
    return refusal(401, "nonce_invalid");
  }
  if (record.pickupHash !== pickupHash) {
    return refusal(400, "invalid_request");
  }
  // A repeat may carry the same message and pickup value under another
  // signature (a contract account's signer need not produce the same bytes
  // twice), provided that signature verifies for the claimed account too.
  if (record.proofDigest !== proofDigest && !verified) {
    const signature = await checkSignature(deps, record.account, input.message, input.signature);
    if (signature !== "valid") {
      return signature === "invalid" ? refusal(401, "signature_invalid") : refusal(503, "read_failed");
    }
  }
  return standing(record, deps, nowMs);
}

/// Answer a verified presentation, first or repeated, with where its mint
///  stands. Nothing here sends a second mint for a repeat, and nothing judges
///  the nonce or the expiration again: both were judged at the first
///  presentation.
async function standing(record: MintRecord, deps: MintDeps, nowMs: number): Promise<Outcome> {
  const { config, mintStore: store, passStore } = deps;

  if (record.state === "open") {
    await advanceLine(deps, record.txNonce);
    record = (await store.get(record.nonce)) ?? record;
  }

  switch (record.state) {
    case "open":
      return PENDING;
    case "not_eligible":
      return refusal(403, "not_eligible");
    case "not_minted":
      return refusal(409, "not_minted");
    case "already_minted":
      try {
        return refusal(409, "already_minted", await mintedFor(await store.byAccount(record.account), deps));
      } catch {
        return refusal(503, "read_failed");
      }
    case "minted":
      break;
  }
  const tokenId = record.tokenId!;
  const idOnly: Outcome = { status: 200, body: { tokenId } };

  // The repeat window runs from when the mint's outcome was decided: until
  // then the request was in progress. After it, a presentation of a proof
  // this server verified and minted for is never `nonce_invalid`, which
  // would tell a holder whose mint landed that it failed. It is told which
  // token was minted, and no more: no manifest, so a whole request captured
  // and presented late opens nothing, and the pass is acquired under Gated
  // acquisition with an ordinary acquire proof.
  if (nowMs - record.decidedAtMs! > config.mintRepeatWindowSeconds * 1000) {
    return idOnly;
  }

  // The fresh read follows the mint, and is taken again for every repeat. It
  // is taken at the head the node names now, never at the mint's own block: a
  // node may no longer serve state that old. A head behind the mint cannot
  // see the token, and a read that cannot be taken yet is pending: never
  // `not_owner` (which says do not retry) and never `read_failed` (whose
  // retry is a fresh challenge, and so a second mint).
  let owner: Address | null;
  try {
    const head = await deps.mintChain.head();
    if (head < record.mintBlock!) {
      return PENDING;
    }
    owner = await deps.chain.ownerOf(config.contract, tokenId, head);
  } catch {
    return PENDING;
  }
  if (owner === null || !isAddressEqual(owner, record.account)) {
    return refusal(403, "not_owner");
  }

  // A repeat of a request whose manifest an answer has already carried. It
  // issues nothing. It receives the same manifest only while nothing has
  // happened to the token's passes since: no acquisition through the gated
  // manifest route, by this account or another, and no rotation. Otherwise
  // it is answered with the token id and no manifest.
  if (record.manifestUrl !== undefined) {
    const manifest = passStore.getManifest(tokenId);
    const untouched = passStore.issuanceCount(tokenId) === record.manifestIssuance && manifest.formats.apple === record.manifestUrl;
    return untouched ? { status: 200, body: { tokenId, manifest } } : idOnly;
  }

  // No answer has carried the manifest yet. If passes were already issued for
  // the token, the account acquired it through the gated manifest route in
  // the meantime (or another account did): the mint proof issues nothing.
  if (passStore.lastIssuedTo(tokenId) !== undefined) {
    return idOnly;
  }

  // The first answer that carries the manifest. It is the account's first
  // claim of the token under Gated acquisition: URLs are issued to it before
  // the manifest is returned.
  passStore.recordIssuance(tokenId, record.account);
  const manifest = passStore.rotateOnTransfer(tokenId);
  // What this answer carries goes on the record before the answer leaves, so
  // a repeat can tell whether it is still current.
  try {
    const carried = { manifestUrl: manifest.formats.apple, manifestIssuance: passStore.issuanceCount(tokenId) };
    if (!(await store.update(record.nonce, record.version, carried))) {
      return PENDING;
    }
  } catch {
    return PENDING;
  }
  return { status: 200, body: { tokenId, manifest } };
}

/// Carry the minter's line forward: every pending record, lowest transaction
///  nonce first, up to and including `upTo` (the whole line when omitted).
///
///  A mint can only land once every transaction nonce below its own is
///  consumed, so the bound on pending has to hold for every place in the
///  line and not only its head. Whoever asks about a mint therefore also
///  moves the mints queued ahead of it, whether or not their own holders ever
///  come back. A deployment also calls this on a timer (see server.ts), so
///  that pending ends within the documented time with no request at all.
///
///  A record that cannot be moved now (the node or the store failed) is left
///  as it is and stays pending: a failure after the commit only ever delays
///  an answer.
export async function advanceLine(deps: MintDeps, upTo?: bigint): Promise<void> {
  const nowMs = (deps.now ?? Date.now)();
  for (const record of await deps.mintStore.open()) {
    if (upTo !== undefined && record.txNonce! > upTo) {
      break;
    }
    try {
      await advance(record, deps, nowMs);
    } catch {
      // Still pending. The next request or the next tick tries again.
    }
  }
}

/// One step for one pending record. Every write is conditional on the record
///  being as it was read: when the store answers that it wrote nothing,
///  somebody else moved the record, and this step ends there. It is never
///  repeated in a loop; the caller answers with where the mint stands.
async function advance(record: MintRecord, deps: MintDeps, nowMs: number): Promise<void> {
  const { config, mintChain: chain, mintStore: store } = deps;
  const txNonce = record.txNonce!;

  // The chain decides the outcome. The record says where to look (the hashes
  // sent at this transaction nonce); the chain says which of them consumed
  // it. The outcome is decided once that is `mintDepthBlocks` deep, and the
  // token id is taken from the logs only then: an id from a counter can still
  // change before that.
  const head = await chain.head();
  const deep = head - BigInt(config.mintDepthBlocks);
  let mined = false;
  for (const sent of record.sent) {
    const receipt = await chain.receipt(sent.hash);
    if (!receipt) {
      continue;
    }
    mined = true;
    if (receipt.blockNumber > deep) {
      continue;
    }
    // A cancellation, a revert, or logs that do not show exactly one mint to
    // the account: the proof resolves nothing.
    const tokenId = sent.kind === "mint" ? mintedTokenId(receipt, config.contract, record.account) : null;
    await store.update(
      record.nonce,
      record.version,
      tokenId === null ? { state: "not_minted" } : { state: "minted", tokenId, mintBlock: receipt.blockNumber, decidedAtMs: nowMs },
    );
    return;
  }
  if (mined) {
    return;
  }

  // Nothing sent at this nonce is mined, and that is known: every receipt
  // read above answered. (A read that throws leaves this function by the
  // throw. An error is never an answer, so it is never read as "no receipt",
  // and nothing below is concluded from it.)
  //
  // Sign what is due and has not been signed yet: the mint itself, or, once
  // the documented time has passed since a node first took it, a
  // cancellation, and another at a higher fee each time it passes again.
  const cancelled = record.sent.filter((s) => s.kind === "cancel").length;
  const waited = record.sentAtMs === undefined ? 0 : nowMs - record.sentAtMs;
  const due = Math.min(MAX_CANCELLATIONS, Math.floor(waited / (config.mintCancelAfterSeconds * 1000)));
  let version = record.version;
  let next: SentTransaction | undefined;
  if (cancelled < due) {
    next = { kind: "cancel", ...(await chain.signCancel(txNonce, cancelled)) };
  } else if (record.sent.length === 0) {
    next = { kind: "mint", ...(await chain.signMint(record.account, txNonce, record.gas!)) };
  }
  if (next) {
    // "It MUST record the hash of everything it sends at that transaction
    // nonce, each before it is sent."
    if (!(await store.update(record.nonce, version, { sent: [...record.sent, next] }))) {
      return;
    }
    version += 1;
  }
  // Hand over the newest thing on record: what was just signed, or, since a
  // node can forget a transaction it accepted, what was sent before.
  const newest = next ?? record.sent[record.sent.length - 1];
  if (!newest) {
    return;
  }
  try {
    await chain.send(newest.raw);
  } catch (error) {
    // A send the node definitely refused is not "sent". The mint is not on a
    // clock toward cancellation; the holder keeps the pending answer, and
    // the same mint goes out for the same proof when the minter can send.
    if (error instanceof SendRefused) {
      return;
    }
    // Otherwise a node may have taken it, and the clock has to run.
  }
  if (record.sentAtMs === undefined) {
    await store.update(record.nonce, version, { sentAtMs: nowMs });
  }
}
