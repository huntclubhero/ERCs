import { createHash } from "node:crypto";
import { isAddressEqual, parseGwei, type Address, type Hex } from "viem";

import { mintBlockGapSeconds, mintPendingBoundSeconds, MAX_CANCELLATIONS, type ServerConfig } from "./config.js";
import { VerifierUnavailable, type SignatureVerifier } from "./verifiers.js";
import type { ChainReader } from "./chainReader.js";
import { observeRead, olderThanHeld, type PassManifest, type PassStore } from "./passStore.js";
import { mintedTokenIds, SendRefused, sendWasAnswered, type Fees, type LatestBlock, type MintChain } from "./mintChain.js";
import { mintsCountedIn, type GapTransaction, type IssuedMintChallenge, type MintRecord, type MintStore, type SentTransaction } from "./mintStore.js";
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
///   3. `advanceLine` carries every pending record forward. For each it first
///      asks what the chain says (`chainSays`), and takes the outcome from the
///      chain once that outcome is `mintDepthBlocks` deep. Only where the
///      chain says nothing is mined does it send (`sendNext`): it signs,
///      records the hash, and only then sends, and it cancels a mint that
///      does not land.
///   4. The answer follows where the mint stands (`standing`): pending (202),
///      not minted (409), or, after a fresh ownership read, the token id and
///      manifest (`answerMinted`).
///
///  One rule runs through all of it: an error is never an answer. A read
///  that throws, from the chain or from the store, concludes nothing; after
///  the commit the holder keeps the pending answer. A stated condition of the
///  documented time that does not hold (see `mintPendingBoundSeconds` in
///  config.ts: a node that does not answer, a chain that includes nothing,
///  a fee above the ceiling) makes that answer say `delayed`, and so does
///  pending past the documented time while the chain answers. A store that
///  fails, and a minter that cannot pay, do not by themselves.
export interface MintDeps {
  config: ServerConfig;
  verifier: SignatureVerifier;
  /// The fresh ownership read, as everywhere else in the server.
  chain: ChainReader;
  passStore: PassStore;
  mintChain: MintChain;
  mintStore: MintStore;
  /// The documented eligibility rule, beyond the per-account limit: whether
  ///  this server mints for the account at all. Each mint costs the Pass
  ///  Issuer a transaction, and "The rule SHOULD bound mints by something a
  ///  newly generated key does not have": a deployment supplies that here (an
  ///  allowlist, a purchase, an invitation). When omitted every account is
  ///  admitted and only the limit applies, which is fit for a test network
  ///  and nothing else. The function only reads, and is asked after the
  ///  proof verifies and before the commit, not inside it: it counts nothing,
  ///  so its answer for an account does not change between the two, while
  ///  what the rule counts (the limit, and the mints that reverted) is
  ///  applied inside the commit. A rule that counts or consumes something (a
  ///  supply, an invite code) does so inside the store's commit, the one step
  ///  in which the limit is applied and the record written.
  eligible?: (account: Address) => boolean | Promise<boolean>;
  now?: () => number;
}

/// Gas headroom over the estimate, as a fraction: half as much again. An
///  estimate is taken against one ordering of the block. A reorganization can
///  land a mint that was estimated second first, where it pays for storage
///  the other mint was going to initialize, and a mint signed with the bare
///  estimate then runs out of gas (Security Considerations).
const GAS_HEADROOM = { times: 3n, over: 2n };

/// A call to the node that got no answer: the stated condition "a node
///  answers" does not hold. Only this, of everything that can throw while the
///  line is carried forward, makes the pending answer say `delayed`. A store
///  that throws is not a stated condition, and neither is a minter that
///  cannot pay (`SendRefused`, which is an answer), nor a send the node
///  answered because it holds or has mined something at that nonce
///  (`SendAnswered`, see `sendWasAnswered`).
class NodeUnanswered extends Error {
  constructor(cause: unknown) {
    super("the node did not answer", { cause });
    this.name = "NodeUnanswered";
  }
}

/// Ask the node, and tell a call that got no answer apart from everything
///  else that can throw.
async function node<T>(call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (error) {
    throw error instanceof SendRefused ? error : new NodeUnanswered(error);
  }
}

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

/// The pending answer. `delayed` says that a stated condition of the
///  documented time does not hold at the moment (a node does not answer; the
///  head block is older than one block gap, or its base fee is above the
///  ceiling; the chain has not included a transaction at the fee ceiling
///  one block gap after a node took it; or pending has outlived the
///  documented time while the chain answers), and nothing else: the holder
///  is still told pending, with a longer `Retry-After`, and never
///  `not_minted` or a new challenge.
function pending(delayed = false): Outcome {
  return { status: 202, body: delayed ? { pending: true, delayed: true } : { pending: true } };
}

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
///  says a mint for it is not yet decided, with no id for it. Each holding is
///  read at the head the node names, which must be no older than the block
///  that holds that token's mint. Each read is also an observation for the
///  account the token's passes are issued to, as every ownership read of this
///  server is (`observeRead`): where it finds that account no longer the
///  owner, its URLs and links are retired. Throws when a read could not be
///  taken, or only at a block older than the mint's, or is from before the
///  block held for the token (`beforeHeld`) and does not find the account
///  the owner that block is held with. Such a read is older than the block
///  held, or it agrees with what is held and finds another account than this
///  one the owner: either way it is no verdict on this account, which may
///  hold the token now. A token is never dropped from the list because the
///  node did not answer, has not reached its mint, or answers from before a
///  state this server has already seen.
async function mintedFor(records: MintRecord[], deps: MintDeps): Promise<{ tokenIds: string[]; pending?: true }> {
  const tokenIds: string[] = [];
  const minted = records.filter((record) => record.state === "minted" || record.state === "minted_several");
  const head = minted.length === 0 ? 0n : await deps.mintChain.head();
  for (const record of minted) {
    if (head < record.mintBlock!) {
      throw new Error("the node is behind the block that holds the mint");
    }
    for (const tokenId of record.tokenIds ?? [record.tokenId!]) {
      const owner = await deps.chain.ownerOf(deps.config.contract, tokenId, head);
      const holds = owner !== null && isAddressEqual(owner, record.account);
      const { older, before } = observeRead(deps.passStore, tokenId, owner, head);
      if (older || (before && !holds)) {
        throw new Error("the read is from before the block held for the token, and is no verdict on the account");
      }
      if (holds) {
        tokenIds.push(tokenId);
      }
    }
  }
  return records.some((r) => r.state === "open") ? { tokenIds, pending: true } : { tokenIds };
}

/// GET of the mint challenge endpoint.
///
///  Anyone can ask for a challenge for any account, so nothing here reserves
///  a token id, counts against a limit, or uses up eligibility, and nothing
///  here sends anything: it reads the record, and its only write of its own
///  is the nonce with the claimed account and the pickup hash. What its
///  reads of the chain find is acted on as for any other read: a token the
///  account no longer owns has its URLs retired (`mintedFor`). The minter's
///  line is advanced by verified requests and by the timer, never by this
///  endpoint.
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

  const records = await store.byAccount(input.account);
  let names: { tokenIds: string[]; pending?: true };
  try {
    names = await mintedFor(records, deps);
  } catch {
    return refusal(503, "read_failed");
  }

  // "While a mint for the account is pending it MUST NOT issue a challenge,
  // whatever the rule admits, and MUST give the pending answer." Otherwise
  // it applies the limit here too, counted from the record and never from a
  // balance; the commit applies it again, and that is the check that counts.
  // The pending answer carries `delayed` while a stated condition does not
  // hold: as the line last found it for any of the account's pending mints
  // (each step writes its verdict on the record, with its time), past the
  // documented time, or where this endpoint's own read of the head gets no
  // answer or shows the chain not making blocks or the fee above the ceiling.
  // The line's verdict stands for one block gap and no longer: "A read counts
  // ... only where a node or bundler answered it within the gap before the
  // Pass Issuer answers". A verdict the line keeps finding carries the time
  // of its newest step (`writeVerdict`), and the timer in server.ts steps
  // inside the default block gap. Where nothing carries the line, an old
  // verdict says nothing, and the read of the head below is all this
  // endpoint goes by.
  if (names.pending) {
    const open = records.filter((record) => record.state === "open");
    const gapMs = mintBlockGapSeconds(config) * 1000;
    const found = (record: MintRecord) => record.verdict?.delayed === true && now() - record.verdict.atMs <= gapMs;
    let delayed = open.some((record) => found(record) || pastDocumentedTime(record, config, now()));
    if (!delayed) {
      try {
        delayed = !chainHolds(await deps.mintChain.latestBlock(), config, now());
      } catch {
        delayed = true;
      }
    }
    return { status: 202, body: delayed ? { pending: true, delayed: true, tokenIds: names.tokenIds } : names };
  }
  if (mintsCountedIn(records) >= config.mintsPerAccount) {
    return refusal(409, "already_minted", names);
  }

  const nonce = generateSiweNonce();
  const issuedAt = new Date(now());
  const expirationTime = new Date(now() + config.challengeTtlSeconds * 1000);
  await store.issue(nonce, { account: input.account, pickupHash: input.pickupHash, expiresAtMs: now() + config.nonceTtlSeconds * 1000 }, now());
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

interface Presentation {
  message: string;
  signature: Hex;
  pickup: string;
}

/// POST to the mint endpoint: a mint proof and a pickup value.
///
///  The checks before the commit refuse without spending anything. From the
///  commit on, the answer is only ever where the mint of this proof stands.
export async function mintRequest(input: Presentation, deps: MintDeps): Promise<Outcome> {
  const { config, mintStore: store } = deps;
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
  // The Contract, by chain id and contract address, is checked against the
  // one this endpoint serves, never against anything the request names.
  if (parsed.chainId !== config.chainId || resources[0] !== assetType(config.chainId, config.contract)) {
    return refusal(400, "binding_mismatch");
  }
  // The mint endpoint refuses a proof for any action other than mint, so an
  // acquire proof never causes a mint.
  if (resources[1] !== actionUrn(config.mintAction)) {
    return refusal(400, "binding_mismatch");
  }

  const pickupHash = pickupHashOf(input.pickup);
  const messageDigest = requestKey(input.message);
  const proofDigest = requestKey(input.message, input.signature);

  let record = await store.get(parsed.nonce);
  let verifiedNow = false;
  if (!record) {
    const issued = await store.challenge(parsed.nonce, nowMs);
    if (issued) {
      // First presentation: verify, then commit.
      const proof = { nonce: parsed.nonce, account: parsed.address, expirationTime: parsed.expirationTime };
      const first = await firstPresentation(input, proof, issued, deps, nowMs);
      if ("status" in first) {
        return first;
      }
      record = first;
      verifiedNow = true;
    } else {
      // No record a moment ago, and now no unspent nonce either. That is
      // what a repeat sees when the first presentation committed between
      // these two reads, so the record is read again before anything is
      // refused: a repeat in progress is never `nonce_invalid`.
      record = await store.get(parsed.nonce);
      if (!record) {
        return refusal(401, "nonce_invalid");
      }
    }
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
  if (record.proofDigest !== proofDigest && !verifiedNow) {
    const signature = await checkSignature(deps, record.account, input.message, input.signature);
    if (signature !== "valid") {
      return signature === "invalid" ? refusal(401, "signature_invalid") : refusal(503, "read_failed");
    }
  }
  return standing(record, deps, nowMs);
}

/// The first presentation of a mint proof: every check the floor asks for,
///  then the eligibility rule, then the commit. Returns the record that
///  stands for the nonce after the commit, or the refusal. Nothing before the
///  commit spends anything: a presentation that does not verify, or a check
///  that could not be taken, leaves the proof as good as it was.
async function firstPresentation(
  input: Presentation,
  proof: { nonce: string; account: Address; expirationTime?: Date },
  issued: IssuedMintChallenge,
  deps: MintDeps,
  nowMs: number,
): Promise<Outcome | MintRecord> {
  const { config, mintChain } = deps;
  const pickupHash = pickupHashOf(input.pickup);
  const messageDigest = requestKey(input.message);
  const windowMs = config.mintRepeatWindowSeconds * 1000;

  // "Where a hash was sent, the Pass Issuer MUST refuse as `invalid_request`,
  // whenever it arrives, without spending the nonce and without a mint, every
  // presentation that does not carry the matching value." Where none was
  // sent, the hash on the challenge is the one the first presentation that
  // verified carried (below), and is refused against in the same way.
  if (issued.pickupHash !== undefined && issued.pickupHash !== pickupHash) {
    return refusal(400, "invalid_request");
  }
  // A presentation of this message that verified and was answered
  // `read_failed` before any commit is a request the holder retries as the
  // same request. Inside the repeat window after that answer it is not
  // refused as `challenge_expired` (Repeats): its proof stays good.
  const resent = issued.verified !== undefined && issued.verified.messageDigest === messageDigest && nowMs - issued.verified.atMs < windowMs;
  if (!resent && (proof.expirationTime === undefined || proof.expirationTime.getTime() <= nowMs)) {
    return refusal(401, "challenge_expired");
  }
  // The claimed account is checked against the one stored with the nonce.
  if (!isAddressEqual(issued.account, proof.account)) {
    return refusal(400, "binding_mismatch");
  }
  const signature = await checkSignature(deps, proof.account, input.message, input.signature);
  if (signature !== "valid") {
    return signature === "invalid" ? refusal(401, "signature_invalid") : refusal(503, "read_failed");
  }

  // The presentation verified. Before any read that can fail, its pickup
  // value goes onto the challenge where none was sent ("the value of the
  // first presentation that verifies is the proof's pickup value"), and the
  // challenge records that this message verified, kept known for the repeat
  // window. Two presentations racing here: the store keeps the first value.
  const stands = await deps.mintStore.verified(proof.nonce, { pickupHash, messageDigest }, nowMs, nowMs + windowMs);
  if (!stands) {
    // Spent a moment ago: by this proof's own commit, from another worker.
    return (await deps.mintStore.get(proof.nonce)) ?? refusal(401, "nonce_invalid");
  }
  if (stands.pickupHash !== pickupHash) {
    return refusal(400, "invalid_request");
  }

  // Eligibility, by the server's own rule. Before the mint there is no owner
  // to read, so check (2) cannot decide this.
  const admitted = deps.eligible ? await deps.eligible(issued.account) : true;
  let gas = 0n;
  let chainNonce = 0n;
  let sinceBlock = 0n;
  let declined = false;
  if (admitted) {
    try {
      const estimate = await mintChain.estimateMintGas(issued.account);
      gas = ((estimate ?? 0n) * GAS_HEADROOM.times) / GAS_HEADROOM.over;
      // The server declines a mint the Contract would refuse, and one that
      // asks for more gas than it is willing to pay for: a recipient that
      // runs code during the mint must not set the price.
      declined = estimate === null || gas > BigInt(config.mintGasCeiling);
      // The minter's nonce is read from the chain for every mint. The record
      // adds the places of mints still in flight (see commit).
      sinceBlock = await mintChain.head();
      chainNonce = await mintChain.nonceAt(sinceBlock);
    } catch {
      // Nothing is recorded and the nonce is unspent: the same proof can be
      // presented again.
      return refusal(503, "read_failed");
    }
  }
  // The atomic step: the nonce is spent, the limit applied and the record
  // written together. A proof the rule does not admit spends its nonce too.
  return deps.mintStore.commit({
    nonce: proof.nonce,
    account: issued.account,
    messageDigest,
    proofDigest: requestKey(input.message, input.signature),
    pickupHash,
    nowMs,
    mintsPerAccount: config.mintsPerAccount,
    mintRevertsPerAccount: config.mintRevertsPerAccount,
    refused: !admitted ? "not_eligible" : declined ? "not_minted" : undefined,
    minter: mintChain.minter,
    gas,
    chainNonce,
    sinceBlock,
  });
}

/// Answer a verified presentation, first or repeated, with where its mint
///  stands. Nothing here sends a second mint for a repeat, and nothing judges
///  the nonce or the expiration again: both were judged at the first
///  presentation. A failure here leaves the answer pending; `advanceLine`
///  says whether a stated condition does not hold.
async function standing(record: MintRecord, deps: MintDeps, nowMs: number): Promise<Outcome> {
  let delayed = false;
  if (record.state === "open") {
    try {
      delayed = await advanceLine(deps, record.txNonce);
      record = (await deps.mintStore.get(record.nonce)) ?? record;
    } catch {
      // The store could not be read: no stated condition, and no answer.
      return pending();
    }
  }
  switch (record.state) {
    case "open":
      return pending(delayed);
    case "not_eligible":
      return refusal(403, "not_eligible");
    case "not_minted":
      return refusal(409, "not_minted");
    case "already_minted":
    // A mint that minted more than one token resolves nothing, inside the
    // repeat window and after it: `already_minted` with `tokenIds`.
    case "minted_several":
      try {
        return refusal(409, "already_minted", await mintedFor(await deps.mintStore.byAccount(record.account), deps));
      } catch {
        return refusal(503, "read_failed");
      }
    case "minted":
      return answerMinted(record, deps, nowMs);
  }
}

/// The answer for a mint whose outcome is decided as minted. Read straight
///  down: each return has one reason, stated above it.
async function answerMinted(record: MintRecord, deps: MintDeps, nowMs: number): Promise<Outcome> {
  const { config } = deps;
  const tokenId = record.tokenId!;
  const idOnly: Outcome = { status: 200, body: { tokenId } };

  // 1. The repeat window is over. It runs from when the outcome was decided.
  //    After it the proof opens nothing: the holder is told which token was
  //    minted (never `nonce_invalid`, which would say the mint failed) and
  //    acquires the pass with an ordinary acquire proof. A whole request
  //    captured and presented late gets the same, which is nothing.
  if (nowMs - record.decidedAtMs! > config.mintRepeatWindowSeconds * 1000) {
    return idOnly;
  }
  return answeringOnce(record, deps, () => answerInWindow(record, deps));
}

/// The answers inside the repeat window that are being given now, per mint
///  store and record nonce. The steps below read the pass store, await the
///  mint store and the chain, then issue URLs: a repeat that read the record
///  in between could find it half written (the record says URLs are being
///  issued, and none is yet). So a presentation that arrives while the answer
///  for its record is being given joins that answer, as the repeat store does
///  for the other routes: the URLs are issued once, and every presentation in
///  flight together gets the answer the first one is given. The entry goes
///  when that answer settles, so a presentation arriving after it takes its
///  own fresh read.
const answering = new WeakMap<MintStore, Map<string, Promise<Outcome>>>();

function answeringOnce(record: MintRecord, deps: MintDeps, answer: () => Promise<Outcome>): Promise<Outcome> {
  let inFlight = answering.get(deps.mintStore);
  if (inFlight === undefined) {
    inFlight = new Map();
    answering.set(deps.mintStore, inFlight);
  }
  const joined = inFlight.get(record.nonce);
  if (joined !== undefined) {
    return joined;
  }
  const map = inFlight;
  const run = answer().finally(() => {
    map.delete(record.nonce);
  });
  map.set(record.nonce, run);
  return run;
}

/// Steps 2 to 6 of the answer for a minted record, inside the repeat window.
async function answerInWindow(record: MintRecord, deps: MintDeps): Promise<Outcome> {
  // The record is read again inside the flight: a repeat that read it while an
  // earlier answer was being given, and arrives after that answer settled,
  // would otherwise work from a version the earlier answer moved on from, and
  // be answered pending for a request already completed with the manifest.
  try {
    record = (await deps.mintStore.get(record.nonce)) ?? record;
  } catch {
    return pending();
  }
  const { config, passStore } = deps;
  const tokenId = record.tokenId!;
  const account = record.account;
  const idOnly: Outcome = { status: 200, body: { tokenId } };

  // 2. A manifest request from the account carrying an `acquire` proof for
  //    the token has been answered with the manifest, or the account rotated
  //    the token's URLs with a rotate proof (which retires the URLs issued to
  //    it). The pass store records the first against the token and the
  //    account, which is the mint's own token. From then on a repeat carries
  //    `tokenId` alone, inside the window too, and takes no fresh read: the
  //    token id is public, and the pass is reached under Gated acquisition.
  if (passStore.issuedOnProof(tokenId, account)) {
    return idOnly;
  }

  const last = passStore.lastIssuedTo(tokenId);
  const issuedToAccount = last !== undefined && isAddressEqual(last, account);

  // 3. A repeat of a request whose answer issued URLs to the account (the
  //    record says so before any is issued), and those URLs were retired: by
  //    the account losing entitlement, or by another account's claim while
  //    it had. The account no longer holds the token's current URLs, or holds
  //    others than the ones the answer carried. The same answer, again
  //    without the fresh read. Where that answer could not write what it
  //    carried, the account still holding the current URLs is what says they
  //    are the ones it issued.
  if (
    record.manifestIssued === true &&
    !(issuedToAccount && (record.manifestUrl === undefined || passStore.getManifest(tokenId).formats.apple === record.manifestUrl))
  ) {
    return idOnly;
  }

  // 4. The fresh read cannot be taken. It follows the mint and is taken
  //    again for every repeat, at the head the node names now, never at the
  //    mint's own block (a node may no longer serve state that old). A head
  //    behind the mint cannot see the token; a read that fails says nothing.
  //    This server answers only once the outcome is decided, so both are
  //    `read_failed`, never `not_owner` (which says do not retry). At the
  //    mint endpoint the retry of `read_failed` is the same request, which
  //    sends no second mint.
  let owner: Address | null;
  let head: bigint;
  try {
    head = await deps.mintChain.head();
    if (head < record.mintBlock!) {
      return refusal(503, "read_failed");
    }
    owner = await deps.chain.ownerOf(config.contract, tokenId, head);
  } catch {
    return refusal(503, "read_failed");
  }

  // The read is an observation for whichever account the token's passes are
  // issued to (`observeRead`): this account or, where a reorganization gave
  // the id to another first, that one.
  const { older } = observeRead(passStore, tokenId, owner, head);

  // 5. The read was taken at a block no older than the mint's and the account
  //    is not the owner: the token has moved. Where the passes were issued to
  //    the account, the observation above retired them. This endpoint
  //    answers `not_owner` also where the read is older than the block held
  //    for the account: here the bullet The fresh read states the answer.
  if (owner === null || !isAddressEqual(owner, account)) {
    return refusal(403, "not_owner");
  }

  // 6. The answer carries the manifest. It is the account's first claim of
  //    the token under Gated acquisition: unless the token's passes are
  //    already issued to it (a repeat, or a first answer whose record could
  //    not be written), URLs are issued to it and every URL issued to any
  //    other account for this token id is retired. Another account can hold
  //    URLs for the id: a reorganization can give it this id first. As for
  //    any claim, that retirement is compared with the block on which the
  //    other account was last found entitled: a read older than it may
  //    reflect an earlier state of the chain, and is `read_failed`, with
  //    nothing retired or issued. A read at or after that block was the
  //    observation above, and the other account's URLs are retired already.
  if (older) {
    return refusal(503, "read_failed");
  }
  // The record says the answer issues URLs to the account before any is
  // issued, so that a retirement of them is seen at step 3 even where what
  // the answer carried cannot be written after it. A store that cannot take
  // this write leaves nothing issued, and the answer waits.
  if (record.manifestIssued !== true) {
    try {
      if (!(await deps.mintStore.update(record.nonce, record.version, { manifestIssued: true }))) {
        return pending();
      }
    } catch {
      return pending();
    }
    record = { ...record, manifestIssued: true, version: record.version + 1 };
  }
  // That write was awaited, and the pass store can have changed under it:
  // the account can have sold, and the buyer claimed on a newer read. So the
  // test is made again here, in the step that issues, and the account the
  // passes are issued to is read again, never taken from before the wait. A
  // read that has become the older one issues nothing and retires nothing.
  if (olderThanHeld(passStore, tokenId, owner, head)) {
    return refusal(503, "read_failed");
  }
  const issuedNow = passStore.lastIssuedTo(tokenId);
  let manifest: PassManifest;
  if (issuedNow !== undefined && isAddressEqual(issuedNow, account)) {
    manifest = passStore.getManifest(tokenId);
  } else {
    passStore.recordIssuance(tokenId, account, { block: head, byMint: true });
    manifest = passStore.rotateOnTransfer(tokenId);
  }
  // What the first such answer carried goes on the record before the answer
  // leaves, so a repeat can tell whether it is still current. If the store
  // cannot take the write, the answer waits; the next presentation finds the
  // passes issued to the account and gets the manifest.
  if (record.manifestUrl === undefined) {
    try {
      if (!(await deps.mintStore.update(record.nonce, record.version, { manifestUrl: manifest.formats.apple }))) {
        return pending();
      }
    } catch {
      // A store is no stated condition: pending, without `delayed`.
      return pending();
    }
  }
  return { status: 200, body: { tokenId, manifest } };
}

/// Carry the minter's line forward: every pending record, lowest transaction
///  nonce first, up to and including `upTo` (the whole line when omitted).
///  Returns whether any of them is delayed: a stated condition of the
///  documented time does not hold for it right now. A mint can only land
///  behind the places ahead of it, so one delayed place delays those behind.
///
///  A mint can only land once every transaction nonce below its own is
///  consumed, so the bound on pending has to hold for every place in the
///  line and not only its head. Whoever asks about a mint therefore also
///  moves the mints queued ahead of it, whether or not their own holders ever
///  come back. A deployment also calls this on a timer (see server.ts), so
///  that pending ends within the documented time with no request at all.
///
///  A record that cannot be moved now (the node or the store failed) is left
///  as it is and stays pending. Only a node that did not answer says
///  `delayed`: a store that failed is not a stated condition.
export async function advanceLine(deps: MintDeps, upTo?: bigint): Promise<boolean> {
  const nowMs = (deps.now ?? Date.now)();
  const line = await deps.mintStore.open();
  // Two stated conditions are read straight from the head, once for the
  // whole line: the chain is making blocks, and the fee is under the
  // ceiling. Where either does not hold, or the node does not answer, every
  // pending place says `delayed`.
  let delayed = false;
  if (line.length > 0) {
    try {
      delayed = !chainHolds(await deps.mintChain.latestBlock(), deps.config, nowMs);
    } catch {
      delayed = true;
    }
  }
  // The place of the pending record just before this one in the line: the
  // nonces between the two are no pending record's.
  let before: bigint | undefined;
  // A place ahead whose minter cannot pay holds up every place behind it,
  // and the time that costs them ran out on the server too.
  let aheadUnpaid = false;
  for (const record of line) {
    if (upTo !== undefined && record.txNonce! > upTo) {
      break;
    }
    const gapFrom = before === undefined ? 0n : before + 1n;
    before = record.txNonce;
    let verdict: Verdict;
    try {
      verdict = await advance(record, deps, nowMs, gapFrom, aheadUnpaid);
    } catch (error) {
      // Still pending. The next request or the next tick tries again.
      verdict = { delayed: error instanceof NodeUnanswered };
    }
    delayed = verdict.delayed || delayed;
    // `unpaid` holds from a refusal for lack of funds until a node takes a
    // send at the record's nonce again; a step that sent nothing changes it
    // not.
    // A place behind one that cannot pay is marked so too, and its time runs
    // again once neither holds.
    const wasUnpaid = record.verdict?.unpaid === true;
    const unpaid: boolean = aheadUnpaid || verdict.unpaid === true || (wasUnpaid && verdict.taken !== true);
    aheadUnpaid = unpaid;
    await writeVerdict(deps, record, { delayed, ...(unpaid ? { unpaid: true as const } : {}) }, nowMs);
  }
  return delayed;
}

/// Whether the two stated conditions that the head shows hold: the head is
///  no older than one block gap (`mintBlockGapSeconds`: the chain is making
///  blocks), and its base fee, where it has one, is not above
///  `mintFeeCeilingGwei` (a transaction at the ceiling can be included).
function chainHolds(block: LatestBlock, config: ServerConfig, nowMs: number): boolean {
  const making = nowMs - block.timestampMs <= mintBlockGapSeconds(config) * 1000;
  const underCeiling = block.baseFeePerGas === undefined || block.baseFeePerGas <= parseGwei(String(config.mintFeeCeilingGwei));
  return making && underCeiling;
}

/// Put the line's verdict for a record on the record, with its time, where
///  the record is still pending, so that the mint challenge endpoint, which
///  never moves the line, gives the same pending answer the mint endpoint
///  gives. A verdict that did not change is not written again, with one
///  exception: `delayed` is written with the time of every step that finds
///  it, since that endpoint repeats it only while the reads behind it are no
///  older than one block gap. A write that fails or finds the record moved
///  is left: the next step writes it again.
async function writeVerdict(deps: MintDeps, record: MintRecord, verdict: { delayed: boolean; unpaid?: true }, nowMs: number): Promise<void> {
  // A record with no verdict on it is one the line found not delayed.
  const unchanged = (record.verdict?.delayed ?? false) === verdict.delayed && record.verdict?.unpaid === verdict.unpaid;
  if (unchanged && (!verdict.delayed || record.verdict?.atMs === nowMs)) {
    return;
  }
  try {
    const fresh = await deps.mintStore.get(record.nonce);
    if (fresh?.state === "open") {
      // Where `unpaid` ends, the documented time runs again from now.
      const paid = fresh.verdict?.unpaid === true && !verdict.unpaid ? { paidSinceMs: nowMs } : {};
      await deps.mintStore.update(fresh.nonce, fresh.version, {
        verdict: verdict.unpaid ? { delayed: verdict.delayed, unpaid: true, atMs: nowMs } : { delayed: verdict.delayed, atMs: nowMs },
        ...paid,
      });
    }
  } catch {
    // A store is no stated condition, and nothing is concluded here.
  }
}

/// One step for one pending record: ask the chain, write down an outcome it
///  has decided, and send only where it says nothing is mined. Every write is
///  conditional on the record being as it was read: when the store answers
///  that it wrote nothing, somebody else moved the record, and this step ends
///  there. It is never repeated in a loop; the caller answers with where the
///  mint stands. Returns the record's verdict.
async function advance(record: MintRecord, deps: MintDeps, nowMs: number, gapFrom: bigint, aheadUnpaid: boolean): Promise<Verdict> {
  // The record names the account its mint is sent from. A record of another
  // minter account is not on this line, and nothing is concluded about it.
  if (!isAddressEqual(record.minter!, deps.mintChain.minter)) {
    throw new Error("the record's mint is sent from another account");
  }
  // The hashes on the account's other records: a mint one of them sent is
  // that request's, never this one's. Read from the store before the node is
  // asked, so a store that fails is never taken for a node that did not.
  const others = new Set<Hex>();
  for (const other of await deps.mintStore.byAccount(record.account)) {
    if (other.nonce !== record.nonce) {
      other.sent.forEach((sent) => others.add(sent.hash));
    }
  }
  const said = await node(() => chainSays(record, deps, others));
  // The chain answered. With every stated condition holding and the server
  // doing its part (the store takes writes, something carries the line),
  // pending ends inside the documented time, so pending past it says
  // `delayed`: the server did not do its part.
  // Not where the time ran out on a minter that could not pay, here or at a
  // place ahead (no condition, and no `delayed`: the time is the server's).
  const late = !aheadUnpaid && pastDocumentedTime(record, deps.config, nowMs);
  switch (said.outcome) {
    // What is kept for the nonce is dropped only once the outcome is on
    // record: a write the store did not take decides nothing.
    case "minted":
      if (
        await deps.mintStore.update(
          record.nonce,
          record.version,
          said.tokenIds.length === 1
            ? { state: "minted", tokenId: said.tokenIds[0], mintBlock: said.block, decidedAtMs: nowMs }
            : { state: "minted_several", tokenIds: said.tokenIds, mintBlock: said.block, decidedAtMs: nowMs },
        )
      ) {
        settle(record, deps);
      }
      return { delayed: false };
    case "not_minted":
      // A mint that landed and minted nothing counts as one that reverted,
      // and the record says so in the write that decides the outcome: the
      // commit bounds those per account (`mintRevertsPerAccount`).
      if (await deps.mintStore.update(record.nonce, record.version, said.reverted ? { state: "not_minted", reverted: true } : { state: "not_minted" })) {
        settle(record, deps);
      }
      return { delayed: false };
    case "not_deep_yet":
      return { delayed: late };
    case "nothing_mined":
      return sendNext(record, deps, nowMs, late, said.count > gapFrom ? said.count : gapFrom, aheadUnpaid);
  }
}

/// The outcome at the record's nonce is decided, and with it at every nonce
///  below it that the record cancelled: nothing kept for them is needed.
function settle(record: MintRecord, deps: MintDeps): void {
  for (const txNonce of new Set([record.txNonce!, ...(record.gaps ?? []).map((gap) => gap.txNonce)])) {
    deps.mintChain.settled?.(txNonce);
  }
}

/// What one step found for one pending record. `delayed`: a stated condition
///  of the documented time does not hold for it right now. `unpaid`: the node
///  refused its send for lack of funds, so a documented time that runs out
///  on it ran out on the server, and says nothing of a stated condition.
///  `taken`: a node took the send at the record's own nonce, which ends
///  `unpaid`.
interface Verdict {
  delayed: boolean;
  unpaid?: true;
  taken?: true;
}

/// Whether pending has outlived the documented time (`mintPendingBoundSeconds`)
///  for a record whose minter can pay. The time runs from when the record was
///  written, or, for a record whose minter could not pay for a while, from
///  when a node took a send at its nonce again: only the time it could not
///  pay is excused.
function pastDocumentedTime(record: MintRecord, config: ServerConfig, nowMs: number): boolean {
  return nowMs - (record.paidSinceMs ?? record.createdAtMs) > mintPendingBoundSeconds(config) * 1000 && record.verdict?.unpaid !== true;
}

/// What the chain says became of a record's place in the minter's line.
///   - "not_deep_yet": the transaction nonce is consumed, and what consumed it
///     is not yet the stated depth deep.
///   - "nothing_mined": the transaction nonce is not consumed; `count` is
///     the minter's count at the head, the lowest nonce not consumed.
///   - "not_minted": `reverted` says the mint itself is what consumed the
///     nonce, by its own receipt, and its logs show no mint to the account:
///     it "counts as one that reverted" (The outcome). Not where a
///     cancellation consumed the nonce, and not where no receipt on the
///     record says what did: that is another transaction of the minter's,
///     or one of this record's whose receipt the node does not serve, and
///     what cannot be told apart from those is not counted.
type ChainSays =
  | { outcome: "minted"; tokenIds: string[]; block: bigint }
  | { outcome: "not_minted"; reverted: boolean }
  | { outcome: "not_deep_yet" }
  | { outcome: "nothing_mined"; count: bigint };

/// Ask the chain. The record says where to look; the chain decides. Every
///  conclusion here rests on reads that answered: a read that throws leaves
///  by the throw, and is never taken for "no receipt" or "no mint".
async function chainSays(record: MintRecord, deps: MintDeps, others: Set<Hex>): Promise<ChainSays> {
  const { config, mintChain: chain } = deps;
  const txNonce = record.txNonce!;
  const head = await chain.head();
  const deep = head - BigInt(config.mintDepthBlocks);

  // The transactions the record says were sent at this nonce. One of them
  // mined is what consumed it. The outcome is decided once that is
  // `mintDepthBlocks` deep, and the token id is taken from the logs only
  // then: an id from a counter can still change before that.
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
    // A cancellation or a revert minted nothing. Logs that show one mint to
    // the account name the token; more than one, every token.
    const tokenIds = sent.kind === "mint" ? mintedTokenIds(receipt, config.contract, record.account) : [];
    return tokenIds.length === 0 ? { outcome: "not_minted", reverted: sent.kind === "mint" } : { outcome: "minted", tokenIds, block: receipt.blockNumber };
  }
  if (mined) {
    return { outcome: "not_deep_yet" };
  }

  // No receipt for anything on the record. The minter's own count says
  // whether the place is consumed all the same.
  const count = await chain.nonceAt(head);
  if (count <= txNonce) {
    return { outcome: "nothing_mined", count };
  }

  // Consumed, by a transaction the record does not name (the operator sent
  // one by hand), or by one of ours whose receipt the node does not serve.
  // Nothing more is sent at this place. `not_minted` waits until the
  // consuming transaction is the stated depth deep and the Contract's own
  // logs show no mint of this request's. The count is read at head minus the
  // depth, never at an old block.
  if (deep <= record.sinceBlock! || (await chain.nonceAt(deep)) <= txNonce) {
    return { outcome: "not_deep_yet" };
  }
  // The logs are searched from the stated depth below the block the record
  // names (the newest block known when it was written: a reorganization can
  // move what consumed the nonce into a block at or below it) to one at
  // which the nonce is read as consumed. A mint to the account sent by the
  // minting account at this nonce, and on no other request's record, is
  // this request's mint whose hash was lost. A mint to the account by any
  // other transaction is not this request's and changes nothing here.
  const depth = BigInt(config.mintDepthBlocks);
  const from = record.sinceBlock! > depth ? record.sinceBlock! - depth : 0n;
  const mints = (await chain.mintsTo(record.account, from, deep)).filter(
    (found) => isAddressEqual(found.from, record.minter!) && found.nonce === txNonce && !others.has(found.transactionHash),
  );
  // One transaction consumed the nonce, so every mint left is from it: none
  // is `not_minted`, one is the token, more than one is every token.
  const [first] = mints;
  if (first === undefined) {
    return { outcome: "not_minted", reverted: false };
  }
  return { outcome: "minted", tokenIds: mints.map((found) => found.tokenId), block: first.blockNumber };
}

/// What to send next for a record whose place is not consumed: the mint
///  itself, or, `mintFirstCancellationSeconds` after the record was written,
///  a cancellation, and another at a higher fee each time that passes again.
///  `late` says pending has outlived the documented time. `gapFrom` is the
///  lowest nonce below the record's own that is neither consumed nor held by
///  a pending record: every nonce from it up to the record's own is one that
///  a reorganization reopened (the place was taken above the count that
///  included it), and the mint can only land once each is consumed. Each
///  gets a cancellation on the record's own schedule (not before the first
///  falls due, so an operator's own transaction can come back first),
///  recorded before it is sent. Returns the record's verdict.
async function sendNext(record: MintRecord, deps: MintDeps, nowMs: number, late: boolean, gapFrom: bigint, aheadUnpaid: boolean): Promise<Verdict> {
  const { config, mintChain: chain, mintStore: store } = deps;
  const txNonce = record.txNonce!;
  const cancelled = record.sent.filter((s) => s.kind === "cancel").length;
  // The time runs from when the record was written, whatever the node did
  // with what was handed to it: pending starts there.
  const periods = Math.floor((nowMs - record.createdAtMs) / (config.mintFirstCancellationSeconds * 1000));
  const due = Math.min(MAX_CANCELLATIONS, periods);
  let next: SentTransaction | undefined;
  if (cancelled < due) {
    // Every cancellation outbids what was signed at this nonce before it, by
    // the fees the record carries.
    const floor = highestFees(record.sent);
    next = { kind: "cancel", ...(await node(() => chain.signCancel(txNonce, cancelled, floor))) };
  } else if (record.sent.length === 0) {
    next = { kind: "mint", ...(await node(() => chain.signMint(record.account, txNonce, record.gas!))) };
  }
  const gaps = [...(record.gaps ?? [])];
  const signedGaps: GapTransaction[] = [];
  for (let gapNonce = gapFrom; gapNonce < txNonce && due > 0; gapNonce += 1n) {
    const at = gaps.filter((gap) => gap.txNonce === gapNonce);
    // A gap found late does not start the schedule again: its next
    // cancellation is signed at the record's own attempt, so the gap's last
    // cancellation, at the fee ceiling, is due when the record's is.
    if (gapAttempt(at) < due - 1) {
      const attempt = due - 1;
      signedGaps.push({ txNonce: gapNonce, kind: "cancel", attempt, ...(await node(() => chain.signCancel(gapNonce, attempt, highestFees(at)))) });
    }
  }
  gaps.push(...signedGaps);
  if (next || signedGaps.length > 0) {
    // "It MUST record the hash of every transaction ... it sends at that
    // transaction nonce, a replacement or a cancellation included, each
    // before it is sent."
    const patch: Partial<MintRecord> = { sent: next ? [...record.sent, next] : record.sent };
    if (signedGaps.length > 0) {
      patch.gaps = gaps;
    }
    if (!(await store.update(record.nonce, record.version, patch))) {
      return { delayed: late };
    }
  }
  const written = next || signedGaps.length > 0 ? { ...record, version: record.version + 1, sent: next ? [...record.sent, next] : record.sent } : record;
  // The newest cancellation on record at each reopened nonce goes out first:
  // the mint lands only behind them.
  let gapVerdict: Verdict = { delayed: false };
  for (let gapNonce = gapFrom; gapNonce < txNonce; gapNonce += 1n) {
    const at = gaps.filter((gap) => gap.txNonce === gapNonce);
    const newestGap = at[at.length - 1];
    if (newestGap) {
      const found = await handOver(chain, newestGap, gapAttempt(at) === MAX_CANCELLATIONS - 1, late);
      gapVerdict = { delayed: gapVerdict.delayed || (found?.delayed ?? false), ...(gapVerdict.unpaid || found?.unpaid ? { unpaid: true } : {}) };
    }
  }
  // A reopened nonce below this one whose cancellation the minter cannot pay
  // for holds this place up in this same step, as a place ahead does.
  const own = await sendOwn(written, deps, nowMs, next, cancelled, late, aheadUnpaid || gapVerdict.unpaid === true);
  return { delayed: own.delayed || gapVerdict.delayed, ...(own.unpaid || gapVerdict.unpaid ? { unpaid: true } : {}), ...(own.taken ? { taken: true } : {}) };
}

/// The attempt of the newest cancellation on record at a reopened nonce, or
///  -1 where there is none. A record written before gaps carried their
///  attempt signed them one attempt after another.
function gapAttempt(at: GapTransaction[]): number {
  const newest = at[at.length - 1];
  return newest === undefined ? -1 : (newest.attempt ?? at.length - 1);
}

/// Hand one signed transaction to the node. Returns undefined where the node
///  took it, or the verdict its refusal gives. `last` says it is the last
///  cancellation, at the fee ceiling.
async function handOver(chain: MintChain, sent: SentTransaction, last: boolean, late: boolean): Promise<Verdict | undefined> {
  try {
    await chain.send(sent.raw);
    return undefined;
  } catch (error) {
    // A send the node refused outright, for lack of funds for example, is
    // not a sent mint, and an empty minter is no stated condition: no
    // `delayed`. The record keeps what was signed, the time keeps running,
    // and what is newest on record goes out at this nonce once the minter
    // can pay: the mint, or once its time has come a cancellation.
    // Past the documented time that is no reason to say `delayed` either:
    // the record is marked `unpaid`, and the time it ran out on is the
    // server's. One refusal is a stated condition: the last cancellation
    // offers the fee ceiling, and a node that refuses it for a fee below the
    // base fee says the fee is above the ceiling.
    if (error instanceof SendRefused) {
      if (!error.fee) {
        return { delayed: false, unpaid: true };
      }
      return { delayed: late || (sent.kind === "cancel" && last) };
    }
    // A node that answered it holds or has mined something at this nonce
    // ("nonce too low", "replacement transaction underpriced", "already
    // known") answered: no stated condition. The chain says what consumed the
    // nonce at the next step.
    if (sendWasAnswered(error)) {
      return { delayed: late };
    }
    // Otherwise the node did not answer: a stated condition.
    return { delayed: true };
  }
}

/// Hand over the newest thing on record at the record's own nonce: what was
///  just signed, or, since a node can forget a transaction it accepted or
///  refuse one outright, what was signed before.
async function sendOwn(
  record: MintRecord,
  deps: MintDeps,
  nowMs: number,
  next: SentTransaction | undefined,
  cancelled: number,
  late: boolean,
  aheadUnpaid: boolean,
): Promise<Verdict> {
  const newest = record.sent[record.sent.length - 1];
  if (!newest) {
    return { delayed: late };
  }
  const refused = await handOver(deps.mintChain, newest, cancelled + (next?.kind === "cancel" ? 1 : 0) === MAX_CANCELLATIONS, late);
  if (refused) {
    return refused;
  }
  // A node took it. The first time, that goes on the record: the block gap
  // within which the last cancellation is included is counted from then,
  // never from when it fell due (a minter that could not pay sends it late).
  // A write that fails or finds the record moved is left: the next step
  // writes it again, later, which only waits longer before saying `delayed`.
  if (newest.takenAtMs === undefined) {
    try {
      await deps.mintStore.update(record.nonce, record.version, { sent: [...record.sent.slice(0, -1), { ...newest, takenAtMs: nowMs }] });
    } catch {
      // A store is no stated condition.
    }
  }
  // The last cancellation offers the fee ceiling. If a node took it more than
  // one block gap ago and the place is still not consumed, the chain is not
  // including a transaction at the ceiling (or the fee is above it), unless
  // what holds it up is a minter that cannot pay, at this place or one
  // ahead: then the gap runs from when that ended (`paidSinceMs`).
  const excused = aheadUnpaid || record.verdict?.unpaid === true;
  const sinceMs = Math.max(newest.takenAtMs ?? nowMs, record.paidSinceMs ?? 0);
  const notIncluded = nowMs - sinceMs > mintBlockGapSeconds(deps.config) * 1000;
  return { delayed: late || (!excused && newest.kind === "cancel" && cancelled === MAX_CANCELLATIONS && notIncluded), taken: true };
}

/// The highest fee and the highest tip signed among these transactions, or
///  undefined where none of them carries its fees.
function highestFees(sent: SentTransaction[]): Fees | undefined {
  let most: Fees | undefined;
  for (const { fees } of sent) {
    if (fees) {
      most = most
        ? {
            maxFeePerGas: fees.maxFeePerGas > most.maxFeePerGas ? fees.maxFeePerGas : most.maxFeePerGas,
            maxPriorityFeePerGas: fees.maxPriorityFeePerGas > most.maxPriorityFeePerGas ? fees.maxPriorityFeePerGas : most.maxPriorityFeePerGas,
          }
        : fees;
    }
  }
  return most;
}
