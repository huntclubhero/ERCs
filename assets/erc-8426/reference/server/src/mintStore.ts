import { getAddress, type Address, type Hex } from "viem";

import type { Fees } from "./mintChain.js";
import { expiringMap } from "./nonceStore.js";

/// The Pass Issuer's own record of its mints (First issuance at mint).
///
///  A mint challenge names no token id, so what fixes which token a proof
///  resolves is this record: "that record has to be right: written before
///  anything is sent, naming the sending account, the transaction nonce and
///  every hash sent at it, and read against the chain, never trusted over it"
///  (Security Considerations). The record says where to look; mint.ts asks
///  the chain what happened there.
///
///  Three properties live here, each one conditional write:
///
///   - `commit` is the one atomic step. It spends the challenge nonce, applies
///     the eligibility limit, takes the next place in the minter's line, and
///     writes the record, together or not at all. Because spending the nonce
///     and writing the record are one write, there is no moment at which the
///     nonce is spent and the mint unrecorded: a server that dies before the
///     write leaves the holder's proof as good as new. Because the write is
///     conditional on the nonce having no record, two workers that both
///     verified one proof commit one mint, whatever locks did or did not hold.
///     The bound on mints that revert is part of the eligibility rule, and
///     is applied in this step too, counted from the same records.
///   - `update` changes a record only if nobody changed it since it was read
///     (the version). It answers false without writing otherwise, and the
///     caller then reports where the mint stands; it never tries again in a
///     loop.
///   - There is no counter of the minter's transaction nonce. The next place
///     in the line is the larger of what the chain says is consumed and one
///     past the highest place a record holds, computed inside `commit`.
///
///  This is a reference simplification: one process, two maps, and nothing
///  survives a restart. A production Pass Issuer keeps the same shape in a
///  shared store that provides three things. Conditional writes, so each of
///  the three properties holds across instances. Durable acknowledged writes:
///  a record the store said it wrote is there after a crash, or a mint in
///  flight is forgotten and its place in the line taken again. And reads that
///  do not race the commit: a request that reads "no record" and then finds
///  the nonce spent has only been overtaken by its own repeat, which is why
///  mint.ts reads the record again before it refuses.

/// What the mint challenge endpoint stores with a nonce it issues.
export interface IssuedMintChallenge {
  /// The claimed account. The mint goes to this account and no other.
  account: Address;
  /// The hash of the Client's pickup value, where it sent one. Where it sent
  ///  none, the hash of the value of the first presentation that verifies,
  ///  written onto the challenge before anything that can fail (`verified`).
  pickupHash?: string;
  /// When the nonce stops being known (as in nonceStore.ts, a little after
  ///  the challenge itself expires, and kept for the repeat window after a
  ///  verified presentation was answered without a commit).
  expiresAtMs: number;
  /// A presentation of this message verified, and was answered before any
  ///  commit (a read it needed could not be taken: `read_failed`). Sent
  ///  again inside the repeat window counted from `atMs`, it is the same
  ///  request, and its challenge is not judged expired again.
  verified?: { messageDigest: string; atMs: number };
}

/// Where a verified mint proof stands.
///   - "open": pending. The record is written and the outcome is not decided.
///   - "minted": the mint is `mintDepthBlocks` deep; `tokenId` is on record.
///   - "minted_several": decided, and the mint's logs show more than one
///     token to the account. The proof resolves nothing; every one of them is
///     in `tokenIds`, each counts under the rule, and every answer is
///     `already_minted` with `tokenIds`, inside the repeat window and after.
///   - "not_minted": decided, and no token was minted for this proof.
///   - "already_minted", "not_eligible": the eligibility rule did not admit
///     the proof when the record was to be written. Nothing was sent.
export type MintState = "open" | "minted" | "minted_several" | "not_minted" | "already_minted" | "not_eligible";

/// One thing sent, or about to be sent, at the record's transaction nonce,
///  with the fee and tip it was signed with, so that what is signed later at
///  that nonce outbids it.
export interface SentTransaction {
  kind: "mint" | "cancel";
  hash: Hex;
  raw: Hex;
  fees?: Fees;
  /// When a node first took it (a send that was not refused and got an
  ///  answer). A time that runs from its sending runs from here.
  takenAtMs?: number;
}

/// A cancellation at a nonce below a record's own.
export interface GapTransaction extends SentTransaction {
  txNonce: bigint;
  /// The cancellation's place in the schedule: 0 for the first, and
  ///  MAX_CANCELLATIONS - 1 for the last, at the fee ceiling. A gap found
  ///  late starts at the record's own attempt, so this can be above the
  ///  number of cancellations signed at the nonce before it.
  attempt?: number;
}

export interface MintRecord {
  /// The challenge nonce of the proof: the record's key.
  nonce: string;
  /// Counts the writes to this record; `update` is conditional on it.
  version: number;
  state: MintState;
  account: Address;
  /// Digest of the message verified for this nonce, and of that message with
  ///  the signature first verified for it.
  messageDigest: string;
  proofDigest: string;
  /// Hash of the proof's pickup value: the one sent with the challenge
  ///  request, or else the one the first presentation carried.
  pickupHash: string;
  /// When the record was written: the mint is pending from here, and both
  ///  the time before its first cancellation and the documented time within
  ///  which pending ends are counted from here.
  createdAtMs: number;
  /// The account the mint is sent from and the transaction nonce it is sent
  ///  at. Absent only where nothing is ever sent.
  minter?: Address;
  txNonce?: bigint;
  /// The gas limit the mint is signed with.
  gas?: bigint;
  /// The newest block when the place was taken: the transaction nonce was
  ///  not yet consumed at it, so whatever consumes it does so in a later one.
  sinceBlock?: bigint;
  /// Everything sent at `txNonce`, each recorded before it is sent.
  sent: SentTransaction[];
  /// Cancellations sent at a nonce below `txNonce` that no pending record
  ///  holds (a reorganization reopened it), each recorded before it is
  ///  sent. The mint can only land once every such nonce is consumed, so its
  ///  outcome, decided at its own nonce, is decided only after these settle.
  gaps?: GapTransaction[];
  /// Taken from the chain when the outcome is decided, never earlier: the
  ///  token of a mint that minted one, or every token of one that minted more.
  tokenId?: string;
  tokenIds?: string[];
  mintBlock?: bigint;
  /// The outcome was decided as not minted because the mint itself landed
  ///  and minted nothing: it counts as one that reverted, against
  ///  `mintRevertsPerAccount`. Written with that outcome, in the same write.
  ///  Absent where a cancellation or another transaction of the minter
  ///  consumed the mint's transaction nonce, and where nothing was sent.
  reverted?: true;
  /// When the outcome was decided as minted. The repeat window runs from
  ///  here.
  decidedAtMs?: number;
  /// The last verdict of the line on this pending record, and when it was
  ///  found: whether a stated condition of the documented time did not hold
  ///  (`delayed`), and whether a send at its nonce was refused for lack of
  ///  funds (`unpaid`). Written by mint.ts where it changed, and for
  ///  `delayed` at every step that finds it: `atMs` is then the time of the
  ///  newest such step, and the mint challenge endpoint repeats `delayed`
  ///  only while that is no older than one block gap.
  verdict?: { delayed: boolean; unpaid?: true; atMs: number };
  /// When a node first took a send at the record's nonce after a refusal for
  ///  lack of funds ended `unpaid`. The documented time runs from here, not
  ///  from `createdAtMs`: the time before it ran out on the server, and only
  ///  that time is excused.
  paidSinceMs?: number;
  /// An answer of this record issues acquisition URLs to the account: written
  ///  before any is issued, so a repeat can tell they were retired even where
  ///  `manifestUrl` could not be written.
  manifestIssued?: true;
  /// An acquisition URL the first answer that carried the manifest carried.
  ///  A repeat receives the manifest again only while it is still current.
  manifestUrl?: string;
}

export interface CommitInput {
  nonce: string;
  account: Address;
  messageDigest: string;
  proofDigest: string;
  pickupHash: string;
  nowMs: number;
  /// The eligibility limit, applied inside the step.
  mintsPerAccount: number;
  /// The bound on the account's mints that reverted, applied inside the step
  ///  too: it is part of the eligibility rule.
  mintRevertsPerAccount: number;
  /// A refusal decided before the step: the rule does not admit the account,
  ///  or the Contract would refuse the mint. The nonce is spent all the same.
  refused?: "not_eligible" | "not_minted";
  minter: Address;
  gas: bigint;
  /// The minter's transaction count as the chain reports it now, and the
  ///  block it was read at.
  chainNonce: bigint;
  sinceBlock: bigint;
}

export interface MintStore {
  /// Store a challenge. Challenges are issued to anyone who asks, so every
  ///  write also drops the ones that have expired: the store holds no more
  ///  than were issued within one nonce lifetime.
  issue(nonce: string, challenge: IssuedMintChallenge, nowMs: number): Promise<void>;
  /// How many challenges the store holds.
  issued(): Promise<number>;
  /// The challenge issued under this nonce, while the nonce has neither
  ///  expired nor been spent by `commit`. Looking does not spend it.
  challenge(nonce: string, nowMs: number): Promise<IssuedMintChallenge | undefined>;
  /// Write onto an unspent challenge what a presentation that verified
  ///  carried: the hash of its pickup value where the challenge holds none
  ///  (the first presentation that verifies sets it, and no later one
  ///  changes it), and that this message verified, at `nowMs`. The nonce is
  ///  kept known until at least `keepUntilMs`. Conditional and atomic, like
  ///  every write here. Returns the challenge as it stands after the write,
  ///  or undefined where the nonce is no longer unspent.
  verified(nonce: string, mark: { pickupHash: string; messageDigest: string }, nowMs: number, keepUntilMs: number): Promise<IssuedMintChallenge | undefined>;
  /// The atomic step. Returns the record that stands for the nonce after it:
  ///  the one just written, or the one another presentation wrote first.
  commit(input: CommitInput): Promise<MintRecord>;
  /// Conditional write. False, and nothing written, when the record is no
  ///  longer at `version`.
  update(nonce: string, version: number, patch: Partial<MintRecord>): Promise<boolean>;
  get(nonce: string): Promise<MintRecord | undefined>;
  /// Every record for the account, refusals included.
  byAccount(account: Address): Promise<MintRecord[]>;
  /// The minter's line: every pending record, lowest transaction nonce first.
  open(): Promise<MintRecord[]>;
}

/// How many mints a record counts as under the eligibility limit. "A pending
///  mint included", and a minted token counts whether or not the account
///  still holds it; a mint that minted more than one token counts each. A
///  mint decided as not minted, and a refusal, count for nothing.
export function mintsCounted(record: MintRecord): number {
  switch (record.state) {
    case "open":
    case "minted":
      return 1;
    case "minted_several":
      return record.tokenIds!.length;
    default:
      return 0;
  }
}

/// The mints the records count as, together.
export function mintsCountedIn(records: MintRecord[]): number {
  return records.reduce((total, record) => total + mintsCounted(record), 0);
}

/// How many of the records are mints that reverted: sent, landed, and decided
///  as not minted from the mint's own logs. "A mint whose transaction nonce
///  the Pass Issuer's own cancellation or another of its own transactions
///  consumed does not count against that bound", and neither does a verdict
///  of not minted written where nothing was sent.
export function revertsCountedIn(records: MintRecord[]): number {
  return records.filter((record) => record.state === "not_minted" && record.reverted === true).length;
}

export function createMintStore(): MintStore {
  const challenges = new Map<string, IssuedMintChallenge>();
  const expiring = expiringMap(challenges, (challenge) => challenge.expiresAtMs);
  const records = new Map<string, MintRecord>();

  // Callers get copies, so a record changes only through `update`.
  const copy = (record: MintRecord): MintRecord => ({
    ...record,
    sent: [...record.sent],
    ...(record.gaps ? { gaps: [...record.gaps] } : {}),
    ...(record.tokenIds ? { tokenIds: [...record.tokenIds] } : {}),
  });
  const all = () => [...records.values()];

  return {
    async issue(nonce, challenge, nowMs) {
      expiring.sweep(nowMs);
      expiring.set(nonce, { ...challenge, account: getAddress(challenge.account) });
    },

    async issued() {
      return challenges.size;
    },

    async challenge(nonce, nowMs) {
      const issued = challenges.get(nonce);
      if (issued && nowMs >= issued.expiresAtMs) {
        challenges.delete(nonce);
        return undefined;
      }
      return issued;
    },

    async verified(nonce, mark, nowMs, keepUntilMs) {
      const issued = challenges.get(nonce);
      if (!issued || nowMs >= issued.expiresAtMs) {
        return undefined;
      }
      const stands: IssuedMintChallenge = {
        ...issued,
        pickupHash: issued.pickupHash ?? mark.pickupHash,
        expiresAtMs: Math.max(issued.expiresAtMs, keepUntilMs),
        verified:
          issued.verified === undefined || issued.verified.messageDigest === mark.messageDigest
            ? { messageDigest: mark.messageDigest, atMs: nowMs }
            : issued.verified,
      };
      // Kept for the repeat window, which can put it out of the order of
      // expiry: the store's sweep takes care of that.
      expiring.set(nonce, stands);
      return { ...stands };
    },

    async commit(input) {
      // Conditional on the nonce having no record: a second commit for the
      // same nonce changes nothing and is told what the first one wrote.
      const existing = records.get(input.nonce);
      if (existing) {
        return copy(existing);
      }
      const account = getAddress(input.account);
      const own = all().filter((r) => r.account === account);
      const mints = mintsCountedIn(own);
      const record: MintRecord = {
        nonce: input.nonce,
        version: 1,
        state: "open",
        account,
        messageDigest: input.messageDigest,
        proofDigest: input.proofDigest,
        pickupHash: input.pickupHash,
        createdAtMs: input.nowMs,
        sent: [],
      };
      // The bound on mints that revert is part of the rule: at it, the rule
      // does not mint for the account, whatever else it would admit.
      if (input.refused === "not_eligible" || revertsCountedIn(own) >= input.mintRevertsPerAccount) {
        record.state = "not_eligible";
      } else if (mints >= input.mintsPerAccount) {
        record.state = "already_minted";
      } else if (input.refused === "not_minted") {
        record.state = "not_minted";
      } else {
        // The next place in the line. The chain's count is the floor, so a
        // nonce consumed by anything this store never saw is never reused;
        // places held by records come on top, so two mints in flight never
        // share one.
        const minter = getAddress(input.minter);
        let txNonce = input.chainNonce;
        for (const r of all()) {
          if (r.minter === minter && r.txNonce !== undefined && r.txNonce >= txNonce) {
            txNonce = r.txNonce + 1n;
          }
        }
        record.minter = minter;
        record.txNonce = txNonce;
        record.gas = input.gas;
        record.sinceBlock = input.sinceBlock;
      }
      records.set(input.nonce, record);
      challenges.delete(input.nonce);
      return copy(record);
    },

    async update(nonce, version, patch) {
      const record = records.get(nonce);
      if (!record || record.version !== version) {
        return false;
      }
      records.set(nonce, { ...record, ...patch, nonce, version: version + 1 });
      return true;
    },

    async get(nonce) {
      const record = records.get(nonce);
      return record ? copy(record) : undefined;
    },

    async byAccount(account) {
      const wanted = getAddress(account);
      return all()
        .filter((r) => r.account === wanted)
        .map(copy);
    },

    async open() {
      return all()
        .filter((r) => r.state === "open")
        .sort((a, b) => (a.txNonce! < b.txNonce! ? -1 : 1))
        .map(copy);
    },
  };
}
