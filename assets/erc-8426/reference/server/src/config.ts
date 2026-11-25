import { getAddress, type Address } from "viem";

/// The two configurations the standard defines under "Acquisition URLs".
///
///  - "public": the manifest is served to anyone. Its acquisition URLs are
///    public data (one chain read from anyone who can enumerate token ids), so
///    they are hygiene only and never a proof of possession.
///  - "gated": manifest resolution is gated behind a proof of control of the
///    owning account, reusing the challenge flow with the acquire action. Only
///    in this configuration may an acquisition URL stand in as a possession
///    proof, and here the URLs MUST rotate on transfer.
export type ManifestMode = "public" | "gated";

export interface ServerConfig {
  /// The verifier identity. In a Sign-In with Ethereum challenge this is the
  ///  `domain` on the first line, and the standard's authorization section
  ///  requires the verifier to check it. Kept scheme-implicit (HTTPS) to match
  ///  the spec's example challenge.
  domain: string;

  /// The RFC 3986 URI that is the subject of the signing (the SIWE `URI`
  ///  field). This is where signed action messages are submitted.
  uri: string;

  /// Base origin used to compose stubbed capability acquisition URLs.
  baseUrl: string;

  /// The chain and contract this server issues passes for. The challenge binds
  ///  all three of (chainId, contract, tokenId) as a CAIP-19 asset id, and the
  ///  gated manifest flow reads them from here rather than from the request.
  chainId: number;
  contract: Address;

  /// Lifetime of an issued challenge. The SIWE `Expiration Time` is
  ///  `Issued At` plus this many seconds; a short window keeps a leaked proof
  ///  from staying useful.
  challengeTtlSeconds: number;

  /// How long a nonce is retained in the store. Deliberately a little longer
  ///  than the challenge lifetime so that a submission arriving after the
  ///  message expired is rejected as "challenge_expired" (precise) rather than
  ///  as an unknown nonce (generic). The single-use consumption, not eviction,
  ///  is what stops replay inside the window.
  nonceTtlSeconds: number;

  /// How long the outcome of a completed request is kept so that a repeat of
  ///  an identical request is answered with it rather than handled again. The
  ///  standard: "a repeat of an identical request is not a replay"; devices
  ///  retry a request they abandoned, so one tap can arrive twice. Seconds,
  ///  not minutes: the window covers a device's retry, not a user's.
  repeatWindowSeconds: number;

  /// Which of the two spec configurations the manifest endpoint operates in.
  manifestMode: ManifestMode;

  /// The action name used by the gated manifest flow, surfaced in the challenge
  ///  as `urn:wallet-pass:action:acquire`.
  acquireAction: string;

  /// The action name a signed rotation request carries, surfaced as
  ///  `urn:wallet-pass:action:rotate`. It is its own action rather than a reuse
  ///  of the acquire proof because "an acquire proof MUST NOT authorize any
  ///  other action" (Gated acquisition), and rotating every live URL is another
  ///  action.
  rotateAction: string;

  /// The actions a pass may expose as capability links in the gated
  ///  configuration (The capability configuration). Each installed pass gets
  ///  one unguessable link per action here, bound to its token. The acquire
  ///  and rotate actions are never in this list: they always take a signed
  ///  proof.
  capabilityActions: string[];

  /// The action name of a mint challenge, surfaced as
  ///  `urn:wallet-pass:action:mint` (First issuance at mint). A mint proof
  ///  and an acquire proof never stand in for each other.
  mintAction: string;

  /// The SIWE `URI` of a mint challenge: the mint endpoint.
  mintUri: string;

  /// The eligibility rule's limit: how many tokens this server mints for one
  ///  account. Counted from the server's own record of its mints, a pending
  ///  mint included, and never from what the account holds.
  mintsPerAccount: number;

  /// The bound on mints that revert, which is part of the eligibility rule:
  ///  once this many mints sent for one account have ended `not_minted`
  ///  because the mint itself landed and minted nothing, the next verified
  ///  proof of that account is refused as `not_eligible` and nothing is sent.
  ///  Such a mint costs the minter its gas and the account nothing, so an
  ///  account that can make its mints revert could otherwise spend the minter
  ///  without end. Counted from the server's own record, over all time, in
  ///  the step that applies `mintsPerAccount`. A mint whose transaction nonce
  ///  a cancellation or another transaction of the minter consumed does not
  ///  count, and neither does a mint for which nothing was sent. Mints in
  ///  flight together can each revert, so where `mintsPerAccount` is above 1
  ///  the most one account can reach is this number plus `mintsPerAccount`
  ///  minus one; with one mint per account it is this number exactly.
  mintRevertsPerAccount: number;

  /// The stated depth. A mint's outcome is decided once whatever consumed its
  ///  transaction nonce is this many blocks deep; until then the answer is
  ///  pending, and no token id or manifest is released.
  mintDepthBlocks: number;

  /// The most gas this server signs a mint for, headroom included. A mint
  ///  whose estimate asks for more is declined before anything is sent: a
  ///  recipient that runs code when it receives a token must not set what
  ///  the issuer pays.
  mintGasCeiling: number;

  /// When the first cancellation goes out: this many seconds after the record
  ///  of the mint is written, a mint whose transaction nonce is not consumed
  ///  has the nonce used up by a cancellation, and another goes out each time
  ///  this many seconds pass again, each at a higher fee, at most
  ///  `MAX_CANCELLATIONS` (six), the last at `mintFeeCeilingGwei`. This is
  ///  not the documented time: pending ends only once the cancellation (or
  ///  the mint, whichever the chain takes) is `mintDepthBlocks` deep. The
  ///  documented time is `mintPendingBoundSeconds` below.
  mintFirstCancellationSeconds: number;

  /// The time one block takes on the configured chain, in seconds (12 on
  ///  Ethereum mainnet, chain id 1). It turns the stated depth into time in
  ///  `mintPendingBoundSeconds`.
  mintBlockSeconds: number;

  /// The fee ceiling, a number stated in gwei per gas: no transaction at a
  ///  mint's transaction nonce offers more, and the last cancellation offers
  ///  exactly this. The mint and every cancellation before the last offer at
  ///  most ten elevenths of it, so the last outbids each of them by 10%.
  ///  While the fee the chain asks is above it, the documented time does not
  ///  hold and the pending answer says `delayed`.
  mintFeeCeilingGwei: number;

  /// The documented repeat window of a mint request, counted from when the
  ///  mint's outcome was decided. The number trades two things. It is how
  ///  long a holder who walked away (the outcome can be decided by the timer,
  ///  with no holder watching) can still collect the pass with the one
  ///  signature they gave; after it they are told the token id and sign an
  ///  ordinary acquire challenge. It is also how long a captured whole
  ///  request, proof and pickup value together, stays good.
  mintRepeatWindowSeconds: number;

  /// Whether a mint challenge request must carry the hash of the Client's
  ///  pickup value. When true, a request without `pickupHash` is refused as
  ///  `invalid_request`, so no proof exists whose pickup value is set by
  ///  whoever presents it first.
  mintRequirePickupHash: boolean;
}

/// A ready-to-use configuration. The chain id and contract mirror the values in
///  the spec's worked example so an issued challenge lines up with it field for
///  field.
export function defaultConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
  const base: ServerConfig = {
    domain: "issuer.example",
    uri: "https://issuer.example/wallet-pass/actions",
    baseUrl: "https://issuer.example",
    chainId: 1,
    contract: getAddress("0x5F9B5a1cdED9d6B3f5E8a2C47B0e13d6A8F4c2e1"),
    challengeTtlSeconds: 300,
    nonceTtlSeconds: 600,
    repeatWindowSeconds: 30,
    manifestMode: "public",
    acquireAction: "acquire",
    rotateAction: "rotate",
    capabilityActions: ["feed", "water"],
    mintAction: "mint",
    mintUri: "https://issuer.example/wallet-pass/mint",
    mintsPerAccount: 1,
    mintRevertsPerAccount: 3,
    mintDepthBlocks: 12,
    mintFirstCancellationSeconds: 120,
    mintBlockSeconds: 12,
    mintGasCeiling: 500_000,
    mintFeeCeilingGwei: 200,
    mintRepeatWindowSeconds: 600,
    mintRequirePickupHash: false,
  };
  // Apply only the overrides that are actually set, so an unset environment
  // variable never clobbers a default with undefined.
  for (const [key, value] of Object.entries(overrides)) {
    if (value !== undefined) {
      (base as unknown as Record<string, unknown>)[key] = value;
    }
  }
  return base;
}

/// Most cancellations ever signed for one transaction nonce. Each offers a
///  higher fee than the last, and the last offers the fee ceiling itself.
export const MAX_CANCELLATIONS = 6;

/// The documented time within which pending ends, in seconds, counted from
///  when the record of the mint is written:
///
///    (MAX_CANCELLATIONS + 1) x mintFirstCancellationSeconds
///      + mintDepthBlocks x (mintBlockSeconds + MINT_BLOCK_SLACK_SECONDS)
///
///  With this configuration's defaults that is 7 x 120 + 12 x 24 = 1,128
///  seconds. The block gap, `mintBlockSeconds` plus the slack, is the
///  longest the stated conditions let the chain go without a block. Why it
///  holds, by the code's own path: the last cancellation, at the fee
///  ceiling, is due 6 x mintFirstCancellationSeconds after the record is
///  written and goes out at the next step of the line (a request, or the
///  timer in server.ts, every 15 seconds); within one block gap the
///  transaction nonce is consumed, or the answer says `delayed`. Whatever
///  consumed it is `mintDepthBlocks` deep within that many block gaps, and
///  the next step decides the outcome. Two steps and one gap fit in the
///  period this leaves (`assertMintTiming`).
///
///  It holds while these three conditions do, which this server does not
///  control, and the pending answer carries `delayed: true` while one of
///  them does not, and otherwise only past this number (below):
///   - a node answers (a read or a send that gets no answer is never read as
///     one; a send the node answers, "nonce too low" for example, is an
///     answer);
///   - the chain includes transactions: a block at least every
///     `mintBlockSeconds` plus `MINT_BLOCK_SLACK_SECONDS`, by the head
///     block's own timestamp against this server's clock, and a transaction
///     at the fee ceiling included within one such gap after a node takes it
///     (a head older than that, or a last cancellation, at the ceiling, that
///     a node took longer ago and that is still not included, does not hold
///     it);
///   - the fee stays under `mintFeeCeilingGwei` (a head block whose base fee
///     is above the ceiling, or a last cancellation that the node refuses
///     for a fee below the base fee, does not hold it).
///  The head is read once for each step of the line and by the mint
///  challenge endpoint, so both endpoints say `delayed` for these from the
///  first step that sees them, before any cancellation.
///  With all three holding, the minter able to pay and the server doing its
///  part below, pending ends inside this number, so pending that outlives it
///  while the chain answers says `delayed` too: the server did not do its
///  part (a store that takes no writes, for example), which is then said as
///  `delayed` rather than not at all.
///
///  Everything else is the server's to keep, and is no condition: the
///  minter can pay (a send the node refuses for lack of funds is not sent,
///  the time runs all the same, nothing says `delayed` for it, and once the
///  minter can pay the mint, or past its time a cancellation, goes out at the
///  recorded nonce, and the time runs again from then); the store takes
///  writes; and something carries the line forward (each request does, and
///  server.ts runs a timer two of whose intervals plus one block gap fit in
///  `mintFirstCancellationSeconds`). A mint whose
///  transaction nonce was consumed by a transaction this server did not
///  record ends without an operator: once that is `mintDepthBlocks` deep,
///  the Contract's logs, from `mintDepthBlocks` below the block the record
///  names, decide. Only a mint to the account sent by the minter at that
///  nonce, and on no other request's record, is this request's; none: not
///  minted.
/// How often server.ts carries the minter's line forward when no request
///  does, in seconds.
export const MINT_LINE_TIMER_SECONDS = 15;

/// How much older than `mintBlockSeconds` the head block may be, by its own
///  timestamp against this server's clock, while the chain still counts as
///  including transactions: room for the two clocks to differ, for a block
///  to reach the node, and for one missed block. The stated condition
///  includes it, and so does the documented time.
export const MINT_BLOCK_SLACK_SECONDS = 12;

/// The longest the stated conditions let the chain go without a block, in
///  seconds: `mintBlockSeconds` plus `MINT_BLOCK_SLACK_SECONDS`.
export function mintBlockGapSeconds(config: ServerConfig): number {
  return config.mintBlockSeconds + MINT_BLOCK_SLACK_SECONDS;
}

/// The assumption the documented time rests on: two steps of the line's
///  timer plus one block gap fit in `mintFirstCancellationSeconds`, so that a
///  cancellation that falls due goes out and is included before the next
///  one falls due, and the last one's outcome is decided by one more step
///  inside the period the documented time leaves for it. Throws, saying so,
///  where the configuration breaks it: a server that serves the mint
///  endpoint refuses to start then.
export function assertMintTiming(config: ServerConfig): void {
  if (2 * MINT_LINE_TIMER_SECONDS + mintBlockGapSeconds(config) > config.mintFirstCancellationSeconds) {
    throw new Error(
      `the documented time needs two steps of the line's timer (${MINT_LINE_TIMER_SECONDS} s each) plus one block gap (mintBlockSeconds plus MINT_BLOCK_SLACK_SECONDS, ${mintBlockGapSeconds(config)} s) to fit in mintFirstCancellationSeconds (${config.mintFirstCancellationSeconds} s)`,
    );
  }
}

export function mintPendingBoundSeconds(config: ServerConfig): number {
  return (MAX_CANCELLATIONS + 1) * config.mintFirstCancellationSeconds + config.mintDepthBlocks * mintBlockGapSeconds(config);
}
