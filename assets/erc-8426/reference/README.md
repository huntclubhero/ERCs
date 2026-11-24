# Wallet Pass Extension for NFTs: Reference Implementation

Reference implementation for the draft ERC "Wallet Pass Extension for NFTs". The proposal lets an ERC-721 token advertise that it can be represented as a native mobile wallet pass (Apple Wallet, Google Wallet), defines the pass manifest clients fetch to acquire those passes, and specifies how state-changing actions reachable from a pass are authorized. It also defines one exchange in which a single signature mints a token and acquires its pass (First issuance at mint), and a binding for ERC-1155 ids with many holders.

This code exists to teach the specification, not to ship a product. Everything is deliberately small and readable.

## Layout

| Spec section | Where it lives here |
| --- | --- |
| Contract interface (`IERC721WalletPass`, `0xef5f1e71`) | `contracts/src/IERC721WalletPass.sol` (interface verbatim), `contracts/src/ERC721WalletPass.sol` (minimal ERC-721 implementation) |
| Issuer identity commitment (OPTIONAL, `IERC721WalletPassIssuer`, `0x470be7e9`) | `contracts/src/IERC721WalletPassIssuer.sol` (interface verbatim), identifier asserted in `contracts/test/ERC721WalletPass.t.sol` |
| `PassUpdate` / `BatchPassUpdate` events | `contracts/src/ERC721WalletPass.sol` (a mutable per-token level emits `PassUpdate`; `refreshPasses` emits an inclusive `BatchPassUpdate`), tests in `contracts/test/ERC721WalletPass.t.sol` |
| Pass manifest | `server/src/passStore.ts` (manifest shape and capability mapping), `GET /manifest/:tokenId` in `server/src/app.ts` |
| Acquisition URLs (capability URLs, rotation) | `server/src/passStore.ts` (`rotateOnTransfer`), `GET /passes/:format/:token` |
| Acquisition URLs (the public and gated configurations) and Gated acquisition | `server/src/config.ts` (`ManifestMode`), gated proof check and first-claim rotation in `server/src/app.ts` |
| Authorization of pass-reachable actions (challenge floor) | `server/src/siwe.ts` (ERC-4361 message construction), `server/src/nonceStore.ts` (single-use nonces with expiry), `server/src/authorize.ts` (field-by-field verification plus the fresh `ownerOf` read), `POST /challenge` and `POST /action` |
| Authorization of pass-reachable actions, check (2) (the fresh ownership read) | `server/src/chainReader.ts` (injectable `ChainReader`; tests inject a fake, production uses viem against any RPC) |
| The capability configuration (action links standing in for check (1)) | `server/src/capability.ts` (link resolution and the unconditional fresh read, condition by condition), `server/src/passStore.ts` (`actionLinks`, `resolveActionCapability`, `rotateOnOwnerRequest`), `GET` and `POST /links/:capability` and `POST /manifest/:tokenId/rotate` in `server/src/app.ts`, tests in `server/test/capability.test.ts` |
| Example challenge (the specification's worked example) | asserted shape in `server/test/challenge.test.ts`; the mint challenge example in `server/test/mint.test.ts` |
| First issuance at mint (OPTIONAL): the mint challenge and the mint endpoint | `server/src/mint.ts` (`mintChallenge`, `mintRequest`, and the answer by where the mint stands), `GET /mint/challenge` and `POST /mint` in `server/src/app.ts`, `buildMintChallengeMessage` in `server/src/siwe.ts` |
| First issuance at mint: the record written before anything is sent, eligibility counted from it | `server/src/mintStore.ts` (`commit`, the one atomic step: nonce spent, limit applied, place in the minter's line taken, record written; `update`, the conditional write) |
| First issuance at mint: the chain decides the outcome; pending and how it ends | `server/src/mintChain.ts` (injectable `MintChain`; tests inject a fake chain, production signs and sends through viem), `advanceLine` in `server/src/mint.ts` (record the hash, then send; cancel after `mintCancelAfterSeconds`; take the outcome `mintDepthBlocks` deep) |
| ERC-1155 binding: the Contract | `contracts/src/IERC1155WalletPass.sol` (the same function and events, the same identifier `0xef5f1e71`), `contracts/src/ERC1155WalletPass.sol` (minimal ERC-1155: `passURI` throws for an id with no supply; only the contract owner can cause `PassUpdate`), tests in `contracts/test/ERC1155WalletPass.t.sol` |
| ERC-1155 binding: the pair and its entitlement, losing entitlement | `server/src/erc1155.ts` (acquisition URLs per account, each pass dated with the block its account was read as entitled at, retirement on a read at or after that block), `BalanceReader` in `server/src/chainReader.ts`, the `/erc1155/` routes in `server/src/app.ts`, tests in `server/test/erc1155.test.ts` |

## Running the tests

Contracts (Foundry). The two library dependencies are not vendored here; install them at the tested versions first:

```shell
cd contracts
forge install foundry-rs/forge-std@v1.9.4 --no-git
forge install OpenZeppelin/openzeppelin-contracts@v5.1.0 --no-git
forge test
```

Server (Node.js 22 or later, vitest):

```shell
cd server
npm install
npx vitest run
```

To run one suite, name its file: `npx vitest run test/mint.test.ts` for First issuance at mint, `npx vitest run test/erc1155.test.ts` for the ERC-1155 binding. `forge test --match-contract ERC1155WalletPassTest` runs the ERC-1155 contract tests alone. None of them needs a node.

The server suite exercises the floor property by property: replayed nonce rejected, expired challenge rejected, wrong verifier domain rejected, proof for one action or token refused for another, a proof for a chain or contract other than the configured one refused, an acquire proof refused as an action, a malformed signature refused without a crash, ownership transfer between challenge and action refused by the fresh read, a token with no owner refused as not the owner while a failed read is answered as retryable (503 with Retry-After) and never from a cached owner, gated manifest refused without a control proof (and every gated 401 points at the challenge endpoint), acquisition URLs rotated on a new owner's first claim and left alone on a repeat claim, rotated capability URLs stop resolving, and a full happy path in which a runtime-generated key signs a real challenge. The capability suite puts the weaker configuration on the same footing, one test per condition the standard states: a link bound to one action refused for another, a rotated link refused (rotation on transfer, and on the owner's signed request through the rotate route), a sold token behind a still-live link refused by the fresh read, a failed read answered as retryable, GET on a link side-effect free, no action links in the public configuration, and, asserted on purpose as the disclosed residual, a forwarded link acting under an unchanged owner. The repeat suite (`server/test/repeat.test.ts`, backed by `server/src/repeatStore.ts`) covers the rule that a repeat of an identical request is not a replay: identical requests arriving together execute once, an identical repeat inside `repeatWindowSeconds` receives the first outcome rather than `nonce_invalid`, a repeat after the window meets the nonce store, a request that differs in any field is its own request, a rotated link is refused before the repeat store is consulted, the fresh entitlement read is part of the repeat key, so a repeat after the token changed hands is judged afresh and refused, a 503 is never recorded, the window is measured from completion, the rotate route gets the same repeat treatment, and a repeated manifest request is never answered from a record. The manifest suite also covers an ERC-1271 contract account (injected verifier), a mixed pair of proof header names refused as `invalid_request`, and the first claim re-issuing links minted before any claim.

The mint suite (`server/test/mint.test.ts`) runs First issuance at mint against a fake chain (`server/test/fakeMintChain.ts`) that can hold a transaction back, drop it, revert it, reorganize blocks, answer behind the head, and keep only recent state, and against a mint store that can fail a write. One property per test: the mint challenge has the shape of the specification's example and reserves nothing; an `acquire` proof never mints, and a mint proof is refused at the manifest endpoint, the rotate route and the action endpoint as `binding_mismatch`; an account the rule does not admit is refused only after its proof verifies; no challenge is issued while a mint for the account is pending; two proofs signed before either mint commit one mint; a token sent by someone else is not counted and a token sold still is; a presentation without the matching pickup value is refused before the nonce is spent, and a copy of the proof never receives the manifest; the sender, transaction nonce and hash are on record at the moment the transaction is sent; the minter's nonce is read from the chain and never from a stored counter; the answer is pending, with no token id, until the mint is the stated depth deep; `not_minted` is never answered before that depth, including when a reorganization exchanges a cancellation for the mint; a token id that shifts in a reorganization is never released; a mint is signed with half as much gas again as its estimate; contract state is read at the head and never at the mint's old block; a node behind the mint is answered as pending, never as `not_owner` or `read_failed`; a failed store write after the mint landed only delays the answer; a receipt read that throws is unknown and never "no receipt"; a send the node refused is not sent, starts no clock toward cancellation, and goes out again for the same proof; a mint queued behind a stuck one also ends; two workers that verified one proof send one mint; a server that dies before the record is written leaves the same proof good for exactly one mint; a store that answers without writing gets a pending answer and no loop; the repeat window runs from the first answer that carried the manifest; a repeat after the holder rotated, or after the account lost entitlement and got the token back, gets the token id and no manifest; and after the window the proof resolves nothing and the token is acquired with an `acquire` proof.

The ERC-1155 suite (`server/test/erc1155.test.ts`) covers the binding for the gated configuration: the challenge names the token under `erc1155` and a proof that names it under `erc721` is refused as `binding_mismatch`; a holder below the minimum holding is refused; two holders of one id each get their own acquisition URLs; one holder selling does not retire another's, and selling down to the minimum retires nothing; a balance found below the minimum retires the pass on the request whose read finds it; a lagging read never retires a pass; and a balance that returns after falling gets a new pass while the old links stay dead.

## Reference simplifications

This is a single-process reference. The nonce store, pass store, and capability mappings are in memory; a production deployment swaps in persistent storage.

Pass generation itself (PKPass signing with Apple certificates, Google Wallet object and JWT minting, platform push) is out of the specification's scope, so acquisition URLs here resolve to JSON stubs that demonstrate the capability mapping and its rotation, not `application/vnd.apple.pkpass` content. The [platform notes](../implementation-notes.md) cover what the platforms add on top.

Capability rotation has two operational triggers here: the gated manifest path rotates on a new owner's first claim (`rotateOnTransfer`), as Gated acquisition requires, and the rotate route rotates on the owner's signed request (`rotateOnOwnerRequest`). A production deployment adds the third, a transfer watcher, so that rotation also happens when the implementation observes the transfer before the new owner claims. Action links are opaque capabilities that resolve to a stub action here; a production pass generator embeds them in the signed pass. Key management for user accounts is out of scope; tests generate throwaway keys at runtime.

The mint endpoint documents four things the specification asks a Pass Issuer to state, all in `server/src/config.ts`: the eligibility rule (`mintsPerAccount` mints per account, counted from the record, for the accounts the injected `eligible` function admits), the depth at which an outcome is decided (`mintDepthBlocks`), the time after which pending is ended by a cancellation (`mintCancelAfterSeconds`, with the conditions under which it holds), and the repeat window (`mintRepeatWindowSeconds`). `mintRequirePickupHash` makes the mint challenge endpoint refuse a request that carries no pickup hash. It is built for an externally owned minter and a token id taken from the mint. A smart account behind a bundler, a token id fixed before signing, rate limits, and the cross-origin headers are not built. `server/src/server.ts` serves the mint endpoint when `MINTER_KEY` is set and advances the minter's line on a timer.

The ERC-1155 binding is built for the gated configuration with one pass per pair of an id and an account, one minimum holding for every id, and no action links, so a pass that loses entitlement is retired. Rotation on an account's request, a transfer watcher, the going dark exception, per unit passes, delegates, and the public configuration are not built.

## License

CC0 1.0 Universal. See `LICENSE`.
