import { randomBytes } from "node:crypto";
import { describe, it, expect } from "vitest";
import request from "supertest";
import type { Express } from "express";
import type { Address } from "viem";
import type { PrivateKeyAccount } from "viem/accounts";

import { assertMintTiming, defaultConfig, MAX_CANCELLATIONS, MINT_BLOCK_SLACK_SECONDS, MINT_LINE_TIMER_SECONDS, mintBlockGapSeconds, mintPendingBoundSeconds, type ServerConfig } from "../src/config.js";
import { createNonceStore } from "../src/nonceStore.js";
import { eoaSignatureVerifier, VerifierUnavailable, type SignatureVerifier } from "../src/verifiers.js";
import { createPassStore } from "../src/passStore.js";
import { createMintStore, type MintStore } from "../src/mintStore.js";
import { mintedTokenIds, SendRefused } from "../src/mintChain.js";
import { advanceLine, pickupHashOf, type MintDeps } from "../src/mint.js";
import { buildMintChallengeMessage } from "../src/siwe.js";
import { createApp } from "../src/app.js";
import { capabilityTokenFromUrl, createClock, newSigner, withProof } from "./helpers.js";
import { FakeMintChain, flaky, GAS_LATER_MINT } from "./fakeMintChain.js";

/// The stated depth in this suite: a mint's outcome is decided 3 blocks deep.
const DEPTH = 3;

interface Proof {
  message: string;
  signature: `0x${string}`;
}

/// The server with a fake chain behind both the mint chain and the ownership
///  reader, a mint store that can be made to fail, and the shared clock.
function build(
  overrides: Partial<ServerConfig> = {},
  options: { eligible?: MintDeps["eligible"]; verifier?: SignatureVerifier; slowStore?: (store: MintStore) => MintStore; blockTimes?: boolean } = {},
) {
  const config = defaultConfig({ manifestMode: "gated", mintDepthBlocks: DEPTH, ...overrides });
  const clock = createClock();
  // With `blockTimes`, every block carries the time it was made, so a test can
  // have the chain stop making blocks; without, the head always reads as new.
  const chain = new FakeMintChain(config.contract, options.blockTimes ? clock.now : undefined);
  const store = flaky(createMintStore());
  const passStore = createPassStore(config, clock.now);
  const verifier = options.verifier ?? eoaSignatureVerifier();
  const deps: MintDeps = { config, verifier, chain, passStore, mintChain: chain, mintStore: store, eligible: options.eligible, now: clock.now };
  const appWith = (appVerifier: SignatureVerifier): Express =>
    createApp({
      config,
      nonces: createNonceStore(),
      verifier: appVerifier,
      chain,
      passStore,
      mint: { chain, store: options.slowStore ? options.slowStore(store) : store, eligible: options.eligible },
      now: clock.now,
    });
  return { app: appWith(verifier), appWith, config, clock, chain, store, passStore, deps };
}
type H = ReturnType<typeof build>;

/// A pickup value as a Client chooses it: 128 bits from a secure source.
const newPickup = () => randomBytes(16).toString("base64url");

function getChallenge(h: H, account: Address, pickup?: string) {
  const hash = pickup === undefined ? "" : `&pickupHash=${pickupHashOf(pickup)}`;
  return request(h.app).get(`/mint/challenge?address=${account}${hash}`);
}

/// Fetch a mint challenge for the signer (sending the pickup hash unless told
///  not to) and sign it.
async function signMint(h: H, signer: PrivateKeyAccount, pickup: string, sendHash = true): Promise<Proof> {
  const res = await getChallenge(h, signer.address, sendHash ? pickup : undefined);
  expect(res.status).toBe(200);
  const message = res.body.message as string;
  return { message, signature: await signer.signMessage({ message }) };
}

/// A mint request: the proof in the two proof headers, the pickup value in
///  its own.
function present(app: Express, proof: Proof, pickup?: string) {
  const req = withProof(request(app).post("/mint"), proof.message, proof.signature);
  return pickup === undefined ? req : req.set("Wallet-Pass-Pickup", pickup);
}

/// A holder's whole first step: challenge, signature, first presentation.
async function begin(h: H, signer: PrivateKeyAccount = newSigner()) {
  const pickup = newPickup();
  const proof = await signMint(h, signer, pickup);
  const first = await present(h.app, proof, pickup);
  return { signer, pickup, proof, first, again: () => present(h.app, proof, pickup) };
}

/// Mine whatever waits and bury it the stated depth.
const settle = (h: H) => h.chain.mine(1 + DEPTH);

const seconds = (n: number) => n * 1000;

/// The documented time within which pending ends, in seconds, as the server
///  states it.
const documentedTime = (config: ServerConfig): number => mintPendingBoundSeconds(config);

describe("the mint challenge (First issuance at mint)", () => {
  it("issues a mint challenge shaped like the specification's example", async () => {
    const h = build();
    const signer = newSigner();
    const res = await getChallenge(h, signer.address);
    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.body.message).toBe(
      [
        "issuer.example wants you to sign in with your Ethereum account:",
        signer.address,
        "",
        "Authorize the mint action for one new wallet pass token on issuer.example.",
        "",
        "URI: https://issuer.example/wallet-pass/mint",
        "Version: 1",
        "Chain ID: 1",
        `Nonce: ${res.body.nonce}`,
        "Issued At: 2026-08-07T15:04:05.000Z",
        "Expiration Time: 2026-08-07T15:09:05.000Z",
        "Resources:",
        // A CAIP-19 asset type: chain id and contract address, no token id.
        `- eip155:1/erc721:${h.config.contract}`,
        "- urn:wallet-pass:action:mint",
      ].join("\n"),
    );
    // Beside a challenge too, the answer names what was minted for the account.
    expect(res.body.tokenIds).toEqual([]);
    expect(res.body.pending).toBeUndefined();
  });

  it("refuses a challenge request without a valid address, or with a malformed pickup hash", async () => {
    const h = build();
    const missing = await request(h.app).get("/mint/challenge");
    expect(missing.status).toBe(400);
    expect(missing.body.error).toBe("invalid_request");
    const badHash = await request(h.app).get(`/mint/challenge?address=${newSigner().address}&pickupHash=ABC`);
    expect(badHash.status).toBe(400);
    expect(badHash.body.error).toBe("invalid_request");
  });

  it("refuses a challenge request that carries no pickup hash, where the issuer requires one", async () => {
    const h = build({ mintRequirePickupHash: true });
    const signer = newSigner();
    const without = await getChallenge(h, signer.address);
    expect(without.status).toBe(400);
    expect(without.body.error).toBe("invalid_request");
    expect((await getChallenge(h, signer.address, newPickup())).status).toBe(200);
  });

  it("sends nothing and advances nothing for a challenge request: it only reads", async () => {
    const h = build();
    const { signer } = await begin(h);
    // The node forgot the mint. A verified request would hand it over again.
    h.chain.dropPool();
    const sends = h.chain.sends.length;
    expect((await getChallenge(h, signer.address)).status).toBe(202);
    expect(h.chain.sends).toHaveLength(sends);
  });

  it("keeps no more challenges than were issued within one nonce lifetime", async () => {
    const store = createMintStore();
    const account = newSigner().address;
    for (let i = 0; i < 50; i += 1) {
      await store.issue(`nonce-${i}`, { account, expiresAtMs: 1000 + i }, i);
    }
    // Written at a time when all fifty have expired: they are dropped on
    // this write, not when somebody happens to look them up.
    await store.issue("fresh", { account, expiresAtMs: 5000 }, 2000);
    expect(await store.issued()).toBe(1);
  });

  it("reserves nothing for an unverified request: challenges use up no eligibility and send nothing", async () => {
    const h = build();
    const signer = newSigner();
    const nonces = new Set<string>();
    for (let i = 0; i < 5; i += 1) {
      const res = await getChallenge(h, signer.address);
      expect(res.status).toBe(200);
      nonces.add(res.body.nonce);
    }
    // Every challenge carries a fresh nonce.
    expect(nonces.size).toBe(5);
    expect(h.chain.sends).toHaveLength(0);
    expect(await h.store.all()).toHaveLength(0);
    // The account is as eligible as it was before anyone asked.
    expect((await begin(h, signer)).first.status).toBe(202);
  });

  it("answers a mint request that carries no proof with proof_required and the mint challenge endpoint", async () => {
    const h = build();
    const res = await request(h.app).post("/mint").set("Wallet-Pass-Pickup", newPickup());
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "proof_required", challenge: "https://issuer.example/mint/challenge" });
    // With neither proof nor pickup value, the missing proof is what is named.
    const bare = await request(h.app).post("/mint");
    expect(bare.status).toBe(401);
    expect(bare.body.error).toBe("proof_required");
  });
});

describe("a mint proof and an acquire proof never stand in for each other", () => {
  it("refuses an acquire proof at the mint endpoint, and sends no mint", async () => {
    const h = build();
    const signer = newSigner();
    const challenge = await request(h.app).get(`/manifest/412/challenge?address=${signer.address}`);
    const message = challenge.body.message as string;
    const res = await present(h.app, { message, signature: await signer.signMessage({ message }) }, newPickup());
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("binding_mismatch");
    expect(h.chain.sends).toHaveLength(0);
  });

  it("refuses a mint proof at the manifest endpoint and the rotate route as binding_mismatch", async () => {
    const h = build();
    const { proof, signer } = await begin(h);
    settle(h);
    // Even for the token the account now owns: a proof that names no token id
    // is never matched to a token.
    expect(await h.chain.ownerOf(h.config.contract, "1")).toBe(signer.address);
    const manifest = await withProof(request(h.app).get("/manifest/1"), proof.message, proof.signature);
    expect(manifest.status).toBe(400);
    expect(manifest.body.error).toBe("binding_mismatch");
    const rotate = await withProof(request(h.app).post("/manifest/1/rotate"), proof.message, proof.signature);
    expect(rotate.status).toBe(400);
    expect(rotate.body.error).toBe("binding_mismatch");
  });

  it("refuses a mint proof at the action endpoint as binding_mismatch, and the mint action itself as a request", async () => {
    const h = build();
    const { proof } = await begin(h);
    settle(h);
    const target = { chainId: 1, contract: h.config.contract, tokenId: "1" };
    const feed = await request(h.app).post("/action").send({ ...proof, ...target, action: "feed" });
    expect(feed.status).toBe(400);
    expect(feed.body.error).toBe("binding_mismatch");
    const mint = await request(h.app).post("/action").send({ ...proof, ...target, action: "mint" });
    expect(mint.status).toBe(400);
    expect(mint.body.error).toBe("invalid_request");
  });

  it("refuses a mint proof whose claimed account is not the one stored with the nonce", async () => {
    const h = build();
    const holder = newSigner();
    const thief = newSigner();
    const pickup = newPickup();
    const issued = await getChallenge(h, holder.address);
    // The thief writes a mint challenge of its own around the holder's nonce.
    const message = buildMintChallengeMessage({
      domain: h.config.domain,
      uri: h.config.mintUri,
      account: thief.address,
      chainId: h.config.chainId,
      contract: h.config.contract,
      action: "mint",
      nonce: issued.body.nonce,
      issuedAt: new Date(h.clock.now()),
      expirationTime: new Date(h.clock.now() + seconds(300)),
    });
    const res = await present(h.app, { message, signature: await thief.signMessage({ message }) }, pickup);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("binding_mismatch");
    expect(h.chain.sends).toHaveLength(0);
    // The thief's presentation spent nothing: the holder's own proof mints.
    const own = issued.body.message as string;
    expect((await present(h.app, { message: own, signature: await holder.signMessage({ message: own }) }, pickup)).status).toBe(202);
  });

  it("answers a signature check that could not be taken as read_failed, and leaves the proof good", async () => {
    let down = true;
    const eoa = eoaSignatureVerifier();
    const h = build(
      {},
      {
        verifier: {
          async verify(input) {
            if (down) {
              throw new VerifierUnavailable("the account's validation could not be read");
            }
            return eoa.verify(input);
          },
        },
      },
    );
    const pickup = newPickup();
    const proof = await signMint(h, newSigner(), pickup);
    const res = await present(h.app, proof, pickup);
    expect(res.status).toBe(503);
    expect(res.body.error).toBe("read_failed");
    expect(await h.store.all()).toHaveLength(0);
    down = false;
    // Nothing was spent: the same proof is presented again and mints.
    expect((await present(h.app, proof, pickup)).status).toBe(202);
  });

  it("refuses a mint proof signed by another key, and sends no mint", async () => {
    const h = build();
    const pickup = newPickup();
    const proof = await signMint(h, newSigner(), pickup);
    const forged = await newSigner().signMessage({ message: proof.message });
    const res = await present(h.app, { message: proof.message, signature: forged }, pickup);
    expect(res.status).toBe(401);
    expect(res.body.error).toBe("signature_invalid");
    expect(res.body.challenge).toBe("https://issuer.example/mint/challenge");
    expect(h.chain.sends).toHaveLength(0);
    // The forged presentation spent nothing: the good proof mints.
    expect((await present(h.app, proof, pickup)).status).toBe(202);
  });

  /// A mint challenge this server could have issued, except for what
  ///  `change` changes, signed by the account it names, around a nonce the
  ///  server really issued for that account.
  async function crafted(h: H, change: Partial<Parameters<typeof buildMintChallengeMessage>[0]>) {
    const signer = newSigner();
    const pickup = newPickup();
    const issued = await getChallenge(h, signer.address, pickup);
    const message = buildMintChallengeMessage({
      domain: h.config.domain,
      uri: h.config.mintUri,
      account: signer.address,
      chainId: h.config.chainId,
      contract: h.config.contract,
      action: "mint",
      nonce: issued.body.nonce,
      issuedAt: new Date(h.clock.now()),
      expirationTime: new Date(h.clock.now() + seconds(300)),
      ...change,
    });
    return present(h.app, { message, signature: await signer.signMessage({ message }) }, pickup);
  }

  it("refuses a mint proof that names another verifier", async () => {
    const h = build();
    const res = await crafted(h, { domain: "other.example" });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("domain_mismatch");
    expect(h.chain.sends).toHaveLength(0);
  });

  it("refuses a mint proof for a Contract or a chain other than the one the endpoint serves", async () => {
    const h = build();
    for (const change of [{ contract: newSigner().address }, { chainId: 5 }]) {
      const res = await crafted(h, change);
      expect(res.status).toBe(400);
      expect(res.body.error).toBe("binding_mismatch");
    }
    expect(h.chain.sends).toHaveLength(0);
  });

  it("refuses a proof for this Contract whose action is not mint", async () => {
    const h = build();
    const res = await crafted(h, { action: "acquire" });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("binding_mismatch");
    expect(h.chain.sends).toHaveLength(0);
  });

  it("refuses a mint challenge that has expired when it is first presented, and sends no mint", async () => {
    const h = build();
    const pickup = newPickup();
    const proof = await signMint(h, newSigner(), pickup);
    // Past the challenge's expiration, and the nonce is still known.
    h.clock.advance(seconds(h.config.challengeTtlSeconds + 1));
    const res = await present(h.app, proof, pickup);
    expect(res.status).toBe(401);
    expect(res.body.error).toBe("challenge_expired");
    expect(h.chain.sends).toHaveLength(0);
    expect(await h.store.all()).toHaveLength(0);
  });

  it("reserves the name mint for the mint endpoint where one is served: no capability link may carry it", () => {
    expect(() => build({ capabilityActions: ["feed", "mint"] })).toThrow(/reserved/);
  });
});

describe("eligibility is decided before the mint, by the issuer's own rule and its own record", () => {
  it("refuses an account the rule does not admit as not_eligible, only after its proof verifies", async () => {
    const invited = newSigner();
    const h = build({}, { eligible: (account) => account === invited.address });
    const stranger = await begin(h);
    expect(stranger.first.status).toBe(403);
    expect(stranger.first.body.error).toBe("not_eligible");
    expect(h.chain.sends).toHaveLength(0);
    // The nonce of a verified proof stays spent: the repeat is told the same.
    expect((await stranger.again()).body.error).toBe("not_eligible");
    expect((await begin(h, invited)).first.status).toBe(202);
  });

  it("counts a pending mint as a mint: no second challenge is issued while the first mint is pending", async () => {
    const h = build();
    const { signer } = await begin(h);
    const res = await getChallenge(h, signer.address);
    expect(res.status).toBe(202);
    expect(res.headers["retry-after"]).toBeDefined();
    // Pending names no id: the id can still change.
    expect(res.body).toEqual({ pending: true, tokenIds: [] });
  });

  it("applies the limit in the step that writes the record: two proofs signed before either mint commit one mint", async () => {
    const h = build();
    const signer = newSigner();
    const pickupA = newPickup();
    const pickupB = newPickup();
    // Both challenges are issued before any mint is recorded, so both pass
    // whatever check a challenge request could make.
    const proofA = await signMint(h, signer, pickupA);
    const proofB = await signMint(h, signer, pickupB);
    expect((await present(h.app, proofA, pickupA)).status).toBe(202);
    const second = await present(h.app, proofB, pickupB);
    expect(second.status).toBe(409);
    expect(second.body).toEqual({ error: "already_minted", tokenIds: [], pending: true });
    // A mint for the account is pending, so the refusal says when to ask the
    // mint challenge endpoint again.
    expect(second.headers["retry-after"]).toBe("5");
    expect((await present(h.app, proofB, pickupB)).headers["retry-after"]).toBe("5");
    expect(h.chain.mintsSent()).toHaveLength(1);
  });

  it("issues no challenge while a mint for the account is pending, whatever the rule admits, and gives the pending answer", async () => {
    const h = build({ mintsPerAccount: 2 });
    const { signer, again } = await begin(h);
    const res = await getChallenge(h, signer.address);
    expect(res.status).toBe(202);
    expect(res.headers["retry-after"]).toBeDefined();
    expect(res.body).toEqual({ pending: true, tokenIds: [] });
    // Once the mint is decided the rule admits a second, and a challenge is
    // issued beside the token minted.
    settle(h);
    expect((await again()).status).toBe(200);
    const next = await getChallenge(h, signer.address);
    expect(next.status).toBe(200);
    expect(next.body.tokenIds).toEqual(["1"]);
  });

  it("gives the pending answer with delayed at the mint challenge endpoint while a stated condition does not hold, as the mint endpoint does", async () => {
    // The node does not answer.
    const h = build();
    const { signer, again } = await begin(h);
    h.chain.failReads(true);
    expect((await again()).body).toEqual({ pending: true, delayed: true });
    const atChallenge = await getChallenge(h, signer.address);
    expect([atChallenge.status, atChallenge.body]).toEqual([202, { pending: true, delayed: true, tokenIds: [] }]);
    expect(atChallenge.headers["retry-after"]).toBe("60");
    // It answers again, the line moves on, and neither says delayed.
    h.chain.failReads(false);
    expect((await again()).body).toEqual({ pending: true });
    expect((await getChallenge(h, signer.address)).body).toEqual({ pending: true, tokenIds: [] });
  });

  it("gives the delayed verdict of the line at the mint challenge endpoint while the node answers: the last cancellation is not included one block gap after a node took it", async () => {
    const h = build();
    h.chain.holdMints = true;
    h.chain.holdCancels = true;
    const { signer, again } = await begin(h);
    for (let period = 1; period <= 7; period += 1) {
      h.clock.advance(seconds(h.config.mintFirstCancellationSeconds));
      await again();
    }
    expect((await again()).body).toEqual({ pending: true, delayed: true });
    expect((await getChallenge(h, signer.address)).body).toEqual({ pending: true, delayed: true, tokenIds: [] });
  });

  it("repeats the line's delayed verdict at the mint challenge endpoint while the read behind it is no older than one block gap", async () => {
    const h = build();
    h.chain.holdMints = true;
    h.chain.baseFeePerGas = BigInt(h.config.mintFeeCeilingGwei + 1) * 1_000_000_000n;
    const { signer, first } = await begin(h);
    expect(first.body).toEqual({ pending: true, delayed: true });
    // The fee falls at once, and nothing carries the line forward. The
    // verdict of the line's last step still stands, one block gap later.
    h.chain.baseFeePerGas = 1_000_000_000n;
    h.clock.advance(seconds(mintBlockGapSeconds(h.config)));
    const res = await getChallenge(h, signer.address);
    expect([res.status, res.body]).toEqual([202, { pending: true, delayed: true, tokenIds: [] }]);
    expect(res.headers["retry-after"]).toBe("60");
  });

  it("does not repeat the line's delayed verdict at the mint challenge endpoint once the read behind it is older than one block gap", async () => {
    const h = build();
    h.chain.holdMints = true;
    h.chain.baseFeePerGas = BigInt(h.config.mintFeeCeilingGwei + 1) * 1_000_000_000n;
    const { signer, first } = await begin(h);
    expect(first.body).toEqual({ pending: true, delayed: true });
    // The fee falls at once, and nothing carries the line forward: no
    // request, no timer. "A read counts ... only where a node or bundler
    // answered it within the gap before the Pass Issuer answers": past it,
    // the read that showed the fee above the ceiling says nothing, and this
    // endpoint's own read of the head shows every condition holding.
    h.chain.baseFeePerGas = 1_000_000_000n;
    h.clock.advance(seconds(mintBlockGapSeconds(h.config)) + 1);
    const res = await getChallenge(h, signer.address);
    expect([res.status, res.body]).toEqual([202, { pending: true, tokenIds: [] }]);
    expect(res.headers["retry-after"]).toBe("5");
  });

  it("dates the line's delayed verdict with the newest step that found it, not the first, so a verdict the line keeps finding is repeated", async () => {
    const h = build();
    h.chain.holdMints = true;
    h.chain.holdCancels = true;
    const { signer, again } = await begin(h);
    for (let period = 1; period <= 7; period += 1) {
      h.clock.advance(seconds(h.config.mintFirstCancellationSeconds));
      await again();
    }
    expect((await again()).body).toEqual({ pending: true, delayed: true });
    // The timer carries the line forward twice. Each step finds the last
    // cancellation still not included, which only the line can find: the
    // head this endpoint reads shows a chain that makes blocks at a low fee.
    for (let step = 0; step < 2; step += 1) {
      h.clock.advance(seconds(MINT_LINE_TIMER_SECONDS));
      expect(await advanceLine(h.deps)).toBe(true);
    }
    // More than one block gap after the verdict first said delayed, and one
    // timer interval after the newest step that found it.
    h.clock.advance(seconds(MINT_LINE_TIMER_SECONDS));
    expect(3 * MINT_LINE_TIMER_SECONDS).toBeGreaterThan(mintBlockGapSeconds(h.config));
    expect((await getChallenge(h, signer.address)).body).toEqual({ pending: true, delayed: true, tokenIds: [] });
  });

  it("does not count a token the account was sent by someone else", async () => {
    const h = build();
    const signer = newSigner();
    h.chain.mintFromElsewhere(signer.address);
    h.chain.mine();
    expect(await h.chain.ownerOf(h.config.contract, "1")).toBe(signer.address);
    // The account holds a token and has had no mint.
    const { again } = await begin(h, signer);
    settle(h);
    const res = await again();
    expect(res.status).toBe(200);
    expect(res.body.tokenId).toBe("2");
  });

  it("still counts the mint of an account that sold the token minted for it", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    expect((await again()).status).toBe(200);
    h.chain.transfer("1", newSigner().address);
    const res = await getChallenge(h, signer.address);
    expect(res.status).toBe(409);
    // It has had its mint and holds nothing: no token id is named.
    expect(res.body).toEqual({ error: "already_minted", tokenIds: [] });
  });

  it("names the token minted for an account that still holds it, in place of a second challenge", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    expect((await again()).status).toBe(200);
    const res = await getChallenge(h, signer.address);
    expect(res.status).toBe(409);
    expect(res.body).toEqual({ error: "already_minted", tokenIds: ["1"] });
  });

  it("issues a challenge beside the token ids where the rule admits another mint", async () => {
    const h = build({ mintsPerAccount: 2 });
    const { signer, again } = await begin(h);
    settle(h);
    expect((await again()).status).toBe(200);
    const res = await getChallenge(h, signer.address);
    expect(res.status).toBe(200);
    expect(res.body.tokenIds).toEqual(["1"]);
    expect(typeof res.body.message).toBe("string");
  });

  it("says read_failed, and drops no token from the list, when the read of what the account still holds cannot be taken", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    expect((await again()).status).toBe(200);
    h.chain.failReads(true);
    const res = await getChallenge(h, signer.address);
    expect(res.status).toBe(503);
    expect(res.body).toEqual({ error: "read_failed" });
    expect(res.headers["retry-after"]).toBeDefined();
  });

  it("reads what the account still holds at a block no older than the mint's, and says read_failed where the node is behind it", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    expect((await again()).status).toBe(200);
    // This node has not reached the block that holds the mint: at its head
    // the token does not exist yet, which says nothing about the account.
    h.chain.lag = DEPTH + 1;
    const behind = await getChallenge(h, signer.address);
    expect(behind.status).toBe(503);
    expect(behind.body).toEqual({ error: "read_failed" });
    h.chain.lag = 0;
    expect((await getChallenge(h, signer.address)).body).toEqual({ error: "already_minted", tokenIds: ["1"] });
  });

  it("takes the read of what the account still holds as an observation: where it finds the token gone, the account's URLs and links are retired", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    const answer = await again();
    expect(answer.status).toBe(200);
    const apple = `/passes/apple/${capabilityTokenFromUrl(answer.body.manifest.formats.apple)}`;
    const link = new URL(h.passStore.actionLinks("1").feed!).pathname;
    // Sold. Nothing else is asked of the server: the mint challenge endpoint
    // takes the only read, and that read finds the account no longer the owner.
    h.chain.transfer("1", newSigner().address);
    expect((await getChallenge(h, signer.address)).body).toEqual({ error: "already_minted", tokenIds: [] });
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    // Bought back. Nothing the account was issued answers again.
    h.chain.transfer("1", signer.address);
    expect((await request(h.app).post(link)).status).toBe(404);
    expect((await request(h.app).get(apple)).status).toBe(404);
  });

  it("retires nothing on that read where it is older than the block held for the account, and says read_failed, never a shorter list", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    expect((await again()).status).toBe(200);
    const link = new URL(h.passStore.actionLinks("1").feed!).pathname;
    // The token leaves and comes back, and the account is found the owner
    // again at the newer block.
    h.chain.transfer("1", newSigner().address); // block 5
    h.chain.transfer("1", signer.address); // block 6
    expect((await request(h.app).post(link)).status).toBe(200);
    expect(h.passStore.datedAt("1")).toBe(6n);
    // A node one block behind: past the mint, and before the block held for
    // the account. At its head another account owns the token.
    h.chain.lag = 1;
    const behind = await getChallenge(h, signer.address);
    expect([behind.status, behind.body]).toEqual([503, { error: "read_failed" }]);
    expect(behind.headers["retry-after"]).toBeDefined();
    h.chain.lag = 0;
    expect(h.passStore.lastIssuedTo("1")).toBe(signer.address);
    expect((await getChallenge(h, signer.address)).body).toEqual({ error: "already_minted", tokenIds: ["1"] });
  });

  it("says read_failed, never a shorter list, where that read is from before the block kept after a retirement and finds the owner kept, not the account", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h); // the mint is in block 1, head 4
    expect((await again()).status).toBe(200);
    const buyer = newSigner();
    h.chain.transfer("1", buyer.address); // block 5
    h.chain.mine(); // head 6
    // Asked at head 6: the token is gone, the account's URLs are retired,
    // and the read at block 6, which found the buyer, is kept.
    expect((await getChallenge(h, signer.address)).body).toEqual({ error: "already_minted", tokenIds: [] });
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1"), h.passStore.ownerAtRetirement("1")]).toEqual([undefined, 6n, buyer.address]);
    h.chain.transfer("1", signer.address); // block 7: the token is the account's again
    // A node at block 5 finds the buyer the owner, as the read at block 6
    // did. The read agrees with what is held, and is from before it: it is
    // no verdict on the account, which holds the token now.
    h.chain.lag = 2;
    const behind = await getChallenge(h, signer.address);
    expect([behind.status, behind.body]).toEqual([503, { error: "read_failed" }]);
    expect(behind.headers["retry-after"]).toBeDefined();
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 6n]);
    // A node at block 4 finds the account the owner, from before the sale
    // this server has seen. That older read puts no token on the list.
    h.chain.lag = 3;
    const older = await getChallenge(h, signer.address);
    expect([older.status, older.body]).toEqual([503, { error: "read_failed" }]);
    // A read at the block kept is a verdict, and the list is given.
    h.chain.lag = 1;
    expect((await getChallenge(h, signer.address)).body).toEqual({ error: "already_minted", tokenIds: [] });
    h.chain.lag = 0;
    expect((await getChallenge(h, signer.address)).body).toEqual({ error: "already_minted", tokenIds: ["1"] });
    // That read, at block 7, is kept in place of the one at block 6.
    expect([h.passStore.retiredAt("1"), h.passStore.ownerAtRetirement("1")]).toEqual([7n, signer.address]);
  });

  it("says read_failed, never a shorter list, where that read is from before the date of another account's pass and still finds that account", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h); // head 4
    expect((await again()).status).toBe(200);
    const buyer = newSigner();
    h.chain.transfer("1", buyer.address); // block 5
    h.chain.mine(2); // head 7
    // The buyer claims at head 7: the token's passes are issued to it, dated 7.
    const challenge = await request(h.app).get(`/manifest/1/challenge?address=${buyer.address}`);
    const message = challenge.body.message as string;
    expect((await withProof(request(h.app).get("/manifest/1"), message, await buyer.signMessage({ message }))).status).toBe(200);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([buyer.address, 7n]);
    h.chain.transfer("1", signer.address); // block 8: back to the minted account
    // A node at block 6 still finds the buyer the owner: no verdict on the
    // minted account, and the buyer's pass is left as it is.
    h.chain.lag = 2;
    const behind = await getChallenge(h, signer.address);
    expect([behind.status, behind.body]).toEqual([503, { error: "read_failed" }]);
    expect(behind.headers["retry-after"]).toBeDefined();
    expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([buyer.address, 7n]);
    // A node at block 4 finds the minted account the owner, from before the
    // sale. That older read puts no token on the list either.
    h.chain.lag = 4;
    const older = await getChallenge(h, signer.address);
    expect([older.status, older.body]).toEqual([503, { error: "read_failed" }]);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([buyer.address, 7n]);
    // At block 7, the date of that pass, the read is a verdict: the list is given.
    h.chain.lag = 1;
    expect((await getChallenge(h, signer.address)).body).toEqual({ error: "already_minted", tokenIds: [] });
    h.chain.lag = 0;
    expect((await getChallenge(h, signer.address)).body).toEqual({ error: "already_minted", tokenIds: ["1"] });
  });

  it("still lists the token on a read from before the date of the account's own pass that finds it the owner", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h); // head 4
    expect((await again()).status).toBe(200);
    h.chain.mine(2); // head 6
    // The account's link, followed at head 6, moves the date of its pass to block 6.
    expect((await request(h.app).post(new URL(h.passStore.actionLinks("1").feed!).pathname)).status).toBe(200);
    expect(h.passStore.datedAt("1")).toBe(6n);
    // A node one block behind still finds the account the owner: the read
    // agrees with what is held, and it finds the account that asks.
    h.chain.lag = 1;
    expect((await getChallenge(h, signer.address)).body).toEqual({ error: "already_minted", tokenIds: ["1"] });
    expect(h.passStore.datedAt("1")).toBe(6n);
  });

  it("declines, before anything is sent, a mint that asks for more gas than the ceiling", async () => {
    const h = build({ mintGasCeiling: 100_000 });
    // The first mint in a block is estimated at 90,000; with half as much
    // again that is 135,000, over this server's ceiling.
    const { first } = await begin(h);
    expect(first.status).toBe(409);
    expect(first.body.error).toBe("not_minted");
    expect(h.chain.sends).toHaveLength(0);
  });

  it("declines without sending anything when the Contract would refuse the mint", async () => {
    const h = build();
    h.chain.soldOut = true;
    const { first, again, signer } = await begin(h);
    expect(first.status).toBe(409);
    expect(first.body.error).toBe("not_minted");
    expect(h.chain.sends).toHaveLength(0);
    h.chain.soldOut = false;
    // The proof resolved nothing and its nonce stays spent; a mint that was
    // never made does not count, so a fresh challenge is issued.
    expect((await again()).body.error).toBe("not_minted");
    expect((await getChallenge(h, signer.address)).status).toBe(200);
  });
});

/// One mint for the signer that lands and reverts, carried to its decided
///  outcome: `not_minted`.
async function mintThatReverts(h: H, signer: PrivateKeyAccount) {
  const mint = await begin(h, signer);
  expect(mint.first.status).toBe(202);
  h.chain.revertMints = true;
  settle(h);
  h.chain.revertMints = false;
  const answer = await mint.again();
  expect([answer.status, answer.body]).toEqual([409, { error: "not_minted" }]);
  return mint;
}

describe("the bound on mints that revert is part of the eligibility rule", () => {
  it("refuses the next verified proof as not_eligible, sending nothing, once the mints that reverted for one account reach the bound, which is stated as a number: 3 by default", async () => {
    const h = build();
    const signer = newSigner();
    for (let reverted = 0; reverted < 3; reverted += 1) {
      await mintThatReverts(h, signer);
    }
    expect(h.chain.mintsSent()).toHaveLength(3);
    const refused = await begin(h, signer);
    expect([refused.first.status, refused.first.body]).toEqual([403, { error: "not_eligible" }]);
    expect(h.chain.mintsSent()).toHaveLength(3);
    // The nonce of the refused proof is spent like that of any other proof the
    // rule does not admit: its repeat is told the same, and so is the next.
    expect((await refused.again()).body).toEqual({ error: "not_eligible" });
    expect((await begin(h, signer)).first.body).toEqual({ error: "not_eligible" });
    expect(h.chain.mintsSent()).toHaveLength(3);
    // The count is the account's own: another account mints.
    expect((await begin(h)).first.status).toBe(202);
    // Three it was: the number the configuration states.
    expect(h.config.mintRevertsPerAccount).toBe(3);
  });

  it("lets an account under the bound try again with a fresh challenge after a mint that reverted, and counts that mint once however often it is asked about", async () => {
    const h = build({ mintRevertsPerAccount: 2 });
    const signer = newSigner();
    const reverted = await mintThatReverts(h, signer);
    // The record says the mint itself landed and minted nothing.
    expect(await h.store.all()).toMatchObject([{ state: "not_minted", reverted: true }]);
    expect((await reverted.again()).body).toEqual({ error: "not_minted" });
    expect((await reverted.again()).body).toEqual({ error: "not_minted" });
    // One mint that reverted, under a bound of two: a fresh challenge mints.
    const next = await begin(h, signer);
    expect(next.first.status).toBe(202);
    settle(h);
    const answer = await next.again();
    expect([answer.status, answer.body.tokenId]).toEqual([200, "1"]);
  });

  it("applies the bound in the step that writes the record, with the limit: a proof signed before the last mint reverted is refused there", async () => {
    const h = build({ mintRevertsPerAccount: 1, mintsPerAccount: 2 });
    const signer = newSigner();
    // Signed while the account had no mint that reverted.
    const pickup = newPickup();
    const early = await signMint(h, signer, pickup);
    await mintThatReverts(h, signer);
    const refused = await present(h.app, early, pickup);
    expect([refused.status, refused.body]).toEqual([403, { error: "not_eligible" }]);
    expect(h.chain.mintsSent()).toHaveLength(1);
    // Nothing before the step refused it: the step was given the bound, and
    // no refusal decided ahead of it.
    expect(h.store.commits.at(-1)).toMatchObject({ mintRevertsPerAccount: 1, mintsPerAccount: 2 });
    expect(h.store.commits.at(-1)?.refused).toBeUndefined();
    // The record of the refusal took no place in the minter's line.
    expect((await h.store.all()).at(-1)).toMatchObject({ state: "not_eligible", sent: [] });
    expect((await h.store.all()).at(-1)?.txNonce).toBeUndefined();
  });

  it("does not count a mint the server's own cancellation ended", async () => {
    const h = build({ mintRevertsPerAccount: 1 });
    const signer = newSigner();
    h.chain.holdMints = true;
    const cancelled = await begin(h, signer);
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds + 1));
    expect((await cancelled.again()).status).toBe(202);
    settle(h);
    expect((await cancelled.again()).body).toEqual({ error: "not_minted" });
    expect((await h.store.all())[0]?.sent.map((s) => s.kind)).toEqual(["mint", "cancel"]);
    expect((await h.store.all())[0]?.reverted).toBeUndefined();
    h.chain.holdMints = false;
    // Under a bound of one, the account is admitted again: nothing counted.
    await mintThatReverts(h, signer);
    // That one counts, and the bound is reached.
    expect((await begin(h, signer)).first.body).toEqual({ error: "not_eligible" });
  });

  it("does not count a mint for which nothing was sent", async () => {
    const h = build({ mintRevertsPerAccount: 1 });
    const signer = newSigner();
    h.chain.soldOut = true;
    const declined = await begin(h, signer);
    expect([declined.first.status, declined.first.body]).toEqual([409, { error: "not_minted" }]);
    expect(h.chain.sends).toHaveLength(0);
    expect((await h.store.all())[0]?.reverted).toBeUndefined();
    h.chain.soldOut = false;
    await mintThatReverts(h, signer);
    expect((await begin(h, signer)).first.body).toEqual({ error: "not_eligible" });
  });

  it("does not count a mint whose transaction nonce another transaction of the minter consumed", async () => {
    const h = build({ mintRevertsPerAccount: 1 });
    const signer = newSigner();
    h.chain.refuseSends = true;
    const displaced = await begin(h, signer);
    h.chain.refuseSends = false;
    // The operator uses the mint's place by hand, and that is settled.
    h.chain.useMinterNonce(1);
    h.chain.mine(DEPTH);
    expect((await displaced.again()).body).toEqual({ error: "not_minted" });
    expect((await h.store.all())[0]?.reverted).toBeUndefined();
    await mintThatReverts(h, signer);
    expect((await begin(h, signer)).first.body).toEqual({ error: "not_eligible" });
  });

  it("counts every mint that reverted where several were in flight together, so with more than one mint per account the bound can be passed by the mints in flight", async () => {
    const h = build({ mintRevertsPerAccount: 1, mintsPerAccount: 2 });
    const signer = newSigner();
    const pickupA = newPickup();
    const pickupB = newPickup();
    const proofA = await signMint(h, signer, pickupA);
    const proofB = await signMint(h, signer, pickupB);
    expect((await present(h.app, proofA, pickupA)).status).toBe(202);
    expect((await present(h.app, proofB, pickupB)).status).toBe(202);
    h.chain.revertMints = true;
    settle(h);
    h.chain.revertMints = false;
    expect((await present(h.app, proofA, pickupA)).body).toEqual({ error: "not_minted" });
    expect((await present(h.app, proofB, pickupB)).body).toEqual({ error: "not_minted" });
    // Two reverted under a bound of one: one more than the bound, which is
    // mintsPerAccount minus one. Nothing more is sent for the account.
    expect((await h.store.all()).map((record) => record.reverted)).toEqual([true, true]);
    expect((await begin(h, signer)).first.body).toEqual({ error: "not_eligible" });
    expect(h.chain.mintsSent()).toHaveLength(2);
  });
});

describe("the pickup value", () => {
  it("refuses a presentation without the matching value before the nonce is spent, when the hash came first", async () => {
    const h = build();
    const pickup = newPickup();
    const proof = await signMint(h, newSigner(), pickup);
    // A copy of the proof arrives before the holder's own request.
    const copy = await present(h.app, proof, newPickup());
    expect(copy.status).toBe(400);
    expect(copy.body.error).toBe("invalid_request");
    expect(await h.store.all()).toHaveLength(0);
    expect(h.chain.sends).toHaveLength(0);
    // The nonce was not spent: the holder's request goes through.
    expect((await present(h.app, proof, pickup)).status).toBe(202);
  });

  it("refuses a mint request that carries no pickup value", async () => {
    const h = build();
    const proof = await signMint(h, newSigner(), newPickup(), false);
    const res = await present(h.app, proof);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(h.chain.sends).toHaveLength(0);
  });

  it("refuses a pickup value shorter than 22 characters or outside the base64url alphabet", async () => {
    const h = build();
    const proof = await signMint(h, newSigner(), newPickup(), false);
    for (const bad of ["short", "a".repeat(21), `${"a".repeat(21)}+`, `${"a".repeat(22)} b`]) {
      const res = await present(h.app, proof, bad);
      expect(res.status).toBe(400);
      expect(res.body.error).toBe("invalid_request");
    }
    expect(await h.store.all()).toHaveLength(0);
    expect((await present(h.app, proof, "a".repeat(22))).status).toBe(202);
  });

  it("lets the first presentation set the value when no hash was sent, and refuses every later one that differs", async () => {
    const h = build();
    const pickup = newPickup();
    const proof = await signMint(h, newSigner(), pickup, false);
    expect((await present(h.app, proof, pickup)).status).toBe(202);
    const other = await present(h.app, proof, newPickup());
    expect(other.status).toBe(400);
    expect(other.body.error).toBe("invalid_request");
    expect((await present(h.app, proof, pickup)).status).toBe(202);
  });

  it("fixes the pickup value at the first presentation that verifies, even when a read after it failed and nothing was committed", async () => {
    const h = build();
    const mine = newPickup();
    const proof = await signMint(h, newSigner(), mine, false);
    // The holder's presentation verifies; the gas estimate then gets no answer.
    h.chain.failReads(true);
    const holder = await present(h.app, proof, mine);
    expect([holder.status, holder.body]).toEqual([503, { error: "read_failed" }]);
    h.chain.failReads(false);
    // Whoever else holds the signed proof, with another value, gets nothing.
    const copy = await present(h.app, proof, newPickup());
    expect([copy.status, copy.body]).toEqual([400, { error: "invalid_request" }]);
    expect(await h.store.all()).toHaveLength(0);
    // The holder's own value goes on, and the mint is the holder's.
    expect((await present(h.app, proof, mine)).status).toBe(202);
    settle(h);
    expect((await present(h.app, proof, mine)).status).toBe(200);
  });

  it("answers a verified presentation that met read_failed, sent again after the challenge expired, as the same request: never challenge_expired or nonce_invalid inside the repeat window", async () => {
    const h = build();
    const pickup = newPickup();
    const proof = await signMint(h, newSigner(), pickup);
    h.clock.advance(seconds(h.config.challengeTtlSeconds - 50));
    h.chain.failReads(true);
    expect((await present(h.app, proof, pickup)).status).toBe(503);
    h.chain.failReads(false);
    // Past the challenge's expiration and past the nonce's own lifetime, and
    // inside the repeat window counted from that answer: the same request.
    h.clock.advance(seconds(h.config.nonceTtlSeconds - 10));
    expect((await present(h.app, proof, pickup)).status).toBe(202);
    expect(h.chain.mintsSent()).toHaveLength(1);
  });

  it("still refuses an expired proof that never verified, and one whose window after its read_failed answer has run out", async () => {
    const h = build();
    const pickup = newPickup();
    const proof = await signMint(h, newSigner(), pickup);
    h.chain.failReads(true);
    expect((await present(h.app, proof, pickup)).status).toBe(503);
    h.chain.failReads(false);
    h.clock.advance(seconds(h.config.mintRepeatWindowSeconds + 1));
    const late = await present(h.app, proof, pickup);
    expect(late.status).toBe(401);
    expect(["challenge_expired", "nonce_invalid"]).toContain(late.body.error);
    expect(h.chain.sends).toHaveLength(0);
  });

  it("gives a Client that aborts and retries with the same proof and pickup value the same result, and gives a copy of the proof without the value nothing that opens the pass", async () => {
    const h = build();
    const { proof, first, again } = await begin(h);
    expect(first.status).toBe(202);
    // The Client gave up on the first request and sends it again.
    expect((await again()).status).toBe(202);
    settle(h);
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
    // And again after the answer was lost on its way: the same token, the
    // same URLs, still one mint.
    expect((await again()).body).toEqual(answer.body);
    expect(h.chain.mintsSent()).toHaveLength(1);
    // The copy has the message and the signature, and not the pickup value.
    const copy = await present(h.app, proof, newPickup());
    expect(copy.status).toBe(400);
    expect(copy.body).toEqual({ error: "invalid_request" });
  });
});

describe("the record is written before anything is sent", () => {
  it("has the sender, the transaction nonce and the hash on record at the moment the transaction is sent", async () => {
    const h = build();
    const onRecord: boolean[] = [];
    h.chain.onSend = async (hash) => {
      const records = await h.store.all();
      onRecord.push(records.some((r) => r.minter === h.chain.minter && r.txNonce === 0n && r.sent.some((s) => s.hash === hash)));
    };
    await begin(h);
    expect(onRecord).toEqual([true]);
  });

  it("mints to the account stored with the challenge nonce", async () => {
    const h = build();
    const { signer } = await begin(h);
    expect(h.chain.mintsSent().map((tx) => tx.to)).toEqual([signer.address]);
  });

  it("keeps no counter of the minter's nonce: it is read from the chain, so a nonce used outside the record freezes no later mint", async () => {
    const h = build();
    // The operator sent three transactions of their own from the minter.
    h.chain.useMinterNonce(3);
    const first = await begin(h);
    expect(h.chain.mintsSent().map((tx) => tx.nonce)).toEqual([3n]);
    settle(h);
    expect((await first.again()).status).toBe(200);
    // And again between two mints.
    h.chain.useMinterNonce(2);
    const second = await begin(h);
    expect(h.chain.mintsSent().map((tx) => tx.nonce)).toEqual([3n, 6n]);
    settle(h);
    expect((await second.again()).status).toBe(200);
  });

  it("gives two mints in flight two places in the minter's line", async () => {
    const h = build();
    await begin(h);
    await begin(h);
    expect(h.chain.mintsSent().map((tx) => tx.nonce)).toEqual([0n, 1n]);
  });
});

describe("the chain decides the outcome", () => {
  it("answers pending, with no token id, until the mint is the stated number of blocks deep", async () => {
    const h = build();
    const { first, again } = await begin(h);
    expect(first.status).toBe(202);
    expect(first.headers["retry-after"]).toBeDefined();
    expect(first.body).toEqual({ pending: true });
    h.chain.mine();
    // Mined, and one block short of the stated depth for as long as it is.
    for (let depth = 0; depth < DEPTH; depth += 1) {
      expect((await again()).body).toEqual({ pending: true });
      h.chain.mine();
    }
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
  });

  it("takes the outcome from the chain, not the record: a mint that landed after its cancellation was sent is a mint", async () => {
    const h = build();
    h.chain.holdMints = true;
    const { again } = await begin(h);
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds + 1));
    expect((await again()).status).toBe(202);
    // The record now says a cancellation went out after the mint.
    expect((await h.store.all())[0]?.sent.map((s) => s.kind)).toEqual(["mint", "cancel"]);
    // The chain takes the mint all the same.
    h.chain.release();
    h.chain.mine(1, true);
    h.chain.mine(DEPTH);
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
  });

  it("answers not_minted for a mint that reverted, once the revert is the stated depth deep and not before", async () => {
    const h = build();
    const { again } = await begin(h);
    h.chain.revertMints = true;
    h.chain.mine();
    expect((await again()).status).toBe(202);
    h.chain.mine(DEPTH);
    const answer = await again();
    expect(answer.status).toBe(409);
    expect(answer.body).toEqual({ error: "not_minted" });
  });

  it("sends a transaction the node dropped again, and still mints once", async () => {
    const h = build();
    const { again } = await begin(h);
    h.chain.dropPool();
    h.chain.mine(2);
    expect((await again()).status).toBe(202);
    settle(h);
    expect((await again()).status).toBe(200);
    expect(h.chain.mintsSent()).toHaveLength(1);
  });

  it("a store write that fails after the mint landed leaves the answer pending: never not_minted, never a second mint, and never delayed", async () => {
    const h = build();
    const { again } = await begin(h);
    settle(h);
    // The mint is deep enough to decide, and the store cannot take the write.
    // A store is not one of the stated conditions of the documented time (a
    // node that answers, a chain that includes transactions, a fee under the
    // ceiling), so the pending answer does not say delayed for it.
    h.store.throwUpdates = 1;
    const delayed = await again();
    expect(delayed.status).toBe(202);
    expect(delayed.body).toEqual({ pending: true });
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
    expect(h.chain.mintsSent()).toHaveLength(1);
  });

  it("never takes an error for an answer: a receipt read that throws is unknown, not \"no receipt\", and concludes nothing", async () => {
    const h = build();
    const { again } = await begin(h);
    settle(h);
    // The mint is in and deep enough, and the node cannot be asked about it.
    h.chain.failReceipts = true;
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds * 3));
    const unknown = await again();
    expect(unknown.status).toBe(202);
    expect(unknown.body).toEqual({ pending: true, delayed: true });
    // "No receipt" would have meant "not mined", and a cancellation by now.
    expect((await h.store.all())[0]?.sent.map((s) => s.kind)).toEqual(["mint"]);
    h.chain.failReceipts = false;
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
  });

  it("reads contract state at the head, never at the mint's own old block", async () => {
    const h = build();
    // A hosted node: it answers state reads only a few blocks back.
    h.chain.keepState = 5;
    const { again } = await begin(h);
    settle(h);
    // The holder comes back long after the mint's block left that range.
    h.chain.mine(100);
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
    expect(h.chain.stateReadsAt[h.chain.stateReadsAt.length - 1]).toBe(h.chain.realHead());
  });

  it("releases no token id before the stated depth, so a reorganization that reorders two mints changes no answer already given", async () => {
    const h = build();
    // Another minter shares the Contract's counter, and its mint is ahead.
    h.chain.mintFromElsewhere(newSigner().address);
    const { signer, again } = await begin(h);
    h.chain.mine();
    expect(await h.chain.ownerOf(h.config.contract, "2")).toBe(signer.address);
    expect((await again()).body).toEqual({ pending: true });
    // The block is replaced by one in which the two mints swap places.
    h.chain.reorganize(1, (txs) => [...txs].reverse());
    h.chain.mine(DEPTH);
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
    expect(await h.chain.ownerOf(h.config.contract, "1")).toBe(signer.address);
  });

  it("signs a mint with half as much gas again as the estimate, so a mint estimated second still mints when a reorganization lands it first", async () => {
    const h = build();
    h.chain.mintFromElsewhere(newSigner().address);
    // Estimated behind the other mint, where it is the cheaper one.
    const { again } = await begin(h);
    expect(h.chain.mintsSent().map((tx) => tx.gas)).toEqual([(GAS_LATER_MINT * 3n) / 2n]);
    h.chain.mine();
    // Landed first, it pays for the storage the other mint was to set up.
    h.chain.reorganize(1, (txs) => [...txs].reverse());
    h.chain.mine(DEPTH);
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
  });

  it("answers a fresh read that cannot be taken pending before the outcome is decided, and read_failed once it is, never not_owner", async () => {
    const h = build();
    const { again } = await begin(h);
    h.chain.mine();
    // Not decided: a node that cannot be read leaves the answer pending.
    h.chain.failReads(true);
    expect((await again()).body).toEqual({ pending: true, delayed: true });
    h.chain.failReads(false);
    settle(h);
    await advanceLine(h.deps);
    expect((await h.store.all())[0]?.state).toBe("minted");
    // Decided. This node has not reached the block that holds the mint: the
    // read cannot be taken at a block no older than the mint's.
    h.chain.lag = DEPTH + 2;
    const behind = await again();
    expect(behind.status).toBe(503);
    expect(behind.body).toEqual({ error: "read_failed" });
    expect(behind.headers["retry-after"]).toBeDefined();
    h.chain.lag = 0;
    h.chain.failReads(true);
    const failed = await again();
    expect(failed.status).toBe(503);
    expect(failed.body).toEqual({ error: "read_failed" });
    h.chain.failReads(false);
    // The retry at the mint endpoint is the same request.
    expect((await again()).status).toBe(200);
  });

  it("takes the fresh read again for every repeat: a token that has moved is answered not_owner", async () => {
    const h = build();
    const { again } = await begin(h);
    settle(h);
    expect((await again()).status).toBe(200);
    h.chain.transfer("1", newSigner().address);
    const answer = await again();
    expect(answer.status).toBe(403);
    expect(answer.body).toEqual({ error: "not_owner" });
  });
});

describe("the mint answer's fresh read is an observation too", () => {
  it("retires what the first answer issued when a repeat's read finds the token gone, so it does not answer again when the token comes back", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    const answer = await again();
    expect(answer.status).toBe(200);
    const apple = `/passes/apple/${capabilityTokenFromUrl(answer.body.manifest.formats.apple)}`;
    const link = new URL(h.passStore.actionLinks("1").feed!).pathname;
    // Sold. The only read taken is the one a repeat of the mint request takes.
    h.chain.transfer("1", newSigner().address);
    const refused = await again();
    expect([refused.status, refused.body]).toEqual([403, { error: "not_owner" }]);
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    h.chain.transfer("1", signer.address);
    expect((await request(h.app).post(link)).status).toBe(404);
    expect((await request(h.app).get(apple)).status).toBe(404);
  });

  it("retires the URLs of another account the token's passes are issued to, where the read finds that account no longer the owner", async () => {
    const h = build();
    const { again } = await begin(h);
    settle(h);
    // Before the minted account ever asks again, its token is sold to an
    // account that acquires the pass, and that account sells it on.
    const buyer = newSigner();
    h.chain.transfer("1", buyer.address);
    const challenge = await request(h.app).get(`/manifest/1/challenge?address=${buyer.address}`);
    const message = challenge.body.message as string;
    const acquired = await withProof(request(h.app).get("/manifest/1"), message, await buyer.signMessage({ message }));
    expect(acquired.status).toBe(200);
    const buyersToken = capabilityTokenFromUrl(acquired.body.formats.apple as string);
    h.chain.transfer("1", newSigner().address);
    // The mint answer's read finds neither of them the owner. The minted
    // account is refused, and the buyer's URLs, the ones issued, are retired.
    const refused = await again();
    expect([refused.status, refused.body]).toEqual([403, { error: "not_owner" }]);
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    expect(h.passStore.resolveCapability(buyersToken)).toBeNull();
  });
});

describe("the mint answer issues on what the pass store holds when it issues", () => {
  /// The account's claim of token 1 through the gated manifest route.
  async function acquire(app: Express, account: PrivateKeyAccount) {
    const challenge = await request(app).get(`/manifest/1/challenge?address=${account.address}`);
    const message = challenge.body.message as string;
    return withProof(request(app).get("/manifest/1"), message, await account.signMessage({ message }));
  }

  /// Run `meanwhile` while the mint answer waits on the store write that says
  ///  it issues URLs: the write is taken, and its answer reaches the mint
  ///  answer only after `meanwhile` has finished.
  function duringTheWrite(h: H, meanwhile: () => Promise<void>): () => void {
    const update = h.store.update;
    let ran = false;
    h.store.update = async (nonce, version, patch) => {
      const ok = await update(nonce, version, patch);
      if ("manifestIssued" in patch && !ran) {
        ran = true;
        await meanwhile();
      }
      return ok;
    };
    return () => {
      h.store.update = update;
      expect(ran).toBe(true);
    };
  }

  it("does not overwrite a buyer's claim that lands while the answer waits on its store write: read_failed, nothing retired, the date not moved back", async () => {
    const h = build();
    const { again } = await begin(h);
    settle(h); // the mint is in block 1, and the head is block 4
    const buyer = newSigner();
    let bought: request.Response | undefined;
    const done = duringTheWrite(h, async () => {
      // The answer's read, at block 4, found the minted account the owner.
      // Before it issues, that account sells, and the buyer claims on a read
      // at the newer block.
      h.chain.transfer("1", buyer.address); // block 5
      bought = await acquire(h.app, buyer);
    });
    const answer = await again();
    done();
    expect(bought?.status).toBe(200);
    expect([answer.status, answer.body]).toEqual([503, { error: "read_failed" }]);
    expect(answer.headers["retry-after"]).toBeDefined();
    // The buyer's pass is as its claim left it.
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
    expect(h.passStore.datedAt("1")).toBe(5n);
    expect(h.passStore.getManifest("1")).toEqual(bought?.body);
    expect((await request(h.app).get(new URL(bought?.body.formats.apple as string).pathname)).status).toBe(200);
    expect((await request(h.app).post(new URL(h.passStore.actionLinks("1").feed!).pathname)).status).toBe(200);
    // The record says the answer was about to issue URLs, and the account
    // holds none: its repeat carries the token id alone.
    const repeat = await again();
    expect([repeat.status, repeat.body]).toEqual([200, { tokenId: "1" }]);
  });

  it("does not hand the minted account the URLs of a buyer that claimed while the answer waited", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    // The token's passes are already issued to the minted account, on its
    // mint, and its record does not say so yet (an answer whose record could
    // not be written): the answer has no URLs to issue, only to give again.
    h.passStore.recordIssuance("1", signer.address, { block: 4n, byMint: true });
    const own = h.passStore.rotateOnTransfer("1");
    const buyer = newSigner();
    let bought: request.Response | undefined;
    const done = duringTheWrite(h, async () => {
      h.chain.transfer("1", buyer.address); // block 5
      bought = await acquire(h.app, buyer);
    });
    const answer = await again();
    done();
    expect(bought?.status).toBe(200);
    expect(bought?.body.formats.apple).not.toBe(own.formats.apple);
    expect([answer.status, answer.body]).toEqual([503, { error: "read_failed" }]);
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
    expect(h.passStore.getManifest("1")).toEqual(bought?.body);
  });

  it("takes over from a claim that landed while it waited where its own read is not the older one", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    // The token went to another account and came back before the answer.
    const other = newSigner();
    h.chain.transfer("1", other.address); // block 5
    h.chain.transfer("1", signer.address); // block 6
    let claimed: request.Response | undefined;
    const done = duringTheWrite(h, async () => {
      // The other account claims through a node one block behind, where it
      // is the owner. Nothing is issued yet, so its claim is served.
      h.chain.lag = 1;
      claimed = await acquire(h.app, other);
      h.chain.lag = 0;
    });
    const answer = await again();
    done();
    expect(claimed?.status).toBe(200);
    // The answer's read, at block 6, is newer than that claim's, at block 5:
    // the minted account is issued its URLs, and the other account's go.
    expect(answer.status).toBe(200);
    expect(answer.body.manifest.formats.apple).not.toBe(claimed?.body.formats.apple);
    expect(h.passStore.lastIssuedTo("1")).toBe(signer.address);
    expect(h.passStore.datedAt("1")).toBe(6n);
    expect(h.passStore.resolveCapability(capabilityTokenFromUrl(claimed?.body.formats.apple as string))).toBeNull();
  });

  it("answers read_failed, issuing nothing, where its read is older than the read that retired another account's URLs for the id", async () => {
    const h = build();
    const other = newSigner();
    h.chain.mintFromElsewhere(other.address);
    const { signer, again } = await begin(h);
    h.chain.mine();
    // Token 1 is the other account's for now, and it acquires its pass.
    const claimOther = () => acquire(h.app, other);
    expect((await claimOther()).status).toBe(200);
    h.chain.mine(3);
    // A deep reorganization gives token 1 to the minted account.
    h.chain.reorganize(4, (txs) => [...txs].reverse());
    h.chain.mine(DEPTH); // head 7
    await advanceLine(h.deps);
    expect((await h.store.all())[0]?.state).toBe("minted");
    // The minted account sells the token. The other account's own proof,
    // read at the head, finds it no longer the owner: its URLs are retired,
    // and the passes are issued to no one. The owner that read found is the
    // buyer.
    h.chain.transfer("1", newSigner().address); // block 8
    expect((await claimOther()).status).toBe(403);
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    // The token comes back to the minted account.
    h.chain.transfer("1", signer.address); // block 9
    // A node at a block after the mint and before the read that retired:
    // the minted account is the owner there, and the read at block 8 found
    // another.
    h.chain.lag = 5;
    const stale = await again();
    expect([stale.status, stale.body]).toEqual([503, { error: "read_failed" }]);
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    h.chain.lag = 0;
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(h.passStore.lastIssuedTo("1")).toBe(signer.address);
  });

  it("issues to the minted account where its read is from before the read that retired another account's URLs and finds the owner that read found", async () => {
    const h = build();
    const other = newSigner();
    h.chain.mintFromElsewhere(other.address);
    const { signer, again } = await begin(h);
    h.chain.mine();
    // Token 1 is the other account's for now, and it acquires its pass.
    const claimOther = () => acquire(h.app, other);
    expect((await claimOther()).status).toBe(200);
    h.chain.mine(3);
    // A deep reorganization gives token 1 to the minted account.
    h.chain.reorganize(4, (txs) => [...txs].reverse());
    h.chain.mine(DEPTH); // head 7
    await advanceLine(h.deps);
    expect((await h.store.all())[0]?.state).toBe("minted");
    // The other account's own proof, read at the head, finds it no longer
    // the owner: its URLs are retired, and the passes are issued to no one.
    // The owner that read found is the minted account.
    expect((await claimOther()).status).toBe(403);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 7n]);
    // A node at a block after the mint and before the read that retired: it
    // finds the minted account the owner, as that read did. The pass is
    // dated with the block kept.
    h.chain.lag = 4;
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.manifest.formats.apple).toBeDefined();
    expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([signer.address, 7n]);
  });

  it("takes the account the passes are issued to from the pass store as it is when it issues, where the two reads cannot be compared", async () => {
    // The ownership reader names no head here, so a claim is not dated. The
    // mint chain still names one for the mint answer's own read.
    const config = defaultConfig({ manifestMode: "gated", mintDepthBlocks: DEPTH });
    const clock = createClock();
    const chain = new FakeMintChain(config.contract);
    const store = flaky(createMintStore());
    const passStore = createPassStore(config, clock.now);
    const app = createApp({
      config,
      nonces: createNonceStore(),
      verifier: eoaSignatureVerifier(),
      chain: { ownerOf: (contract, tokenId, block) => chain.ownerOf(contract, tokenId, block) },
      passStore,
      mint: { chain, store },
      now: clock.now,
    });
    const signer = newSigner();
    const pickup = newPickup();
    const challenge = await request(app).get(`/mint/challenge?address=${signer.address}&pickupHash=${pickupHashOf(pickup)}`);
    const message = challenge.body.message as string;
    const proof = { message, signature: await signer.signMessage({ message }) };
    expect((await present(app, proof, pickup)).status).toBe(202);
    chain.mine(1 + DEPTH);
    // The passes are already issued to the minted account, as above.
    passStore.recordIssuance("1", signer.address, { block: 4n, byMint: true });
    passStore.rotateOnTransfer("1");
    const buyer = newSigner();
    let bought: request.Response | undefined;
    const update = store.update;
    store.update = async (nonce, version, patch) => {
      const ok = await update(nonce, version, patch);
      if ("manifestIssued" in patch && bought === undefined) {
        chain.transfer("1", buyer.address);
        bought = await acquire(app, buyer);
      }
      return ok;
    };
    const answer = await present(app, proof, pickup);
    store.update = update;
    // The buyer's claim names no block, so it cannot be compared with the
    // block held, and neither can the answer's read with it: each is served
    // in turn, and each retires what the other was issued. The answer issues
    // URLs of its own. It never gives the buyer's.
    expect(bought?.status).toBe(200);
    expect(answer.status).toBe(200);
    expect(answer.body.manifest.formats.apple).not.toBe(bought?.body.formats.apple);
    expect(passStore.lastIssuedTo("1")).toBe(signer.address);
    expect(passStore.resolveCapability(capabilityTokenFromUrl(bought?.body.formats.apple as string))).toBeNull();
  });
});

describe("exactly one mint, in the logs of the issuer's own call", () => {
  const contract = defaultConfig().contract;
  const account = newSigner().address;
  const word = (value: bigint | string) => `0x${BigInt(value).toString(16).padStart(64, "0")}` as const;
  const transfer = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
  const mintLog = (to: string, tokenId: bigint, from = contract) => ({ address: from, topics: [transfer, word(0n), word(to), word(tokenId)] as const });
  const receipt = (logs: ReturnType<typeof mintLog>[], status: "success" | "reverted" = "success") => ({ status, blockNumber: 1n, logs });

  it("takes the token id from one mint of the Contract to the account", () => {
    expect(mintedTokenIds(receipt([mintLog(account, 412n)]), contract, account)).toEqual(["412"]);
  });

  it("takes every token when the logs show two mints to the account, and none when they show none", () => {
    expect(mintedTokenIds(receipt([mintLog(account, 1n), mintLog(account, 2n)]), contract, account)).toEqual(["1", "2"]);
    expect(mintedTokenIds(receipt([]), contract, account)).toEqual([]);
  });

  it("takes nothing for a mint to another account, a mint of another contract, a transfer that is not a mint, or a revert", () => {
    const other = newSigner().address;
    expect(mintedTokenIds(receipt([mintLog(other, 1n)]), contract, account)).toEqual([]);
    expect(mintedTokenIds(receipt([mintLog(account, 1n, other)]), contract, account)).toEqual([]);
    const moved = { address: contract, topics: [transfer, word(other), word(account), word(1n)] as const };
    expect(mintedTokenIds(receipt([moved]), contract, account)).toEqual([]);
    expect(mintedTokenIds(receipt([mintLog(account, 1n)], "reverted"), contract, account)).toEqual([]);
  });
});

describe("a mint whose logs show more than one token to the account", () => {
  it("is answered already_minted with tokenIds and never not_minted, and the rule counts each token", async () => {
    const h = build({ mintsPerAccount: 2 });
    h.chain.doubleMints = true;
    const { signer, again } = await begin(h);
    settle(h);
    const answer = await again();
    expect(answer.status).toBe(409);
    expect(answer.body).toEqual({ error: "already_minted", tokenIds: ["1", "2"] });
    // Two tokens count as two mints: a limit of two admits no other.
    const challenge = await getChallenge(h, signer.address);
    expect(challenge.status).toBe(409);
    expect(challenge.body).toEqual({ error: "already_minted", tokenIds: ["1", "2"] });
  });

  it("is answered already_minted with tokenIds after the repeat window too, never 200 with one tokenId", async () => {
    const h = build();
    h.chain.doubleMints = true;
    const { again } = await begin(h);
    settle(h);
    await advanceLine(h.deps);
    h.clock.advance(seconds(h.config.mintRepeatWindowSeconds + 1));
    const late = await again();
    expect(late.status).toBe(409);
    expect(late.body).toEqual({ error: "already_minted", tokenIds: ["1", "2"] });
  });

  it("is found as such in the Contract's logs when the node serves no receipt of the mint", async () => {
    const h = build();
    h.chain.doubleMints = true;
    const { again } = await begin(h);
    h.chain.hideReceipts = true;
    settle(h);
    expect((await again()).body).toEqual({ error: "already_minted", tokenIds: ["1", "2"] });
  });
});

describe("pending, and how it ends", () => {
  it("uses up the nonce of a mint that does not land, and answers not_minted only once that is decided", async () => {
    const h = build();
    h.chain.holdMints = true;
    const { signer, again } = await begin(h);
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds + 1));
    // The time of the first cancellation has come: this request sends it.
    expect((await again()).status).toBe(202);
    h.chain.mine();
    // Consumed, not yet decided: a reorganization can still exchange the
    // cancellation for the mint. Still pending, and still counted.
    expect((await again()).status).toBe(202);
    expect((await getChallenge(h, signer.address)).status).toBe(202);
    h.chain.mine(DEPTH);
    const answer = await again();
    expect(answer.status).toBe(409);
    expect(answer.body).toEqual({ error: "not_minted" });
    expect(answer.body.tokenId).toBeUndefined();
    // Decided: the mint counts for nothing now, and the holder may ask again.
    expect((await getChallenge(h, signer.address)).status).toBe(200);
  });

  it("does not answer not_minted for a cancellation a reorganization then exchanges for the mint", async () => {
    const h = build();
    h.chain.holdMints = true;
    const { again } = await begin(h);
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds + 1));
    expect((await again()).status).toBe(202);
    h.chain.mine();
    // The cancellation is mined, one block deep. Not decided: still pending.
    expect((await again()).body).toEqual({ pending: true });
    // The block is replaced by one that holds the mint in its place.
    h.chain.reorganize(1, () => h.chain.mintsSent());
    h.chain.mine(DEPTH);
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
  });

  it("offers a higher fee with each later cancellation, and says delayed once every fee has been offered", async () => {
    const h = build();
    h.chain.holdMints = true;
    h.chain.holdCancels = true;
    const { again } = await begin(h);
    for (let period = 1; period <= 6; period += 1) {
      h.clock.advance(seconds(h.config.mintFirstCancellationSeconds));
      expect((await again()).body).toEqual({ pending: true });
    }
    const cancels = h.chain.sends.filter((tx) => tx.kind === "cancel");
    expect(cancels.map((tx) => tx.attempt)).toEqual([0, 1, 2, 3, 4, 5]);
    // A seventh period: nothing higher is left to offer.
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds));
    expect((await again()).body).toEqual({ pending: true, delayed: true });
    expect((await h.store.all())[0]?.sent.filter((sent) => sent.kind === "cancel")).toHaveLength(6);
  });

  it("states the documented time as a number: (MAX_CANCELLATIONS + 1) x mintFirstCancellationSeconds + mintDepthBlocks x (mintBlockSeconds + MINT_BLOCK_SLACK_SECONDS), 1,128 seconds by default", () => {
    const config = defaultConfig();
    expect([MAX_CANCELLATIONS, MINT_BLOCK_SLACK_SECONDS]).toEqual([6, 12]);
    expect(mintPendingBoundSeconds(config)).toBe(
      (MAX_CANCELLATIONS + 1) * config.mintFirstCancellationSeconds + config.mintDepthBlocks * (config.mintBlockSeconds + MINT_BLOCK_SLACK_SECONDS),
    );
    expect(mintPendingBoundSeconds(config)).toBe(1128);
  });

  it("says delayed once pending outlives the documented time while the chain answers: here the chain stops making blocks, and carries no block times to show it sooner", async () => {
    const h = build({ mintDepthBlocks: 12 });
    const { again } = await begin(h);
    // The mint is included, and then no block follows it.
    h.chain.mine(1);
    h.clock.advance(seconds(documentedTime(h.config) - 1));
    expect((await again()).body).toEqual({ pending: true });
    h.clock.advance(seconds(2));
    expect((await again()).body).toEqual({ pending: true, delayed: true });
  });

  it("says delayed while the chain makes no blocks, read from the head's own time, long before the documented time, at both endpoints", async () => {
    const h = build({ mintDepthBlocks: 12 }, { blockTimes: true });
    const { signer, again } = await begin(h);
    h.chain.mine(1);
    // A block may be up to mintBlockSeconds plus the documented slack old.
    h.clock.advance(seconds(h.config.mintBlockSeconds + MINT_BLOCK_SLACK_SECONDS));
    expect((await again()).body).toEqual({ pending: true });
    expect((await getChallenge(h, signer.address)).body).toEqual({ pending: true, tokenIds: [] });
    h.clock.advance(1);
    expect((await again()).body).toEqual({ pending: true, delayed: true });
    h.clock.advance(seconds(300));
    expect((await again()).body).toEqual({ pending: true, delayed: true });
    expect((await getChallenge(h, signer.address)).body).toEqual({ pending: true, delayed: true, tokenIds: [] });
    // Blocks again: the condition holds, and nothing says delayed.
    h.chain.mine(1);
    expect((await again()).body).toEqual({ pending: true });
    expect((await getChallenge(h, signer.address)).body).toEqual({ pending: true, tokenIds: [] });
  });

  it("says delayed while the head's base fee is above the fee ceiling, before any cancellation, at both endpoints", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    const ceiling = BigInt(h.config.mintFeeCeilingGwei) * 1_000_000_000n;
    h.chain.baseFeePerGas = ceiling;
    expect((await again()).body).toEqual({ pending: true });
    h.chain.baseFeePerGas = ceiling + 1n;
    expect((await again()).body).toEqual({ pending: true, delayed: true });
    expect((await getChallenge(h, signer.address)).body).toEqual({ pending: true, delayed: true, tokenIds: [] });
    h.chain.baseFeePerGas = ceiling - 1n;
    expect((await again()).body).toEqual({ pending: true });
  });

  it("says delayed for a chain that stops past the documented time where the minter once could not pay: unpaid ends once a node takes a send, and excuses only the time before", async () => {
    const h = build({ mintDepthBlocks: 12 });
    h.chain.refuseSends = true;
    const { again } = await begin(h);
    // Long past the documented time, unfunded: no delayed for that.
    h.clock.advance(seconds(documentedTime(h.config) + 60));
    expect((await again()).body).toEqual({ pending: true });
    expect((await h.store.all())[0]?.verdict?.unpaid).toBe(true);
    // Funded: a node takes what is newest on record, and the documented
    // time runs again from here.
    h.chain.refuseSends = false;
    expect((await again()).body).toEqual({ pending: true });
    const paidAt = h.clock.now();
    const record = (await h.store.all())[0]!;
    expect([record.verdict?.unpaid, record.paidSinceMs]).toEqual([undefined, paidAt]);
    // Included, and then the chain stops (this chain carries no block times,
    // so only the documented time can show it).
    h.chain.mine(1);
    h.clock.advance(seconds(documentedTime(h.config)));
    expect((await again()).body).toEqual({ pending: true });
    h.clock.advance(1);
    expect((await again()).body).toEqual({ pending: true, delayed: true });
  });

  it("ends within the documented time in the worst case the stated conditions allow: every cancellation but the last is not included", async () => {
    const h = build({ mintDepthBlocks: 12 });
    h.chain.holdMints = true;
    h.chain.holdCancels = true;
    const { again } = await begin(h);
    const startMs = h.clock.now();
    const block = seconds(h.config.mintBlockSeconds);
    let res = await again();
    // A block every mintBlockSeconds, and a poll at every block. The last
    // cancellation, at the fee ceiling, is included in the next block.
    while (res.status === 202 && h.clock.now() - startMs <= seconds(documentedTime(h.config) + 60)) {
      if (h.chain.sends.filter((tx) => tx.kind === "cancel").length === 6) {
        h.chain.release();
      }
      h.chain.mine(1);
      h.clock.advance(block);
      res = await again();
      // Never pending past the documented time unless it says delayed.
      if (res.status === 202 && h.clock.now() - startMs > seconds(documentedTime(h.config))) {
        expect(res.body.delayed).toBe(true);
      }
    }
    expect([res.status, res.body]).toEqual([409, { error: "not_minted" }]);
    expect(h.clock.now() - startMs <= seconds(documentedTime(h.config))).toBe(true);
  });

  it("is not pending past the documented time unless it says delayed, with every stated condition holding, from a mint included at once", async () => {
    const h = build({ mintDepthBlocks: 12 });
    const { again } = await begin(h);
    const startMs = h.clock.now();
    let res = await again();
    while (res.status === 202) {
      h.chain.mine(1);
      h.clock.advance(seconds(12));
      res = await again();
      expect(res.status === 202 && h.clock.now() - startMs > seconds(documentedTime(h.config)) && res.body.delayed !== true).toBe(false);
    }
    expect(res.status).toBe(200);
  });

  it("records the fees each transaction was signed with, and asks every cancellation to outbid the highest of them at its nonce", async () => {
    const h = build();
    h.chain.holdMints = true;
    h.chain.holdCancels = true;
    const { again } = await begin(h);
    const [record] = await h.store.all();
    expect(record!.sent[0]!.fees).toEqual(h.chain.feesOffered);
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds));
    await again();
    expect(h.chain.cancelFloors).toEqual([h.chain.feesOffered]);
  });

  it("says delayed once the cancellation at the fee ceiling is refused for a fee below the base fee, and not for a lower fee refused so", async () => {
    const h = build();
    h.chain.holdMints = true;
    const { again } = await begin(h);
    // The base fee rises: every send now offers less than it asks.
    h.chain.refuseFees = true;
    for (let period = 1; period < 6; period += 1) {
      h.clock.advance(seconds(h.config.mintFirstCancellationSeconds));
      expect((await again()).body).toEqual({ pending: true });
    }
    // The sixth cancellation offers the fee ceiling itself, and is refused:
    // the fee is above the ceiling, a stated condition.
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds));
    expect((await again()).body).toEqual({ pending: true, delayed: true });
    expect((await h.store.all())[0]?.sent.filter((sent) => sent.kind === "cancel")).toHaveLength(6);
    h.chain.refuseFees = false;
    expect((await again()).body).toEqual({ pending: true });
  });

  it("says delayed, with a longer Retry-After, while a stated condition of the documented time does not hold", async () => {
    const h = build();
    const waiting = await begin(h);
    expect(waiting.first.body).toEqual({ pending: true });
    expect(waiting.first.headers["retry-after"]).toBe("5");
    // The node does not answer for the mint ahead in the line.
    h.chain.failReceipts = true;
    const queued = await begin(h);
    expect(queued.first.status).toBe(202);
    expect(queued.first.body).toEqual({ pending: true, delayed: true });
    expect(queued.first.headers["retry-after"]).toBe("60");
    // A mint queued behind a delayed one is delayed with it, and both are
    // pending without delayed once the node answers again.
    expect((await waiting.again()).body).toEqual({ pending: true, delayed: true });
    h.chain.failReceipts = false;
    expect((await queued.again()).body).toEqual({ pending: true });
  });

  it("does not say delayed for a send the node answered without taking it (nonce too low, replacement underpriced, already known): the node answered", async () => {
    for (const words of ["nonce too low", "replacement transaction underpriced", "already known", "known transaction: 0xabc"]) {
      const h = build();
      const { again } = await begin(h);
      // The mint lands between the line's read of the minter's count and the
      // resend, and the node says so, as geth does.
      h.chain.send = async () => {
        h.chain.mine(1);
        throw new Error(words);
      };
      const res = await again();
      expect([words, res.status, res.body]).toEqual([words, 202, { pending: true }]);
    }
  });

  it("says delayed for a send that got no answer at all", async () => {
    const h = build();
    const { again } = await begin(h);
    h.chain.send = async () => {
      throw new Error("fetch failed");
    };
    expect((await again()).body).toEqual({ pending: true, delayed: true });
  });

  it("a store write that fails while the line is carried forward is not a stated condition: the record stays pending and nothing says delayed", async () => {
    const h = build();
    const { again } = await begin(h);
    h.chain.mine();
    // The store throws once, on the next write the line makes.
    h.store.throwUpdates = 1;
    settle(h);
    expect(await advanceLine(h.deps)).toBe(false);
    expect((await h.store.all())[0]?.state).toBe("open");
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
  });

  it("stays pending, and says delayed, while the Contract's logs cannot be read for a transaction nonce consumed by a transaction not on the record", async () => {
    const h = build();
    h.chain.refuseSends = true;
    const { again } = await begin(h);
    h.chain.refuseSends = false;
    h.chain.useMinterNonce(1);
    h.chain.mine(DEPTH);
    h.chain.failLogs = true;
    for (let round = 0; round < 3; round += 1) {
      h.clock.advance(seconds(h.config.mintFirstCancellationSeconds + 1));
      expect((await again()).body).toEqual({ pending: true, delayed: true });
    }
    // No error was read as "no mint", and nothing was sent at the used place.
    expect((await h.store.all())[0]?.state).toBe("open");
    expect((await h.store.all())[0]?.sent.map((sent) => sent.kind)).toEqual(["mint"]);
    h.chain.failLogs = false;
    expect((await again()).body).toEqual({ error: "not_minted" });
  });

  it("takes a mint found in the Contract's logs as the outcome when the node serves no receipt of it", async () => {
    const h = build();
    const { again } = await begin(h);
    // The mint lands, and the node's receipt index does not have it.
    h.chain.hideReceipts = true;
    h.chain.mine();
    expect((await again()).body).toEqual({ pending: true });
    h.chain.mine(DEPTH);
    await again();
    expect((await h.store.all())[0]?.state).toBe("minted");
    h.chain.hideReceipts = false;
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
    expect(h.chain.mintsSent()).toHaveLength(1);
  });

  it("cancels a nonce below the record's place that no record holds, which a reorganization reopened: recorded before it is sent, once the record's first cancellation falls due, and the mint ends within the documented time", async () => {
    const h = build();
    // An operator's transaction at nonce 0, in block 1: the record takes 1.
    h.chain.useMinterNonce(1);
    const { again } = await begin(h);
    const startMs = h.clock.now();
    expect((await h.store.all())[0]?.txNonce).toBe(1n);
    // Block 1 is replaced, and the operator's transaction is not in it.
    h.chain.reorganize(1, () => []);
    expect((await again()).body).toEqual({ pending: true });
    // Before the first cancellation falls due, nothing is sent at nonce 0:
    // the operator's own transaction may still come back.
    expect(h.chain.sends.filter((tx) => tx.nonce === 0n)).toHaveLength(0);
    const onRecord: boolean[] = [];
    h.chain.onSend = async (hash) => {
      const record = (await h.store.all())[0]!;
      onRecord.push([...record.sent, ...(record.gaps ?? [])].some((sent) => sent.hash === hash));
    };
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds));
    await again();
    expect(h.chain.sends.filter((tx) => tx.nonce === 0n).map((tx) => tx.kind)).toEqual(["cancel"]);
    expect(onRecord.length > 0 && onRecord.every(Boolean)).toBe(true);
    let res = await again();
    for (let step = 0; step < 10 && res.status === 202; step += 1) {
      h.chain.mine(1);
      h.clock.advance(seconds(h.config.mintBlockSeconds));
      res = await again();
    }
    expect([res.status, res.body]).toEqual([409, { error: "not_minted" }]);
    expect(h.clock.now() - startMs <= seconds(documentedTime(h.config))).toBe(true);
    expect(h.chain.settledNonces).toContain(0n);
  });

  it("signs the first cancellation at a nonce a reorganization reopened late at the record's own attempt, so the gap's last falls due when the record's does", async () => {
    const h = build();
    h.chain.holdMints = true;
    h.chain.holdCancels = true;
    // An operator's transaction at nonce 0, in block 1: the record takes 1.
    h.chain.useMinterNonce(1);
    const { again } = await begin(h);
    // Three periods pass with the line stepping: three cancellations at 1.
    for (let i = 0; i < 3; i += 1) {
      h.clock.advance(seconds(h.config.mintFirstCancellationSeconds));
      await advanceLine(h.deps);
    }
    // Block 1 is replaced, and the operator's transaction is not in it.
    h.chain.reorganize(1, () => []);
    await again();
    const attemptsAtGap = async () => ((await h.store.all())[0]!.gaps ?? []).map((gap) => gap.attempt);
    // Found in the third period: the gap's first cancellation is the third.
    expect(await attemptsAtGap()).toEqual([2]);
    // A step in the same period signs nothing more at the gap.
    h.clock.advance(seconds(MINT_LINE_TIMER_SECONDS));
    await again();
    expect(await attemptsAtGap()).toEqual([2]);
    for (let period = 4; period <= MAX_CANCELLATIONS; period += 1) {
      h.clock.advance(seconds(h.config.mintFirstCancellationSeconds));
      await again();
    }
    // The gap's last cancellation, at the ceiling, is signed in the record's
    // last period, as the record's own is.
    expect(await attemptsAtGap()).toEqual([2, 3, 4, 5]);
    const record = (await h.store.all())[0]!;
    expect(record.sent.filter((s) => s.kind === "cancel")).toHaveLength(MAX_CANCELLATIONS);
    expect(h.chain.sends.filter((tx) => tx.nonce === 0n && tx.kind === "cancel").at(-1)?.attempt).toBe(MAX_CANCELLATIONS - 1);
  });

  it("never says delayed when the only thing holding the place is a cancellation at a reopened nonce the minter cannot pay for, in the step it is first refused too", async () => {
    const h = build();
    h.chain.holdMints = true;
    h.chain.holdCancels = true;
    // An operator's transaction at nonce 0, in block 1: the record takes 1.
    h.chain.useMinterNonce(1);
    const { again } = await begin(h);
    // Every period passes with the line stepping: the record's last
    // cancellation, at the ceiling, is signed and a node takes it.
    for (let i = 0; i < MAX_CANCELLATIONS; i += 1) {
      h.clock.advance(seconds(h.config.mintFirstCancellationSeconds));
      await advanceLine(h.deps);
    }
    // Block 1 is replaced, and the operator's transaction is not in it: 0
    // reopens, and the node refuses its cancellation for lack of funds.
    h.chain.reorganize(1, () => []);
    const send = h.chain.send.bind(h.chain);
    h.chain.send = async (raw) => {
      const tx = JSON.parse(Buffer.from(raw.slice(2), "hex").toString("utf8")) as { kind: string; nonce: string };
      if (tx.kind === "cancel" && BigInt(tx.nonce) === 0n) {
        throw new SendRefused("insufficient funds for gas * price + value");
      }
      return send(raw);
    };
    // The first step after that comes more than one block gap after the node
    // took the record's last cancellation: that step finds the gap, signs
    // its cancellation and is refused, and the record's place is not
    // included for that reason alone.
    h.clock.advance(seconds(h.config.mintBlockSeconds + MINT_BLOCK_SLACK_SECONDS + 1));
    h.chain.mine(1);
    const bodies: unknown[] = [(await again()).body];
    for (let i = 0; i < 12; i += 1) {
      h.clock.advance(seconds(MINT_LINE_TIMER_SECONDS));
      h.chain.mine(1);
      bodies.push((await again()).body);
    }
    const record = (await h.store.all())[0]!;
    expect(record.sent.filter((s) => s.kind === "cancel")).toHaveLength(MAX_CANCELLATIONS);
    // Found in the last period, the gap's one cancellation is its last.
    expect((record.gaps ?? []).map((gap) => gap.attempt)).toEqual([MAX_CANCELLATIONS - 1]);
    // Every stated condition holds (blocks keep coming, the fee is low, the
    // node answers); only the minter cannot pay. Nothing says delayed.
    expect(bodies[0]).toEqual({ pending: true });
    expect(bodies.filter((b) => JSON.stringify(b).includes("delayed"))).toEqual([]);
  });

  it("ends a mint queued behind a stuck one: the bound on pending holds for every place in the line", async () => {
    const h = build();
    h.chain.holdMints = true;
    await begin(h); // This holder's mint is stuck, and they never come back.
    h.chain.holdMints = false;
    h.clock.advance(seconds(60));
    const queued = await begin(h);
    h.chain.mine(5);
    // Nothing can land at the second place while the first is not consumed.
    expect((await queued.again()).status).toBe(202);
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds - 59));
    // The stuck mint is past the time of its first cancellation; the queued
    // one is not.
    // Asking about the queued mint is what cancels the one ahead of it.
    expect((await queued.again()).status).toBe(202);
    settle(h);
    const answer = await queued.again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
    expect((await h.store.all()).map((r) => r.state)).toEqual(["not_minted", "minted"]);
  });

  it("does not count a send the node refused as sent, and a minter that cannot pay is no condition: no delayed, and the same mint goes out at the recorded nonce once it can pay", async () => {
    const h = build();
    // The minter has run out of funds: the node refuses the transaction.
    h.chain.refuseSends = true;
    const { first, again } = await begin(h);
    expect(first.status).toBe(202);
    // The issuer keeps its minter able to pay: an empty minter is not a
    // stated condition of the documented time, so nothing says delayed.
    expect(first.body).toEqual({ pending: true });
    expect(first.headers["retry-after"]).toBe("5");
    // Nothing reached a node. The signed mint is on record, unsent.
    expect(h.chain.sends).toHaveLength(0);
    expect((await h.store.all())[0]?.sent.map((s) => s.kind)).toEqual(["mint"]);
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds / 2));
    expect((await again()).body).toEqual({ pending: true });
    // The minter is funded again, before the first cancellation: the very bytes
    // on record go out, at the transaction nonce on the record.
    h.chain.refuseSends = false;
    expect((await again()).body).toEqual({ pending: true });
    const record = (await h.store.all())[0]!;
    expect(h.chain.sends.map((tx) => [tx.hash, tx.nonce])).toEqual([[record.sent[0]!.hash, record.txNonce]]);
    settle(h);
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
    expect(h.chain.mintsSent()).toHaveLength(1);
  });

  it("runs the documented time for a minter that cannot pay: once it can, a cancellation goes out at the recorded nonce, and the answer is pending until that is settled", async () => {
    const h = build();
    h.chain.refuseSends = true;
    const { signer, again } = await begin(h);
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds * 10));
    // Long past the documented time. Signed bytes for the nonce are still
    // unconsumed: never not_minted, never delayed, and the mint still counts.
    for (let i = 0; i < 3; i += 1) {
      expect((await again()).body).toEqual({ pending: true });
    }
    expect((await getChallenge(h, signer.address)).status).toBe(202);
    expect(h.chain.sends).toHaveLength(0);
    // The minter can pay again. Its cancellations are due, so what goes
    // out at the recorded nonce is a cancellation, not the mint.
    h.chain.refuseSends = false;
    expect((await again()).body).toEqual({ pending: true });
    const record = (await h.store.all())[0]!;
    expect(h.chain.sends.map((tx) => [tx.kind, tx.nonce])).toEqual([["cancel", record.txNonce]]);
    h.chain.mine();
    // Consumed and not yet settled: still pending.
    expect((await again()).body).toEqual({ pending: true });
    h.chain.mine(DEPTH);
    expect((await again()).body).toEqual({ error: "not_minted" });
    expect(h.chain.mintsSent()).toHaveLength(0);
  });

  it("says delayed once the cancellation at the fee ceiling is not included one block gap after a node first took it, counted from then: a minter that could not pay is not delayed the moment it can", async () => {
    const h = build();
    h.chain.refuseSends = true;
    const { again } = await begin(h);
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds * 8));
    // Each step signs the next cancellation, and the node refuses each.
    for (let i = 0; i < MAX_CANCELLATIONS; i += 1) {
      expect((await again()).body).toEqual({ pending: true });
    }
    expect((await h.store.all())[0]?.sent.filter((sent) => sent.kind === "cancel")).toHaveLength(MAX_CANCELLATIONS);
    // Funded: the cancellation at the fee ceiling reaches a node for the
    // first time now, long after it fell due.
    h.chain.refuseSends = false;
    expect((await again()).body).toEqual({ pending: true });
    expect(h.chain.sends.map((tx) => tx.attempt)).toEqual([MAX_CANCELLATIONS - 1]);
    expect((await h.store.all())[0]?.sent.at(-1)?.takenAtMs).toBe(h.clock.now());
    // Not included within one block gap (mintBlockSeconds plus the slack)
    // after a node took it: a stated condition does not hold.
    h.clock.advance(seconds(h.config.mintBlockSeconds + MINT_BLOCK_SLACK_SECONDS));
    expect((await again()).body).toEqual({ pending: true });
    h.clock.advance(1);
    expect((await again()).body).toEqual({ pending: true, delayed: true });
  });

  it("does not say delayed for a mint queued behind one whose minter cannot pay: the time the line ahead could not pay is excused behind it too", async () => {
    const h = build();
    h.chain.holdMints = true;
    const ahead = await begin(h);
    h.clock.advance(seconds(60));
    const behind = await begin(h);
    const [first] = await h.store.all();
    // The node refuses, for lack of funds, the higher fees of the
    // cancellations at the first place, and takes everything at the second.
    const send = h.chain.send.bind(h.chain);
    h.chain.send = async (raw) => {
      const tx = JSON.parse(Buffer.from(raw.slice(2), "hex").toString("utf8")) as { kind: string; nonce: string };
      if (tx.kind === "cancel" && BigInt(tx.nonce) === first!.txNonce) {
        throw new SendRefused("insufficient funds for gas * price + value");
      }
      return send(raw);
    };
    const startMs = h.clock.now();
    while (h.clock.now() - startMs < seconds(documentedTime(h.config) + 300)) {
      h.clock.advance(seconds(MINT_LINE_TIMER_SECONDS));
      expect((await behind.again()).body).toEqual({ pending: true });
      expect((await getChallenge(h, behind.signer.address)).body).toEqual({ pending: true, tokenIds: [] });
    }
    expect((await ahead.again()).body).toEqual({ pending: true });
    // The minter can pay again: the time runs from here for both places.
    h.chain.send = send;
    expect((await behind.again()).body).toEqual({ pending: true });
    h.clock.advance(seconds(documentedTime(h.config)) + 1);
    expect((await behind.again()).body).toEqual({ pending: true, delayed: true });
  });

  it("ends pending with no request at all, when the line is advanced on a timer", async () => {
    const h = build();
    h.chain.holdMints = true;
    await begin(h);
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds + 1));
    await advanceLine(h.deps);
    settle(h);
    await advanceLine(h.deps);
    expect((await h.store.all()).map((r) => r.state)).toEqual(["not_minted"]);
  });

  it("carries a record that was written and never sent forward at the next request", async () => {
    const h = build();
    // The server dies right after the commit: the hash is never recorded,
    // and so nothing is sent.
    h.store.throwUpdates = 1;
    const { first, again } = await begin(h);
    expect(first.status).toBe(202);
    expect(h.chain.sends).toHaveLength(0);
    expect((await again()).status).toBe(202);
    settle(h);
    expect((await again()).status).toBe(200);
    expect(h.chain.mintsSent()).toHaveLength(1);
  });

  it("answers pending when the store answers without writing: it never tries the write again in a loop, and sends nothing that is not on record", async () => {
    const h = build();
    h.store.silentUpdates = true;
    const { first, again } = await begin(h);
    expect(first.status).toBe(202);
    expect(first.body).toEqual({ pending: true });
    // Asked once, answered "nothing written", and left at that.
    expect(h.store.refusedUpdates).toBe(1);
    expect(h.chain.sends).toHaveLength(0);
    h.store.silentUpdates = false;
    expect((await again()).status).toBe(202);
    settle(h);
    expect((await again()).status).toBe(200);
  });

  it("sends one mint for one proof when two workers verified it at once: the commit is one conditional write", async () => {
    // Both workers finish verifying before either commits, as two servers
    // would when a lock one of them held ran out while it was still working.
    let arrived = 0;
    let open: () => void = () => undefined;
    const both = new Promise<void>((resolve) => (open = resolve));
    const eoa = eoaSignatureVerifier();
    const verifier: SignatureVerifier = {
      async verify(input) {
        const valid = await eoa.verify(input);
        arrived += 1;
        if (arrived === 2) {
          open();
        }
        await both;
        return valid;
      },
    };
    const h = build();
    const pickup = newPickup();
    const proof = await signMint(h, newSigner(), pickup);
    const workers = [h.appWith(verifier), h.appWith(verifier)];
    const answers = await Promise.all(workers.map((app) => present(app, proof, pickup)));
    expect(answers.map((res) => res.status)).toEqual([202, 202]);
    expect(h.store.commits).toHaveLength(2);
    expect(await h.store.all()).toHaveLength(1);
    // The worker that lost a write is told so at most once, and leaves it.
    expect(h.store.refusedUpdates).toBeLessThanOrEqual(1);
    expect(h.chain.mintsSent()).toHaveLength(1);
    settle(h);
    const after = await Promise.all(workers.map((app) => present(app, proof, pickup)));
    expect(after.map((res) => [res.status, res.body.tokenId])).toEqual([
      [200, "1"],
      [200, "1"],
    ]);
    expect(h.chain.mintsSent()).toHaveLength(1);
  });

  it("leaves the same proof good for exactly one mint when the server dies between verifying it and writing the record", async () => {
    const h = build();
    h.store.throwCommits = 1;
    const { first, again } = await begin(h);
    // The write failed. Nothing was recorded, so nothing was spent: the
    // answer is read_failed, as JSON with Retry-After, and never a page.
    expect([first.status, first.body]).toEqual([503, { error: "read_failed" }]);
    expect(first.headers["content-type"]).toMatch(/^application\/json/);
    expect(first.headers["retry-after"]).toBeDefined();
    expect(h.chain.sends).toHaveLength(0);
    expect((await again()).status).toBe(202);
    settle(h);
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
    expect(h.chain.mintsSent()).toHaveLength(1);
  });
  it("answers a store read that throws at either mint endpoint as read_failed, JSON with Retry-After, never an error page", async () => {
    const h = build();
    const signer = newSigner();
    h.store.throwReads = 1;
    const challenge = await getChallenge(h, signer.address);
    expect([challenge.status, challenge.body]).toEqual([503, { error: "read_failed" }]);
    expect(challenge.headers["content-type"]).toMatch(/^application\/json/);
    expect(challenge.headers["retry-after"]).toBeDefined();
    const pickup = newPickup();
    const proof = await signMint(h, signer, pickup);
    h.store.throwReads = 1;
    const mint = await present(h.app, proof, pickup);
    expect([mint.status, mint.body]).toEqual([503, { error: "read_failed" }]);
    expect(mint.headers["retry-after"]).toBeDefined();
    // Nothing was spent: the same request goes on.
    expect((await present(h.app, proof, pickup)).status).toBe(202);
  });

  it("answers a mint request whose body is not JSON, or is over the size limit, as invalid_request, JSON and never an error page", async () => {
    const h = build();
    // The body of a mint request is the issuer's own to use, and optional.
    // One that cannot be read is a malformed request, answered as every
    // other answer of the endpoint is.
    const notJson = await request(h.app).post("/mint").set("Content-Type", "application/json").send("{not json");
    const tooLarge = await request(h.app).post("/mint").send({ invite: "x".repeat(20_000) });
    for (const res of [notJson, tooLarge]) {
      expect([res.status, res.body]).toEqual([400, { error: "invalid_request" }]);
      expect(res.headers["content-type"]).toMatch(/^application\/json/);
      expect(res.headers["cache-control"]).toBe("no-store");
    }
    expect(h.chain.sends).toHaveLength(0);
  });
});

describe("a repeated mint request", () => {
  it("runs the repeat window from when the mint's outcome was decided: inside it the manifest, after it the token id and no manifest", async () => {
    const h = build();
    const { again } = await begin(h);
    settle(h);
    // Decided now, with no request from the holder.
    await advanceLine(h.deps);
    expect((await h.store.all())[0]?.state).toBe("minted");
    h.clock.advance(seconds(h.config.mintRepeatWindowSeconds - 1));
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.manifest.version).toBe(1);
    h.clock.advance(seconds(2));
    const late = await again();
    expect(late.status).toBe(200);
    expect(late.body).toEqual({ tokenId: "1" });
  });

  it("a holder whose answer was lost for longer than the repeat window gets the token id, then acquires with one acquire proof, with no second mint", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    await advanceLine(h.deps);
    h.clock.advance(seconds(3600));
    // Never nonce_invalid: the mint landed, and the holder is told which token.
    const late = await again();
    expect(late.status).toBe(200);
    expect(late.body).toEqual({ tokenId: "1" });
    // Gated acquisition serves the token from here on, as it serves any other.
    const challenge = await request(h.app).get(`/manifest/1/challenge?address=${signer.address}`);
    const message = challenge.body.message as string;
    const acquired = await withProof(request(h.app).get("/manifest/1"), message, await signer.signMessage({ message }));
    expect(acquired.status).toBe(200);
    expect(acquired.body.version).toBe(1);
    expect(h.chain.mintsSent()).toHaveLength(1);
    expect((await getChallenge(h, signer.address)).body).toEqual({ error: "already_minted", tokenIds: ["1"] });
  });

  it("a captured whole request presented after the repeat window gets no manifest", async () => {
    const h = build();
    const { again } = await begin(h);
    settle(h);
    const minted = await again();
    expect(minted.body.manifest.version).toBe(1);
    h.clock.advance(seconds(h.config.mintRepeatWindowSeconds + 1));
    // The same message, signature and pickup value, in other hands.
    const captured = await again();
    expect(captured.status).toBe(200);
    expect(captured.body).toEqual({ tokenId: "1" });
  });

  it("a repeat carries no manifest once a manifest request from the account carrying an acquire proof was answered with the manifest", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    const minted = await again();
    expect(minted.body.manifest.version).toBe(1);
    const challenge = await request(h.app).get(`/manifest/1/challenge?address=${signer.address}`);
    const message = challenge.body.message as string;
    const acquired = await withProof(request(h.app).get("/manifest/1"), message, await signer.signMessage({ message }));
    expect(acquired.body).toEqual(minted.body.manifest);
    expect((await again()).body).toEqual({ tokenId: "1" });
  });

  it("answers such a repeat with the token id alone and without the fresh read, inside the window, even once the token has been sold", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    expect((await again()).status).toBe(200);
    const challenge = await request(h.app).get(`/manifest/1/challenge?address=${signer.address}`);
    const message = challenge.body.message as string;
    expect((await withProof(request(h.app).get("/manifest/1"), message, await signer.signMessage({ message }))).status).toBe(200);
    h.chain.transfer("1", newSigner().address);
    // No read is taken, so a node that cannot be read changes nothing either.
    h.chain.failReads(true);
    const repeat = await again();
    expect(repeat.status).toBe(200);
    expect(repeat.body).toEqual({ tokenId: "1" });
  });

  it("issues nothing on a mint proof whose account acquired the pass through the gated manifest route before any mint answer carried the manifest", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    await advanceLine(h.deps);
    const challenge = await request(h.app).get(`/manifest/1/challenge?address=${signer.address}`);
    const message = challenge.body.message as string;
    expect((await withProof(request(h.app).get("/manifest/1"), message, await signer.signMessage({ message }))).status).toBe(200);
    expect((await again()).body).toEqual({ tokenId: "1" });
  });

  it("a repeat after the holder rotated gets the token id and no manifest", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    const first = await again();
    expect(first.body.manifest.version).toBe(1);
    // The holder rotates: the URLs the first answer carried are retired.
    const challenge = await request(h.app).get(`/manifest/1/challenge?address=${signer.address}&action=rotate`);
    const message = challenge.body.message as string;
    const rotated = await withProof(request(h.app).post("/manifest/1/rotate"), message, await signer.signMessage({ message }));
    expect(rotated.status).toBe(200);
    const repeat = await again();
    expect(repeat.status).toBe(200);
    expect(repeat.body).toEqual({ tokenId: "1" });
  });

  it("a repeat after the account lost entitlement and got the token back gets the token id and no manifest", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    expect((await again()).body.manifest.version).toBe(1);
    // The token is sold, the buyer claims its pass, and the token comes back.
    const buyer = newSigner();
    h.chain.transfer("1", buyer.address);
    expect((await again()).status).toBe(403);
    const challenge = await request(h.app).get(`/manifest/1/challenge?address=${buyer.address}`);
    const message = challenge.body.message as string;
    expect((await withProof(request(h.app).get("/manifest/1"), message, await buyer.signMessage({ message }))).status).toBe(200);
    h.chain.transfer("1", signer.address);
    const repeat = await again();
    expect(repeat.status).toBe(200);
    // No manifest, and no URLs issued on the strength of the old proof.
    expect(repeat.body).toEqual({ tokenId: "1" });
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
  });

  it("a repeat carries the token id alone once the URLs the mint answer issued were retired, even where that answer could not write what it carried", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    // The answer issues URLs to the account, and the write of what it
    // carried fails: the answer waits.
    const update = h.store.update;
    h.store.update = async (nonce, version, patch) => {
      if ("manifestUrl" in patch) {
        throw new Error("store unavailable");
      }
      return update(nonce, version, patch);
    };
    expect((await again()).body).toEqual({ pending: true });
    expect(h.passStore.lastIssuedTo("1")).toBe(signer.address);
    h.store.update = update;
    // The token is sold, the buyer claims (which retires the account's URLs),
    // and the token comes back.
    const buyer = newSigner();
    h.chain.transfer("1", buyer.address);
    const challenge = await request(h.app).get(`/manifest/1/challenge?address=${buyer.address}`);
    const message = challenge.body.message as string;
    expect((await withProof(request(h.app).get("/manifest/1"), message, await buyer.signMessage({ message }))).status).toBe(200);
    h.chain.transfer("1", signer.address);
    const repeat = await again();
    expect(repeat.body).toEqual({ tokenId: "1" });
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
  });

  it("issues no URLs for the mint answer until the record says it is issuing them: a store that cannot take that write leaves nothing issued", async () => {
    const h = build();
    const { again } = await begin(h);
    settle(h);
    const update = h.store.update;
    h.store.update = async (nonce, version, patch) => {
      if ("manifestIssued" in patch) {
        throw new Error("store unavailable");
      }
      return update(nonce, version, patch);
    };
    expect((await again()).body).toEqual({ pending: true });
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    h.store.update = update;
    expect(Object.keys((await again()).body).sort()).toEqual(["manifest", "tokenId"]);
  });

  /// Send a repeat while the first answer waits on its write of `field`, and
  ///  let the first go on once the repeat has read the record and reached the
  ///  answer. Returns both answers and how many fresh reads were taken.
  async function repeatDuringWrite(h: H, again: () => request.Test, field: "manifestIssued" | "manifestUrl") {
    let reads = 0;
    const ownerOf = h.chain.ownerOf.bind(h.chain);
    h.chain.ownerOf = async (...args) => {
      reads += 1;
      return ownerOf(...args);
    };
    let concurrent: Promise<request.Response> | undefined;
    const update = h.store.update;
    h.store.update = async (nonce, version, patch) => {
      const ok = await update(nonce, version, patch);
      if (field in patch && concurrent === undefined) {
        // The second presentation of the same proof arrives here and reads
        // the record as this write left it. The first goes on only once that
        // read has been taken, without waiting for the second's answer.
        const get = h.store.get;
        const read = new Promise<void>((resolve) => {
          h.store.get = async (key) => {
            const record = await get(key);
            resolve();
            return record;
          };
        });
        concurrent = Promise.resolve(again());
        await read;
        h.store.get = get;
        for (let i = 0; i < 3; i += 1) {
          await new Promise((resolve) => setImmediate(resolve));
        }
      }
      return ok;
    };
    const first = await again();
    h.store.update = update;
    expect(concurrent).toBeDefined();
    return { first, second: await concurrent!, reads: () => reads };
  }

  it("a repeat that reads the record after it says URLs are being issued, and before they are, gets the answer the first presentation gets", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    const { first, second, reads } = await repeatDuringWrite(h, again, "manifestIssued");
    expect(Object.keys(first.body).sort()).toEqual(["manifest", "tokenId"]);
    // Nothing was retired: the URLs were being issued to this very account.
    // The repeat is answered as the first is, with the same manifest, never
    // with the token id alone, and the URLs are issued once.
    expect(second.status).toBe(200);
    expect(second.body).toEqual(first.body);
    expect(reads()).toBe(1);
    expect(h.passStore.lastIssuedTo("1")).toBe(signer.address);
    expect(h.passStore.getManifest("1").formats.apple).toBe(first.body.manifest.formats.apple);
  });

  it("a repeat that reads the record after the URLs are issued, and before what the answer carried is written, gets that same manifest", async () => {
    const h = build();
    const { again } = await begin(h);
    settle(h);
    const { first, second, reads } = await repeatDuringWrite(h, again, "manifestUrl");
    expect(Object.keys(first.body).sort()).toEqual(["manifest", "tokenId"]);
    expect(second.status).toBe(200);
    expect(second.body).toEqual(first.body);
    expect(reads()).toBe(1);
  });

  it("a repeat that arrives after the answer was given takes its own fresh read", async () => {
    const h = build();
    const { again } = await begin(h);
    settle(h);
    let reads = 0;
    const ownerOf = h.chain.ownerOf.bind(h.chain);
    h.chain.ownerOf = async (...args) => {
      reads += 1;
      return ownerOf(...args);
    };
    expect(Object.keys((await again()).body).sort()).toEqual(["manifest", "tokenId"]);
    expect(reads).toBe(1);
    expect(Object.keys((await again()).body).sort()).toEqual(["manifest", "tokenId"]);
    expect(reads).toBe(2);
    // The token moves: the next repeat's own read finds another owner.
    h.chain.transfer("1", newSigner().address);
    const moved = await again();
    expect(reads).toBe(3);
    expect(moved.status).toBe(403);
    expect(moved.body.error).toBe("not_owner");
  });

  it("answers as a repeat the same message and pickup value under another signature that verifies for the claimed account", async () => {
    // A contract account: two different signatures validate, a third does not.
    const good = new Set(["0x01", "0x02"]);
    const h = build({}, { verifier: { verify: async ({ signature }) => good.has(signature) } });
    const pickup = newPickup();
    const res = await getChallenge(h, newSigner().address, pickup);
    const message = res.body.message as string;
    expect((await present(h.app, { message, signature: "0x01" }, pickup)).status).toBe(202);
    expect((await present(h.app, { message, signature: "0x02" }, pickup)).status).toBe(202);
    const bad = await present(h.app, { message, signature: "0x03" }, pickup);
    expect(bad.status).toBe(401);
    expect(bad.body.error).toBe("signature_invalid");
    settle(h);
    const answer = await present(h.app, { message, signature: "0x02" }, pickup);
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
    expect(h.chain.mintsSent()).toHaveLength(1);
  });

  it("never refuses a repeat as challenge_expired: the wait for a mint can outlast the challenge", async () => {
    const h = build();
    const { again } = await begin(h);
    h.chain.mine();
    h.clock.advance(seconds(h.config.nonceTtlSeconds + 1));
    expect((await again()).status).toBe(202);
    h.chain.mine(DEPTH);
    expect((await again()).status).toBe(200);
  });

  it("answers the minted account with the token id and the manifest of its first claim, never cached", async () => {
    const h = build();
    const { signer, again } = await begin(h);
    settle(h);
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.headers["cache-control"]).toBe("no-store");
    expect(Object.keys(answer.body).sort()).toEqual(["manifest", "tokenId"]);
    // The URLs were issued to the minted account and resolve to its token.
    expect(h.passStore.lastIssuedTo("1")).toBe(signer.address);
    const apple = await request(h.app).get(`/passes/apple/${capabilityTokenFromUrl(answer.body.manifest.formats.apple)}`);
    expect(apple.status).toBe(200);
    expect(apple.body.tokenId).toBe("1");
  });
});

describe("what an independent review found", () => {
  it("a store write that fails at any point after the mint was sent only delays the answer: the next presentation gets the manifest", async () => {
    // The updates of one mint, in order: the hash before the send, the time
    // a node took it, the outcome, that the answer issues URLs (before any
    // is issued), and what the first manifest answer carried.
    for (const failing of [1, 2, 3, 4, 5]) {
      const h = build();
      h.store.throwOnUpdate = failing;
      const { again } = await begin(h);
      let answer = await again();
      for (let round = 0; round < 6 && answer.status !== 200; round += 1) {
        expect(answer.status).toBe(202);
        settle(h);
        answer = await again();
      }
      expect([failing, answer.status, Object.keys(answer.body).sort()]).toEqual([failing, 200, ["manifest", "tokenId"]]);
      expect(h.chain.mintsSent()).toHaveLength(1);
    }
  });

  it("after a reorganization that reorders two mints, the mint answer issues the token's URLs to the minted account and retires the other account's", async () => {
    const h = build();
    const other = newSigner();
    h.chain.mintFromElsewhere(other.address);
    const { signer, again } = await begin(h);
    h.chain.mine();
    // Token 1 is the other account's for now, and it acquires its pass.
    const challenge = await request(h.app).get(`/manifest/1/challenge?address=${other.address}`);
    const message = challenge.body.message as string;
    const acquired = await withProof(request(h.app).get("/manifest/1"), message, await other.signMessage({ message }));
    expect(acquired.status).toBe(200);
    const othersUrl = new URL(acquired.body.formats.apple as string).pathname;
    // The block is replaced: token 1 is now the minted account's.
    h.chain.reorganize(1, (txs) => [...txs].reverse());
    h.chain.mine(DEPTH);
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
    expect(answer.body.manifest.version).toBe(1);
    expect(h.passStore.lastIssuedTo("1")).toBe(signer.address);
    expect((await request(h.app).get(othersUrl)).status).toBe(404);
  });

  it("answers the mint answer read_failed, retiring nothing, where its read is older than the block the other account was last found entitled at", async () => {
    const h = build();
    const other = newSigner();
    h.chain.mintFromElsewhere(other.address);
    const { signer, again } = await begin(h);
    h.chain.mine();
    const claimOther = async () => {
      const challenge = await request(h.app).get(`/manifest/1/challenge?address=${other.address}`);
      const message = challenge.body.message as string;
      return withProof(request(h.app).get("/manifest/1"), message, await other.signMessage({ message }));
    };
    expect((await claimOther()).status).toBe(200);
    // The other account is found entitled again three blocks later.
    h.chain.mine(3);
    const acquired = await claimOther();
    expect(h.passStore.datedAt("1")).toBe(4n);
    const othersUrl = new URL(acquired.body.formats.apple as string).pathname;
    // A deep reorganization gives token 1 to the minted account.
    h.chain.reorganize(4, (txs) => [...txs].reverse());
    h.chain.mine(DEPTH);
    await advanceLine(h.deps);
    expect((await h.store.all())[0]?.state).toBe("minted");
    // A node at a block after the mint and before that date.
    h.chain.lag = 4;
    const stale = await again();
    expect(stale.status).toBe(503);
    expect(stale.body).toEqual({ error: "read_failed" });
    expect(h.passStore.resolveCapability(capabilityTokenFromUrl(othersUrl))).toEqual({ tokenId: "1", format: "apple" });
    expect(h.passStore.lastIssuedTo("1")).toBe(other.address);
    expect((await request(h.app).get(othersUrl)).status).toBe(503);
    h.chain.lag = 0;
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(h.passStore.lastIssuedTo("1")).toBe(signer.address);
    expect((await request(h.app).get(othersUrl)).status).toBe(404);
  });

  it("a holder whose first poll comes five minutes after the timer decided the mint gets the manifest with the first signature", async () => {
    const h = build();
    const { again } = await begin(h);
    settle(h);
    await advanceLine(h.deps);
    h.clock.advance(seconds(300));
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.manifest.version).toBe(1);
  });

  it("never refuses as nonce_invalid a repeat that arrives while the first presentation is in progress, behind a store that is correct and slow", async () => {
    // Every operation of this store is atomic and true. One answer is slow:
    // the first read of the record ("none yet") reaches its request only
    // after another request's commit was written.
    let gets = 0;
    let committed: () => void = () => undefined;
    const afterCommit = new Promise<void>((resolve) => (committed = resolve));
    const h = build(
      {},
      {
        slowStore: (inner) => ({
          ...inner,
          async get(nonce) {
            gets += 1;
            const answer = await inner.get(nonce);
            if (gets === 1) {
              await afterCommit;
            }
            return answer;
          },
          async commit(input) {
            const record = await inner.commit(input);
            committed();
            return record;
          },
        }),
      },
    );
    const pickup = newPickup();
    const proof = await signMint(h, newSigner(), pickup);
    const slow = present(h.app, proof, pickup).then((res) => res);
    await new Promise((resolve) => setTimeout(resolve, 30));
    const [first, second] = await Promise.all([slow, present(h.app, proof, pickup)]);
    expect([first.status, second.status]).toEqual([202, 202]);
    expect(h.chain.mintsSent()).toHaveLength(1);
  });

  it("answers not_minted for a mint whose transaction nonce was consumed by a transaction not on the record, once that is deep enough and the Contract's logs show no mint to the account", async () => {
    const h = build();
    h.chain.refuseSends = true;
    const { signer, again } = await begin(h);
    h.chain.refuseSends = false;
    // The operator uses place 0 by hand. Nothing on the record says so.
    h.chain.useMinterNonce(1);
    // Consumed, and not yet the stated depth deep: still pending.
    expect((await again()).status).toBe(202);
    h.clock.advance(seconds(h.config.mintFirstCancellationSeconds * 3));
    h.chain.mine(DEPTH);
    const answer = await again();
    expect(answer.status).toBe(409);
    expect(answer.body).toEqual({ error: "not_minted" });
    // No cancellation was signed for a place the chain had already consumed.
    expect((await h.store.all())[0]?.sent.map((s) => s.kind)).toEqual(["mint"]);
    expect((await getChallenge(h, signer.address)).status).toBe(200);
  });

  it("refuses to serve the mint endpoint outside the gated configuration", () => {
    const config = defaultConfig({ manifestMode: "public" });
    const chain = new FakeMintChain(config.contract);
    const start = () =>
      createApp({ config, nonces: createNonceStore(), verifier: eoaSignatureVerifier(), chain, passStore: createPassStore(config), mint: { chain, store: createMintStore() } });
    expect(start).toThrow(/gated/);
  });

  it("refuses to serve the mint endpoint where two steps of the line's timer plus one block gap are more than the time of the first cancellation, which the documented time rests on", () => {
    const start = (overrides: Partial<ServerConfig>) => {
      const config = defaultConfig({ manifestMode: "gated", ...overrides });
      const chain = new FakeMintChain(config.contract);
      return () => createApp({ config, nonces: createNonceStore(), verifier: eoaSignatureVerifier(), chain, passStore: createPassStore(config), mint: { chain, store: createMintStore() } });
    };
    // Two 15 s timer steps + a 12 s block + 12 s of slack = 54 s: one step
    // sends the last cancellation, a block gap includes it, and after the
    // depth one more step decides the outcome.
    expect(MINT_LINE_TIMER_SECONDS).toBe(15);
    expect(start({ mintFirstCancellationSeconds: 53 })).toThrow(/mintFirstCancellationSeconds/);
    expect(start({ mintFirstCancellationSeconds: 60, mintBlockSeconds: 45 })).toThrow(/mintFirstCancellationSeconds/);
    expect(() => assertMintTiming(defaultConfig({ mintFirstCancellationSeconds: 20 }))).toThrow(/mintFirstCancellationSeconds/);
    expect(start({ mintFirstCancellationSeconds: 54 })).not.toThrow();
    expect(() => assertMintTiming(defaultConfig())).not.toThrow();
  });

  it("tells the mint chain once the outcome at a nonce is decided, so nothing kept for that nonce outlives it", async () => {
    const h = build();
    const { again } = await begin(h);
    settle(h);
    expect((await again()).status).toBe(200);
    const [record] = await h.store.all();
    expect(h.chain.settledNonces).toEqual([record!.txNonce]);
  });

  it("tells the mint chain a nonce is decided only once the outcome is written: a write the store did not take decides nothing", async () => {
    const h = build();
    await begin(h);
    settle(h);
    h.store.silentUpdates = true;
    await advanceLine(h.deps);
    expect([(await h.store.all())[0]?.state, h.chain.settledNonces]).toEqual(["open", []]);
    h.store.silentUpdates = false;
    await advanceLine(h.deps);
    expect([(await h.store.all())[0]?.state, h.chain.settledNonces]).toEqual(["minted", [0n]]);
  });

  it("leaves an action named mint to the issuer when no mint endpoint is served", async () => {
    const config = defaultConfig({ manifestMode: "gated", capabilityActions: ["mint"] });
    const chain = new FakeMintChain(config.contract);
    const owner = newSigner();
    chain.mintFromElsewhere(owner.address);
    chain.mine();
    // No `mint` in the dependencies: the server is the one it always was.
    const app = createApp({ config, nonces: createNonceStore(), verifier: eoaSignatureVerifier(), chain, passStore: createPassStore(config) });
    const target = { chainId: 1, contract: config.contract, tokenId: "1", action: "mint" };
    const challenge = await request(app).post("/challenge").send({ account: owner.address, ...target });
    const message = challenge.body.message as string;
    const res = await request(app).post("/action").send({ message, signature: await owner.signMessage({ message }), ...target });
    expect(res.status).toBe(200);
    expect(res.body.executed).toBe(true);
  });
});

describe("a mint whose hash was lost is found only by its sender and its nonce", () => {
  it("does not take another minter's mint to the account as this request's mint", async () => {
    const h = build();
    h.chain.refuseSends = true;
    const { again } = await begin(h);
    h.chain.refuseSends = false;
    // The operator uses the record's place by hand, and someone else's mint
    // to the same account lands in the same blocks.
    h.chain.mintFromElsewhere((await h.store.all())[0]!.account);
    h.chain.useMinterNonce(1);
    h.chain.mine(DEPTH);
    expect(await h.chain.ownerOf(h.config.contract, "1")).toBe((await h.store.all())[0]!.account);
    expect((await again()).body).toEqual({ error: "not_minted" });
  });

  it("does not take the minting account's mint to the account at another transaction nonce as this request's mint", async () => {
    const h = build();
    h.chain.refuseSends = true;
    const { signer, again } = await begin(h);
    h.chain.refuseSends = false;
    // The record's place is used by a transaction that mints nothing; the
    // next place, on no record, is a mint to the account sent by hand.
    h.chain.useMinterNonce(1);
    h.chain.useMinterNonce(1, signer.address);
    h.chain.mine(DEPTH);
    expect(await h.chain.ownerOf(h.config.contract, "1")).toBe(signer.address);
    expect((await again()).body).toEqual({ error: "not_minted" });
  });

  it("does not take a mint on another request's record as this request's mint", async () => {
    // Two requests for one account at one transaction nonce: a store that
    // lost the first record's place, as a restart of this in-memory store
    // would. Each takes only what is on its own record.
    const h = build({ mintsPerAccount: 2 });
    const signer = newSigner();
    h.chain.refuseSends = true;
    // Both challenges are fetched before either proof is presented.
    const pickups = [newPickup(), newPickup()] as const;
    const proofs = [await signMint(h, signer, pickups[0]), await signMint(h, signer, pickups[1])] as const;
    const a = { again: () => present(h.app, proofs[0], pickups[0]) };
    const b = { again: () => present(h.app, proofs[1], pickups[1]) };
    expect((await a.again()).status).toBe(202);
    expect((await b.again()).status).toBe(202);
    const [recordA, recordB] = await h.store.all();
    expect([recordA!.txNonce, recordB!.txNonce]).toEqual([0n, 1n]);
    // B also signs with a little more gas, so its mint is its own transaction.
    expect(await h.store.update(recordB!.nonce, recordB!.version, { txNonce: 0n, sent: [], gas: recordB!.gas! + 1n })).toBe(true);
    h.chain.refuseSends = false;
    // Both send at place 0; the chain takes B's mint, the one sent last.
    await advanceLine(h.deps);
    h.chain.hideReceipts = true;
    h.chain.mine(1 + DEPTH);
    await advanceLine(h.deps);
    h.chain.hideReceipts = false;
    expect((await b.again()).body.tokenId).toBe("1");
    expect((await a.again()).body).toEqual({ error: "not_minted" });
  });

  it("searches from the stated depth below the block the record names, so a mint a reorganization moved into that block is found", async () => {
    const h = build();
    h.chain.mine(2);
    const { again } = await begin(h);
    const named = (await h.store.all())[0]!.sinceBlock!;
    expect(named).toBe(2n);
    h.chain.mine();
    // The block the record names and the one after it are replaced by one
    // block holding both: the mint now sits in the named block itself.
    h.chain.reorganize(2, (txs) => txs);
    expect(await h.chain.ownerOf(h.config.contract, "1", named)).toBe((await h.store.all())[0]!.account);
    // The node serves no receipt for it: only the logs can say.
    h.chain.hideReceipts = true;
    h.chain.mine(DEPTH);
    await again();
    expect((await h.store.all())[0]?.state).toBe("minted");
    h.chain.hideReceipts = false;
    const answer = await again();
    expect(answer.status).toBe(200);
    expect(answer.body.tokenId).toBe("1");
  });
});

describe("a repeat that read the record during an earlier answer", () => {
  it("and arrives after that answer settled is answered as the first was, with the manifest, never pending: the record is read again inside the flight", async () => {
    const config = defaultConfig({ manifestMode: "gated", mintDepthBlocks: 3 });
    const clock = createClock();
    const chain = new FakeMintChain(config.contract);
    const store = flaky(createMintStore());
    const passStore = createPassStore(config, clock.now);
    // A contract account: 0x01 and 0x02 both verify. The check of 0x02 can be
    // held (a slow ERC-1271 call).
    let gate: Promise<void> | undefined;
    let armed = false;
    let reached!: () => void;
    const atCheck = new Promise<void>((r) => (reached = r));
    const verifier = {
      verify: async ({ signature }: { signature: string }) => {
        if (signature === "0x02" && armed) {
          reached();
          await gate;
        }
        return signature === "0x01" || signature === "0x02";
      },
    };
    const app = createApp({ config, nonces: createNonceStore(), verifier: verifier as never, chain, passStore, mint: { chain, store }, now: clock.now });
    const pickup = randomBytes(16).toString("base64url");
    const res = await request(app).get(`/mint/challenge?address=${newSigner().address}&pickupHash=${pickupHashOf(pickup)}`);
    const message = res.body.message as string;
    const present = (signature: `0x${string}`) => withProof(request(app).post("/mint"), message, signature).set("Wallet-Pass-Pickup", pickup);
    expect((await present("0x01")).status).toBe(202);
    chain.mine(4);
    // The outcome is decided by the line (the timer), before any repeat.
    await advanceLine({ config, verifier: verifier as never, chain, passStore, mintChain: chain, mintStore: store, now: clock.now });
    expect((await store.all())[0]!.state).toBe("minted");

    // B: reads the record (minted, nothing issued yet), then waits on its check.
    let open!: () => void;
    gate = new Promise<void>((r) => (open = r));
    armed = true;
    const b = Promise.resolve(present("0x02"));
    await atCheck;
    // A: the first answer, given in full meanwhile.
    const a = await present("0x01");
    expect(a.status).toBe(200);
    expect(Object.keys(a.body).sort()).toEqual(["manifest", "tokenId"]);
    // B goes on, and enters answerMinted after A's answer settled.
    open();
    const second = await b;
    // As the first request would be answered then: the manifest.
    expect({ status: second.status, body: second.body }).toEqual({ status: 200, body: a.body });
  });
});
