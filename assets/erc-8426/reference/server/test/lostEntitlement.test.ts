import { describe, it, expect } from "vitest";
import request from "supertest";
import type { PrivateKeyAccount } from "viem/accounts";

import { defaultConfig } from "../src/config.js";
import { createNonceStore } from "../src/nonceStore.js";
import { eoaSignatureVerifier } from "../src/verifiers.js";
import { createPassStore } from "../src/passStore.js";
import { createApp } from "../src/app.js";
import { createClock, newSigner, withProof } from "./helpers.js";
import { FakeMintChain } from "./fakeMintChain.js";
import type { ChainReader } from "../src/chainReader.js";

/// Losing entitlement on the ERC-721 path (Gated acquisition): "A Pass Issuer
///  also observes such a loss by its own fresh read: a read that finds an
///  account in the set no longer entitled to the pass is an observation,
///  unless the Pass Issuer has reason to hold, or cannot exclude, that the
///  read reflects an earlier state of the chain than the one in which it last
///  found that account entitled."
///
///  The chain here is the fake of the mint suite, used only as a reader that
///  names its head: it has blocks, so a pass can be dated and a node can lag.
function build() {
  const config = defaultConfig({ manifestMode: "gated" });
  const clock = createClock();
  const chain = new FakeMintChain(config.contract);
  const passStore = createPassStore(config, clock.now);
  // The reader the server is given. It names its head while `dated` is on;
  // turned off, it reads the owner and cannot say at which block.
  const reader: ChainReader & { dated: boolean } = {
    dated: true,
    ownerOf: (contract, tokenId, block) => chain.ownerOf(contract, tokenId, block),
  };
  Object.defineProperty(reader, "head", { get: () => (reader.dated ? () => chain.head() : undefined) });
  const app = createApp({ config, nonces: createNonceStore(), verifier: eoaSignatureVerifier(), chain: reader, passStore, now: clock.now });
  /// Mint the next token to `owner`, as the Contract's own minter would.
  const mintTo = (owner: PrivateKeyAccount): void => {
    chain.mintFromElsewhere(owner.address);
    chain.mine();
  };
  return { app, config, chain, reader, passStore, mintTo };
}
type H = ReturnType<typeof build>;

/// The account's claim of token 1 through the gated manifest route.
async function claim(h: H, account: PrivateKeyAccount) {
  const challenge = await request(h.app).get(`/manifest/1/challenge?address=${account.address}`);
  const message = challenge.body.message as string;
  return withProof(request(h.app).get("/manifest/1"), message, await account.signMessage({ message }));
}

/// The account's signed action on token 1, through POST /action.
async function act(h: H, account: PrivateKeyAccount) {
  const target = { chainId: h.config.chainId, contract: h.config.contract, tokenId: "1", action: "feed" };
  const challenge = await request(h.app).post("/challenge").send({ account: account.address, ...target });
  const message = challenge.body.message as string;
  return request(h.app).post("/action").send({ message, signature: await account.signMessage({ message }), ...target });
}

/// The account's signed request to rotate the URLs of token 1.
async function rotate(h: H, account: PrivateKeyAccount) {
  const challenge = await request(h.app).get(`/manifest/1/challenge?address=${account.address}&action=rotate`);
  const message = challenge.body.message as string;
  return withProof(request(h.app).post("/manifest/1/rotate"), message, await account.signMessage({ message }));
}

const feedLink = (h: H): string => new URL(h.passStore.actionLinks("1").feed ?? "").pathname;
const path = (url: string): string => new URL(url).pathname;

describe("losing entitlement, found by the issuer's own fresh read (ERC-721)", () => {
  it("a link refused after a sale stays dead when the token comes back", async () => {
    const h = build();
    const seller = newSigner();
    h.mintTo(seller);
    const manifest = (await claim(h, seller)).body;
    const link = feedLink(h);
    expect((await request(h.app).post(link)).status).toBe(200);
    // Sold. The buyer never claims; the seller's link is followed.
    h.chain.transfer("1", newSigner().address);
    const refused = await request(h.app).post(link);
    expect(refused.status).toBe(403);
    expect(refused.body.error).toBe("not_owner");
    // Bought back. Nobody did anything to the link, and it does not revive.
    h.chain.transfer("1", seller.address);
    expect((await request(h.app).post(link)).status).toBe(404);
    expect((await request(h.app).get(path(manifest.formats.apple))).status).toBe(404);
    // Holding again, the account's next acquisition is a first claim.
    const again = await claim(h, seller);
    expect(again.status).toBe(200);
    expect(again.body.formats.apple).not.toBe(manifest.formats.apple);
    expect((await request(h.app).post(feedLink(h))).status).toBe(200);
  });

  it("retires the account's links when its own proof finds it no longer the owner", async () => {
    const h = build();
    const seller = newSigner();
    h.mintTo(seller);
    await claim(h, seller);
    const link = feedLink(h);
    h.chain.transfer("1", newSigner().address);
    expect((await claim(h, seller)).status).toBe(403);
    h.chain.transfer("1", seller.address);
    expect((await request(h.app).post(link)).status).toBe(404);
  });

  it("a lagging read retires nothing, and the owner behind it is answered read_failed, never not_owner", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    const manifest = (await claim(h, owner)).body;
    const link = feedLink(h);
    // A node one block behind: at its newest block the token did not exist.
    h.chain.lag = 1;
    const stale = await request(h.app).post(link);
    expect([stale.status, stale.body]).toEqual([503, { error: "read_failed" }]);
    expect(stale.headers["retry-after"]).toBeDefined();
    const staleClaim = await claim(h, owner);
    expect([staleClaim.status, staleClaim.body]).toEqual([503, { error: "read_failed" }]);
    expect(staleClaim.headers["retry-after"]).toBeDefined();
    h.chain.lag = 0;
    // The pass was dated after that block, so the read observed nothing.
    expect((await request(h.app).post(link)).status).toBe(200);
    expect((await request(h.app).get(path(manifest.formats.apple))).status).toBe(200);
  });

  it("serves the same account with a fresh challenge once the node has caught up, and the proof that met the lagging read stays spent", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    const manifest = (await claim(h, owner)).body;
    h.chain.lag = 1;
    const challenge = await request(h.app).get(`/manifest/1/challenge?address=${owner.address}`);
    const message = challenge.body.message as string;
    const signature = await owner.signMessage({ message });
    const stale = await withProof(request(h.app).get("/manifest/1"), message, signature);
    expect([stale.status, stale.body]).toEqual([503, { error: "read_failed" }]);
    h.chain.lag = 0;
    // The nonce was spent before the read, as under the ERC-1155 binding: the
    // retry of read_failed is a fresh challenge, never the same proof.
    const again = await withProof(request(h.app).get("/manifest/1"), message, signature);
    expect([again.status, again.body.error]).toEqual([401, "nonce_invalid"]);
    const fresh = await claim(h, owner);
    expect(fresh.status).toBe(200);
    // Nothing was retired: the account keeps the URLs it was issued.
    expect(fresh.body).toEqual(manifest);
  });

  it("answers the owner's signed action and its rotation request behind a lagging node read_failed too, and both succeed once it has caught up", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    await claim(h, owner);
    const link = feedLink(h);
    h.chain.lag = 1;
    const staleAction = await act(h, owner);
    expect([staleAction.status, staleAction.body]).toEqual([503, { error: "read_failed" }]);
    expect(staleAction.headers["retry-after"]).toBeDefined();
    const staleRotation = await rotate(h, owner);
    expect([staleRotation.status, staleRotation.body]).toEqual([503, { error: "read_failed" }]);
    expect(staleRotation.headers["retry-after"]).toBeDefined();
    h.chain.lag = 0;
    // Nothing was retired or rotated, and each succeeds with a fresh challenge.
    expect((await request(h.app).post(link)).status).toBe(200);
    expect((await act(h, owner)).status).toBe(200);
    expect((await rotate(h, owner)).status).toBe(200);
  });

  it("still refuses a sale as not_owner and retires on it, after a lagging read that retired nothing", async () => {
    const h = build();
    const seller = newSigner();
    h.mintTo(seller);
    await claim(h, seller);
    const link = feedLink(h);
    h.chain.lag = 1;
    expect((await request(h.app).post(link)).status).toBe(503);
    h.chain.lag = 0;
    // Sold. This read is newer than the block held for the seller.
    h.chain.transfer("1", newSigner().address);
    const refused = await claim(h, seller);
    expect([refused.status, refused.body.error]).toEqual([403, "not_owner"]);
    h.chain.transfer("1", seller.address);
    expect((await request(h.app).post(link)).status).toBe(404);
  });

  it("takes a read at the very block held for the account as an observation: only an older read is answered read_failed", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    await claim(h, owner);
    const link = feedLink(h);
    expect(h.passStore.datedAt("1")).toBe(1n);
    // A reorganization replaces block 1 with one that holds no mint: the read
    // is at block 1 again, and at it the account owns nothing.
    h.chain.reorganize(1, () => []);
    const refused = await request(h.app).post(link);
    expect([refused.status, refused.body.error]).toEqual([403, "not_owner"]);
    expect((await request(h.app).post(link)).status).toBe(404);
  });

  it("answers not_owner as before where the read names no block: it cannot be compared with the block held", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    await claim(h, owner);
    const link = feedLink(h);
    h.chain.lag = 1;
    h.reader.dated = false;
    expect((await request(h.app).post(link)).status).toBe(403);
    expect((await claim(h, owner)).status).toBe(403);
    h.chain.lag = 0;
    expect((await request(h.app).post(link)).status).toBe(200);
  });

  it("answers not_owner as before where no block is held for the account", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    // Issued on a read that named no block.
    h.reader.dated = false;
    await claim(h, owner);
    expect(h.passStore.datedAt("1")).toBeUndefined();
    const link = feedLink(h);
    h.reader.dated = true;
    h.chain.lag = 1;
    expect((await request(h.app).post(link)).status).toBe(403);
    expect((await claim(h, owner)).status).toBe(403);
    h.chain.lag = 0;
    expect((await request(h.app).post(link)).status).toBe(200);
  });

  it("answers an account it holds no block for not_owner as before, where it holds one for the owner", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    const manifest = (await claim(h, owner)).body;
    expect(h.passStore.datedAt("1")).toBe(1n);
    // The block held is the owner's. Another account's proof, read behind it,
    // is refused as it always was, and the owner's pass is untouched.
    h.chain.lag = 1;
    const refused = await claim(h, newSigner());
    expect([refused.status, refused.body.error]).toEqual([403, "not_owner"]);
    h.chain.lag = 0;
    expect((await request(h.app).get(path(manifest.formats.apple))).status).toBe(200);
  });

  it("leaves the buyer's pass untouched when the seller's proof is refused", async () => {
    const h = build();
    const seller = newSigner();
    const buyer = newSigner();
    h.mintTo(seller);
    await claim(h, seller);
    h.chain.transfer("1", buyer.address);
    const bought = (await claim(h, buyer)).body;
    const link = feedLink(h);
    expect((await claim(h, seller)).status).toBe(403);
    expect((await request(h.app).post(link)).status).toBe(200);
    expect((await request(h.app).get(path(bought.formats.apple))).status).toBe(200);
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
  });
});

describe("a claim by another account is compared with the block held for the account before it", () => {
  it("answers a claim whose read is older than the block the previous account was last found entitled at as read_failed, and retires nothing", async () => {
    const h = build();
    const first = newSigner();
    const second = newSigner();
    h.mintTo(first);
    // The token moves to the second account, which claims and is dated there.
    h.chain.transfer("1", second.address);
    const held = (await claim(h, second)).body;
    const link = feedLink(h);
    // A node behind that block still shows the first account as the owner.
    h.chain.lag = 1;
    const stale = await claim(h, first);
    expect(stale.status).toBe(503);
    expect(stale.body).toEqual({ error: "read_failed" });
    expect(stale.headers["retry-after"]).toBeDefined();
    h.chain.lag = 0;
    // Nothing was retired or issued: the second account's pass is untouched.
    expect(h.passStore.lastIssuedTo("1")).toBe(second.address);
    expect((await request(h.app).get(path(held.formats.apple))).status).toBe(200);
    expect((await request(h.app).post(link)).status).toBe(200);
  });

  it("serves a claim whose read is at or after that block and retires the previous account's URLs", async () => {
    const h = build();
    const seller = newSigner();
    const buyer = newSigner();
    h.mintTo(seller);
    const sold = (await claim(h, seller)).body;
    h.chain.transfer("1", buyer.address);
    expect((await claim(h, buyer)).status).toBe(200);
    expect((await request(h.app).get(path(sold.formats.apple))).status).toBe(404);
  });

  it("serves a claim where the previous account's pass holds no block, and retires its URLs", async () => {
    const h = build();
    const seller = newSigner();
    const buyer = newSigner();
    h.mintTo(seller);
    // Issued before this server kept a block: the reader could not date it.
    h.reader.dated = false;
    const sold = (await claim(h, seller)).body;
    h.reader.dated = true;
    h.chain.transfer("1", buyer.address);
    expect((await claim(h, buyer)).status).toBe(200);
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
    expect((await request(h.app).get(path(sold.formats.apple))).status).toBe(404);
  });

  it("serves a claim whose read it cannot compare with the block it holds, and retires the previous account's URLs", async () => {
    const h = build();
    const seller = newSigner();
    const buyer = newSigner();
    h.mintTo(seller);
    const sold = (await claim(h, seller)).body;
    h.chain.transfer("1", buyer.address);
    // The read behind the claim names no block.
    h.reader.dated = false;
    expect((await claim(h, buyer)).status).toBe(200);
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
    expect((await request(h.app).get(path(sold.formats.apple))).status).toBe(404);
  });

  it("moves the date of a pass only forward on a repeat claim by the same account, so a stale claim by an earlier owner is read_failed", async () => {
    const h = build();
    const holder = newSigner();
    const earlier = newSigner();
    h.mintTo(holder); // block 1
    h.chain.transfer("1", earlier.address); // block 2
    h.chain.transfer("1", holder.address); // block 3
    h.chain.mine(7); // head 10
    const held = (await claim(h, holder)).body;
    expect(h.passStore.datedAt("1")).toBe(10n);
    // The holder claims again through a node far behind, which still shows
    // it the owner (block 1). The pass keeps the newer date.
    h.chain.lag = 9;
    expect((await claim(h, holder)).status).toBe(200);
    expect(h.passStore.datedAt("1")).toBe(10n);
    // The account that held the token at block 2 claims through a node at
    // block 2: older than the block the holder was last found entitled at.
    h.chain.lag = 8;
    const stale = await claim(h, earlier);
    expect([stale.status, stale.body]).toEqual([503, { error: "read_failed" }]);
    h.chain.lag = 0;
    expect(h.passStore.lastIssuedTo("1")).toBe(holder.address);
    expect((await request(h.app).get(path(held.formats.apple))).status).toBe(200);
  });
});
