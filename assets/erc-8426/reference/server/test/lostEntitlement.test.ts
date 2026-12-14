import { describe, it, expect, vi } from "vitest";
import express from "express";
import request from "supertest";
import type { Address } from "viem";
import type { PrivateKeyAccount } from "viem/accounts";

import { defaultConfig } from "../src/config.js";
import { createNonceStore } from "../src/nonceStore.js";
import { eoaSignatureVerifier } from "../src/verifiers.js";
import { createPassStore } from "../src/passStore.js";
import { createApp } from "../src/app.js";
import { readForIssuedTo } from "../src/capability.js";
import { createClock, newSigner, withProof } from "./helpers.js";
import { FakeMintChain } from "./fakeMintChain.js";
import type { ChainReader } from "../src/chainReader.js";

/// Every action that runs is noted for the test that is listening, so that a
///  test can say whether one ran before or after another event. The action
///  itself runs as it is.
const actions = vi.hoisted(() => ({ ran: (): void => undefined }));
vi.mock("../src/actions.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("../src/actions.js")>();
  return {
    ...original,
    executeAction: (...args: Parameters<typeof original.executeAction>) => {
      actions.ran();
      return original.executeAction(...args);
    },
  };
});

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
  return { app, config, clock, chain, reader, passStore, mintTo };
}
type H = ReturnType<typeof build>;
/// What the request helpers below need of a server under test.
type Served = Pick<H, "app" | "config" | "passStore">;

/// The account's claim of token 1 through the gated manifest route.
async function claim(h: Served, account: PrivateKeyAccount) {
  const challenge = await request(h.app).get(`/manifest/1/challenge?address=${account.address}`);
  const message = challenge.body.message as string;
  return withProof(request(h.app).get("/manifest/1"), message, await account.signMessage({ message }));
}

/// The account's signed action on token 1, through POST /action.
async function act(h: Served, account: PrivateKeyAccount) {
  const target = { chainId: h.config.chainId, contract: h.config.contract, tokenId: "1", action: "feed" };
  const challenge = await request(h.app).post("/challenge").send({ account: account.address, ...target });
  const message = challenge.body.message as string;
  return request(h.app).post("/action").send({ message, signature: await account.signMessage({ message }), ...target });
}

/// The account's signed request to rotate the URLs of token 1.
async function rotate(h: Served, account: PrivateKeyAccount) {
  const challenge = await request(h.app).get(`/manifest/1/challenge?address=${account.address}&action=rotate`);
  const message = challenge.body.message as string;
  return withProof(request(h.app).post("/manifest/1/rotate"), message, await account.signMessage({ message }));
}

const feedLink = (h: Served): string => new URL(h.passStore.actionLinks("1").feed ?? "").pathname;
const path = (url: string): string => new URL(url).pathname;

/// The account, counting the messages it signs.
function counting(account: PrivateKeyAccount) {
  const count = { signatures: 0 };
  const signing: PrivateKeyAccount = {
    ...account,
    signMessage: (args) => {
      count.signatures += 1;
      return account.signMessage(args);
    },
  };
  return { signing, count };
}

/// A server over a chain whose history a test can rewrite, to stand in for a
///  reorganization: block n has one owner of token 1, the head is the last
///  block there is, and a block past it cannot be read.
function rewritable() {
  const config = defaultConfig({ manifestMode: "gated" });
  const clock = createClock();
  const passStore = createPassStore(config, clock.now);
  const owners: Array<Address | null> = [null];
  const chain = {
    /// The node answers this many blocks behind the head.
    lag: 0,
    /// Make blocks up to `head`, each with `owner` the owner of the token.
    grow(head: number, owner: Address | null): void {
      while (owners.length <= head) {
        owners.push(owner);
      }
    },
    /// Drop every block after `head`, as a reorganization does.
    cutTo(head: number): void {
      owners.length = head + 1;
    },
  };
  const nodeHead = (): number => owners.length - 1 - chain.lag;
  const reader: ChainReader = {
    head: async () => BigInt(nodeHead()),
    ownerOf: async (_contract, _tokenId, block) => {
      const at = Number(block ?? nodeHead());
      if (at > nodeHead()) {
        throw new Error("header not found");
      }
      return owners[at] ?? null;
    },
  };
  const app = createApp({ config, nonces: createNonceStore(), verifier: eoaSignatureVerifier(), chain: reader, passStore, now: clock.now });
  return { app, config, passStore, chain, reader };
}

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

  it("answers another account read behind the block held for the owner read_failed too, and leaves the owner's pass untouched", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    const manifest = (await claim(h, owner)).body;
    expect(h.passStore.datedAt("1")).toBe(1n);
    // The block held is the owner's. Another account's proof, read behind it,
    // is no verdict on that account either, and the owner's pass is untouched.
    h.chain.lag = 1;
    const refused = await claim(h, newSigner());
    expect([refused.status, refused.body]).toEqual([503, { error: "read_failed" }]);
    expect(refused.headers["retry-after"]).toBeDefined();
    h.chain.lag = 0;
    expect(h.passStore.lastIssuedTo("1")).toBe(owner.address);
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

/// Gated acquisition: "a read that finds an account in the set no longer
///  entitled to the pass is an observation". The sentence does not ask whose
///  request the read was taken for: the account the passes are issued to
///  need not be the one that asked.
describe("a read taken for another account's request is an observation too", () => {
  it("retires the previous owner's URLs and links when the new owner's signed action finds it no longer the owner", async () => {
    const h = build();
    const seller = newSigner();
    const buyer = newSigner();
    h.mintTo(seller);
    const sold = (await claim(h, seller)).body;
    const link = feedLink(h);
    // Sold. The buyer never claims: it acts with a signed proof, and the read
    // behind that proof finds the seller no longer the owner.
    h.chain.transfer("1", buyer.address);
    expect((await act(h, buyer)).status).toBe(200);
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    expect((await request(h.app).get(path(sold.formats.apple))).status).toBe(404);
    // Bought back. Nothing the seller was issued answers again.
    h.chain.transfer("1", seller.address);
    expect((await request(h.app).post(link)).status).toBe(404);
  });

  it("retires them when a third account's refused claim finds it no longer the owner", async () => {
    const h = build();
    const seller = newSigner();
    h.mintTo(seller);
    const sold = (await claim(h, seller)).body;
    const link = feedLink(h);
    h.chain.transfer("1", newSigner().address);
    // Neither the seller nor the buyer asks. A third account's proof is
    // refused, and the read that refused it is the observation.
    const refused = await claim(h, newSigner());
    expect([refused.status, refused.body.error]).toEqual([403, "not_owner"]);
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    expect((await request(h.app).get(path(sold.formats.apple))).status).toBe(404);
    h.chain.transfer("1", seller.address);
    expect((await request(h.app).post(link)).status).toBe(404);
  });

  it("retires nothing on such a read through a node behind the block held for the account", async () => {
    const h = build();
    const holder = newSigner();
    h.mintTo(holder); // block 1
    h.chain.transfer("1", newSigner().address); // block 2
    h.chain.transfer("1", holder.address); // block 3
    const held = (await claim(h, holder)).body;
    const link = feedLink(h);
    expect(h.passStore.datedAt("1")).toBe(3n);
    // A node one block behind still shows the account that held the token at
    // block 2. A third account's claim is read there: the read observed
    // nothing, and it is no verdict on the third account either.
    h.chain.lag = 1;
    const refused = await claim(h, newSigner());
    expect([refused.status, refused.body]).toEqual([503, { error: "read_failed" }]);
    expect(refused.headers["retry-after"]).toBeDefined();
    h.chain.lag = 0;
    expect(h.passStore.lastIssuedTo("1")).toBe(holder.address);
    expect(h.passStore.datedAt("1")).toBe(3n);
    expect((await request(h.app).get(path(held.formats.apple))).status).toBe(200);
    expect((await request(h.app).post(link)).status).toBe(200);
  });

  it("moves the date of the pass forward when a read taken for another account's request finds the account still the owner", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    await claim(h, owner);
    expect(h.passStore.datedAt("1")).toBe(1n);
    h.chain.mine(4); // head 5
    expect((await claim(h, newSigner())).status).toBe(403);
    // The block kept is that of the newest read that found the account
    // entitled, whoever it was taken for.
    expect(h.passStore.datedAt("1")).toBe(5n);
  });
});

/// The other half of the same test: a read older than the block held for the
///  account the passes are issued to, which finds another account the owner,
///  admits that other account to nothing. It is answered `read_failed` on
///  every route that would issue, rotate or act on it. A rotation is held to
///  that block whichever account the read finds the owner.
describe("a read older than the block held for the pass issues, rotates and runs nothing", () => {
  it("answers an earlier owner's rotation request through a node behind the sale read_failed, and changes nothing", async () => {
    const h = build();
    const first = newSigner();
    const second = newSigner();
    h.mintTo(first); // block 1
    h.chain.transfer("1", second.address); // block 2
    const held = (await claim(h, second)).body;
    const link = feedLink(h);
    expect(h.passStore.datedAt("1")).toBe(2n);
    // A node one block behind the sale still shows the first account as the owner.
    h.chain.lag = 1;
    const stale = await rotate(h, first);
    expect([stale.status, stale.body]).toEqual([503, { error: "read_failed" }]);
    expect(stale.headers["retry-after"]).toBeDefined();
    // Nothing was retired or issued, and the pass was not dated back.
    expect(h.passStore.lastIssuedTo("1")).toBe(second.address);
    expect(h.passStore.datedAt("1")).toBe(2n);
    // So the first account's acquire proof, behind the same node, opens nothing.
    expect((await claim(h, first)).status).toBe(503);
    h.chain.lag = 0;
    expect((await request(h.app).get(path(held.formats.apple))).status).toBe(200);
    expect((await request(h.app).post(link)).status).toBe(200);
  });

  it("serves the rotation request of an owner that never claimed, on a read at or after that block, and retires the previous owner's URLs", async () => {
    const h = build();
    const seller = newSigner();
    const buyer = newSigner();
    h.mintTo(seller);
    const sold = (await claim(h, seller)).body;
    const link = feedLink(h);
    h.chain.transfer("1", buyer.address);
    expect((await rotate(h, buyer)).status).toBe(200);
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
    expect(h.passStore.datedAt("1")).toBe(2n);
    expect((await request(h.app).get(path(sold.formats.apple))).status).toBe(404);
    expect((await request(h.app).post(link)).status).toBe(404);
  });

  it("serves the account's own rotation request on a read older than the block held for its pass that still finds it the owner, and does not move the date back", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner); // block 1
    h.chain.mine(5); // head 6
    const manifest = (await claim(h, owner)).body;
    const link = feedLink(h);
    expect(h.passStore.datedAt("1")).toBe(6n);
    // A node three blocks behind. The account is the owner there too: the
    // read agrees with what was found at the block held, and rotation on
    // request is the account's only remedy for a link that leaked.
    h.chain.lag = 3;
    const rotated = await rotate(h, owner);
    expect([rotated.status, rotated.body]).toEqual([200, { ok: true, rotated: true }]);
    expect(h.passStore.lastIssuedTo("1")).toBe(owner.address);
    expect(h.passStore.datedAt("1")).toBe(6n);
    // What the account held is retired, and it acquires the new pass.
    expect((await request(h.app).post(link)).status).toBe(404);
    expect((await request(h.app).get(path(manifest.formats.apple))).status).toBe(404);
    h.chain.lag = 0;
    const again = await claim(h, owner);
    expect(again.status).toBe(200);
    expect(again.body.formats.apple).not.toBe(manifest.formats.apple);
  });

  it("keeps serving the account's rotation while other requests move the date of its pass forward: a leaked link cannot hold its remedy off", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    await claim(h, owner);
    // Two backends of one provider, one block apart. Each round a new block
    // is made, and a request that is not the owner's lands on the backend at
    // the head: the link as it then is, followed by whoever it leaked to, or
    // a stranger's refused claim. Either read finds the owner still the
    // owner and moves the date of its pass to the head. The owner's rotation
    // request lands on the backend one block behind.
    for (let round = 0; round < 6; round += 1) {
      h.chain.mine();
      const head = h.chain.realHead();
      const link = feedLink(h);
      h.chain.lag = 0;
      const other = round < 3 ? await request(h.app).post(link) : await claim(h, newSigner());
      expect(other.status).toBe(round < 3 ? 200 : 403);
      expect(h.passStore.datedAt("1")).toBe(head);
      h.chain.lag = 1;
      const rotated = await rotate(h, owner);
      expect([round, rotated.status, rotated.body]).toEqual([round, 200, { ok: true, rotated: true }]);
      // The link that leaked is retired, and the date did not move back.
      expect((await request(h.app).post(link)).status).toBe(404);
      expect(h.passStore.datedAt("1")).toBe(head);
    }
    expect(h.passStore.lastIssuedTo("1")).toBe(owner.address);
  });

  it("answers an earlier owner's signed action through a node behind the sale read_failed, and retires nothing", async () => {
    const h = build();
    const first = newSigner();
    const second = newSigner();
    h.mintTo(first); // block 1
    h.chain.transfer("1", second.address); // block 2
    const held = (await claim(h, second)).body;
    const link = feedLink(h);
    h.chain.lag = 1;
    const stale = await act(h, first);
    expect([stale.status, stale.body]).toEqual([503, { error: "read_failed" }]);
    expect(stale.headers["retry-after"]).toBeDefined();
    h.chain.lag = 0;
    expect(h.passStore.lastIssuedTo("1")).toBe(second.address);
    expect((await request(h.app).get(path(held.formats.apple))).status).toBe(200);
    expect((await request(h.app).post(link)).status).toBe(200);
  });

  it("answers a third account read_failed too, never not_owner, where its proof is read behind the block held: it may be the owner now", async () => {
    const h = build();
    const earliest = newSigner();
    const holder = newSigner();
    const buyer = newSigner();
    h.mintTo(earliest); // block 1
    h.chain.transfer("1", holder.address); // block 2
    await claim(h, holder);
    expect(h.passStore.datedAt("1")).toBe(2n);
    h.chain.transfer("1", buyer.address); // block 3: the buyer is the owner now
    // A node two blocks behind shows the earliest owner, at a block older
    // than the one held for the holder. The read finds the buyer the owner
    // of nothing, and it says nothing of now: not_owner would tell the true
    // owner not to try again.
    h.chain.lag = 2;
    for (const refused of [await claim(h, buyer), await act(h, buyer), await rotate(h, buyer)]) {
      expect([refused.status, refused.body]).toEqual([503, { error: "read_failed" }]);
      expect(refused.headers["retry-after"]).toBeDefined();
    }
    expect(h.passStore.lastIssuedTo("1")).toBe(holder.address);
    expect(h.passStore.datedAt("1")).toBe(2n);
    // With a fresh challenge, through a node that has caught up, it is served.
    h.chain.lag = 0;
    expect((await claim(h, buyer)).status).toBe(200);
  });

  it("runs the same account's signed action, once, where its read is not older than the block held: the token came back to it", async () => {
    const h = build();
    const first = newSigner();
    const second = newSigner();
    h.mintTo(first); // block 1
    h.chain.transfer("1", second.address); // block 2
    await claim(h, second);
    expect(h.passStore.datedAt("1")).toBe(2n);
    h.chain.transfer("1", first.address); // block 3
    // Through a node that has every block, the first account is the owner at
    // a block after the one held for the second: its proof is admitted.
    const target = { chainId: h.config.chainId, contract: h.config.contract, tokenId: "1", action: "feed" };
    const challenge = await request(h.app).post("/challenge").send({ account: first.address, ...target });
    const message = challenge.body.message as string;
    const proof = { message, signature: await first.signMessage({ message }), ...target };
    const ran = await request(h.app).post("/action").send(proof);
    expect([ran.status, ran.body]).toEqual([200, { ok: true, action: "feed", tokenId: "1", account: first.address, executed: true }]);
    // Once: the device's resend inside the repeat window gets that outcome,
    // and past the window the nonce it spent makes the same proof a replay.
    const resent = await request(h.app).post("/action").send(proof);
    expect([resent.status, resent.body]).toEqual([200, ran.body]);
    h.clock.advance(h.config.repeatWindowSeconds * 1000);
    const late = await request(h.app).post("/action").send(proof);
    expect([late.status, late.body.error]).toEqual([401, "nonce_invalid"]);
  });
});

/// Acquisition URLs: "a Pass Issuer in the gated configuration SHOULD take
///  the same read when resolving an acquisition URL to a pass file, so that a
///  sold token's pass stops downloading as well".
describe("resolving an acquisition URL takes the fresh read (ERC-721, gated configuration)", () => {
  it("stops serving the pass of a sold token: the download is refused not_owner, and its read retires the account's URLs and links", async () => {
    const h = build();
    const seller = newSigner();
    h.mintTo(seller);
    const sold = (await claim(h, seller)).body;
    const link = feedLink(h);
    expect((await request(h.app).get(path(sold.formats.apple))).status).toBe(200);
    // Sold. Nothing else is asked of the server: the download is the request
    // whose read finds the loss.
    h.chain.transfer("1", newSigner().address);
    const refused = await request(h.app).get(path(sold.formats.apple));
    expect([refused.status, refused.body]).toEqual([403, { error: "not_owner" }]);
    expect((await request(h.app).get(path(sold.formats.google))).status).toBe(404);
    h.chain.transfer("1", seller.address);
    expect((await request(h.app).get(path(sold.formats.apple))).status).toBe(404);
    expect((await request(h.app).post(link)).status).toBe(404);
  });

  it("retires nothing on a download read through a node behind the block held for the account, and answers read_failed", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    const manifest = (await claim(h, owner)).body;
    const link = feedLink(h);
    // A node one block behind: at its newest block the token did not exist.
    h.chain.lag = 1;
    const stale = await request(h.app).get(path(manifest.formats.apple));
    expect([stale.status, stale.body]).toEqual([503, { error: "read_failed" }]);
    expect(stale.headers["retry-after"]).toBeDefined();
    h.chain.lag = 0;
    expect((await request(h.app).get(path(manifest.formats.apple))).status).toBe(200);
    expect((await request(h.app).post(link)).status).toBe(200);
  });

  it("changes nothing on a download whose read cannot be taken, and answers read_failed", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    const manifest = (await claim(h, owner)).body;
    h.chain.failReads(true);
    const outage = await request(h.app).get(path(manifest.formats.apple));
    expect([outage.status, outage.body]).toEqual([503, { error: "read_failed" }]);
    expect(outage.headers["retry-after"]).toBeDefined();
    h.chain.failReads(false);
    expect((await request(h.app).get(path(manifest.formats.apple))).status).toBe(200);
  });

  it("moves the date of the pass forward on a download that finds the account still the owner", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    const manifest = (await claim(h, owner)).body;
    expect(h.passStore.datedAt("1")).toBe(1n);
    h.chain.mine(3); // head 4
    expect((await request(h.app).get(path(manifest.formats.apple))).status).toBe(200);
    expect(h.passStore.datedAt("1")).toBe(4n);
  });

  it("serves every answer on a gated acquisition URL with Cache-Control: no-store, refusals included", async () => {
    const h = build();
    const seller = newSigner();
    h.mintTo(seller);
    const sold = (await claim(h, seller)).body;
    const url = path(sold.formats.apple);
    const answers = [await request(h.app).get(url)];
    h.chain.lag = 1;
    answers.push(await request(h.app).get(url));
    h.chain.lag = 0;
    h.chain.failReads(true);
    answers.push(await request(h.app).get(url));
    h.chain.failReads(false);
    h.chain.transfer("1", newSigner().address);
    answers.push(await request(h.app).get(url));
    answers.push(await request(h.app).get(url));
    answers.push(await request(h.app).get("/passes/apple/not-a-capability"));
    answers.push(await request(h.app).get("/passes/apple/%E0%A4%A"));
    // The pass, a read behind the block held, a read that failed, the sale
    // found, the URL retired, a URL that never was, a path that does not decode.
    expect(answers.map((res) => res.status)).toEqual([200, 503, 503, 403, 404, 404, 400]);
    for (const res of answers) {
      expect(res.headers["cache-control"]).toBe("no-store");
    }
  });

  it("refuses a download not_owner and retires nothing where the read names no block", async () => {
    const h = build();
    const seller = newSigner();
    h.mintTo(seller);
    const sold = (await claim(h, seller)).body;
    h.chain.transfer("1", newSigner().address);
    // The read cannot be dated, so it cannot be compared with the block held:
    // the request is refused by it, and the pass is left as it was.
    h.reader.dated = false;
    const refused = await request(h.app).get(path(sold.formats.apple));
    expect([refused.status, refused.body]).toEqual([403, { error: "not_owner" }]);
    h.reader.dated = true;
    h.chain.transfer("1", seller.address);
    expect((await request(h.app).get(path(sold.formats.apple))).status).toBe(200);
  });
});

/// A retirement leaves the token's passes issued to no one. The block of the
///  read that retired is still a block this server holds: a read older than
///  it is from before a state the server has already seen.
describe("after a retirement the block of the read that retired is still held", () => {
  it("answers an earlier owner behind that block read_failed, on a claim, a rotation and a signed action, and issues nothing", async () => {
    const h = build();
    const earlier = newSigner();
    const holder = newSigner();
    h.mintTo(earlier); // block 1
    h.chain.transfer("1", holder.address); // block 2
    await claim(h, holder);
    h.chain.transfer("1", newSigner().address); // block 3
    // A third account's refused claim, read at block 3, retires the holder's URLs.
    expect((await claim(h, newSigner())).status).toBe(403);
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    // A node two blocks behind what the server has read: the earlier owner is
    // the owner there.
    h.chain.lag = 2;
    for (const stale of [await claim(h, earlier), await rotate(h, earlier), await act(h, earlier)]) {
      expect([stale.status, stale.body]).toEqual([503, { error: "read_failed" }]);
      expect(stale.headers["retry-after"]).toBeDefined();
    }
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    expect(h.passStore.datedAt("1")).toBeUndefined();
  });

  it("answers a third account behind that block read_failed too, never not_owner", async () => {
    const h = build();
    const earlier = newSigner();
    const holder = newSigner();
    h.mintTo(earlier); // block 1
    h.chain.transfer("1", holder.address); // block 2
    await claim(h, holder);
    h.chain.transfer("1", newSigner().address); // block 3
    expect((await claim(h, newSigner())).status).toBe(403); // read at block 3 retires
    // Through a node at block 1 a third account is the owner of nothing. The
    // read is from before the block held, and is no verdict on it.
    h.chain.lag = 2;
    const refused = await claim(h, newSigner());
    expect([refused.status, refused.body]).toEqual([503, { error: "read_failed" }]);
    expect(refused.headers["retry-after"]).toBeDefined();
    // Through a node at the head the same kind of request is a refusal.
    h.chain.lag = 0;
    expect((await claim(h, newSigner())).status).toBe(403);
  });

  it("answers the retired account's own claim behind that block read_failed, and issues it nothing", async () => {
    const h = build();
    const seller = newSigner();
    h.mintTo(seller); // block 1
    await claim(h, seller);
    const link = feedLink(h);
    h.chain.transfer("1", newSigner().address); // block 2
    // The seller's own link finds the loss at block 2.
    expect((await request(h.app).post(link)).status).toBe(403);
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    // A backend one block behind still shows the seller the owner.
    h.chain.lag = 1;
    const again = await claim(h, seller);
    expect([again.status, again.body]).toEqual([503, { error: "read_failed" }]);
    expect(again.headers["retry-after"]).toBeDefined();
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
  });

  it("serves a first claim after a retirement on a read at the block that retired, and on a later one", async () => {
    const h = build();
    const seller = newSigner();
    const buyer = newSigner();
    h.mintTo(seller); // block 1
    const sold = (await claim(h, seller)).body;
    h.chain.transfer("1", buyer.address); // block 2
    expect((await claim(h, seller)).status).toBe(403); // read at block 2 retires
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    // The buyer's claim is read at that very block.
    const bought = await claim(h, buyer);
    expect(bought.status).toBe(200);
    expect(bought.body.formats.apple).not.toBe(sold.formats.apple);
    expect(h.passStore.datedAt("1")).toBe(2n);
    // And the next owner's, after another retirement, at a later one.
    const next = newSigner();
    h.chain.transfer("1", next.address); // block 3
    expect((await request(h.app).post(feedLink(h))).status).toBe(403); // read at block 3 retires
    h.chain.mine(2); // head 5
    expect((await claim(h, next)).status).toBe(200);
    expect(h.passStore.datedAt("1")).toBe(5n);
  });

  it("keeps the newest block that retired: the block held after a retirement only moves forward", () => {
    const config = defaultConfig({ manifestMode: "gated" });
    const store = createPassStore(config);
    const [first, second, third] = [newSigner().address, newSigner().address, newSigner().address];
    store.recordIssuance("1", first, { block: 5n });
    expect(store.retiredAt("1")).toBeUndefined();
    expect(store.retireOnLoss("1", first, 5n)).toBe(true);
    expect(store.retiredAt("1")).toBe(5n);
    // An issuance that names no block cannot be compared, and one after it
    // can then be dated with an older block than the one that retired.
    store.recordIssuance("1", second, {});
    store.recordIssuance("1", third, { block: 2n });
    expect(store.retireOnLoss("1", third, 3n)).toBe(true);
    expect(store.retiredAt("1")).toBe(5n);
    store.recordIssuance("1", first, { block: 8n });
    expect(store.retireOnLoss("1", first, 9n)).toBe(true);
    expect(store.retiredAt("1")).toBe(9n);
  });
});

/// The read that retired found an owner, and the server holds that too. A
///  read from before the block kept that still finds that owner agrees with
///  the newest state of the chain this server has seen, as an earlier read
///  that still finds the account a live pass is issued to does: it is not
///  older, and that owner is served on it. Without this the true owner waits
///  behind a backend one block under the read that retired, and spends a
///  challenge on every try.
describe("after a retirement the owner that the retiring read found is served on an earlier read that still finds it", () => {
  /// The owner has held the token since block 2. At head 5 the seller's old
  ///  link is followed through a backend at the head: its read, at block 5,
  ///  finds the owner and retires the seller's URLs.
  async function soldAndRetired() {
    const h = build();
    const seller = newSigner();
    const owner = newSigner();
    h.mintTo(seller); // block 1
    await claim(h, seller);
    const link = feedLink(h);
    h.chain.transfer("1", owner.address); // block 2
    h.chain.mine(3); // head 5
    expect((await request(h.app).post(link)).status).toBe(403);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 5n]);
    return { h, seller, owner };
  }

  it("serves the owner's claim through a backend one block behind the read that retired, on one signature", async () => {
    const { h, owner } = await soldAndRetired();
    const { signing, count } = counting(owner);
    // The backend is at block 4, where the owner is the owner too.
    h.chain.lag = 1;
    const served = await claim(h, signing);
    expect([served.status, count.signatures]).toEqual([200, 1]);
    expect(h.passStore.lastIssuedTo("1")).toBe(owner.address);
    expect((await request(h.app).get(path(served.body.formats.apple))).status).toBe(200);
    expect((await request(h.app).post(feedLink(h))).status).toBe(200);
  });

  it("runs the owner's signed action through that backend, on one signature, and issues nothing", async () => {
    const { h, owner } = await soldAndRetired();
    const { signing, count } = counting(owner);
    h.chain.lag = 1;
    const ran = await act(h, signing);
    expect([ran.status, ran.body.executed, count.signatures]).toEqual([200, true, 1]);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 5n]);
  });

  it("serves the owner's rotation request through that backend, on one signature", async () => {
    const { h, owner } = await soldAndRetired();
    const { signing, count } = counting(owner);
    h.chain.lag = 1;
    const rotated = await rotate(h, signing);
    expect([rotated.status, rotated.body, count.signatures]).toEqual([200, { ok: true, rotated: true }, 1]);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([owner.address, 5n]);
    expect((await request(h.app).post(feedLink(h))).status).toBe(200);
  });

  it("still answers the retired account and an earlier owner behind that block read_failed, and issues them nothing", async () => {
    const h = build();
    const earlier = newSigner();
    const seller = newSigner();
    const owner = newSigner();
    h.mintTo(earlier); // block 1
    h.chain.transfer("1", seller.address); // block 2
    await claim(h, seller);
    const link = feedLink(h);
    h.chain.transfer("1", owner.address); // block 3
    h.chain.mine(3); // head 6
    expect((await request(h.app).post(link)).status).toBe(403); // read at block 6 retires
    // Each through a backend that still shows it the owner: the seller at
    // block 2, the earlier owner at block 1. Neither is the owner that the
    // read at block 6 found.
    for (const [account, lag] of [
      [seller, 4],
      [earlier, 5],
    ] as const) {
      h.chain.lag = lag;
      for (const stale of [await claim(h, account), await rotate(h, account), await act(h, account)]) {
        expect([lag, stale.status, stale.body]).toEqual([lag, 503, { error: "read_failed" }]);
        expect(stale.headers["retry-after"]).toBeDefined();
      }
      expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 6n]);
    }
    // The owner, one block behind, is served.
    h.chain.lag = 1;
    expect((await claim(h, owner)).status).toBe(200);
  });

  it("dates a pass issued on such a read with the block kept, never the earlier one: a stale claim by an earlier owner behind that pass is still read_failed", async () => {
    const h = build();
    const seller = newSigner();
    const owner = newSigner();
    const between = newSigner();
    h.mintTo(seller); // block 1
    await claim(h, seller);
    const link = feedLink(h);
    h.chain.transfer("1", owner.address); // block 2
    h.chain.transfer("1", between.address); // block 3
    h.chain.transfer("1", owner.address); // block 4
    h.chain.mine(); // head 5
    expect((await request(h.app).post(link)).status).toBe(403); // read at block 5 finds the owner, and retires
    // The owner claims through a backend at block 2, where it is the owner too.
    h.chain.lag = 3;
    const served = await claim(h, owner);
    expect(served.status).toBe(200);
    // The pass is dated with the block kept. Dated with block 2, it would be
    // retired by the read at block 3 below, which is from before a state of
    // the chain this server has seen.
    expect(h.passStore.datedAt("1")).toBe(5n);
    h.chain.lag = 2; // block 3: the account that held the token in between
    for (const stale of [await claim(h, between), await rotate(h, between), await act(h, between)]) {
      expect([stale.status, stale.body]).toEqual([503, { error: "read_failed" }]);
    }
    expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([owner.address, 5n]);
    h.chain.lag = 0;
    expect((await request(h.app).get(path(served.body.formats.apple))).status).toBe(200);
  });

  /// The seller claims at head 10. The token is sold at block 11, and at head
  ///  14 the seller's link finds that: its URLs are retired on a read at block
  ///  14 that found the buyer the owner. Then a reorganization drops blocks 11
  ///  to 14, and the head is 10 again.
  async function retiredThenReorganized() {
    const h = rewritable();
    const seller = newSigner();
    const buyer = newSigner();
    h.chain.grow(10, seller.address);
    expect((await claim(h, seller)).status).toBe(200);
    const link = feedLink(h);
    h.chain.grow(14, buyer.address);
    expect((await request(h.app).post(link)).status).toBe(403);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 14n]);
    h.chain.cutTo(10);
    return { h, seller, buyer };
  }

  it("serves that owner at every block of a reorganization that lowered the head below the block kept, and dates its pass with the block kept", async () => {
    for (const head of [11, 12, 13]) {
      const { h, buyer } = await retiredThenReorganized();
      // On the new chain the same sale lands at block 11.
      h.chain.grow(head, buyer.address);
      const served = await claim(h, buyer);
      expect([head, served.status]).toEqual([head, 200]);
      expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([buyer.address, 14n]);
    }
  });

  it("runs that owner's signed action and serves its rotation request at each of those blocks too", async () => {
    for (const head of [11, 12, 13]) {
      for (const send of [act, rotate]) {
        const { h, buyer } = await retiredThenReorganized();
        h.chain.grow(head, buyer.address);
        expect([head, (await send(h, buyer)).status]).toEqual([head, 200]);
      }
    }
  });

  for (const who of ["the retired account", "another buyer"] as const) {
    it(`answers ${who}, where the new chain makes it the owner, read_failed until the head is back at the block kept`, async () => {
      const { h, seller } = await retiredThenReorganized();
      const account = who === "the retired account" ? seller : newSigner();
      for (const head of [11, 12, 13]) {
        h.chain.grow(head, account.address);
        for (const refused of [await claim(h, account), await rotate(h, account), await act(h, account)]) {
          expect([head, refused.status, refused.body]).toEqual([head, 503, { error: "read_failed" }]);
          expect(refused.headers["retry-after"]).toBeDefined();
        }
        expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 14n]);
      }
      // At block 14 its read is no longer from before the block kept.
      h.chain.grow(14, account.address);
      expect((await claim(h, account)).status).toBe(200);
      expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([account.address, 14n]);
    });
  }

  it("answers another account's proof read_failed, never not_owner, on a read that agrees: only the account that read finds the owner is served on it", async () => {
    const { h, buyer } = await retiredThenReorganized();
    h.chain.grow(11, buyer.address);
    // The read finds the buyer the owner, as the read at block 14 did. It is
    // from before that block all the same, and is no verdict on an account
    // it refuses: that account may be the owner at block 14 or after.
    const refused = await claim(h, newSigner());
    expect([refused.status, refused.body]).toEqual([503, { error: "read_failed" }]);
    expect(refused.headers["retry-after"]).toBeDefined();
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 14n]);
    // A capability URL issued to no one is another matter. No account is
    // refused there: the URL authorizes no one at any block, and is refused
    // as such on a read that agrees.
    const behindUrl = await readForIssuedTo({ config: h.config, chain: h.reader, passStore: h.passStore }, "1", () => ({ issuedTo: undefined }));
    expect(behindUrl).toEqual({ ok: false, error: "not_owner" });
    // The same once the buyer has claimed: its pass is dated with block 14,
    // and a read at block 11 that still finds it the owner is no verdict on
    // another account.
    expect((await claim(h, buyer)).status).toBe(200);
    expect(h.passStore.datedAt("1")).toBe(14n);
    const again = await claim(h, newSigner());
    expect([again.status, again.body]).toEqual([503, { error: "read_failed" }]);
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
    // At block 14 the refusal is a verdict.
    h.chain.grow(14, buyer.address);
    const verdict = await claim(h, newSigner());
    expect([verdict.status, verdict.body.error]).toEqual([403, "not_owner"]);
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
  });

  it("carries the block kept over to the pass issued on such a read: the next owner behind it waits, as behind any pass", async () => {
    const { h, buyer } = await retiredThenReorganized();
    h.chain.grow(11, buyer.address);
    const bought = (await claim(h, buyer)).body;
    expect(h.passStore.datedAt("1")).toBe(14n);
    // On the new chain the buyer sells at block 12.
    const next = newSigner();
    for (const head of [12, 13]) {
      h.chain.grow(head, next.address);
      const refused = await claim(h, next);
      expect([head, refused.status, refused.body]).toEqual([head, 503, { error: "read_failed" }]);
      expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
    }
    h.chain.grow(14, next.address);
    expect((await claim(h, next)).status).toBe(200);
    expect((await request(h.app).get(path(bought.formats.apple))).status).toBe(404);
  });

  it("keeps the owner that the newest retiring read found, also where that read is at the very block already kept", async () => {
    const { h, buyer } = await retiredThenReorganized();
    // On the new chain the same sale lands at block 11, and the buyer claims.
    h.chain.grow(12, buyer.address);
    expect((await claim(h, buyer)).status).toBe(200);
    const link = feedLink(h);
    // It sells at block 13, and at head 14 its link finds that: a second
    // retirement, on a read at block 14 again, which found the next owner.
    const next = newSigner();
    h.chain.grow(14, next.address);
    expect((await request(h.app).post(link)).status).toBe(403);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 14n]);
    // The buyer behind that block is the retired account now, and waits.
    h.chain.lag = 2; // block 12
    const stale = await claim(h, buyer);
    expect([stale.status, stale.body]).toEqual([503, { error: "read_failed" }]);
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    // The next owner behind it is the owner that read found, and is served.
    h.chain.lag = 1; // block 13
    expect((await claim(h, next)).status).toBe(200);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([next.address, 14n]);
  });

  it("takes a read that finds no owner as agreeing with nothing, also where the retiring read found none", async () => {
    const h = rewritable();
    const seller = newSigner();
    h.chain.grow(10, seller.address);
    await claim(h, seller);
    const link = feedLink(h);
    // From block 11 the token has no owner, and at head 14 the link finds that.
    h.chain.grow(14, null);
    expect((await request(h.app).post(link)).status).toBe(403);
    expect(h.passStore.retiredAt("1")).toBe(14n);
    // One block behind there is no owner either. The read is from before the
    // block kept all the same, and is no verdict on the account that asks.
    h.chain.lag = 1;
    const refused = await claim(h, newSigner());
    expect([refused.status, refused.body]).toEqual([503, { error: "read_failed" }]);
    // Behind a capability URL the same read is an older read, not one that
    // agrees: `read_failed`, where a read at the block kept is a verdict (a
    // URL issued to no one authorizes no one).
    const behindUrl = () => readForIssuedTo({ config: h.config, chain: h.reader, passStore: h.passStore }, "1", () => ({ issuedTo: undefined }));
    expect(await behindUrl()).toEqual({ ok: false, error: "read_failed" });
    h.chain.lag = 0;
    expect(await behindUrl()).toEqual({ ok: false, error: "not_owner" });
    expect((await claim(h, newSigner())).status).toBe(403);
  });

  it("keeps that owner with the block, and moves the two forward together only", () => {
    const config = defaultConfig({ manifestMode: "gated" });
    const store = createPassStore(config);
    const [first, second, third] = [newSigner().address, newSigner().address, newSigner().address];
    store.recordIssuance("1", first, { block: 5n });
    expect(store.ownerAtRetirement("1")).toBeUndefined();
    // A read that retires nothing keeps nothing.
    expect(store.retireOnLoss("1", first, 4n, second)).toBe(false);
    expect([store.retiredAt("1"), store.ownerAtRetirement("1")]).toEqual([undefined, undefined]);
    expect(store.retireOnLoss("1", first, 5n, second)).toBe(true);
    expect([store.retiredAt("1"), store.ownerAtRetirement("1")]).toEqual([5n, second]);
    // A retirement on a read from before the block kept (reached through an
    // issuance that names no block) moves neither.
    store.recordIssuance("1", second, {});
    store.recordIssuance("1", third, { block: 2n });
    expect(store.retireOnLoss("1", third, 3n, first)).toBe(true);
    expect([store.retiredAt("1"), store.ownerAtRetirement("1")]).toEqual([5n, second]);
    // A later one moves both, to no owner where its read found none.
    store.recordIssuance("1", first, { block: 8n });
    expect(store.retireOnLoss("1", first, 9n, null)).toBe(true);
    expect([store.retiredAt("1"), store.ownerAtRetirement("1")]).toEqual([9n, null]);
    // One at the very block kept is the newer read, and its owner is kept.
    store.recordIssuance("1", second, { block: 9n });
    expect(store.retireOnLoss("1", second, 9n, third)).toBe(true);
    expect([store.retiredAt("1"), store.ownerAtRetirement("1")]).toEqual([9n, third]);
  });

  it("dates the first issuance after a retirement with the block kept where its read is from before it, and with the read's block otherwise", () => {
    const config = defaultConfig({ manifestMode: "gated" });
    const store = createPassStore(config);
    const [first, second] = [newSigner().address, newSigner().address];
    store.recordIssuance("1", first, { block: 3n });
    expect(store.retireOnLoss("1", first, 5n, second)).toBe(true);
    store.recordIssuance("1", second, { block: 4n });
    expect(store.datedAt("1")).toBe(5n);
    expect(store.retireOnLoss("1", second, 7n, first)).toBe(true);
    store.recordIssuance("1", first, { block: 8n });
    expect(store.datedAt("1")).toBe(8n);
    // An issuance that names no block is not dated, after a retirement either.
    expect(store.retireOnLoss("1", first, 9n, second)).toBe(true);
    store.recordIssuance("1", second, {});
    expect(store.datedAt("1")).toBeUndefined();
  });
});

/// While the passes are issued to no one after a retirement, the block kept
///  and the owner kept are still the newest state of the chain this server
///  holds for the token. Every dated read is an observation: one that is not
///  from before the block kept is the newer state, and is kept in its place.
///  Otherwise the owner the retiring read found is served on an earlier read
///  after this server has itself read a later block and found another owner.
describe("after a retirement every dated read at or after the block kept is kept in its place", () => {
  /// A claims at head 10. O owns from block 11, and at head 13 A's link finds
  ///  that: A's URLs are retired, on a read at block 13 that found O. O sells
  ///  to P at block 14, and the head is 15.
  async function soldOnAfterRetirement() {
    const h = rewritable();
    const [a, o, p] = [newSigner(), newSigner(), newSigner()];
    h.chain.grow(10, a.address);
    expect((await claim(h, a)).status).toBe(200);
    const link = feedLink(h);
    h.chain.grow(13, o.address);
    expect((await request(h.app).post(link)).status).toBe(403);
    expect([h.passStore.retiredAt("1"), h.passStore.ownerAtRetirement("1")]).toEqual([13n, o.address]);
    h.chain.grow(15, p.address);
    return { h, o, p };
  }

  /// What the owner kept before, and the new owner, are answered once a read
  ///  at block 15 that found the new owner is kept.
  async function behindTheLaterRead({ h, o, p }: Awaited<ReturnType<typeof soldOnAfterRetirement>>) {
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1"), h.passStore.ownerAtRetirement("1")]).toEqual([undefined, 15n, p.address]);
    // The earlier owner through a node at block 12, and at block 13: it is
    // the owner there, and this server has read block 15 and found another.
    for (const lag of [3, 2]) {
      h.chain.lag = lag;
      for (const stale of [await claim(h, o), await rotate(h, o), await act(h, o)]) {
        expect([lag, stale.status, stale.body]).toEqual([lag, 503, { error: "read_failed" }]);
        expect(stale.headers["retry-after"]).toBeDefined();
      }
      expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1"), h.passStore.ownerAtRetirement("1")]).toEqual([undefined, 15n, p.address]);
    }
    // The new owner through a node at block 14 is the owner that read found.
    h.chain.lag = 1;
    const { signing, count } = counting(p);
    const served = await claim(h, signing);
    expect([served.status, count.signatures]).toEqual([200, 1]);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([p.address, 15n]);
  }

  it("keeps the read behind the new owner's signed action: the owner kept before is read_failed behind it, and the new owner is served", async () => {
    const s = await soldOnAfterRetirement();
    expect((await act(s.h, s.p)).status).toBe(200); // read at block 15, finds P
    await behindTheLaterRead(s);
  });

  it("keeps the read behind a stranger's refused claim as well", async () => {
    const s = await soldOnAfterRetirement();
    expect((await claim(s.h, newSigner())).status).toBe(403); // read at block 15, finds P
    await behindTheLaterRead(s);
  });

  it("moves the block kept forward also where the later read finds the owner kept: an account that held the token in between is not served behind it", async () => {
    const h = rewritable();
    const [a, o, between] = [newSigner(), newSigner(), newSigner()];
    h.chain.grow(10, a.address);
    await claim(h, a);
    const link = feedLink(h);
    h.chain.grow(13, o.address);
    expect((await request(h.app).post(link)).status).toBe(403); // kept: block 13, O
    // O sells at block 14 and buys the token back at block 15.
    h.chain.grow(14, between.address);
    h.chain.grow(15, o.address);
    expect((await act(h, o)).status).toBe(200); // read at block 15, finds O again
    expect([h.passStore.retiredAt("1"), h.passStore.ownerAtRetirement("1")]).toEqual([15n, o.address]);
    // Through a node at block 14 the account in between is the owner. This
    // server has read block 15 and found O: nothing is issued on that read.
    h.chain.lag = 1;
    for (const stale of [await claim(h, between), await rotate(h, between), await act(h, between)]) {
      expect([stale.status, stale.body]).toEqual([503, { error: "read_failed" }]);
    }
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 15n]);
    // O, read at block 13, is the owner kept, and is served.
    h.chain.lag = 2;
    expect((await claim(h, o)).status).toBe(200);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([o.address, 15n]);
  });

  it("moves nothing on a read from before the block kept, whether it finds the owner kept (served) or another (read_failed), nor on a read at that block that finds the owner kept", async () => {
    const { h, o } = await soldOnAfterRetirement();
    const kept = () => [h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1"), h.passStore.ownerAtRetirement("1")];
    // Block 12: O is the owner there, as at block 13. Served, and nothing moves.
    h.chain.lag = 3;
    expect((await act(h, o)).status).toBe(200);
    expect(kept()).toEqual([undefined, 13n, o.address]);
    // Block 13, the very block kept: the same.
    h.chain.lag = 2;
    expect((await act(h, o)).status).toBe(200);
    expect(kept()).toEqual([undefined, 13n, o.address]);
    // Block 10: A is the owner there. Its read is older, and moves nothing.
    h.chain.lag = 5;
    const stale = await claim(h, newSigner());
    expect([stale.status, stale.body]).toEqual([503, { error: "read_failed" }]);
    expect(kept()).toEqual([undefined, 13n, o.address]);
  });

  it("replaces the owner kept on a read at the very block kept that finds another owner", async () => {
    const h = rewritable();
    const [a, o, other] = [newSigner(), newSigner(), newSigner()];
    h.chain.grow(10, a.address);
    await claim(h, a);
    const link = feedLink(h);
    h.chain.grow(13, o.address);
    expect((await request(h.app).post(link)).status).toBe(403); // kept: block 13, O
    // A reorganization drops blocks 11 to 13, and on the new chain another
    // account is the owner at block 13.
    h.chain.cutTo(10);
    h.chain.grow(13, other.address);
    expect((await claim(h, newSigner())).status).toBe(403); // read at block 13, finds the other account
    expect([h.passStore.retiredAt("1"), h.passStore.ownerAtRetirement("1")]).toEqual([13n, other.address]);
    // One block behind, that account is the owner kept, and is served.
    h.chain.lag = 1;
    expect((await claim(h, other)).status).toBe(200);
    expect(h.passStore.datedAt("1")).toBe(13n);
  });

  it("keeps a read that finds no owner too", async () => {
    const { h, p } = await soldOnAfterRetirement();
    h.chain.grow(16, null); // the token is gone at block 16
    expect((await claim(h, newSigner())).status).toBe(403);
    expect([h.passStore.retiredAt("1"), h.passStore.ownerAtRetirement("1")]).toEqual([16n, null]);
    // The last owner behind that block is answered read_failed, and issued nothing.
    h.chain.lag = 1;
    const stale = await claim(h, p);
    expect([stale.status, stale.body]).toEqual([503, { error: "read_failed" }]);
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
  });

  it("still serves the true owner one block behind, every round, while strangers' refused claims move the block kept forward each block", async () => {
    const h = build();
    const seller = newSigner();
    const owner = newSigner();
    h.mintTo(seller); // block 1
    await claim(h, seller);
    const link = feedLink(h);
    h.chain.transfer("1", owner.address); // block 2
    h.chain.mine(3); // head 5
    expect((await request(h.app).post(link)).status).toBe(403); // kept: block 5, the owner
    for (let round = 1; round <= 6; round += 1) {
      h.chain.mine(); // head 5 + round
      h.chain.lag = 0;
      expect((await claim(h, newSigner())).status).toBe(403);
      expect([round, h.passStore.retiredAt("1"), h.passStore.ownerAtRetirement("1")]).toEqual([round, BigInt(5 + round), owner.address]);
      // The owner's requests land one block behind that read. It is the
      // owner that read found, so each is served, on one signature.
      h.chain.lag = 1;
      const { signing, count } = counting(owner);
      const ran = await act(h, signing);
      expect([round, ran.status, count.signatures]).toEqual([round, 200, 1]);
      expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    }
    // And so is its claim, dated with the block kept.
    const served = await claim(h, owner);
    expect(served.status).toBe(200);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([owner.address, 11n]);
  });

  it("keeps a later read only while nothing is issued, and only forward (the store alone)", () => {
    const config = defaultConfig({ manifestMode: "gated" });
    const store = createPassStore(config);
    const [first, second, third] = [newSigner().address, newSigner().address, newSigner().address];
    const kept = () => [store.retiredAt("1"), store.ownerAtRetirement("1")];
    // Nothing was ever retired: there is no block to move.
    store.foundAfterRetirement("1", second, 4n);
    expect(kept()).toEqual([undefined, undefined]);
    store.recordIssuance("1", first, { block: 5n });
    expect(store.retireOnLoss("1", first, 6n, second)).toBe(true);
    // A read from before the block kept changes nothing.
    store.foundAfterRetirement("1", third, 5n);
    expect(kept()).toEqual([6n, second]);
    // At the block kept, and after it, the read is kept in its place.
    store.foundAfterRetirement("1", third, 6n);
    expect(kept()).toEqual([6n, third]);
    store.foundAfterRetirement("1", third, 9n);
    expect(kept()).toEqual([9n, third]);
    store.foundAfterRetirement("1", null, 10n);
    expect(kept()).toEqual([10n, null]);
    // While passes are issued, the date of the pass is the block held, and
    // the block kept at the last retirement stays as it is.
    store.recordIssuance("1", first, { block: 12n });
    store.foundAfterRetirement("1", second, 14n);
    expect(kept()).toEqual([10n, null]);
  });
});

/// An agreeing read decides one thing only: whether the account it finds the
///  owner is served. A refusal is another question. "Where it can tell that
///  the read is older than that one, it SHOULD answer the request as
///  `read_failed` and not as `not_owner`" (Gated acquisition): a read from
///  before the block held is older whatever owner it finds, and the account
///  it refuses may have become the owner since.
describe("a proof refused on a read from before the block held is answered read_failed, also where the read agrees", () => {
  it("answers a buyer read_failed, never not_owner, on a read from before the date of a live pass that still finds the account it is issued to", async () => {
    const h = build();
    const holder = newSigner();
    const buyer = newSigner();
    h.mintTo(holder); // block 1
    h.chain.mine(5); // head 6
    const held = (await claim(h, holder)).body;
    expect(h.passStore.datedAt("1")).toBe(6n);
    h.chain.transfer("1", buyer.address); // block 7: the buyer is the owner now
    // A node at block 5 still finds the holder the owner. The read agrees
    // with what is held, and is no verdict on the buyer.
    h.chain.lag = 2;
    for (const refused of [await claim(h, buyer), await act(h, buyer), await rotate(h, buyer)]) {
      expect([refused.status, refused.body]).toEqual([503, { error: "read_failed" }]);
      expect(refused.headers["retry-after"]).toBeDefined();
    }
    // Nothing is retired on it, and the holder is still served on it.
    expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([holder.address, 6n]);
    expect((await request(h.app).get(path(held.formats.apple))).status).toBe(200);
    // At the head the buyer is served, with a fresh challenge each time.
    h.chain.lag = 0;
    expect((await act(h, buyer)).status).toBe(200);
    expect((await rotate(h, buyer)).status).toBe(200);
    expect((await claim(h, buyer)).status).toBe(200);
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
  });

  it("answers a buyer read_failed, never not_owner, on a read from before the block kept after a retirement that still finds the owner the retiring read found", async () => {
    const h = build();
    const seller = newSigner();
    const kept = newSigner();
    const buyer = newSigner();
    h.mintTo(seller); // block 1
    await claim(h, seller);
    const link = feedLink(h);
    h.chain.transfer("1", kept.address); // block 2
    h.chain.mine(3); // head 5
    expect((await request(h.app).post(link)).status).toBe(403); // read at block 5 retires
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 5n]);
    h.chain.transfer("1", buyer.address); // block 6: the buyer is the owner now
    // A node at block 4 still finds the owner that the read at block 5 found.
    h.chain.lag = 2;
    for (const refused of [await claim(h, buyer), await act(h, buyer), await rotate(h, buyer)]) {
      expect([refused.status, refused.body]).toEqual([503, { error: "read_failed" }]);
      expect(refused.headers["retry-after"]).toBeDefined();
    }
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 5n]);
    h.chain.lag = 0;
    expect((await act(h, buyer)).status).toBe(200);
    expect((await rotate(h, buyer)).status).toBe(200);
    expect((await claim(h, buyer)).status).toBe(200);
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
  });

  it("refuses another account not_owner on a read at the block held for a live pass, and on a later one", async () => {
    const h = build();
    const holder = newSigner();
    h.mintTo(holder); // block 1
    h.chain.mine(5); // head 6
    const held = (await claim(h, holder)).body;
    expect(h.passStore.datedAt("1")).toBe(6n);
    // Read at block 6, the very block held: the holder is the owner there.
    for (const refused of [await claim(h, newSigner()), await act(h, newSigner()), await rotate(h, newSigner())]) {
      expect([refused.status, refused.body.error]).toEqual([403, "not_owner"]);
    }
    // And at a later block, through a node that is one behind the head.
    h.chain.mine(2); // head 8
    h.chain.lag = 1; // block 7
    for (const refused of [await claim(h, newSigner()), await act(h, newSigner()), await rotate(h, newSigner())]) {
      expect([refused.status, refused.body.error]).toEqual([403, "not_owner"]);
    }
    expect((await request(h.app).get(path(held.formats.apple))).status).toBe(200);
    expect(h.passStore.lastIssuedTo("1")).toBe(holder.address);
  });

  it("refuses another account not_owner on a read at the block kept after a retirement, and on a later one", async () => {
    const h = build();
    const seller = newSigner();
    h.mintTo(seller); // block 1
    await claim(h, seller);
    const link = feedLink(h);
    h.chain.transfer("1", newSigner().address); // block 2
    h.chain.mine(3); // head 5
    expect((await request(h.app).post(link)).status).toBe(403); // read at block 5 retires
    expect(h.passStore.retiredAt("1")).toBe(5n);
    // Read at block 5, the very block kept.
    for (const refused of [await claim(h, newSigner()), await act(h, newSigner()), await rotate(h, newSigner())]) {
      expect([refused.status, refused.body.error]).toEqual([403, "not_owner"]);
    }
    h.chain.mine(2); // head 7
    h.chain.lag = 1; // block 6
    for (const refused of [await claim(h, newSigner()), await act(h, newSigner()), await rotate(h, newSigner())]) {
      expect([refused.status, refused.body.error]).toEqual([403, "not_owner"]);
    }
    // Nothing is issued on a refusal. The read at block 6 is the newest this
    // server has taken, and is kept in place of the one at block 5.
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 6n]);
  });

  it("judges a refusal by the block held when its read comes back: a read that retires a pass is a verdict, also below a block kept from an earlier retirement", async () => {
    const h = build();
    const seller = newSigner();
    const second = newSigner();
    const third = newSigner();
    h.mintTo(seller); // block 1
    await claim(h, seller);
    const link = feedLink(h);
    h.chain.transfer("1", second.address); // block 2
    h.chain.transfer("1", third.address); // block 3
    h.chain.mine(3); // head 6
    expect((await request(h.app).post(link)).status).toBe(403); // read at block 6 retires, and block 6 is kept
    // A claim through a reader that names no block: its pass holds none.
    h.reader.dated = false;
    expect((await claim(h, third)).status).toBe(200);
    h.reader.dated = true;
    expect(h.passStore.datedAt("1")).toBeUndefined();
    // That pass cannot be compared with any read, so a claim read at block 2
    // is served, and its pass is dated with block 2, below the block kept.
    h.chain.lag = 4;
    expect((await claim(h, second)).status).toBe(200);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1"), h.passStore.retiredAt("1")]).toEqual([second.address, 2n, 6n]);
    // Another account's proof, read at block 3. The block held is the date
    // of the live pass, and the read is not from before it: the read is the
    // observation, it retires that pass, and the refusal is a verdict.
    h.chain.lag = 3;
    const refused = await claim(h, newSigner());
    expect([refused.status, refused.body.error]).toEqual([403, "not_owner"]);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.retiredAt("1")]).toEqual([undefined, 6n]);
  });
});

/// A pass that is live is dated with a block too, and a reorganization can
///  lower the head below it. The owner on the new chain then waits until the
///  head is back at that block: its read is from before a state of the chain
///  this server has seen, and finds another owner than the account the pass
///  is issued to.
describe("a reorganization that lowers the head below the block a live pass is dated with", () => {
  it("answers the owner on the new chain read_failed until the head is back at that block, and serves it there", async () => {
    const h = rewritable();
    const seller = newSigner();
    const buyer = newSigner();
    h.chain.grow(20, seller.address);
    const sold = (await claim(h, seller)).body;
    expect(h.passStore.datedAt("1")).toBe(20n);
    // Blocks 16 to 20 are dropped, and on the new chain the token is sold at block 16.
    h.chain.cutTo(15);
    for (const head of [16, 17, 18, 19]) {
      h.chain.grow(head, buyer.address);
      const refused = await claim(h, buyer);
      expect([head, refused.status, refused.body]).toEqual([head, 503, { error: "read_failed" }]);
      expect(refused.headers["retry-after"]).toBeDefined();
      expect(h.passStore.lastIssuedTo("1")).toBe(seller.address);
    }
    h.chain.grow(20, buyer.address);
    expect((await claim(h, buyer)).status).toBe(200);
    expect([h.passStore.lastIssuedTo("1"), h.passStore.datedAt("1")]).toEqual([buyer.address, 20n]);
    expect((await request(h.app).get(path(sold.formats.apple))).status).toBe(404);
  });
});

/// A capability request takes its read and then answers. What the pass store
///  holds can change while the read is in flight, so what the request rests
///  on is looked up again once the read is back.
describe("a capability request whose read is in flight while the pass store changes", () => {
  /// Hold back the next dated ownership read: it is taken at the block the
  ///  node names, and its answer reaches the server only once released.
  function holdNextRead(h: H) {
    const ownerOf = h.reader.ownerOf;
    let reached: () => void = () => undefined;
    let release: () => void = () => undefined;
    const taken = new Promise<void>((resolve) => (reached = resolve));
    const released = new Promise<void>((resolve) => (release = resolve));
    h.reader.ownerOf = async (contract, tokenId, block) => {
      const answer = await ownerOf(contract, tokenId, block);
      if (block !== undefined) {
        h.reader.ownerOf = ownerOf;
        reached();
        await released;
      }
      return answer;
    };
    return { taken, release };
  }

  it("answers a link whose read was in flight when the buyer's claim retired it unknown_capability, and runs nothing", async () => {
    const h = build();
    const seller = newSigner();
    const buyer = newSigner();
    h.mintTo(seller);
    await claim(h, seller);
    const link = feedLink(h);
    // The seller's tap: its read is taken at block 1, where it is the owner.
    const { taken, release } = holdNextRead(h);
    const inFlight = request(h.app).post(link).then((res) => res);
    await taken;
    // Before that read is back, the token is sold and the buyer claims.
    h.chain.transfer("1", buyer.address);
    expect((await claim(h, buyer)).status).toBe(200);
    release();
    const res = await inFlight;
    expect([res.status, res.body]).toEqual([404, { error: "unknown_capability" }]);
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
  });

  it("answers a download whose read was in flight when the buyer's claim retired it unknown_capability", async () => {
    const h = build();
    const seller = newSigner();
    const buyer = newSigner();
    h.mintTo(seller);
    const sold = (await claim(h, seller)).body;
    const { taken, release } = holdNextRead(h);
    const inFlight = request(h.app).get(path(sold.formats.apple)).then((res) => res);
    await taken;
    h.chain.transfer("1", buyer.address);
    expect((await claim(h, buyer)).status).toBe(200);
    release();
    const res = await inFlight;
    expect([res.status, res.body]).toEqual([404, { error: "unknown_capability" }]);
    expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
  });

  it("answers the request as before where nothing changed while its read was in flight", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    const manifest = (await claim(h, owner)).body;
    for (const send of [() => request(h.app).post(feedLink(h)), () => request(h.app).get(path(manifest.formats.apple))]) {
      const { taken, release } = holdNextRead(h);
      const inFlight = send().then((res) => res);
      await taken;
      release();
      expect((await inFlight).status).toBe(200);
    }
  });

  it("answers read_failed on a read older than the block held before it compares the owner with the account the URL names", async () => {
    const h = build();
    const first = newSigner();
    const second = newSigner();
    h.mintTo(first); // block 1
    h.chain.transfer("1", second.address); // block 2
    await claim(h, second);
    // A node one block behind finds the first account the owner. A caller
    // that still names that account, as a request in flight across the sale
    // would, is not served on it.
    h.chain.lag = 1;
    const read = await readForIssuedTo({ config: h.config, chain: h.reader, passStore: h.passStore }, "1", () => ({ issuedTo: first.address }));
    expect(read).toEqual({ ok: false, error: "read_failed" });
    expect(h.passStore.lastIssuedTo("1")).toBe(second.address);
  });
});

/// The test of a read and the act it allows are steps apart. Where two
///  requests' reads come back in the same turn of the event loop, another
///  request's read can retire the URL between the two, so the URL is looked
///  up once more in the step that acts. How many steps apart the two are is
///  the runtime's business: the tests below sweep the gap between the two
///  answers and hold the server to one rule, that no action runs on a link,
///  and no pass is served on a URL, after it was retired.
describe("a capability request whose read comes back in the same turn as another request's", () => {
  /// Mount the server under a recorder. It notes, in the order they happen:
  ///  each lookup of a link or a URL in the pass store (`live` or `gone`),
  ///  each retirement, each action that runs (`ran`), and each answer as it
  ///  is written (`passes 200`).
  function recorded(h: H) {
    const events: string[] = [];
    actions.ran = () => {
      events.push("ran");
    };
    const app = express();
    app.use((req, res, next) => {
      const json = res.json.bind(res);
      res.json = (body) => {
        events.push(`${req.path.split("/")[1]} ${res.statusCode}`);
        return json(body);
      };
      next();
    });
    app.use(h.app);
    const { retireOnLoss, resolveCapability, resolveActionCapability } = h.passStore;
    h.passStore.retireOnLoss = (...args) => {
      const retired = retireOnLoss(...args);
      if (retired) {
        events.push("retired");
      }
      return retired;
    };
    h.passStore.resolveCapability = (token) => {
      const found = resolveCapability(token);
      events.push(found ? "live" : "gone");
      return found;
    };
    h.passStore.resolveActionCapability = (token) => {
      const found = resolveActionCapability(token);
      events.push(found ? "live" : "gone");
      return found;
    };
    return { h: { ...h, app }, events };
  }

  /// Hold every dated ownership read: each is taken at the block the node
  ///  names, and its answer reaches the server only when released.
  function holdDatedReads(h: H) {
    const ownerOf = h.reader.ownerOf;
    const held: Array<() => void> = [];
    let onHeld: () => void = () => undefined;
    h.reader.ownerOf = async (contract, tokenId, block) => {
      const answer = await ownerOf(contract, tokenId, block);
      if (block === undefined) {
        return answer;
      }
      return new Promise<Address | null>((resolve) => {
        held.push(() => resolve(answer));
        onHeld();
      });
    };
    /// Resolves once `count` dated reads are held.
    const taken = (count: number) =>
      new Promise<void>((resolve) => {
        onHeld = () => {
          if (held.length >= count) {
            resolve();
          }
        };
        onHeld();
      });
    return { held, taken };
  }

  for (const kind of ["links", "passes"] as const) {
    const title =
      kind === "links"
        ? "never runs a link's action after the buyer's claim retired the link, however close together the two reads come back"
        : "never serves a download after the buyer's claim retired its URL, however close together the two reads come back";
    it(title, async () => {
      // What the request does once its read allows it: the action runs, or
      // the pass is written to the answer.
      const act = kind === "links" ? "ran" : "passes 200";
      // How often the retirement fell between the request's own test of its
      // read and that act, and stopped it: the gap this test is about.
      let between = 0;
      for (const order of ["the request's read first", "the claim's read first"] as const) {
        for (let gap = 0; gap <= 8; gap += 1) {
          const { h, events } = recorded(build());
          const seller = newSigner();
          const buyer = newSigner();
          h.mintTo(seller);
          const sold = (await claim(h, seller)).body;
          const { held, taken } = holdDatedReads(h);
          // The seller's request: its read is taken at block 1, where it is the owner.
          const send = kind === "links" ? request(h.app).post(feedLink(h)) : request(h.app).get(path(sold.formats.apple));
          const sent = send.then((res) => res);
          await taken(1);
          // Sold, and the buyer claims: its read is taken at block 2.
          h.chain.transfer("1", buyer.address);
          const bought = claim(h, buyer).then((res) => res);
          await taken(2);
          // Both answers reach the server in one turn of the event loop,
          // `gap` steps apart.
          events.length = 0;
          const [first, second] = order === "the request's read first" ? [0, 1] : [1, 0];
          held[first]?.();
          for (let step = 0; step < gap; step += 1) {
            await Promise.resolve();
          }
          held[second]?.();
          const [answer, claimed] = await Promise.all([sent, bought]);
          expect(claimed.status).toBe(200);
          expect(h.passStore.lastIssuedTo("1")).toBe(buyer.address);
          const retired = events.indexOf("retired");
          const acted = events.indexOf(act);
          expect(retired).not.toBe(-1);
          if (acted !== -1) {
            // It acted: only ever before the retirement, on a link or a URL
            // that was live in that very step.
            expect([order, gap, acted < retired, answer.status]).toEqual([order, gap, true, 200]);
          } else {
            expect([order, gap, answer.status, answer.body]).toEqual([order, gap, 404, { error: "unknown_capability" }]);
            if (events.slice(0, retired).includes("live")) {
              between += 1;
            }
          }
        }
      }
      expect(between).toBeGreaterThan(0);
    });
  }

  it("serves a link and a download whose reads come back in one turn with another request's, where that request's read retires nothing", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    const manifest = (await claim(h, owner)).body;
    const { held, taken } = holdDatedReads(h);
    const tapped = request(h.app)
      .post(feedLink(h))
      .then((res) => res);
    await taken(1);
    const downloaded = request(h.app)
      .get(path(manifest.formats.apple))
      .then((res) => res);
    await taken(2);
    // A third account's proof is refused on a read that finds the owner still the owner.
    const refused = claim(h, newSigner()).then((res) => res);
    await taken(3);
    for (const release of held) {
      release();
    }
    const answers = await Promise.all([tapped, downloaded, refused]);
    expect(answers.map((res) => res.status)).toEqual([200, 200, 403]);
    expect(h.passStore.lastIssuedTo("1")).toBe(owner.address);
  });
});

/// `updatedAt` "reflects content freshness only and says nothing about
///  whether the acquisition URLs in `formats` are still valid" (Pass
///  manifest).
describe("updatedAt is the content's, not the URLs'", () => {
  it("keeps updatedAt when an account's URLs are retired and it is issued new ones", async () => {
    const h = build();
    const owner = newSigner();
    h.mintTo(owner);
    const first = (await claim(h, owner)).body;
    h.clock.advance(3_600_000);
    // The token leaves, the account's link finds the loss, and it comes back.
    h.chain.transfer("1", newSigner().address);
    expect((await request(h.app).post(feedLink(h))).status).toBe(403);
    h.chain.transfer("1", owner.address);
    const again = (await claim(h, owner)).body;
    expect(again.formats.apple).not.toBe(first.formats.apple);
    expect(again.updatedAt).toBe(first.updatedAt);
  });

  it("keeps updatedAt across a retirement followed by the buyer's first claim", async () => {
    const h = build();
    const seller = newSigner();
    const buyer = newSigner();
    h.mintTo(seller);
    const sold = (await claim(h, seller)).body;
    h.clock.advance(3_600_000);
    // Sold. The seller's link finds the loss first, and its URLs are retired:
    // the token's passes are issued to no one when the buyer claims.
    h.chain.transfer("1", buyer.address);
    expect((await request(h.app).post(feedLink(h))).status).toBe(403);
    expect(h.passStore.lastIssuedTo("1")).toBeUndefined();
    const bought = (await claim(h, buyer)).body;
    expect(bought.formats.apple).not.toBe(sold.formats.apple);
    expect(bought.updatedAt).toBe(sold.updatedAt);
  });

  it("keeps updatedAt on a new owner's first claim", async () => {
    const h = build();
    const seller = newSigner();
    const buyer = newSigner();
    h.mintTo(seller);
    const sold = (await claim(h, seller)).body;
    h.clock.advance(3_600_000);
    h.chain.transfer("1", buyer.address);
    const bought = (await claim(h, buyer)).body;
    expect(bought.formats.apple).not.toBe(sold.formats.apple);
    expect(bought.updatedAt).toBe(sold.updatedAt);
  });
});
