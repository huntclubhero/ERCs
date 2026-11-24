import { describe, it, expect } from "vitest";
import request from "supertest";
import { getAddress, type Address } from "viem";
import type { PrivateKeyAccount } from "viem/accounts";
import { parseSiweMessage } from "viem/siwe";

import { defaultConfig } from "../src/config.js";
import { createNonceStore } from "../src/nonceStore.js";
import { eoaSignatureVerifier } from "../src/verifiers.js";
import { createPassStore } from "../src/passStore.js";
import type { BalanceReader } from "../src/chainReader.js";
import { checkHoldings, createAccountPassStore } from "../src/erc1155.js";
import { createApp } from "../src/app.js";
import { createClock, FakeChainReader, newSigner, withProof } from "./helpers.js";

const EDITION = getAddress("0x1155000000000000000000000000000000001155");
const ID = "7";

/// Balances with a history. Every change mines a block, and a read names the
///  block it is taken at, so a test can stand in for a node that answers
///  from the past: with `lag` set, the node's newest block is that many
///  behind the chain's, and it cannot answer for a block it has not reached.
class FakeBalanceChain implements BalanceReader {
  lag = 0;
  failing = false;
  private block = 100n;
  private history = new Map<string, Array<{ block: bigint; balance: bigint }>>();

  /// Set an account's balance of the id, in a new block.
  set(account: Address, id: string, balance: bigint): void {
    this.block += 1n;
    this.write(account, id, balance);
  }

  /// Move `amount` units from one account to another, in one new block.
  move(from: Address, to: Address, id: string, amount: bigint): void {
    this.block += 1n;
    this.write(from, id, this.at(from, id, this.block) - amount);
    this.write(to, id, this.at(to, id, this.block) + amount);
  }

  async head(): Promise<bigint> {
    if (this.failing) {
      throw new Error("rpc unavailable");
    }
    return this.block - BigInt(this.lag);
  }

  async balanceOf(_contract: Address, account: Address, id: string, block: bigint): Promise<bigint> {
    if (this.failing) {
      throw new Error("rpc unavailable");
    }
    if (block > this.block - BigInt(this.lag)) {
      throw new Error("header not found");
    }
    return this.at(account, id, block);
  }

  private write(account: Address, id: string, balance: bigint): void {
    const key = `${id}:${account}`;
    this.history.set(key, [...(this.history.get(key) ?? []), { block: this.block, balance }]);
  }

  private at(account: Address, id: string, block: bigint): bigint {
    let balance = 0n;
    for (const entry of this.history.get(`${id}:${account}`) ?? []) {
      if (entry.block <= block) {
        balance = entry.balance;
      }
    }
    return balance;
  }
}

function build(minimumHolding = 1n) {
  const config = defaultConfig({ manifestMode: "gated" });
  const clock = createClock();
  const balances = new FakeBalanceChain();
  const passes = createAccountPassStore(config, clock.now);
  const binding = { contract: EDITION, minimumHolding, reader: balances, passes };
  const app = createApp({
    config,
    nonces: createNonceStore(),
    verifier: eoaSignatureVerifier(),
    chain: new FakeChainReader(),
    passStore: createPassStore(config, clock.now),
    erc1155: binding,
    now: clock.now,
  });
  return { app, config, balances, passes, binding };
}
type H = ReturnType<typeof build>;

/// One account's claim of the pass of the id: challenge, signature, manifest.
async function claim(h: H, account: PrivateKeyAccount, id = ID) {
  const challenge = await request(h.app).get(`/erc1155/manifest/${id}/challenge?address=${account.address}`);
  expect(challenge.status).toBe(200);
  const message = challenge.body.message as string;
  return withProof(request(h.app).get(`/erc1155/manifest/${id}`), message, await account.signMessage({ message }));
}

/// Follow an acquisition URL.
const download = (h: H, url: string) => request(h.app).get(new URL(url).pathname);

describe("the ERC-1155 binding: a pass is bound to an id and an account", () => {
  it("names the token under the erc1155 namespace and names the claimed account", async () => {
    const h = build();
    const holder = newSigner();
    const res = await request(h.app).get(`/erc1155/manifest/${ID}/challenge?address=${holder.address}`);
    const parsed = parseSiweMessage(res.body.message);
    expect(parsed.address).toBe(holder.address);
    expect(parsed.resources).toEqual([`eip155:1/erc1155:${EDITION}/${ID}`, "urn:wallet-pass:action:acquire"]);
  });

  it("refuses a proof that names the same contract and id under erc721 as binding_mismatch", async () => {
    const h = build();
    const holder = newSigner();
    h.balances.set(holder.address, ID, 1n);
    const challenge = await request(h.app).post("/challenge").send({
      account: holder.address,
      chainId: 1,
      contract: EDITION,
      tokenId: ID,
      action: "acquire",
    });
    const message = challenge.body.message as string;
    expect(message).toContain(`eip155:1/erc721:${EDITION}/${ID}`);
    const res = await withProof(request(h.app).get(`/erc1155/manifest/${ID}`), message, await holder.signMessage({ message }));
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("binding_mismatch");
  });

  it("answers a manifest request without a proof with the challenge endpoint of the id", async () => {
    const h = build();
    const res = await request(h.app).get(`/erc1155/manifest/${ID}`);
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "proof_required", challenge: `https://issuer.example/erc1155/manifest/${ID}/challenge` });
  });

  it("refuses a holder below the minimum holding", async () => {
    const h = build(2n);
    const holder = newSigner();
    h.balances.set(holder.address, ID, 1n);
    const below = await claim(h, holder);
    expect(below.status).toBe(403);
    expect(below.body.error).toBe("not_owner");
    h.balances.set(holder.address, ID, 2n);
    expect((await claim(h, holder)).status).toBe(200);
  });

  it("reads the balance of the account the proof names, not of the id", async () => {
    const h = build();
    const holder = newSigner();
    const other = newSigner();
    h.balances.set(holder.address, ID, 5n);
    expect((await claim(h, other)).status).toBe(403);
  });

  it("gives two holders of one id their own acquisition URLs", async () => {
    const h = build();
    const first = newSigner();
    const second = newSigner();
    h.balances.set(first.address, ID, 1n);
    h.balances.set(second.address, ID, 1n);
    const a = await claim(h, first);
    const b = await claim(h, second);
    expect(a.status).toBe(200);
    expect(a.headers["cache-control"]).toBe("no-store");
    expect(b.status).toBe(200);
    expect(a.body.formats.apple).not.toBe(b.body.formats.apple);
    expect(a.body.formats.google).not.toBe(b.body.formats.google);
    // Each URL resolves to its own pair, and the second claim retired nothing.
    expect((await download(h, a.body.formats.apple)).body.account).toBe(first.address);
    expect((await download(h, b.body.formats.apple)).body.account).toBe(second.address);
  });

  it("makes one pass per pair: a balance above the minimum, or a second claim, makes no more", async () => {
    const h = build();
    const holder = newSigner();
    h.balances.set(holder.address, ID, 4n);
    const first = await claim(h, holder);
    const second = await claim(h, holder);
    expect(second.body).toEqual(first.body);
    expect(h.passes.issued()).toEqual([{ tokenId: ID, account: holder.address }]);
  });

  it("answers a read that cannot be taken as retryable, and issues nothing", async () => {
    const h = build();
    const holder = newSigner();
    h.balances.set(holder.address, ID, 1n);
    h.balances.failing = true;
    const res = await claim(h, holder);
    expect(res.status).toBe(503);
    expect(res.body.error).toBe("read_failed");
    expect(res.headers["retry-after"]).toBeDefined();
    expect(h.passes.issued()).toEqual([]);
  });
});

describe("the ERC-1155 binding: losing entitlement", () => {
  it("does not retire one holder's URLs when another holder sells", async () => {
    const h = build();
    const seller = newSigner();
    const keeper = newSigner();
    h.balances.set(seller.address, ID, 1n);
    h.balances.set(keeper.address, ID, 1n);
    const sold = (await claim(h, seller)).body.formats.apple as string;
    const kept = (await claim(h, keeper)).body.formats.apple as string;
    h.balances.move(seller.address, newSigner().address, ID, 1n);
    await checkHoldings(h.binding);
    expect((await download(h, sold)).status).toBe(404);
    expect((await download(h, kept)).status).toBe(200);
    expect(h.passes.issued()).toEqual([{ tokenId: ID, account: keeper.address }]);
  });

  it("does not retire the sender's URLs for a transfer that leaves it at or above the minimum", async () => {
    const h = build();
    const holder = newSigner();
    h.balances.set(holder.address, ID, 3n);
    const url = (await claim(h, holder)).body.formats.apple as string;
    h.balances.move(holder.address, newSigner().address, ID, 1n);
    await checkHoldings(h.binding);
    expect((await download(h, url)).status).toBe(200);
  });

  it("retires the pass on the request whose read finds the balance below the minimum", async () => {
    const h = build();
    const holder = newSigner();
    h.balances.set(holder.address, ID, 1n);
    const url = (await claim(h, holder)).body.formats.apple as string;
    h.balances.set(holder.address, ID, 0n);
    // No event and no timer: the download's own read is the observation.
    const refused = await download(h, url);
    expect(refused.status).toBe(403);
    expect(refused.body.error).toBe("not_owner");
    expect(h.passes.issued()).toEqual([]);
    expect((await download(h, url)).status).toBe(404);
  });

  it("never retires a pass on a lagging read", async () => {
    const h = build();
    const holder = newSigner();
    h.balances.set(holder.address, ID, 1n);
    const url = (await claim(h, holder)).body.formats.apple as string;
    // A node two blocks behind: at its newest block the account held nothing.
    h.balances.lag = 2;
    const stale = await download(h, url);
    expect(stale.status).toBe(503);
    expect(stale.body.error).toBe("read_failed");
    await checkHoldings(h.binding);
    // The account's own proof, judged by the same lagging node, is not told
    // "not the holder" either, and loses nothing.
    expect((await claim(h, holder)).status).toBe(503);
    expect(h.passes.issued()).toEqual([{ tokenId: ID, account: holder.address }]);
    h.balances.lag = 0;
    expect((await download(h, url)).status).toBe(200);
  });

  it("issues a new pass to a balance that returns after falling, and the old link stays dead", async () => {
    const h = build();
    const holder = newSigner();
    h.balances.set(holder.address, ID, 1n);
    const old = (await claim(h, holder)).body.formats as Record<string, string>;
    h.balances.set(holder.address, ID, 0n);
    await checkHoldings(h.binding);
    h.balances.set(holder.address, ID, 1n);
    // Holding again changes nothing for the retired URLs.
    expect((await download(h, old.apple!)).status).toBe(404);
    // The next acquisition is a first claim, with new URLs.
    const fresh = await claim(h, holder);
    expect(fresh.status).toBe(200);
    expect(fresh.body.formats.apple).not.toBe(old.apple);
    expect(fresh.body.formats.google).not.toBe(old.google);
    expect((await download(h, fresh.body.formats.apple)).status).toBe(200);
    expect((await download(h, old.apple!)).status).toBe(404);
    expect((await download(h, old.google!)).status).toBe(404);
  });

  it("retires the account's pass when its own proof finds it below the minimum", async () => {
    const h = build();
    const holder = newSigner();
    h.balances.set(holder.address, ID, 1n);
    const url = (await claim(h, holder)).body.formats.apple as string;
    h.balances.set(holder.address, ID, 0n);
    expect((await claim(h, holder)).status).toBe(403);
    h.balances.set(holder.address, ID, 1n);
    expect((await download(h, url)).status).toBe(404);
  });

  it("moves the pass's date forward on every read that finds the account entitled, so a read older than that retires nothing", async () => {
    const h = build();
    const holder = newSigner();
    h.balances.set(holder.address, ID, 1n);
    const url = (await claim(h, holder)).body.formats.apple as string;
    // The balance leaves and comes back, and nobody reads in between.
    h.balances.set(holder.address, ID, 0n);
    h.balances.set(holder.address, ID, 1n);
    expect((await download(h, url)).status).toBe(200);
    // A node one block behind still sees the empty balance.
    h.balances.lag = 1;
    expect((await download(h, url)).status).toBe(503);
    h.balances.lag = 0;
    expect((await download(h, url)).status).toBe(200);
  });

  it("changes nothing on a download whose read cannot be taken", async () => {
    const h = build();
    const holder = newSigner();
    h.balances.set(holder.address, ID, 1n);
    const url = (await claim(h, holder)).body.formats.apple as string;
    h.balances.failing = true;
    const res = await download(h, url);
    expect(res.status).toBe(503);
    expect(res.body.error).toBe("read_failed");
    h.balances.failing = false;
    expect((await download(h, url)).status).toBe(200);
  });

  it("changes nothing in a holdings check whose read cannot be taken", async () => {
    const h = build();
    const holder = newSigner();
    h.balances.set(holder.address, ID, 1n);
    const url = (await claim(h, holder)).body.formats.apple as string;
    h.balances.failing = true;
    await checkHoldings(h.binding);
    h.balances.failing = false;
    expect(h.passes.issued()).toEqual([{ tokenId: ID, account: holder.address }]);
    expect((await download(h, url)).status).toBe(200);
  });
});
