import { describe, it, expect } from "vitest";
import request from "supertest";
import { parseSiweMessage } from "viem/siwe";

import { createNonceStore, expiringMap } from "../src/nonceStore.js";
import { createMintStore } from "../src/mintStore.js";
import { buildHarness, newSigner } from "./helpers.js";

describe("POST /challenge", () => {
  it("issues a SIWE message shaped like the spec's worked example", async () => {
    const { app, config } = buildHarness();
    const account = newSigner();

    const res = await request(app).post("/challenge").send({
      account: account.address,
      chainId: 1,
      contract: config.contract,
      tokenId: "412",
      action: "feed",
    });

    expect(res.status).toBe(200);
    const message: string = res.body.message;

    // First line carries the verifier identity, scheme-implicit like the example.
    expect(message.startsWith("issuer.example wants you to sign in with your Ethereum account:")).toBe(true);
    // Statement names the action in plain language, matching the example wording.
    expect(message).toContain("Authorize the feed action for wallet pass token 412 on issuer.example.");

    const parsed = parseSiweMessage(message);
    expect(parsed.domain).toBe("issuer.example");
    expect(parsed.address?.toLowerCase()).toBe(account.address.toLowerCase());
    expect(parsed.uri).toBe("https://issuer.example/wallet-pass/actions");
    expect(parsed.version).toBe("1");
    expect(parsed.chainId).toBe(1);
    expect(parsed.expirationTime).toBeInstanceOf(Date);

    // The token and action live in the Resources list: a CAIP-19 asset id that
    // binds chain, contract, and token id together, and an action URN.
    expect(parsed.resources).toEqual([
      `eip155:1/erc721:${config.contract}/412`,
      "urn:wallet-pass:action:feed",
    ]);

    // The nonce is present and meets the ERC-4361 minimum of 8 characters.
    expect(res.body.nonce.length).toBeGreaterThanOrEqual(8);
    expect(parsed.nonce).toBe(res.body.nonce);
  });

  it("rejects a malformed request", async () => {
    const { app } = buildHarness();
    const res = await request(app).post("/challenge").send({ account: "not-an-address" });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
  });
});

describe("the nonce store behind /challenge and /manifest/:tokenId/challenge", () => {
  it("holds no more nonces than were issued within one nonce lifetime: every issue drops the ones that have expired", async () => {
    const store = createNonceStore();
    for (let i = 0; i < 10_000; i += 1) {
      store.issue(`n${i}`, 1_000, 0);
    }
    expect(store.held()).toBe(10_000);
    // Issued after all of them expired, never presented.
    store.issue("late", 10_000_000, 2_000);
    expect(store.held()).toBe(1);
    expect(store.consume("late", 2_000)).toBe(true);
  });

  it("sweeps a flood of nonces issued in order of expiry in work that grows with the flood, not with its square: each sweep stops at the first live nonce", () => {
    const entries = new Map<string, number>();
    let looked = 0;
    const expiring = expiringMap(entries, (expiry: number) => {
      looked += 1;
      return expiry;
    });
    const flood = 10_000;
    for (let i = 0; i < flood; i += 1) {
      // A constant lifetime of 1,000 on a clock that moves 1 a nonce.
      expiring.sweep(i);
      expiring.set(`n${i}`, i + 1_000);
    }
    expect(entries.size).toBe(1_000);
    // A write looks at its own expiry, a sweep at each nonce it drops and the
    // one live nonce it stops at.
    expect(looked).toBeLessThanOrEqual(3 * flood);
  });

  it("never keeps a nonce past its expiry nor drops one before it when expiries are written out of order", () => {
    const store = createNonceStore();
    store.issue("long", 10_000, 0);
    store.issue("short", 100, 0);
    store.issue("middle", 5_000, 0);
    // "short" expired behind a live nonce: the sweep still drops it.
    store.issue("next", 20_000, 200);
    expect(store.held()).toBe(3);
    expect(store.consume("short", 200)).toBe(false);
    // Once the ones out of order are gone the early stop is back, and still
    // drops only what expired.
    store.issue("after", 30_000, 6_000);
    expect(store.held()).toBe(3);
    expect(store.consume("middle", 6_000)).toBe(false);
    expect(store.consume("long", 6_000)).toBe(true);
    store.issue("last", 40_000, 25_000);
    expect(store.held()).toBe(2);
    expect(store.consume("next", 25_000)).toBe(false);
    expect(store.consume("after", 25_000)).toBe(true);
    expect(store.consume("last", 25_000)).toBe(true);
  });

  it("drops a mint challenge kept for the repeat window only once that window is over, and an expired one behind it at once", async () => {
    const store = createMintStore();
    const account = newSigner().address;
    await store.issue("kept", { account, expiresAtMs: 1_000 }, 0);
    await store.issue("plain", { account, expiresAtMs: 1_500 }, 100);
    // A verified presentation keeps the first past the second.
    await store.verified("kept", { messageDigest: "m", pickupHash: "p" }, 500, 9_000);
    await store.issue("fresh", { account, expiresAtMs: 12_000 }, 2_000);
    expect(await store.issued()).toBe(2);
    expect(await store.challenge("plain", 2_000)).toBeUndefined();
    expect((await store.challenge("kept", 2_000))?.expiresAtMs).toBe(9_000);
    await store.issue("later", { account, expiresAtMs: 20_000 }, 9_000);
    expect(await store.issued()).toBe(2);
    expect(await store.challenge("kept", 9_000)).toBeUndefined();
  });

  it("drops a mint challenge that expires before one kept for the repeat window, at its own time, while the kept one stays", async () => {
    const store = createMintStore();
    const account = newSigner().address;
    await store.issue("kept", { account, expiresAtMs: 1_000 }, 0);
    // Kept past what is issued next: the store is now out of expiry order.
    await store.verified("kept", { messageDigest: "m", pickupHash: "p" }, 500, 9_000);
    await store.issue("short", { account, expiresAtMs: 3_000 }, 1_000);
    expect(await store.issued()).toBe(2);
    // Past "short", before "kept": the sweep must look past the live one in front.
    await store.issue("next", { account, expiresAtMs: 20_000 }, 4_000);
    expect(await store.issued()).toBe(2);
    expect(await store.challenge("short", 4_000)).toBeUndefined();
    expect((await store.challenge("kept", 4_000))?.expiresAtMs).toBe(9_000);
  });

  it("drops the expired nonces of the challenge endpoints, which anyone can ask for, on the server's own clock", async () => {
    const nonces = createNonceStore();
    const h = buildHarness({}, { nonces });
    const account = newSigner();
    for (let i = 0; i < 5; i += 1) {
      expect((await request(h.app).get(`/manifest/1/challenge?address=${account.address}`)).status).toBe(200);
    }
    expect(nonces.held()).toBe(5);
    h.clock.advance(h.config.nonceTtlSeconds * 1000);
    const res = await request(h.app).post("/challenge").send({ account: account.address, chainId: 1, contract: h.config.contract, tokenId: "1", action: "feed" });
    expect(res.status).toBe(200);
    expect(nonces.held()).toBe(1);
  });
});
