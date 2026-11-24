import { describe, it, expect } from "vitest";
import request from "supertest";
import { parseSiweMessage } from "viem/siwe";

import { createNonceStore } from "../src/nonceStore.js";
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
