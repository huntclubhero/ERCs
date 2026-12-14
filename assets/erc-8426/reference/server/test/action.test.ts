import { gzipSync } from "node:zlib";
import { afterEach, describe, it, expect, vi } from "vitest";
import request from "supertest";
import type { Express } from "express";
import type { PrivateKeyAccount } from "viem/accounts";

import { buildChallengeMessage, generateSiweNonce } from "../src/siwe.js";
import { getAddress, isAddressEqual, recoverMessageAddress, type Address, type Hex } from "viem";
import { createApp } from "../src/app.js";
import { defaultConfig } from "../src/config.js";
import { createNonceStore } from "../src/nonceStore.js";
import { createPassStore } from "../src/passStore.js";
import { eoaSignatureVerifier, VerifierUnavailable, type SignatureVerifier } from "../src/verifiers.js";
import { createAccountPassStore } from "../src/erc1155.js";
import { buildHarness, createClock, encodeProof, FakeChainReader, newSigner, type Harness } from "./helpers.js";

const TOKEN_ID = "412";
const ACTION = "feed";

/// Issue a challenge for the given token and action through the real endpoint.
async function issueChallenge(
  app: Express,
  account: PrivateKeyAccount,
  contract: string,
  tokenId = TOKEN_ID,
  action = ACTION,
  chainId = 1,
) {
  const res = await request(app).post("/challenge").send({
    account: account.address,
    chainId,
    contract,
    tokenId,
    action,
  });
  expect(res.status).toBe(200);
  return res.body.message as string;
}

/// Submit a signed message to /action for an explicitly declared target.
async function submitAction(
  app: Express,
  message: string,
  signature: string,
  contract: string,
  tokenId = TOKEN_ID,
  action = ACTION,
  chainId = 1,
) {
  return request(app).post("/action").send({
    message,
    signature,
    chainId,
    contract,
    tokenId,
    action,
  });
}

/// The happy path as reusable setup: mint ownership to the signer, issue,
///  sign, and return everything a test needs to submit.
async function primed(h: Harness) {
  const account = newSigner();
  h.chain.setOwner(h.config.contract, TOKEN_ID, account.address);
  const message = await issueChallenge(h.app, account, h.config.contract);
  const signature = await account.signMessage({ message });
  return { account, message, signature };
}

describe("POST /action", () => {
  it("succeeds end to end: runtime key signs a real challenge and the action runs", async () => {
    const h = buildHarness();
    const { account, message, signature } = await primed(h);

    const res = await submitAction(h.app, message, signature, h.config.contract);

    expect(res.status).toBe(200);
    expect(res.body.ok).toBe(true);
    expect(res.body.action).toBe(ACTION);
    expect(res.body.tokenId).toBe(TOKEN_ID);
    expect(res.body.account.toLowerCase()).toBe(account.address.toLowerCase());
    expect(res.body.executed).toBe(true);
  });

  it("rejects a replayed nonce (single use)", async () => {
    const h = buildHarness();
    const { message, signature } = await primed(h);

    const first = await submitAction(h.app, message, signature, h.config.contract);
    expect(first.status).toBe(200);

    // Inside the repeat window an identical request is answered with the first
    // outcome (see repeat.test.ts); the replay check is on the nonce itself,
    // which the first request spent.
    h.clock.advance(h.config.repeatWindowSeconds * 1000);
    const replay = await submitAction(h.app, message, signature, h.config.contract);
    expect(replay.status).toBe(401);
    expect(replay.body.error).toBe("nonce_invalid");
  });

  it("rejects an expired challenge", async () => {
    const h = buildHarness();
    const { message, signature } = await primed(h);

    // Move past the 300s challenge lifetime but stay within the 600s nonce
    // retention, so the message-expiry check fires rather than the nonce check.
    h.clock.advance(301_000);

    const res = await submitAction(h.app, message, signature, h.config.contract);
    expect(res.status).toBe(401);
    expect(res.body.error).toBe("challenge_expired");
  });

  it("refuses an oversized message before parsing it (quadratic SIWE parse)", async () => {
    const h = buildHarness();
    // Repeated "URI: " with no newline is the worst case for the SIWE parser
    // (quadratic); 90 KB of it, under the old 100 KB body default, parsed for over a second.
    const message = "URI: ".repeat(18_000);
    const t0 = performance.now();
    const res = await submitAction(h.app, message, `0x${"ab".repeat(65)}`, h.config.contract);
    const elapsed = performance.now() - t0;
    expect([400, 413]).toContain(res.status);
    expect(elapsed).toBeLessThan(500);
  });

  it("rejects a message whose domain is a different verifier", async () => {
    const h = buildHarness();
    const account = newSigner();
    h.chain.setOwner(h.config.contract, TOKEN_ID, account.address);

    // A challenge that names a different issuer. Domain is checked before the
    // nonce, so this is refused even though the nonce was never issued here.
    const message = buildChallengeMessage({
      domain: "evil.example",
      uri: "https://evil.example/wallet-pass/actions",
      account: account.address,
      chainId: 1,
      contract: h.config.contract,
      tokenId: TOKEN_ID,
      action: ACTION,
      nonce: generateSiweNonce(),
      issuedAt: new Date(h.clock.now()),
      expirationTime: new Date(h.clock.now() + 300_000),
    });
    const signature = await account.signMessage({ message });

    const res = await submitAction(h.app, message, signature, h.config.contract);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("domain_mismatch");
  });

  it("rejects a proof for action A redeemed for action B", async () => {
    const h = buildHarness();
    const account = newSigner();
    h.chain.setOwner(h.config.contract, TOKEN_ID, account.address);

    const message = await issueChallenge(h.app, account, h.config.contract, TOKEN_ID, "feed");
    const signature = await account.signMessage({ message });

    // Signed for "feed", redeemed for "water".
    const res = await submitAction(h.app, message, signature, h.config.contract, TOKEN_ID, "water");
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("binding_mismatch");
  });

  it("rejects a proof for token X redeemed for token Y", async () => {
    const h = buildHarness();
    const account = newSigner();
    h.chain.setOwner(h.config.contract, "412", account.address);
    h.chain.setOwner(h.config.contract, "999", account.address);

    const message = await issueChallenge(h.app, account, h.config.contract, "412", ACTION);
    const signature = await account.signMessage({ message });

    // Signed for token 412, redeemed for token 999.
    const res = await submitAction(h.app, message, signature, h.config.contract, "999", ACTION);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("binding_mismatch");
  });

  it("rejects a proof whose resources carry the action out of position", async () => {
    const h = buildHarness();
    const account = newSigner();
    h.chain.setOwner(h.config.contract, TOKEN_ID, account.address);

    // A feed challenge, re-serialized with the acquire URN pushed in as the
    // second resource and feed demoted to third. Both URNs are still present;
    // by the fixed places the spec gives them (the token first, the action
    // second) this is an acquire proof, and an acquire proof cannot run feed.
    const issued = await issueChallenge(h.app, account, h.config.contract);
    const message = issued.replace("Resources:\n", `Resources:\n- urn:wallet-pass:action:${h.config.acquireAction}\n`);
    expect(message).not.toBe(issued);
    const signature = await account.signMessage({ message });

    const res = await submitAction(h.app, message, signature, h.config.contract);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("binding_mismatch");
    expect(res.body.executed).toBeUndefined();
  });

  it("rejects when ownership flips between challenge and action (transfer window)", async () => {
    const h = buildHarness();
    const account = newSigner();
    const buyer = newSigner();
    h.chain.setOwner(h.config.contract, TOKEN_ID, account.address);

    const message = await issueChallenge(h.app, account, h.config.contract);
    const signature = await account.signMessage({ message });

    // Token sold after the challenge was issued. The fresh read sees the buyer.
    h.chain.setOwner(h.config.contract, TOKEN_ID, buyer.address);

    const res = await submitAction(h.app, message, signature, h.config.contract);
    expect(res.status).toBe(403);
    expect(res.body.error).toBe("not_owner");
  });

  it("rejects a signature from the wrong account", async () => {
    const h = buildHarness();
    const account = newSigner();
    const impostor = newSigner();
    h.chain.setOwner(h.config.contract, TOKEN_ID, account.address);

    const message = await issueChallenge(h.app, account, h.config.contract);
    // The challenge claims `account`, but a different key signs it.
    const signature = await impostor.signMessage({ message });

    const res = await submitAction(h.app, message, signature, h.config.contract);
    expect(res.status).toBe(401);
    expect(res.body.error).toBe("signature_invalid");
  });

  it("rejects a message that does not parse as SIWE", async () => {
    const h = buildHarness();
    const account = newSigner();
    const message = "this is not a sign-in with ethereum message";
    const signature = await account.signMessage({ message });

    const res = await submitAction(h.app, message, signature, h.config.contract);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_message");
  });

  it("refuses a challenge issued and signed for a different chain id", async () => {
    const h = buildHarness();
    const account = newSigner();
    h.chain.setOwner(h.config.contract, TOKEN_ID, account.address);

    // Message and target agree with each other on chain 137, so the binding
    // check alone would pass. The chain id is checked against the server's
    // configuration, not the request, and the ownership read only answers for
    // the configured chain.
    const message = await issueChallenge(h.app, account, h.config.contract, TOKEN_ID, ACTION, 137);
    const signature = await account.signMessage({ message });

    const res = await submitAction(h.app, message, signature, h.config.contract, TOKEN_ID, ACTION, 137);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
  });

  it("refuses a challenge issued and signed for a different contract", async () => {
    const h = buildHarness();
    const account = newSigner();
    const otherContract = newSigner().address;
    // The signer owns the token on the other contract too, so only the
    // configuration check can refuse this.
    h.chain.setOwner(h.config.contract, TOKEN_ID, account.address);
    h.chain.setOwner(otherContract, TOKEN_ID, account.address);

    const message = await issueChallenge(h.app, account, otherContract);
    const signature = await account.signMessage({ message });

    const res = await submitAction(h.app, message, signature, otherContract);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
  });

  it("refuses an acquire proof presented as an action", async () => {
    const h = buildHarness();
    const account = newSigner();
    h.chain.setOwner(h.config.contract, TOKEN_ID, account.address);

    // A valid acquire proof for the owner. "An acquire proof MUST NOT
    // authorize any other action", and here it is refused as an action at all.
    const acquire = h.config.acquireAction;
    const message = await issueChallenge(h.app, account, h.config.contract, TOKEN_ID, acquire);
    const signature = await account.signMessage({ message });

    const res = await submitAction(h.app, message, signature, h.config.contract, TOKEN_ID, acquire);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(res.body.executed).toBeUndefined();
  });

  it("refuses a token with no owner as not_owner, and a failed read as retryable", async () => {
    const h = buildHarness();
    const account = newSigner();
    h.chain.setOwner(h.config.contract, TOKEN_ID, account.address);

    // Burned (or never minted) between challenge and action: the fresh read
    // answers "no owner", and the claimant is refused as not the owner.
    const burned = await issueChallenge(h.app, account, h.config.contract);
    const burnedSignature = await account.signMessage({ message: burned });
    h.chain.clearOwner(h.config.contract, TOKEN_ID);
    const gone = await submitAction(h.app, burned, burnedSignature, h.config.contract);
    expect(gone.status).toBe(403);
    expect(gone.body.error).toBe("not_owner");

    // The read could not be taken at all: fail closed, but as retryable, and
    // never as a verdict on ownership. The 403 stays reserved for entitlement.
    h.chain.setOwner(h.config.contract, TOKEN_ID, account.address);
    const message = await issueChallenge(h.app, account, h.config.contract);
    const signature = await account.signMessage({ message });
    h.chain.failReads(true);
    const outage = await submitAction(h.app, message, signature, h.config.contract);
    expect(outage.status).toBe(503);
    expect(outage.body.error).toBe("read_failed");
    expect(outage.headers["retry-after"]).toBe("5");
    expect(outage.body.executed).toBeUndefined();
  });

  it("refuses a malformed signature without crashing", async () => {
    const h = buildHarness();

    // Hex, but not a signature: the verifier throws and that is a bad
    // signature, not a server error.
    const truncated = await primed(h);
    const short = await submitAction(h.app, truncated.message, "0xdeadbeef", h.config.contract);
    expect(short.status).toBe(401);
    expect(short.body.error).toBe("signature_invalid");

    // Not hex at all: refused before any verifier sees it.
    const garbage = await primed(h);
    const notHex = await submitAction(h.app, garbage.message, "nothex", h.config.contract);
    expect(notHex.status).toBe(400);
    expect(notHex.body.error).toBe("invalid_request");
  });
});

/// A contract account (ERC-1271) as a verifier sees it: the account has no
///  key of its own, and its `isValidSignature` accepts a signature made by its
///  keyholder, wrapped with a trailing 32-byte marker so it is longer than an
///  EOA signature. The injected verifier stands in for the chain call that the
///  production verifier makes, and falls through to EOA recovery otherwise.
function contractAccountVerifier(contractAccount: Address, keyholder: Address): SignatureVerifier {
  const eoa = eoaSignatureVerifier();
  const marker = "c0".repeat(32);
  return {
    async verify({ address, message, signature }) {
      if (!isAddressEqual(address, contractAccount)) {
        return eoa.verify({ address, message, signature });
      }
      if (signature.length !== 2 + 130 + 64 || !signature.endsWith(marker)) {
        return false;
      }
      const inner = signature.slice(0, 2 + 130) as Hex;
      return isAddressEqual(await recoverMessageAddress({ message, signature: inner }), keyholder);
    },
  };
}

describe("contract-account signatures (ERC-1271)", () => {
  it("authorizes an action for a contract account through an injected verifier, and refuses a wrong signature", async () => {
    const config = defaultConfig({ manifestMode: "gated" });
    const clock = createClock();
    const chain = new FakeChainReader();
    const keyholder = newSigner();
    const intruder = newSigner();
    const contractAccount = getAddress("0x00000000000000000000000000000000c0ffee01");
    const app = createApp({
      config,
      nonces: createNonceStore(),
      verifier: contractAccountVerifier(contractAccount, keyholder.address),
      chain,
      passStore: createPassStore(config, clock.now),
      now: clock.now,
    });
    chain.setOwner(config.contract, TOKEN_ID, contractAccount);
    const wrap1271 = (sig: Hex) => `${sig}${"c0".repeat(32)}`;

    const challengeFor = async () => {
      const res = await request(app)
        .post("/challenge")
        .send({ account: contractAccount, chainId: 1, contract: config.contract, tokenId: TOKEN_ID, action: ACTION });
      expect(res.status).toBe(200);
      return res.body.message as string;
    };

    // The keyholder signs for the contract account: the proof verifies, the
    // fresh read names the contract account, and the action runs for it.
    const message = await challengeFor();
    const ok = await submitAction(app, message, wrap1271(await keyholder.signMessage({ message })), config.contract);
    expect(ok.status).toBe(200);
    expect(ok.body.executed).toBe(true);
    expect(ok.body.account).toBe(contractAccount);

    // Someone else's key, wrapped the same way, is not the account's signature.
    const second = await challengeFor();
    const bad = await submitAction(app, second, wrap1271(await intruder.signMessage({ message: second })), config.contract);
    expect(bad.status).toBe(401);
    expect(bad.body.error).toBe("signature_invalid");

    // The gated manifest path takes the same verifier.
    const acquire = await request(app).get(`/manifest/${TOKEN_ID}/challenge?address=${contractAccount}`);
    expect(acquire.status).toBe(200);
    const acquireMessage = acquire.body.message as string;
    const manifest = await request(app)
      .get(`/manifest/${TOKEN_ID}`)
      .set("Wallet-Pass-Proof", encodeProof(acquireMessage))
      .set("Wallet-Pass-Signature", wrap1271(await keyholder.signMessage({ message: acquireMessage })));
    expect(manifest.status).toBe(200);
    expect(manifest.body.formats.apple).toContain("/passes/apple/");
  });
});

describe("a signature check that could not be taken", () => {
  /// A verifier standing in for an ERC-1271 or ERC-6492 check whose chain
  ///  read got no answer (`VerifierUnavailable`), or one that throws anything
  ///  else (a signature it cannot decode).
  function buildWith(throws: () => Error) {
    const config = defaultConfig({ manifestMode: "gated" });
    const clock = createClock();
    const chain = new FakeChainReader();
    const holder = newSigner();
    chain.setOwner(config.contract, TOKEN_ID, holder.address);
    const edition = getAddress("0x00000000000000000000000000000000000e1155");
    const app = createApp({
      config,
      nonces: createNonceStore(),
      verifier: {
        async verify() {
          throw throws();
        },
      },
      chain,
      passStore: createPassStore(config, clock.now),
      erc1155: {
        contract: edition,
        minimumHolding: 1n,
        reader: { head: async () => 1n, balanceOf: async () => 1n },
        passes: createAccountPassStore(config, clock.now),
      },
      now: clock.now,
    });
    return { app, config, holder };
  }

  /// One presentation on each route that takes a signed proof: /action, the
  ///  gated manifest, the rotate route and the ERC-1155 manifest.
  async function everyRoute(h: ReturnType<typeof buildWith>) {
    const { app, config, holder } = h;
    const message = await issueChallenge(app, holder, config.contract);
    const action = await submitAction(app, message, await holder.signMessage({ message }), config.contract);
    const gated = async (path: string, challengePath: string, method: "get" | "post" = "get") => {
      const c = await request(app).get(challengePath);
      expect(c.status).toBe(200);
      const m = c.body.message as string;
      return request(app)[method](path).set("Wallet-Pass-Proof", encodeProof(m)).set("Wallet-Pass-Signature", await holder.signMessage({ message: m }));
    };
    const manifest = await gated(`/manifest/${TOKEN_ID}`, `/manifest/${TOKEN_ID}/challenge?address=${holder.address}`);
    const rotate = await gated(`/manifest/${TOKEN_ID}/rotate`, `/manifest/${TOKEN_ID}/challenge?address=${holder.address}&action=rotate`, "post");
    const edition = await gated(`/erc1155/manifest/${TOKEN_ID}`, `/erc1155/manifest/${TOKEN_ID}/challenge?address=${holder.address}`);
    return [action, manifest, rotate, edition];
  }

  it("is read_failed (503, Retry-After) on /action, the gated manifest, the rotate route and the ERC-1155 manifest, never signature_invalid", async () => {
    for (const res of await everyRoute(buildWith(() => new VerifierUnavailable("the account's validation could not be read")))) {
      expect([res.status, res.body.error]).toEqual([503, "read_failed"]);
      expect(res.headers["retry-after"]).toBeDefined();
    }
  });

  it("is signature_invalid when the verifier throws for any other reason", async () => {
    for (const res of await everyRoute(buildWith(() => new Error("signature of the wrong length")))) {
      expect([res.status, res.body.error]).toEqual([401, "signature_invalid"]);
    }
  });
});

/// A request the server could not read never reaches a route, so no route
///  answers it. It is still a refusal of a challenge request, a manifest
///  request or a state-changing action, and is answered as one: JSON, a listed
///  code, and nothing of the server's own workings.
describe("a request the server could not read", () => {
  const POST_ROUTES = ["/challenge", "/action", `/manifest/${TOKEN_ID}/rotate`, "/links/some-capability"];

  // Some of these tests listen on the server's log: a test that fails must
  // not leave its listener in place for the next one.
  afterEach(() => {
    vi.restoreAllMocks();
  });

  function expectRefusal(res: request.Response) {
    expect([res.status, res.body]).toEqual([400, { error: "invalid_request" }]);
    expect(res.headers["content-type"]).toMatch(/^application\/json/);
    expect(res.text).not.toMatch(/node_modules|\bat \S+ \(/);
  }

  it("answers a body that is not JSON as invalid_request (400), as JSON and with no stack trace, on every POST route", async () => {
    const h = buildHarness({ manifestMode: "gated" });
    for (const route of POST_ROUTES) {
      expectRefusal(await request(h.app).post(route).set("Content-Type", "application/json").send("{not json"));
    }
  });

  it("answers a body over the size limit the same way", async () => {
    const h = buildHarness({ manifestMode: "gated" });
    for (const route of POST_ROUTES) {
      expectRefusal(await request(h.app).post(route).send({ message: "x".repeat(20_000), signature: "0x00" }));
    }
  });

  it("answers a path that does not decode the same way", async () => {
    const h = buildHarness({ manifestMode: "gated" });
    for (const route of ["/manifest/%E0%A4%A", "/manifest/%E0%A4%A/challenge", "/passes/apple/%E0%A4%A", "/links/%E0%A4%A"]) {
      expectRefusal(await request(h.app).get(route));
    }
  });

  it("answers every other body the parser refuses the same way, and logs none of them as a fault: a charset that is not UTF, a compressed body", async () => {
    const h = buildHarness({ manifestMode: "gated" });
    const logged = vi.spyOn(console, "error").mockImplementation(() => undefined);
    for (const route of POST_ROUTES) {
      expectRefusal(await request(h.app).post(route).set("Content-Type", "application/json; charset=iso-8859-1").send("{}"));
      // A compressed body is not accepted, whether or not it would inflate.
      expectRefusal(await request(h.app).post(route).set("Content-Type", "application/json").set("Content-Encoding", "gzip").send("{}"));
    }
    expect(logged).not.toHaveBeenCalled();
  });

  it("refuses a compressed request body as invalid_request (400), well formed or corrupt, and logs neither as a fault", async () => {
    const h = buildHarness({ manifestMode: "gated" });
    const logged = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const body = { account: newSigner().address, chainId: 1, contract: h.config.contract, tokenId: TOKEN_ID, action: ACTION };
    // The request as it stands, not compressed, is served.
    expect((await request(h.app).post("/challenge").send(body)).status).toBe(200);
    // The same request compressed, sent as the bytes they are.
    const zipped = gzipSync(Buffer.from(JSON.stringify(body), "utf8"));
    const gzipped = (bytes: Buffer) =>
      request(h.app)
        .post("/challenge")
        .set("Content-Type", "application/json")
        .set("Content-Encoding", "gzip")
        .serialize(() => bytes as unknown as string)
        .send(bytes);
    // Well formed: it would inflate to the request above. It is not inflated.
    expectRefusal(await gzipped(zipped));
    // Corrupt: cut short, and bytes that were never gzip.
    expectRefusal(await gzipped(zipped.subarray(0, zipped.length - 8)));
    expectRefusal(await gzipped(Buffer.from("these bytes are not gzip", "utf8")));
    expect(logged).not.toHaveBeenCalled();
  });

  it("tells a body the parser refused by its type alone, and by exactly the six types it documents for one", async () => {
    const logged = vi.spyOn(console, "error").mockImplementation(() => undefined);
    // The parser's own errors, as it documents them. Two of the six cannot be
    // raised through this test's client (a body whose length is not its
    // Content-Length, a client that gives up mid-body), so each is handed to
    // the last handler as the parser hands it on: an error with that type.
    const documented: Array<[string, number]> = [
      ["entity.parse.failed", 400],
      ["entity.too.large", 413],
      ["charset.unsupported", 415],
      ["encoding.unsupported", 415],
      ["request.size.invalid", 400],
      ["request.aborted", 400],
    ];
    for (const [type, status] of documented) {
      const nonces = createNonceStore();
      const h = buildHarness(
        { manifestMode: "gated" },
        {
          nonces: {
            ...nonces,
            issue: () => {
              throw Object.assign(new Error(type), { type, status });
            },
          },
        },
      );
      expectRefusal(await request(h.app).get(`/manifest/${TOKEN_ID}/challenge?address=${newSigner().address}`));
    }
    expect(logged).not.toHaveBeenCalled();
  });

  it("answers the parser's four other documented types as the server's own fault: none of them is a caller's doing here", async () => {
    const logged = vi.spyOn(console, "error").mockImplementation(() => undefined);
    // Two belong to an option and to a parser this server does not use, and
    // two say the server itself mishandled the request's stream.
    const others: Array<[string, number]> = [
      ["entity.verify.failed", 403],
      ["parameters.too.many", 413],
      ["stream.encoding.set", 500],
      ["stream.not.readable", 500],
    ];
    for (const [type, status] of others) {
      const nonces = createNonceStore();
      const h = buildHarness(
        { manifestMode: "gated" },
        {
          nonces: {
            ...nonces,
            issue: () => {
              throw Object.assign(new Error(type), { type, status });
            },
          },
        },
      );
      const res = await request(h.app).get(`/manifest/${TOKEN_ID}/challenge?address=${newSigner().address}`);
      expect([type, res.status, res.body]).toEqual([type, 500, { error: "internal_error" }]);
    }
    expect(logged).toHaveBeenCalledTimes(others.length);
  });

  it("answers an error a collaborator threw as internal_error and logs it, whatever marks it carries: a type and a 4xx status, or a URIError", async () => {
    const logged = vi.spyOn(console, "error").mockImplementation(() => undefined);
    // Neither is Express refusing the request: the first only looks like one
    // of the body parser's errors, the second like the router's.
    const thrown = [Object.assign(new Error("upstream said no"), { type: "invalid-json", status: 404 }), new URIError("URI malformed")];
    for (const error of thrown) {
      const nonces = createNonceStore();
      const h = buildHarness(
        { manifestMode: "gated" },
        {
          nonces: {
            ...nonces,
            issue: () => {
              throw error;
            },
          },
        },
      );
      const res = await request(h.app).get(`/manifest/${TOKEN_ID}/challenge?address=${newSigner().address}`);
      expect([res.status, res.body]).toEqual([500, { error: "internal_error" }]);
      expect(res.headers["content-type"]).toMatch(/^application\/json/);
    }
    expect(logged.mock.calls.map(([error]) => error)).toEqual(thrown);
  });

  it("answers a route that throws as internal_error (500), as JSON and with no stack trace, and says so on the server's own log", async () => {
    const h = buildHarness({ manifestMode: "public" });
    h.chain.setOwner(h.config.contract, TOKEN_ID, newSigner().address);
    const logged = vi.spyOn(console, "error").mockImplementation(() => undefined);
    // The second error carries a status of its own, as an RPC library's does
    // for the answer it got: that is not the caller's request being malformed.
    const thrown = [new Error("the pass store is down"), Object.assign(new Error("the pass store is down"), { status: 429 })];
    for (const error of thrown) {
      vi.spyOn(h.passStore, "getManifest").mockImplementation(() => {
        throw error;
      });
      const res = await request(h.app).get(`/manifest/${TOKEN_ID}`);
      expect([res.status, res.body]).toEqual([500, { error: "internal_error" }]);
      expect(res.headers["content-type"]).toMatch(/^application\/json/);
      expect(res.text).not.toMatch(/pass store is down|node_modules/);
    }
    expect(logged.mock.calls.map(([error]) => error)).toEqual(thrown);
    logged.mockRestore();
  });
});
