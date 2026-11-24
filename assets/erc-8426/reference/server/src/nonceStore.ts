/// A single-use nonce store with expiry.
///
///  The standard requires the challenge nonce to be "single-use" and "issued by
///  the verifier": both properties live here. `issue` records a fresh nonce
///  with an expiry; `consume` returns true at most once per nonce and only
///  while it is unexpired. Because Node runs this on one thread, the
///  check-and-delete inside `consume` cannot interleave with another request,
///  so a replayed nonce arriving concurrently still sees at most one success.
///
///  The challenge endpoints issue a nonce to anyone who asks, so every `issue`
///  also drops the nonces that have expired, as the mint store does with its
///  challenges: the store holds no more than were issued within one nonce
///  lifetime. `nowMs` is the server's clock; it defaults to the wall clock.
///
///  This is a reference simplification. A production verifier would back the
///  same interface with a shared store (for example Redis with per-key TTL and
///  an atomic GETDEL) so single-use holds across many server instances.
export interface NonceStore {
  issue(nonce: string, expiresAtMs: number, nowMs?: number): void;
  consume(nonce: string, nowMs: number): boolean;
  /// How many nonces the store holds.
  held(): number;
}

export function createNonceStore(): NonceStore {
  const expiries = new Map<string, number>();

  return {
    issue(nonce, expiresAtMs, nowMs = Date.now()) {
      for (const [issued, expiry] of expiries) {
        if (nowMs >= expiry) {
          expiries.delete(issued);
        }
      }
      expiries.set(nonce, expiresAtMs);
    },

    held() {
      return expiries.size;
    },

    consume(nonce, nowMs) {
      const expiresAtMs = expiries.get(nonce);
      if (expiresAtMs === undefined) {
        return false;
      }
      // Delete first so the nonce is spent whether or not it was still valid;
      // a spent-but-expired nonce is never resurrected.
      expiries.delete(nonce);
      return nowMs < expiresAtMs;
    },
  };
}
