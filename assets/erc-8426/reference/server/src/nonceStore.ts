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
///  lifetime, and the sweep stops at the first live nonce (`expiringMap`).
///  `nowMs` is the server's clock; it defaults to the wall clock.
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

/// A map whose entries expire, swept of the expired ones. Entries are kept in
///  the order they were written, so while each is written to expire no
///  earlier than the one before it (a constant lifetime on a clock that does
///  not go back), the expired ones are all at the front and a sweep stops at
///  the first live one: a flood of writes costs work in proportion to the
///  entries it adds and drops, not to the entries held. An entry written out
///  of that order turns the early stop off, and the sweeps look at every
///  entry until the ones left are in order again, so an expiry out of order
///  is never kept past its time nor dropped before it.
export interface ExpiringMap<V> {
  /// Write an entry. A key written again moves to the back.
  set(key: string, value: V): void;
  /// Drop every entry expired at `nowMs`.
  sweep(nowMs: number): void;
}

export function expiringMap<V>(entries: Map<string, V>, expiryOf: (value: V) => number): ExpiringMap<V> {
  let inOrder = true;
  // The latest expiry among the entries, which is the back one's while they
  // are in order.
  let latest = -Infinity;
  return {
    set(key, value) {
      entries.delete(key);
      const expiry = expiryOf(value);
      if (expiry < latest) {
        inOrder = false;
      }
      latest = Math.max(latest, expiry);
      entries.set(key, value);
    },
    sweep(nowMs) {
      if (inOrder) {
        for (const [key, value] of entries) {
          if (nowMs < expiryOf(value)) {
            return;
          }
          entries.delete(key);
        }
        latest = -Infinity;
        return;
      }
      let before = -Infinity;
      let ordered = true;
      for (const [key, value] of entries) {
        const expiry = expiryOf(value);
        if (nowMs >= expiry) {
          entries.delete(key);
        } else {
          ordered = ordered && expiry >= before;
          before = Math.max(before, expiry);
        }
      }
      inOrder = ordered;
      latest = before;
    },
  };
}

export function createNonceStore(): NonceStore {
  const expiries = new Map<string, number>();
  const expiring = expiringMap(expiries, (expiry) => expiry);

  return {
    issue(nonce, expiresAtMs, nowMs = Date.now()) {
      expiring.sweep(nowMs);
      expiring.set(nonce, expiresAtMs);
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
