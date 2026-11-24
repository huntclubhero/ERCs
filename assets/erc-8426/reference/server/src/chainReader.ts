import { getAddress, type Address, type PublicClient } from "viem";

/// Reads current on-chain ownership.
///
///  The standard requires "a fresh on-chain read of ownership ... at the time
///  of the request, not at pass issuance and not at URL minting". Isolating
///  that read behind an interface keeps the authorization logic honest: it can
///  only ever ask for ownership now, and tests can flip the answer between
///  challenge issuance and action to exercise the transfer window.
export interface ChainReader {
  /// The current owner, or null when the token has no owner (never minted, or
  ///  burned). A reader MUST throw only when it could not obtain an answer (an
  ///  RPC failure), so that the verifier can tell "not entitled" from "unknown".
  ///
  ///  With `block`, the read is taken at that block and at no other: the
  ///  caller has just asked the node for its newest block and reads there, so
  ///  that it knows how new the answer is (First issuance at mint needs a
  ///  read "at a block no older than the block that holds the mint"). A node
  ///  that cannot answer for that block throws.
  ownerOf(contract: Address, tokenId: string, block?: bigint): Promise<Address | null>;
  /// The newest block the node has; never a `safe` or `finalized` block. A
  ///  reader that offers it lets a pass be dated with the block of the read
  ///  that admitted its account, and lets a later read say whether it is
  ///  older than that (see `readOwner`). Gated acquisition requires the
  ///  issuer to keep that block, so a gated deployment uses a reader that
  ///  offers it, as `publicClientChainReader` does. A reader without it still
  ///  gives the fresh read and cannot date it: what it issues holds no block,
  ///  and a claim by another account is then served rather than compared.
  head?(): Promise<bigint>;
}

/// The fresh ownership read, dated where the reader can date it: the head is
///  named, the owner is read at it, and the one answer says both who owns the
///  token and how new that answer is. Throws when the read could not be taken.
export async function readOwner(chain: ChainReader, contract: Address, tokenId: string): Promise<{ owner: Address | null; block?: bigint }> {
  if (!chain.head) {
    return { owner: await chain.ownerOf(contract, tokenId) };
  }
  const block = await chain.head();
  return { owner: await chain.ownerOf(contract, tokenId, block), block };
}

/// Whether an error from a viem call says that the node executed the call and
///  the Contract reverted. That is an answer. Everything else a node or a
///  transport can say (an internal error, a timeout, a rate limit, a block it
///  does not have, no answer at all) is a read that could not be taken, and
///  must never be read as one.
///
///  It goes by what nodes say, not by the class viem wraps it in: viem files
///  every JSON-RPC error -32603 under its "contract reverted" class, and a
///  provider's "Internal error" or "upstream request timeout" arrives as
///  -32603. A revert is error code 3, or a message that says so.
export function isRevert(error: unknown): boolean {
  for (let e: unknown = error; e instanceof Error; e = e.cause) {
    if ((e as { code?: unknown }).code === 3) {
      return true;
    }
    // The node's own words: the innermost message.
    if (!(e.cause instanceof Error) && /revert/i.test(e.message)) {
      return true;
    }
  }
  return false;
}

/// Reads the newest block and an ERC-1155 balance at a named block.
///
///  The ERC-1155 binding's entitlement is a balance, and a pass issued under
///  it is dated with the block at which its account was read as entitled.
///  Both come from one read: the head is named, then the balance is read at
///  it. A loss of entitlement is acted on only when it is read at a block at
///  or after that date, which is what keeps a node that answers from the past
///  from retiring a live pass.
export interface BalanceReader {
  /// The newest block the node has. Never a `safe` or `finalized` block.
  head(): Promise<bigint>;
  /// `balanceOf(account, id)` at exactly `block`. Throws when the node cannot
  ///  answer for that block (it has not reached it, or no longer keeps it).
  balanceOf(contract: Address, account: Address, id: string, block: bigint): Promise<bigint>;
}

const OWNER_OF_ABI = [
  {
    type: "function",
    name: "ownerOf",
    stateMutability: "view",
    inputs: [{ name: "tokenId", type: "uint256" }],
    outputs: [{ name: "owner", type: "address" }],
  },
] as const;

/// Production reader: call ERC-721 `ownerOf` through a viem public client.
///
///  The read SHOULD be taken at the latest block and SHOULD NOT be taken at
///  the safe or finalized block, whose lag would let a sold token keep acting
///  for the seller (see the standard's Security Considerations on read
///  freshness and reorganizations). viem's readContract reads at the latest
///  block by default; the RPC endpoint behind the client is the operator's.
export function publicClientChainReader(client: PublicClient): ChainReader {
  return {
    head() {
      return client.getBlockNumber({ cacheTime: 0 });
    },

    async ownerOf(contract, tokenId, block) {
      try {
        const owner = await client.readContract({
          address: contract,
          abi: OWNER_OF_ABI,
          functionName: "ownerOf",
          args: [BigInt(tokenId)],
          ...(block === undefined ? {} : { blockNumber: block }),
        });
        return getAddress(owner);
      } catch (error) {
        // ERC-721 `ownerOf` reverts for a token that does not exist: that is
        // an answer (no owner), not a failed read. Anything else (transport,
        // timeout, a node that could not serve the call) is rethrown so the
        // verifier refuses as retryable rather than as "not the owner".
        if (isRevert(error)) {
          return null;
        }
        throw error;
      }
    },
  };
}

const BALANCE_OF_ABI = [
  {
    type: "function",
    name: "balanceOf",
    stateMutability: "view",
    inputs: [
      { name: "account", type: "address" },
      { name: "id", type: "uint256" },
    ],
    outputs: [{ name: "balance", type: "uint256" }],
  },
] as const;

/// Production balance reader: ERC-1155 `balanceOf` through a viem public
///  client, at the block number the client just reported as its newest.
export function publicClientBalanceReader(client: PublicClient): BalanceReader {
  return {
    head() {
      return client.getBlockNumber({ cacheTime: 0 });
    },
    balanceOf(contract, account, id, block) {
      return client.readContract({
        address: contract,
        abi: BALANCE_OF_ABI,
        functionName: "balanceOf",
        args: [account, BigInt(id)],
        blockNumber: block,
      });
    },
  };
}
