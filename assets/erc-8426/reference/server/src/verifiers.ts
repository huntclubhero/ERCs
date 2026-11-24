import {
  encodeDeployData,
  erc6492SignatureValidatorAbi,
  erc6492SignatureValidatorByteCode,
  hashMessage,
  hexToBigInt,
  isAddressEqual,
  recoverMessageAddress,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";

import { isRevert } from "./chainReader.js";

/// Verifies that `signature` is a valid signature of `message` by `address`.
///
///  This is an interface so the caller chooses how much of the account model to
///  support. The standard's authorization section calls for verifying the
///  control proof for externally owned accounts and contract accounts alike,
///  "as with contract account signatures verified per ERC-1271". A production
///  server injects the public-client verifier below, which does exactly that.
///  Tests inject the EOA-only verifier so they need no chain.
///
///  `signature` is any hex string; the handlers check only that it is hex. An
///  EOA signature is exactly 65 bytes (132 hex characters), but an ERC-1271
///  contract-account signature may be longer, so the length is left for the
///  verifier to judge. A verifier MAY throw on a signature it cannot decode;
///  `authorize` treats a throw as a signature that did not verify.
///
///  One throw is different: `VerifierUnavailable` says the check could not be
///  taken at all (the chain read behind an ERC-1271 validation failed). That
///  is no verdict on the signature. The mint endpoint, where the nonce is not
///  yet spent at this point, answers it as `read_failed` and leaves the proof
///  good.
export interface SignatureVerifier {
  verify(input: { address: Address; message: string; signature: Hex }): Promise<boolean>;
}

export class VerifierUnavailable extends Error {
  constructor(message: string) {
    super(message);
    this.name = "VerifierUnavailable";
  }
}

/// EOA-only verifier: recover the signer from an ERC-191 personal-signed
///  message and compare. Offline and dependency-free, which is why the tests
///  use it. It cannot validate ERC-1271 contract-account signatures, because
///  those require a chain call to the account's `isValidSignature`.
export function eoaSignatureVerifier(): SignatureVerifier {
  return {
    async verify({ address, message, signature }) {
      const recovered = await recoverMessageAddress({ message, signature });
      return isAddressEqual(recovered, address);
    },
  };
}

/// Production verifier, for every account type the standard names.
///
///  First the key: a signature the claimed account's own key produced is
///  accepted by recovery, with no chain call. That covers an externally owned
///  account, and one whose code is an EIP-7702 delegation.
///
///  Otherwise the chain is asked once, through the ERC-6492 validator run as
///  a deployless `eth_call`: it validates per ERC-1271 for a deployed
///  contract account and per ERC-6492 for a counterfactual one, and answers a
///  single byte. That call is made here, and not through viem's
///  `verifyMessage`, because `verifyMessage` answers false when the call gets
///  no answer, and "the node did not answer" must not be told to a holder as
///  "your signature is wrong": a chain that answered no is `false`, a call
///  that reverted is `false`, and anything else is `VerifierUnavailable`.
export function publicClientSignatureVerifier(client: PublicClient): SignatureVerifier {
  return {
    async verify({ address, message, signature }) {
      try {
        if (isAddressEqual(await recoverMessageAddress({ message, signature }), address)) {
          return true;
        }
      } catch {
        // Not a signature a key produces; the chain decides.
      }
      const data = encodeDeployData({
        abi: erc6492SignatureValidatorAbi,
        bytecode: erc6492SignatureValidatorByteCode,
        args: [address, hashMessage(message), signature],
      });
      let answer: Hex | undefined;
      try {
        answer = (await client.call({ data })).data;
      } catch (error) {
        if (isRevert(error)) {
          return false;
        }
        throw new VerifierUnavailable("the signature check could not be taken");
      }
      return answer !== undefined && hexToBigInt(answer) === 1n;
    },
  };
}
