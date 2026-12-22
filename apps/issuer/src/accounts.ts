import {
  hashMessage,
  hashTypedData,
  keccak256,
  serializeTransaction,
  type Address,
  type LocalAccount,
} from "viem";
import { toAccount } from "viem/accounts";
import { toSignatureHex, type DigestSigner } from "./signers.js";

export async function accountFromSigner(signer: DigestSigner): Promise<LocalAccount> {
  const address: Address = await signer.getAddress();
  return toAccount({
    address,
    async signMessage({ message }) {
      return toSignatureHex(await signer.signDigest(hashMessage(message)));
    },
    async signTypedData(typedData) {
      return toSignatureHex(await signer.signDigest(hashTypedData(typedData)));
    },
    async signTransaction(transaction, options) {
      const serializer = options?.serializer ?? serializeTransaction;
      const sig = await signer.signDigest(keccak256(await serializer(transaction)));
      return serializer(transaction, sig);
    },
  });
}
