import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import * as StellarSdk from "@stellar/stellar-sdk";
import {
  Account,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  authorizeEntry,
  nativeToScVal,
  rpc,
  xdr,
} from "@stellar/stellar-sdk";

const RPC_HOST = ["soroban-testnet", "stellar", "org"].join(".");
export const TESTNET_RPC = `https://${RPC_HOST}`;
export const NETWORK_PASSPHRASE = Networks.TESTNET;
const PQ_CONTEXT = new TextEncoder().encode("PQ402_GUARD_V1");

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  return Uint8Array.from(Buffer.from(clean, "hex"));
}

export async function signVaultAuthEntry(
  entry: any,
  validUntilLedgerSeq: number,
  mode: "agent" | "owner",
  secretKeyHex: string
): Promise<any> {
  const isRawXdr = entry instanceof xdr.SorobanAuthorizationEntry;
  const xdrEntry = isRawXdr
    ? entry
    : xdr.SorobanAuthorizationEntry.fromXDR(entry.toXDR());

  const signedXdr = await authorizeEntry(
    xdrEntry,
    async (preimage: xdr.HashIdPreimage) => {
      const payloadHash = Buffer.from(
        await crypto.subtle.digest("SHA-256", preimage.toXDR())
      );
      const skBytes = hexToBytes(secretKeyHex);

      if (mode === "agent") {
        const sigBytes = Keypair.fromRawEd25519Seed(Buffer.from(skBytes)).sign(
          payloadHash
        );
        return {
          signatureScVal: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("AgentEd25519"),
            nativeToScVal(Buffer.from(sigBytes), { type: "bytes" }),
          ]),
        };
      } else {
        const expandedSk =
          skBytes.length === 32 ? ml_dsa44.keygen(skBytes).secretKey : skBytes;
        const sigBytes = ml_dsa44.sign(payloadHash, expandedSk, {
          context: PQ_CONTEXT,
        });
        return {
          signatureScVal: xdr.ScVal.scvVec([
            xdr.ScVal.scvSymbol("OwnerMlDsa44"),
            nativeToScVal(Buffer.from(sigBytes), { type: "bytes" }),
          ]),
        };
      }
    },
    validUntilLedgerSeq,
    NETWORK_PASSPHRASE
  );

  const SdkAuthEntry = (StellarSdk as any).SorobanAuthorizationEntry;
  if (!isRawXdr && SdkAuthEntry && typeof SdkAuthEntry.fromXDR === "function") {
    return SdkAuthEntry.fromXDR(signedXdr.toXDR());
  }
  return signedXdr;
}

export async function getVaultStatus(
  server: rpc.Server,
  vaultId: string,
  callerPubKey: string
) {
  const dummyAccount = new Account(callerPubKey, "0");
  const contract = new Contract(vaultId);
  const tx = new TransactionBuilder(dummyAccount, {
    fee: "100",
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call("get_status"))
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`get_status simulation failed: ${sim.error}`);
  }
  return sim.result?.retval;
}
