import {
  Address,
  Keypair,
  Operation,
  Transaction,
  TransactionBuilder,
  rpc,
  xdr,
} from "@stellar/stellar-sdk";
import { NETWORK_PASSPHRASE, signVaultAuthEntry } from "./signer.js";

export function getAuthEntryAddress(entry: any): string | null {
  const cred =
    typeof entry.credentials === "function"
      ? entry.credentials()
      : entry.credentials;
  if (!cred) return null;

  if (cred.type === "sorobanCredentialsAddressV2" && cred.addressV2?.address) {
    return Address.fromScAddress(cred.addressV2.address).toString();
  }
  if (cred.type === "sorobanCredentialsAddress" && cred.address?.address) {
    return Address.fromScAddress(cred.address.address).toString();
  }
  if (typeof cred.switch === "function") {
    const sw = cred.switch().name;
    if (sw === "sorobanCredentialsAddress") {
      return Address.fromScAddress(cred.address().address()).toString();
    }
  }
  return null;
}

export async function buildAndSignVaultTx(
  server: rpc.Server,
  contractId: string,
  fnName: string,
  args: xdr.ScVal[],
  vaultId: string,
  mode: "agent" | "owner",
  secretKeyHex: string,
  feePayer: Keypair
): Promise<Transaction> {
  const initialAcc = await server.getAccount(feePayer.publicKey());
  const unsignedTx = new TransactionBuilder(initialAcc, {
    fee: "100000",
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(
      Operation.invokeContractFunction({
        contract: contractId,
        function: fnName,
        args,
      })
    )
    .setTimeout(60)
    .build();

  const initialSim = await server.simulateTransaction(unsignedTx);
  if (rpc.Api.isSimulationError(initialSim)) {
    throw new Error(`Initial simulation failed: ${initialSim.error}`);
  }

  const latestLedger = await server.getLatestLedger();
  const validUntil = latestLedger.sequence + 100;

  const simAuth: any[] = (initialSim as any).result?.auth || [];
  const signedAuth = await Promise.all(
    simAuth.map(async (entry) => {
      if (getAuthEntryAddress(entry) === vaultId) {
        return signVaultAuthEntry(entry, validUntil, mode, secretKeyHex);
      }
      return entry;
    })
  );

  const freshAccount = await server.getAccount(feePayer.publicKey());
  const signedUnsignedTx = new TransactionBuilder(freshAccount, {
    fee: "100000",
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(
      Operation.invokeContractFunction({
        contract: contractId,
        function: fnName,
        args,
        auth: signedAuth,
      })
    )
    .setTimeout(60)
    .build();

  const signedSim = await server.simulateTransaction(signedUnsignedTx);
  if (rpc.Api.isSimulationError(signedSim)) {
    const events = JSON.stringify((signedSim as any).events || []);
    throw new Error(
      `Vault __check_auth rejected transaction: ${signedSim.error} | ${events}`
    );
  }

  const finalTx = rpc.assembleTransaction(signedUnsignedTx, signedSim).build();
  finalTx.sign(feePayer);
  return finalTx;
}

export async function waitForTx(server: rpc.Server, hash: string) {
  let res = await server.getTransaction(hash);
  while (res.status === rpc.Api.GetTransactionStatus.NOT_FOUND) {
    await new Promise((r) => setTimeout(r, 1500));
    res = await server.getTransaction(hash);
  }
  return res;
}
