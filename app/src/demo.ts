import dotenv from "dotenv";
import path from "path";
import {
  Address,
  Keypair,
  Operation,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import {
  NETWORK_PASSPHRASE,
  TESTNET_RPC,
  getVaultStatus,
  hexToBytes,
  signVaultAuthEntry,
} from "./signer.js";
import { startServer } from "./server.js";

dotenv.config({ path: path.resolve(process.cwd(), "../.env") });

function getAuthEntryAddress(entry: any): string | null {
  const cred =
    typeof entry.credentials === "function"
      ? entry.credentials()
      : entry.credentials;
  if (!cred) return null;

  if (cred.type === "sorobanCredentialsAddressV2" && cred.addressV2?.address) {
    return Address.fromScAddress(cred.addressV2.address).toString();
  }
  if (cred.type === "sorobanCredentialsAddress" && cred.address?.address) {
    return cred.address.address.toString();
  }
  if (typeof cred.switch === "function") {
    const sw = cred.switch().name;
    if (sw === "sorobanCredentialsAddress") {
      return Address.fromScAddress(cred.address().address()).toString();
    }
  }
  return null;
}

/**
 * 1. Simulates the unauthenticated contract call to discover required auth entries.
 * 2. Signs the vault's auth entry (AgentEd25519 or OwnerMlDsa44).
 * 3. Rebuilds the transaction with `Operation.invokeContractFunction({ ..., auth })`
 *    and simulates again so Soroban meters __check_auth CPU & storage writes.
 */
async function buildAndSignVaultTx(
  server: rpc.Server,
  sourceAccount: any,
  contractId: string,
  fnName: string,
  args: xdr.ScVal[],
  vaultId: string,
  mode: "agent" | "owner",
  secretKeyHex: string,
  feePayer: Keypair
) {
  const unsignedTx = new TransactionBuilder(sourceAccount, {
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

  // Rebuild with the signed auth entries attached directly to the operation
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
    console.error(
      "DIAGNOSTIC EVENTS:",
      JSON.stringify((signedSim as any).events, null, 2)
    );
    throw new Error(`Signed __check_auth simulation failed: ${signedSim.error}`);
  }

  const finalTx = rpc.assembleTransaction(signedUnsignedTx, signedSim).build();
  finalTx.sign(feePayer);
  return finalTx;
}

async function waitForTx(server: rpc.Server, hash: string) {
  let res = await server.getTransaction(hash);
  while (res.status === rpc.Api.GetTransactionStatus.NOT_FOUND) {
    await new Promise((r) => setTimeout(r, 1500));
    res = await server.getTransaction(hash);
  }
  return res;
}

async function main() {
  const server = new rpc.Server(TESTNET_RPC);
  const deployerKeypair = Keypair.fromSecret(
    process.env.DEPLOYER_SECRET_KEY!.trim()
  );
  const vaultId = process.env.VAULT_CONTRACT_ID!.trim();
  const usdcId = process.env.USDC_CONTRACT_ID!.trim();
  const merchantAddr = process.env.MERCHANT_ADDRESS!.trim();
  const agentSkHex = process.env.AGENT_ED_SK_HEX!.trim();
  const agentPkHex = process.env.AGENT_ED_PK_HEX!.trim();
  const ownerMlDsaSkHex = process.env.OWNER_ML_DSA_SK_HEX!.trim();

  const httpServer = await startServer(4020);
  const explorerBase = ["https://stellar", "expert/explorer/testnet/tx"].join(
    "."
  );

  try {
    console.log("\n--- Step 1: Agent requests protected x402 resource ---");
    const initialRes = await fetch("http://localhost:4020/api/premium-insight");
    console.log("HTTP Status:", initialRes.status);
    const challenge = await initialRes.json();
    console.log("402 Challenge:", JSON.stringify(challenge, null, 2));

    const requirement = challenge.accepts[0];
    const amount = BigInt(requirement.maxAmountRequired);

    console.log("\n--- Step 2: Agent signs payment via Vault (Ed25519) ---");
    const sourceAccount = await server.getAccount(deployerKeypair.publicKey());

    const signedTransferTx = await buildAndSignVaultTx(
      server,
      sourceAccount,
      usdcId,
      "transfer",
      [
        new Address(vaultId).toScVal(),
        new Address(merchantAddr).toScVal(),
        nativeToScVal(amount, { type: "i128" }),
      ],
      vaultId,
      "agent",
      agentSkHex,
      deployerKeypair
    );

    const sendRes = await server.sendTransaction(signedTransferTx);
    console.log("Submitted Tx Hash:", sendRes.hash);

    const txResult = await waitForTx(server, sendRes.hash);
    console.log("Settlement Status:", txResult.status);
    console.log("Explorer URL:", `${explorerBase}/${sendRes.hash}`);

    console.log("\n--- Step 3: Agent retries x402 API with X-PAYMENT proof ---");
    const paidRes = await fetch("http://localhost:4020/api/premium-insight", {
      headers: { "X-PAYMENT": sendRes.hash },
    });
    console.log("HTTP Status:", paidRes.status);
    console.log("Unlocked Payload:", await paidRes.json());

    console.log(
      "\n--- Step 4: Owner updates policy via ML-DSA-44 (Post-Quantum) ---"
    );
    const freshAccount = await server.getAccount(deployerKeypair.publicKey());

    const signedPolicyTx = await buildAndSignVaultTx(
      server,
      freshAccount,
      vaultId,
      "update_policy",
      [
        nativeToScVal(Buffer.from(hexToBytes(agentPkHex)), { type: "bytes" }),
        nativeToScVal(5_000_000n, { type: "i128" }),
        nativeToScVal(20_000_000n, { type: "i128" }),
        nativeToScVal(false, { type: "bool" }),
      ],
      vaultId,
      "owner",
      ownerMlDsaSkHex,
      deployerKeypair
    );

    const policySend = await server.sendTransaction(signedPolicyTx);
    console.log("Submitted Policy Tx Hash:", policySend.hash);

    const policyRes = await waitForTx(server, policySend.hash);
    console.log("ML-DSA-44 Policy Update Status:", policyRes.status);
    console.log("Explorer URL:", `${explorerBase}/${policySend.hash}`);

    const statusScVal = await getVaultStatus(
      server,
      vaultId,
      deployerKeypair.publicKey()
    );
    if (statusScVal) {
      console.log("Updated Vault Status:", scValToNative(statusScVal));
    }
  } finally {
    httpServer.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
