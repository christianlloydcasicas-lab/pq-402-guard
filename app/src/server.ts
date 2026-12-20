import express from "express";
import path from "path";
import { fileURLToPath } from "url";
import dotenv from "dotenv";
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

const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(__dirname, "../../.env") });

const PRICE_STROOPS = "250000";

function getAuthEntryAddress(entry: any): string | null {
  const cred = typeof entry.credentials === "function" ? entry.credentials() : entry.credentials;
  if (cred?.type === "sorobanCredentialsAddressV2" && cred.addressV2?.address) {
    return Address.fromScAddress(cred.addressV2.address).toString();
  }
  if (cred?.type === "sorobanCredentialsAddress" && cred.address?.address) {
    return Address.fromScAddress(cred.address.address).toString();
  }
  return null;
}

async function submitVaultTx(
  server: rpc.Server,
  contractId: string,
  fnName: string,
  args: xdr.ScVal[],
  vaultId: string,
  mode: "agent" | "owner",
  secretKeyHex: string,
  feePayer: Keypair
) {
  const acc1 = await server.getAccount(feePayer.publicKey());
  const rawTx = new TransactionBuilder(acc1, { fee: "100000", networkPassphrase: NETWORK_PASSPHRASE })
    .addOperation(Operation.invokeContractFunction({ contract: contractId, function: fnName, args }))
    .setTimeout(60)
    .build();

  const sim1 = await server.simulateTransaction(rawTx);
  if (rpc.Api.isSimulationError(sim1)) throw new Error(sim1.error);

  const ledger = await server.getLatestLedger();
  const simAuth: any[] = (sim1 as any).result?.auth || [];
  const signedAuth = await Promise.all(
    simAuth.map(async (entry) =>
      getAuthEntryAddress(entry) === vaultId
        ? signVaultAuthEntry(entry, ledger.sequence + 100, mode, secretKeyHex)
        : entry
    )
  );

  const acc2 = await server.getAccount(feePayer.publicKey());
  const signedUnsigned = new TransactionBuilder(acc2, { fee: "100000", networkPassphrase: NETWORK_PASSPHRASE })
    .addOperation(Operation.invokeContractFunction({ contract: contractId, function: fnName, args, auth: signedAuth }))
    .setTimeout(60)
    .build();

  const sim2 = await server.simulateTransaction(signedUnsigned);
  if (rpc.Api.isSimulationError(sim2)) throw new Error(sim2.error);

  const finalTx = rpc.assembleTransaction(signedUnsigned, sim2).build();
  finalTx.sign(feePayer);
  const sent = await server.sendTransaction(finalTx);

  let res = await server.getTransaction(sent.hash);
  while (res.status === rpc.Api.GetTransactionStatus.NOT_FOUND) {
    await new Promise((r) => setTimeout(r, 1500));
    res = await server.getTransaction(sent.hash);
  }
  return { hash: sent.hash, status: res.status };
}

export function startServer(port = 4020) {
  const app = express();
  app.use(express.json());
  app.use(express.static(path.resolve(__dirname, "../public")));

  const server = new rpc.Server(TESTNET_RPC);
  const deployer = Keypair.fromSecret(process.env.DEPLOYER_SECRET_KEY!.trim());
  const vaultId = process.env.VAULT_CONTRACT_ID!.trim();
  const usdcId = process.env.USDC_CONTRACT_ID!.trim();
  const merchantAddr = process.env.MERCHANT_ADDRESS!.trim();

  app.get("/api/premium-insight", async (req, res) => {
    const txHash = req.header("X-PAYMENT");
    if (!txHash) {
      return res.status(402).json({
        x402Version: 1,
        error: "Payment Required",
        accepts: [{
          scheme: "exact",
          network: "stellar-testnet",
          asset: usdcId,
          payTo: merchantAddr,
          maxAmountRequired: PRICE_STROOPS,
          resource: "/api/premium-insight",
          description: "Post-Quantum Guarded Agent Intelligence Feed",
        }],
      });
    }
    const txInfo = await server.getTransaction(txHash);
    if (txInfo.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
      return res.status(402).json({ error: "Transaction not confirmed", status: txInfo.status });
    }
    return res.json({
      status: "unlocked",
      settledTx: txHash,
      data: { signal: "PQ-402 Guard verified agent spend within policy.", timestamp: new Date().toISOString() },
    });
  });

  app.get("/api/vault-status", async (_req, res) => {
    try {
      const raw = await getVaultStatus(server, vaultId, deployer.publicKey());
      const [policy, spent] = scValToNative(raw!);
      res.json({
        vaultId,
        perCallLimit: policy.per_call_limit.toString(),
        dailyLimit: policy.daily_limit.toString(),
        dailySpent: spent.toString(),
        paused: policy.paused,
      });
    } catch (e: any) {
      res.status(500).json({ error: e.message });
    }
  });

  app.post("/api/demo/agent-pay", async (req, res) => {
    try {
      const amount = BigInt(req.body?.amountStroops || PRICE_STROOPS);
      const tx = await submitVaultTx(
        server,
        usdcId,
        "transfer",
        [new Address(vaultId).toScVal(), new Address(merchantAddr).toScVal(), nativeToScVal(amount, { type: "i128" })],
        vaultId,
        "agent",
        process.env.AGENT_ED_SK_HEX!.trim(),
        deployer
      );
      const apiRes = await fetch(`http://localhost:${port}/api/premium-insight`, {
        headers: { "X-PAYMENT": tx.hash },
      });
      res.json({ tx, apiStatus: apiRes.status, apiBody: await apiRes.json() });
    } catch (e: any) {
      res.status(400).json({ blocked: true, error: e.message });
    }
  });

  app.post("/api/demo/owner-update", async (req, res) => {
    try {
      const perCall = BigInt(req.body?.perCallLimit || "5000000");
      const daily = BigInt(req.body?.dailyLimit || "20000000");
      const paused = Boolean(req.body?.paused);
      const tx = await submitVaultTx(
        server,
        vaultId,
        "update_policy",
        [
          nativeToScVal(Buffer.from(hexToBytes(process.env.AGENT_ED_PK_HEX!.trim())), { type: "bytes" }),
          nativeToScVal(perCall, { type: "i128" }),
          nativeToScVal(daily, { type: "i128" }),
          nativeToScVal(paused, { type: "bool" }),
        ],
        vaultId,
        "owner",
        process.env.OWNER_ML_DSA_SK_HEX!.trim(),
        deployer
      );
      res.json({ tx });
    } catch (e: any) {
      res.status(400).json({ error: e.message });
    }
  });

  return new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const httpServer = app.listen(port, () => {
      console.log(`[PQ-402 Guard] Dashboard & API running at http://localhost:${port}`);
      resolve(httpServer);
    });
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  startServer(4020);
}
