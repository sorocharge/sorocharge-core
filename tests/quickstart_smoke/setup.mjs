// Prepares a freshly started local Stellar network (stellar/quickstart) for
// the example smoke test in .github/workflows/quickstart-smoke.yml:
//
// 1. waits until its RPC reports healthy and checks it serves the expected
//    network passphrase;
// 2. creates the four accounts the example flows sign with and funds each
//    one through friendbot;
// 3. makes sure the native asset's Stellar Asset Contract is deployed, so
//    the examples have a SEP-41 token every funded account already holds;
// 4. writes the accounts' secret seeds and the token's contract address as
//    KEY=VALUE lines to $GITHUB_ENV (or to stdout when run by hand), masking
//    the seeds in the job log.
//
// The keys are random per run and live only on the throwaway local network,
// but they are masked anyway, so a seed never appears in a log by habit.
//
// Configuration (all optional):
//   SOROCHARGE_TESTNET_RPC_URL  RPC endpoint, default http://localhost:8000/rpc
//   FRIENDBOT_URL               friendbot, default http://localhost:8000/friendbot
//   NETWORK_PASSPHRASE          expected passphrase, default testnet's
//   READY_TIMEOUT_SECONDS       how long to wait for the network, default 300

import { appendFileSync } from "node:fs";
import {
  Address,
  Asset,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  rpc,
  xdr,
} from "@stellar/stellar-sdk";

const rpcUrl = process.env.SOROCHARGE_TESTNET_RPC_URL ?? "http://localhost:8000/rpc";
const friendbotUrl = process.env.FRIENDBOT_URL ?? "http://localhost:8000/friendbot";
const passphrase = process.env.NETWORK_PASSPHRASE ?? Networks.TESTNET;
const readyTimeoutMs = Number(process.env.READY_TIMEOUT_SECONDS ?? "300") * 1000;

const server = new rpc.Server(rpcUrl, { allowHttp: rpcUrl.startsWith("http://") });

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/// Retries `attempt` until it resolves truthy or `timeoutMs` elapses, then
/// fails with the last error seen, so a stuck network fails the job with a
/// reason instead of hanging it.
async function waitFor(what, attempt, timeoutMs = readyTimeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let lastError = "no attempt finished";
  while (Date.now() < deadline) {
    try {
      if (await attempt()) {
        return;
      }
      lastError = "not ready yet";
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
    await sleep(2000);
  }
  throw new Error(`${what}: not ready after ${timeoutMs / 1000}s (${lastError})`);
}

async function fund(keypair) {
  await waitFor(
    `friendbot funding ${keypair.publicKey()}`,
    async () => {
      const response = await fetch(`${friendbotUrl}?addr=${keypair.publicKey()}`);
      if (response.ok) {
        return true;
      }
      const body = await response.text();
      throw new Error(`friendbot answered ${response.status}: ${body.slice(0, 200)}`);
    },
    120_000,
  );
}

/// Deploys the native asset's Stellar Asset Contract unless the network
/// already has it, and returns its `C...` address.
async function ensureNativeAssetContract(deployer) {
  const contractId = Asset.native().contractId(passphrase);
  const instanceKey = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address(contractId).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
    }),
  );
  const existing = await server.getLedgerEntries(instanceKey);
  if (existing.entries.length > 0) {
    console.error(`native asset contract ${contractId} is already deployed`);
    return contractId;
  }

  const account = await server.getAccount(deployer.publicKey());
  const transaction = new TransactionBuilder(account, {
    fee: "1000000",
    networkPassphrase: passphrase,
  })
    .addOperation(Operation.createStellarAssetContract({ asset: Asset.native() }))
    .setTimeout(120)
    .build();
  const prepared = await server.prepareTransaction(transaction);
  prepared.sign(deployer);
  const sent = await server.sendTransaction(prepared);
  if (sent.status !== "PENDING" && sent.status !== "DUPLICATE") {
    throw new Error(`deploying the native asset contract was refused: ${sent.status}`);
  }
  const landed = await server.pollTransaction(sent.hash, { attempts: 60 });
  if (landed.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    throw new Error(`deploying the native asset contract failed: ${landed.status}`);
  }
  console.error(`deployed native asset contract ${contractId}`);
  return contractId;
}

await waitFor("RPC", async () => (await server.getHealth()).status === "healthy");
const network = await server.getNetwork();
if (network.passphrase !== passphrase) {
  throw new Error(
    `${rpcUrl} serves "${network.passphrase}", expected "${passphrase}": start quickstart with NETWORK_PASSPHRASE set`,
  );
}
console.error(`network ready: protocol ${network.protocolVersion}, passphrase "${network.passphrase}"`);

const accounts = {
  X402_PAYER: Keypair.random(),
  X402_FACILITATOR: Keypair.random(),
  MPP_PAYER: Keypair.random(),
  MPP_SERVER: Keypair.random(),
};
for (const [role, keypair] of Object.entries(accounts)) {
  await fund(keypair);
  console.error(`funded ${role} ${keypair.publicKey()}`);
}

const assetContract = await ensureNativeAssetContract(accounts.X402_FACILITATOR);

const lines = [`NATIVE_ASSET_CONTRACT=${assetContract}`];
for (const [role, keypair] of Object.entries(accounts)) {
  // Workflow commands are read from stdout; the values go to $GITHUB_ENV.
  console.log(`::add-mask::${keypair.secret()}`);
  lines.push(`${role}_SECRET=${keypair.secret()}`);
  lines.push(`${role}_ADDRESS=${keypair.publicKey()}`);
}
if (process.env.GITHUB_ENV) {
  appendFileSync(process.env.GITHUB_ENV, `${lines.join("\n")}\n`);
} else {
  console.log(lines.join("\n"));
}
