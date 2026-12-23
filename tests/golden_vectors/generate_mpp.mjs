import { writeFile } from "node:fs/promises";

import * as Challenge from "./node_modules/mppx/dist/Challenge.js";
import * as PaymentRequest from "./node_modules/mppx/dist/PaymentRequest.js";
import { Base64, Json } from "ox";

const referencePackage = "@stellar/mpp";
const referenceVersion = "0.7.1";
import { URL } from "node:url";
const outDir = new URL("./fixtures/", import.meta.url);

const request = {
  amount: "42000000",
  currency: "CAZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGMZTGGJH",
  recipient: "GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N",
  description: "API access fee",
  externalId: "order-42",
  methodDetails: {
    network: "stellar:testnet",
    feePayer: false,
  },
};

const challenge = {
  id: "kM9xPqWvT2nJrHsY4aDfEb",
  realm: "api.example.com",
  method: "stellar",
  intent: "charge",
  request,
  expires: "2026-12-20T18:18:25Z",
};

const requestEncoded = PaymentRequest.serialize(request);
const challengeHeader = Challenge.serialize(challenge);

const pullCredentialWire = {
  challenge: { ...challenge, request: requestEncoded },
  payload: {
    type: "transaction",
    transaction: "AAAAAgAAAABfixture",
  },
  source:
    "did:pkh:stellar:testnet:GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N",
};

const pushCredentialWire = {
  challenge: { ...challenge, request: requestEncoded },
  payload: {
    type: "hash",
    hash: "a1b2c3d4e5f6789012345678901234567890123456789012345678901234abcd",
  },
  source:
    "did:pkh:stellar:testnet:GCQJVJPUPJTVTABP7FK7RXBNFIKKLSM5EO7JP6DECJ77SOBUKWSPB64N",
};

const pullCredential = `Payment ${Base64.fromString(
  Json.canonicalize(pullCredentialWire),
  { pad: false, url: true },
)}`;

const pushCredential = `Payment ${Base64.fromString(
  Json.canonicalize(pushCredentialWire),
  { pad: false, url: true },
)}`;

const receiptWire = {
  method: "stellar",
  reference: "a1b2c3d4e5f6789012345678901234567890123456789012345678901234abcd",
  status: "success",
  timestamp: "2026-12-20T18:18:25Z",
  externalId: "order-42",
};
const receipt = Base64.fromString(Json.canonicalize(receiptWire), {
  pad: false,
  url: true,
});

const fixtures = {
  "mpp_challenge.json": {
    referencePackage,
    referenceVersion,
    encoded: challengeHeader,
    request: requestEncoded,
  },
  "mpp_pull_credential.json": {
    referencePackage,
    referenceVersion,
    encoded: pullCredential,
  },
  "mpp_push_credential.json": {
    referencePackage,
    referenceVersion,
    encoded: pushCredential,
  },
  "mpp_receipt.json": {
    referencePackage,
    referenceVersion,
    encoded: receipt,
  },
};

await Promise.all(
  Object.entries(fixtures).map(([name, fixture]) =>
    writeFile(
      new URL(name, outDir),
      `${JSON.stringify(fixture, null, 2)}\n`,
      "utf8",
    ),
  ),
);
