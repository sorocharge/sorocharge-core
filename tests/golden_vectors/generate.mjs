// Generates golden-vector fixtures from the pinned @stellar/stellar-sdk
// (see package.json for the exact version) and writes them to fixtures/*.json.
// sorocharge-signer's Rust tests diff their own XDR output against these
// fixtures byte-for-byte; this script is dev-only tooling, never a runtime
// dependency of the Rust crates.
//
// All inputs below (keys, amounts, ledger, nonce) are fixed rather than
// randomly generated so this script produces byte-identical output on every
// run, which is what lets CI regenerate the fixtures and diff them against
// what's committed.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  Address,
  Keypair,
  Networks,
  StrKey,
  xdr,
  nativeToScVal,
  authorizeEntry,
  buildAuthorizationEntryPreimage,
  buildWithDelegatesEntry,
  Operation,
  TransactionBuilder,
  SorobanDataBuilder,
  Account,
} from "@stellar/stellar-sdk";

const here = dirname(fileURLToPath(import.meta.url));
const fixturesDir = join(here, "fixtures");
mkdirSync(fixturesDir, { recursive: true });

function fixedSeed(byte) {
  return Buffer.alloc(32, byte);
}

const payerKeypair = Keypair.fromRawEd25519Seed(fixedSeed(0x11));
const recipientKeypair = Keypair.fromRawEd25519Seed(fixedSeed(0x22));
const payer = payerKeypair.publicKey();
const recipient = recipientKeypair.publicKey();
const contractRecipient = StrKey.encodeContract(fixedSeed(0x22));
const assetContract = StrKey.encodeContract(fixedSeed(0x33));

const amount = 1000000000n; // 100.0000000 units of a 7-decimal SEP-41 asset
// The two numeric boundaries of the i128 amount field: the smallest
// possible positive transfer, and the largest representable value. Each
// exercises a different edge of Int128Parts' hi/lo split (hi = 0, lo = 1
// versus hi = i64::MAX, lo = u64::MAX), where an off-by-one would silently
// corrupt the amount.
const minAmount = 1n;
const maxAmount = (1n << 127n) - 1n; // i128::MAX
const validUntilLedger = 123456;
const nonce = 42n; // fixed for reproducibility; a real client uses a random nonce
const networkPassphrase = Networks.TESTNET;
// Recorded in every fixture, and checked against package.json's pin by the
// Rust test suite. Read from the installed package so a dependency bump
// cannot leave a stale version behind.
const sdkVersion = JSON.parse(
  readFileSync(
    new URL(
      "./node_modules/@stellar/stellar-sdk/package.json",
      import.meta.url,
    ),
    "utf8",
  ),
).version;

function buildTransferInvocation(
  amount,
  paymentRecipient = recipient,
  from = payer,
) {
  const invokeArgs = new xdr.InvokeContractArgs({
    contractAddress: new Address(assetContract).toScAddress(),
    functionName: "transfer",
    args: [
      nativeToScVal(from, { type: "address" }),
      nativeToScVal(paymentRecipient, { type: "address" }),
      nativeToScVal(amount, { type: "i128" }),
    ],
  });

  return new xdr.SorobanAuthorizedInvocation({
    function:
      xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        invokeArgs,
      ),
    subInvocations: [],
  });
}

function buildLegacyEntry(
  amount,
  paymentRecipient = recipient,
  entryNonce = nonce,
  entryValidUntilLedger = validUntilLedger,
) {
  const addressCredentials = new xdr.SorobanAddressCredentials({
    address: new Address(payer).toScAddress(),
    nonce: entryNonce,
    signatureExpirationLedger: entryValidUntilLedger,
    signature: xdr.ScVal.scvVec([]),
  });

  return new xdr.SorobanAuthorizationEntry({
    credentials:
      xdr.SorobanCredentials.sorobanCredentialsAddress(addressCredentials),
    rootInvocation: buildTransferInvocation(amount, paymentRecipient),
  });
}

function buildAddressV2Entry(
  paymentRecipient = recipient,
  entryNonce = nonce,
  entryValidUntilLedger = validUntilLedger,
  entryPayer = payer,
  entryAmount = amount,
) {
  const addressCredentials = new xdr.SorobanAddressCredentials({
    address: new Address(entryPayer).toScAddress(),
    nonce: entryNonce,
    signatureExpirationLedger: entryValidUntilLedger,
    signature: xdr.ScVal.scvVec([]),
  });

  return new xdr.SorobanAuthorizationEntry({
    credentials:
      xdr.SorobanCredentials.sorobanCredentialsAddressV2(addressCredentials),
    rootInvocation: buildTransferInvocation(
      entryAmount,
      paymentRecipient,
      entryPayer,
    ),
  });
}

function buildDelegatedEntry(
  paymentRecipient = recipient,
  entryNonce = nonce,
  entryValidUntilLedger = validUntilLedger,
) {
  const delegateAKeypair = Keypair.fromRawEd25519Seed(fixedSeed(0x44));
  const delegateBKeypair = Keypair.fromRawEd25519Seed(fixedSeed(0x55));

  const addressCredentials = new xdr.SorobanAddressCredentials({
    address: new Address(payer).toScAddress(),
    nonce: entryNonce,
    signatureExpirationLedger: entryValidUntilLedger,
    signature: xdr.ScVal.scvVoid(),
  });

  // Passed out of address order on purpose to exercise
  // buildWithDelegatesEntry's own ascending sort by address.
  const delegates = [
    { address: delegateBKeypair.publicKey() },
    { address: delegateAKeypair.publicKey() },
  ];

  const entryWithoutDelegates = new xdr.SorobanAuthorizationEntry({
    credentials:
      xdr.SorobanCredentials.sorobanCredentialsAddress(addressCredentials),
    rootInvocation: buildTransferInvocation(amount, paymentRecipient),
  });

  const entry = buildWithDelegatesEntry({
    entry: entryWithoutDelegates,
    validUntilLedgerSeq: entryValidUntilLedger,
    delegates,
  });

  return {
    entry,
    delegateA: delegateAKeypair.publicKey(),
    delegateB: delegateBKeypair.publicKey(),
  };
}

function buildManyDelegatesEntry() {
  const delegateAKeypair = Keypair.fromRawEd25519Seed(fixedSeed(0x44));
  const delegateCKeypair = Keypair.fromRawEd25519Seed(fixedSeed(0x66));
  const delegateDKeypair = Keypair.fromRawEd25519Seed(fixedSeed(0x99));

  const addressCredentials = new xdr.SorobanAddressCredentials({
    address: new Address(payer).toScAddress(),
    nonce,
    signatureExpirationLedger: validUntilLedger,
    signature: xdr.ScVal.scvVoid(),
  });

  // Three delegates, listed in the exact reverse of their XDR-encoded
  // address-byte order (0x44 > 0x66 > 0x99 once encoded), so this fixture
  // only reproduces the reference SDK's bytes if the builder really
  // reorders them: the two-signer fixture's input happens to already be in
  // ascending order, so it can't prove a sort happened. This trio is also
  // chosen so that sorting by the G-address string would produce a
  // different order than sorting by XDR bytes — the fixture is proof of
  // the right sort key, not merely of some reorder.
  const delegates = [
    { address: delegateAKeypair.publicKey() },
    { address: delegateCKeypair.publicKey() },
    { address: delegateDKeypair.publicKey() },
  ];

  const entryWithoutDelegates = new xdr.SorobanAuthorizationEntry({
    credentials:
      xdr.SorobanCredentials.sorobanCredentialsAddress(addressCredentials),
    rootInvocation: buildTransferInvocation(amount),
  });

  const entry = buildWithDelegatesEntry({
    entry: entryWithoutDelegates,
    validUntilLedgerSeq: validUntilLedger,
    delegates,
  });

  return {
    entry,
    delegateSigners: delegates.map((delegate) => delegate.address),
  };
}

// Smart-wallet setups commonly mix account (G...) and contract (C...)
// delegate signers. Their ScAddress XDR encodings differ in the leading
// discriminant (SC_ADDRESS_TYPE_ACCOUNT = 0, SC_ADDRESS_TYPE_CONTRACT = 1),
// so every account sorts before every contract, while a sort on the strkey
// strings would put the contracts ("C...") first. The input interleaves the
// two kinds and lists each kind out of order, so reproducing the reference
// SDK's bytes proves the builder sorts on the XDR encoding across address
// kinds, not just within one.
function buildMixedDelegatesEntry() {
  const accountA = Keypair.fromRawEd25519Seed(fixedSeed(0x44)).publicKey();
  const accountD = Keypair.fromRawEd25519Seed(fixedSeed(0x99)).publicKey();
  const contractLow = StrKey.encodeContract(fixedSeed(0x07));
  const contractHigh = StrKey.encodeContract(fixedSeed(0xee));

  const addressCredentials = new xdr.SorobanAddressCredentials({
    address: new Address(payer).toScAddress(),
    nonce,
    signatureExpirationLedger: validUntilLedger,
    signature: xdr.ScVal.scvVoid(),
  });

  const delegates = [
    { address: contractHigh },
    { address: accountD },
    { address: contractLow },
    { address: accountA },
  ];

  const entryWithoutDelegates = new xdr.SorobanAuthorizationEntry({
    credentials:
      xdr.SorobanCredentials.sorobanCredentialsAddress(addressCredentials),
    rootInvocation: buildTransferInvocation(amount),
  });

  const entry = buildWithDelegatesEntry({
    entry: entryWithoutDelegates,
    validUntilLedgerSeq: validUntilLedger,
    delegates,
  });

  return {
    entry,
    delegateSigners: delegates.map((delegate) => delegate.address),
  };
}

function writeFixture(
  name,
  entry,
  extra = {},
  xdrField = "unsigned_entry_xdr_base64",
) {
  // `extra.amount` (a BigInt) overrides the module-level default amount;
  // it must be stringified here because JSON.stringify cannot serialize a
  // BigInt, and is pulled out of `extra` before the spread below.
  const { amount: fixtureAmount = amount, ...rest } = extra;
  const fixture = {
    description: `${name}: a SorobanAuthorizationEntry for a SEP-41 transfer`,
    sdk_version: sdkVersion,
    asset_contract: assetContract,
    payer,
    recipient,
    amount: fixtureAmount.toString(),
    valid_until_ledger: validUntilLedger,
    nonce: nonce.toString(),
    ...rest,
    [xdrField]: entry.toXdr("base64"),
  };
  const path = join(fixturesDir, `${name}.json`);
  writeFileSync(path, `${JSON.stringify(fixture, null, 2)}\n`);
  console.log(`wrote ${path}`);
}

function legacySigningPayload(entry, entryNonce, entryValidUntilLedger) {
  const preimage = xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(
    new xdr.HashIdPreimageSorobanAuthorization({
      networkId: createHash("sha256").update(networkPassphrase).digest(),
      nonce: entryNonce,
      signatureExpirationLedger: entryValidUntilLedger,
      invocation: entry.rootInvocation,
    }),
  );
  return createHash("sha256").update(preimage.toXDR()).digest("hex");
}

writeFixture("legacy_transfer", buildLegacyEntry(amount));
writeFixture("address_v2_transfer", buildAddressV2Entry());

writeFixture(
  "legacy_transfer_contract_recipient",
  buildLegacyEntry(amount, contractRecipient),
  {
    description:
      "legacy_transfer_contract_recipient: legacy credentials paying a C... contract address",
    recipient: contractRecipient,
  },
);
writeFixture(
  "address_v2_transfer_contract_recipient",
  buildAddressV2Entry(contractRecipient),
  {
    description:
      "address_v2_transfer_contract_recipient: CAP-71 AddressV2 credentials paying a C... contract address",
    recipient: contractRecipient,
  },
);
const delegatedContractRecipient = buildDelegatedEntry(contractRecipient);
writeFixture(
  "delegated_transfer_contract_recipient",
  delegatedContractRecipient.entry,
  {
    description:
      "delegated_transfer_contract_recipient: CAP-71 delegated credentials paying a C... contract address",
    recipient: contractRecipient,
    delegate_signers: [
      delegatedContractRecipient.delegateB,
      delegatedContractRecipient.delegateA,
    ],
  },
);

// An AddressV2 entry whose payer is a contract (C...) address. CAP-71's
// address-bound preimage hashes the address in, and smart-wallet payers are
// contracts; this fixture proves both the entry bytes and the signing payload
// match the reference SDK for that shape.
const contractPayer = StrKey.encodeContract(fixedSeed(0x77));
const contractPayerEntry = buildAddressV2Entry(
  recipient,
  nonce,
  validUntilLedger,
  contractPayer,
);
const contractPayerPreimage = buildAuthorizationEntryPreimage(
  contractPayerEntry,
  validUntilLedger,
  Networks.TESTNET,
);
const contractPayerPayload = createHash("sha256")
  .update(contractPayerPreimage.toXdr())
  .digest("hex");
writeFixture("address_v2_contract_payer", contractPayerEntry, {
  description:
    "address_v2_contract_payer: an unsigned AddressV2 entry whose payer is a contract (C...) address, with the reference SDK's signing-payload hash",
  payer: contractPayer,
  network_passphrase: Networks.TESTNET,
  signing_payload_sha256: contractPayerPayload,
});

// The two numeric boundaries of the i128 amount field, both through the
// same legacy-credential builder so the only variable under test is the
// amount's Int128Parts hi/lo encoding.
writeFixture("legacy_transfer_min_amount", buildLegacyEntry(minAmount), {
  description:
    "legacy_transfer_min_amount: a transfer of 1 base unit, the smallest possible positive i128 amount, exercising the Int128Parts hi/lo split at its lower boundary (hi = 0, lo = 1)",
  amount: minAmount,
});
writeFixture("legacy_transfer_max_amount", buildLegacyEntry(maxAmount), {
  description:
    "legacy_transfer_max_amount: a transfer of i128::MAX, the largest representable i128 amount, exercising the Int128Parts hi/lo split at its upper boundary (hi = i64::MAX, lo = u64::MAX)",
  amount: maxAmount,
});

const boundaryFixtures = [
  {
    name: "legacy_nonce_negative_one",
    description:
      "legacy_nonce_negative_one: nonce -1, proving signed two's-complement XDR and authorization-payload encoding",
    nonce: -1n,
    validUntilLedger,
  },
  {
    name: "legacy_nonce_i64_min",
    description:
      "legacy_nonce_i64_min: nonce i64::MIN, the lowest representable signed nonce",
    nonce: -(1n << 63n),
    validUntilLedger,
  },
  {
    name: "legacy_nonce_i64_max",
    description:
      "legacy_nonce_i64_max: nonce i64::MAX, the highest representable signed nonce",
    nonce: (1n << 63n) - 1n,
    validUntilLedger,
  },
  {
    name: "legacy_ledger_zero",
    description:
      "legacy_ledger_zero: signature expiration ledger 0, the lowest representable u32 ledger",
    nonce,
    validUntilLedger: 0,
  },
  {
    name: "legacy_ledger_u32_max",
    description:
      "legacy_ledger_u32_max: signature expiration ledger u32::MAX, the highest representable u32 ledger",
    nonce,
    validUntilLedger: 0xffffffff,
  },
];
for (const boundary of boundaryFixtures) {
  const entry = buildLegacyEntry(
    amount,
    recipient,
    boundary.nonce,
    boundary.validUntilLedger,
  );
  writeFixture(boundary.name, entry, {
    description: boundary.description,
    nonce: boundary.nonce.toString(),
    valid_until_ledger: boundary.validUntilLedger,
    signing_payload_hex: legacySigningPayload(
      entry,
      boundary.nonce,
      boundary.validUntilLedger,
    ),
  });
}

const delegated = buildDelegatedEntry();
writeFixture("delegated_transfer", delegated.entry, {
  // Listed out of sort order on purpose; the fixture's XDR reflects the
  // sorted order buildWithDelegatesEntry actually produced.
  delegate_signers: [delegated.delegateB, delegated.delegateA],
});

const manyDelegates = buildManyDelegatesEntry();
writeFixture("delegated_transfer_many_signers", manyDelegates.entry, {
  description:
    "delegated_transfer_many_signers: three delegate signers listed in deliberately unsorted order, exercising the XDR-address-byte sort and duplicate detection at a scale the two-signer fixture cannot distinguish from an already-sorted input",
  // Listed in the exact reverse of XDR-encoded address-byte order on
  // purpose; the fixture's XDR reflects the sorted order
  // buildWithDelegatesEntry actually produced.
  delegate_signers: manyDelegates.delegateSigners,
});

const mixedDelegates = buildMixedDelegatesEntry();
writeFixture("delegated_transfer_mixed_signers", mixedDelegates.entry, {
  description:
    "delegated_transfer_mixed_signers: two account and two contract delegate signers, interleaved and listed out of order, exercising the XDR-address-byte sort across ScAddress kinds (every account sorts before every contract, the opposite of a strkey string sort)",
  // Listed in the deliberately unsorted input order; the fixture's XDR
  // reflects the sorted order buildWithDelegatesEntry actually produced.
  delegate_signers: mixedDelegates.delegateSigners,
});

const signedLegacyEntry = await authorizeEntry(
  buildLegacyEntry(amount),
  payerKeypair,
  validUntilLedger,
  networkPassphrase,
);
writeFixture(
  "legacy_transfer_signed",
  signedLegacyEntry,
  { network_passphrase: networkPassphrase },
  "signed_entry_xdr_base64",
);

// A Delegated entry with a real signature on each of its two delegate nodes.
// Each delegate is signed separately with `forAddress` targeting its own
// node, mirroring the per-signer `sign_entry` calls this library requires;
// the second call must preserve the first delegate's signature while adding
// its own. The payload is address-bound (CAP-71), so both signatures cover
// the same top-level authorizing address.
const delegatedForSigning = buildDelegatedEntry();
const delegateAKeypair = Keypair.fromRawEd25519Seed(fixedSeed(0x44));
const delegateBKeypair = Keypair.fromRawEd25519Seed(fixedSeed(0x55));
const delegatedSignedByA = await authorizeEntry(
  delegatedForSigning.entry,
  delegateAKeypair,
  validUntilLedger,
  networkPassphrase,
  delegatedForSigning.delegateA,
);
const delegatedSignedByBoth = await authorizeEntry(
  delegatedSignedByA,
  delegateBKeypair,
  validUntilLedger,
  networkPassphrase,
  delegatedForSigning.delegateB,
);
writeFixture(
  "delegated_transfer_signed",
  delegatedSignedByBoth,
  {
    description:
      "delegated_transfer_signed: a Delegated SorobanAuthorizationEntry with a reference-SDK signature on both delegate nodes",
    delegate_signers: [
      delegatedForSigning.delegateB,
      delegatedForSigning.delegateA,
    ],
    network_passphrase: networkPassphrase,
  },
  "signed_entry_xdr_base64",
);

const signedAddressV2Entry = await authorizeEntry(
  buildAddressV2Entry(),
  payerKeypair,
  validUntilLedger,
  networkPassphrase,
);
writeFixture(
  "address_v2_transfer_signed",
  signedAddressV2Entry,
  { network_passphrase: networkPassphrase },
  "signed_entry_xdr_base64",
);

const signedContractRecipientEntry = await authorizeEntry(
  buildLegacyEntry(amount, contractRecipient),
  payerKeypair,
  validUntilLedger,
  networkPassphrase,
);
writeFixture(
  "legacy_transfer_contract_recipient_signed",
  signedContractRecipientEntry,
  {
    description:
      "legacy_transfer_contract_recipient_signed: SDK-authorized legacy transfer to a C... contract address",
    recipient: contractRecipient,
    network_passphrase: networkPassphrase,
  },
  "signed_entry_xdr_base64",
);

const placeholderSource =
  "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
const mppSignedLegacy = await authorizeEntry(
  buildLegacyEntry(amount),
  payerKeypair,
  validUntilLedger,
  networkPassphrase,
);

const sponsoredMppTx = new TransactionBuilder(
  new Account(placeholderSource, "0"),
  {
    fee: "0",
    networkPassphrase,
  },
)
  .addOperation(
    Operation.invokeContractFunction({
      contract: assetContract,
      function: "transfer",
      args: [
        nativeToScVal(payer, { type: "address" }),
        nativeToScVal(recipient, { type: "address" }),
        nativeToScVal(amount, { type: "i128" }),
      ],
      auth: [mppSignedLegacy],
    }),
  )
  .setTimeout(0)
  .build();

const sponsoredEnvelope = sponsoredMppTx.toEnvelope();
writeFixture(
  "mpp_sponsored_envelope",
  sponsoredEnvelope,
  {
    description:
      "mpp_sponsored_envelope: a sponsored pull-mode MPP transaction with a zero placeholder source and one signed legacy authorization",
    network_passphrase: networkPassphrase,
  },
  "sponsored_envelope_xdr_base64",
);

const mppSorobanData = new SorobanDataBuilder()
  .setResourceFee(100)
  .setResources(100000, 4, 4)
  .setReadOnly([])
  .setReadWrite([])
  .build();
const unsponsoredMppTx = new TransactionBuilder(new Account(payer, "41"), {
  fee: "0",
  networkPassphrase,
})
  .setTimebounds(0, 1767225600)
  .setSorobanData(mppSorobanData)
  .addOperation(
    Operation.invokeContractFunction({
      contract: assetContract,
      function: "transfer",
      args: [
        nativeToScVal(payer, { type: "address" }),
        nativeToScVal(recipient, { type: "address" }),
        nativeToScVal(amount, { type: "i128" }),
      ],
      auth: [mppSignedLegacy],
    }),
  )
  .build();

writeFixture(
  "mpp_unsponsored_transaction",
  unsponsoredMppTx,
  {
    description:
      "mpp_unsponsored_transaction: a pull-mode MPP transaction with timeBounds and fixed Soroban transaction data",
    network_passphrase: networkPassphrase,
  },
  "transaction_xdr_base64",
);

const settlementKeypair = Keypair.fromRawEd25519Seed(fixedSeed(0x77));
const settlementTx = new TransactionBuilder(
  new Account(settlementKeypair.publicKey(), "122"),
  {
    fee: "0",
    networkPassphrase,
  },
)
  .setSorobanData(mppSorobanData)
  .addOperation(
    Operation.invokeContractFunction({
      contract: assetContract,
      function: "transfer",
      args: [
        nativeToScVal(payer, { type: "address" }),
        nativeToScVal(recipient, { type: "address" }),
        nativeToScVal(amount, { type: "i128" }),
      ],
      auth: [mppSignedLegacy],
    }),
  )
  .setTimeout(0)
  .setSorobanData(mppSorobanData)
  .build();
settlementTx.sign(settlementKeypair);

writeFixture(
  "mpp_signed_settlement_envelope",
  settlementTx.toEnvelope(),
  {
    description:
      "mpp_signed_settlement_envelope: a signed sponsored settlement envelope rebuilt on the server source account",
    network_passphrase: networkPassphrase,
  },
  "signed_envelope_xdr_base64",
);

// ---------------------------------------------------------------------------
// x402 client payment TransactionEnvelope (issue #412) and the facilitator's
// settlement signature (issue #413).
//
// Both are built from raw `xdr.*` constructors rather than
// `TransactionBuilder`, because `build_payment_transaction_envelope` in
// `crates/sorocharge-x402/src/tx.rs` sets `cond: Preconditions::None` on the
// client-side payment transaction — a shape `TransactionBuilder` cannot
// produce, since it always requires an explicit timeout/time bound. Building
// the same `xdr.Transaction` fields the Rust code sets (source account, fee,
// seqNum, cond, memo, operations, ext) one-for-one is what makes this a
// genuine byte-for-byte diff against the reference SDK rather than a
// reimplementation of the same assumption on both sides.
// ---------------------------------------------------------------------------

const allZeroSourceAccount = xdr.MuxedAccount.keyTypeEd25519(
  Buffer.alloc(32, 0),
);

/// Builds the exact `TransactionEnvelope` `build_payment_transaction_envelope`
/// produces: one `invokeHostFunction` operation calling SEP-41 `transfer`,
/// carrying `signedEntry` as its sole authorization entry, on the all-zeros
/// placeholder source account with fee 0, seqNum 0, no preconditions, no
/// memo, and `TransactionExt` V0.
function buildX402PaymentEnvelope(signedEntry) {
  const invokeArgs = new xdr.InvokeContractArgs({
    contractAddress: new Address(assetContract).toScAddress(),
    functionName: "transfer",
    args: [
      nativeToScVal(payer, { type: "address" }),
      nativeToScVal(recipient, { type: "address" }),
      nativeToScVal(amount, { type: "i128" }),
    ],
  });
  const hostFunction =
    xdr.HostFunction.hostFunctionTypeInvokeContract(invokeArgs);
  const invokeHostFunctionOp = new xdr.InvokeHostFunctionOp({
    hostFunction,
    auth: [signedEntry],
  });
  const operation = new xdr.Operation({
    sourceAccount: null,
    body: xdr.OperationBody.invokeHostFunction(invokeHostFunctionOp),
  });
  const tx = new xdr.Transaction({
    sourceAccount: allZeroSourceAccount,
    fee: 0,
    seqNum: xdr.Int64.fromString("0"),
    cond: xdr.Preconditions.precondNone(),
    memo: xdr.Memo.memoNone(),
    operations: [operation],
    ext: xdr.TransactionExt.v0(),
  });
  const v1Envelope = new xdr.TransactionV1Envelope({
    tx,
    signatures: [],
  });
  return xdr.TransactionEnvelope.envelopeTypeTx(v1Envelope);
}

const x402PaymentEnvelope = buildX402PaymentEnvelope(signedLegacyEntry);
writeFixture(
  "x402_payment_transaction_envelope",
  x402PaymentEnvelope,
  {
    description:
      "x402_payment_transaction_envelope: the client-side x402 payment TransactionEnvelope for a signed legacy-credential transfer — all-zeros placeholder source, fee 0, seqNum 0, no preconditions/memo, one invokeHostFunction operation",
    network_passphrase: networkPassphrase,
  },
  "payment_envelope_xdr_base64",
);

// The facilitator's settlement signature (issue #413): a fixed key,
// sequence number, and fee, with `TransactionExt::V1` (Soroban data) set —
// `sign_transaction` in `tx.rs` hashes this transaction's
// `TransactionSignaturePayload` and builds its `DecoratedSignature` by hand,
// and this fixture is what diffs that output against `Transaction.sign`.
const facilitatorKeypair = Keypair.fromRawEd25519Seed(fixedSeed(0x88));
const settlementSeqNum = "999";
const settlementFee = 200;

function buildX402SettlementTx() {
  const invokeArgs = new xdr.InvokeContractArgs({
    contractAddress: new Address(assetContract).toScAddress(),
    functionName: "transfer",
    args: [
      nativeToScVal(payer, { type: "address" }),
      nativeToScVal(recipient, { type: "address" }),
      nativeToScVal(amount, { type: "i128" }),
    ],
  });
  const hostFunction =
    xdr.HostFunction.hostFunctionTypeInvokeContract(invokeArgs);
  const invokeHostFunctionOp = new xdr.InvokeHostFunctionOp({
    hostFunction,
    auth: [signedLegacyEntry],
  });
  const operation = new xdr.Operation({
    sourceAccount: null,
    body: xdr.OperationBody.invokeHostFunction(invokeHostFunctionOp),
  });
  const sourceAccount = xdr.MuxedAccount.keyTypeEd25519(
    StrKey.decodeEd25519PublicKey(facilitatorKeypair.publicKey()),
  );
  return new xdr.Transaction({
    sourceAccount,
    fee: settlementFee,
    seqNum: xdr.Int64.fromString(settlementSeqNum),
    cond: xdr.Preconditions.precondNone(),
    memo: xdr.Memo.memoNone(),
    operations: [operation],
    ext: xdr.TransactionExt.sorobanData(mppSorobanData),
  });
}

const settlementTxForSigning = buildX402SettlementTx();
const settlementV1EnvelopeUnsigned = new xdr.TransactionV1Envelope({
  tx: settlementTxForSigning,
  signatures: [],
});
const settlementTransaction = TransactionBuilder.fromXDR(
  xdr.TransactionEnvelope.envelopeTypeTx(settlementV1EnvelopeUnsigned).toXDR(
    "base64",
  ),
  networkPassphrase,
);
settlementTransaction.sign(facilitatorKeypair);

writeFixture(
  "x402_settlement_signature",
  settlementTransaction.toEnvelope(),
  {
    description:
      "x402_settlement_signature: the facilitator's signed settlement TransactionEnvelope, TransactionExt::V1 (Soroban data), diffed against sign_transaction's hand-built DecoratedSignature",
    facilitator_public_key: facilitatorKeypair.publicKey(),
    settlement_seq_num: settlementSeqNum,
    settlement_fee: settlementFee,
    network_passphrase: networkPassphrase,
  },
  "signed_envelope_xdr_base64",
);
