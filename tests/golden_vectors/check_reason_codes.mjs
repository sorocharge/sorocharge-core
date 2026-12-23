// Checks that every x402 reason code sorocharge-x402 sends on the wire
// (crates/sorocharge-x402/src/reason.rs) is one the x402 specification or
// its pinned reference implementation defines (issue #421): the codes the
// v2 specification lists for every scheme, the code the Stellar exact
// scheme specification names, and the codes @x402/stellar and @x402/core
// use. A code from none of these would be one no other x402 client knows.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const reasonRs = readFileSync(
  new URL("../../crates/sorocharge-x402/src/reason.rs", import.meta.url),
  "utf8",
);
const asStr = reasonRs.slice(reasonRs.indexOf("pub const fn as_str"));
const ours = [
  ...asStr
    .slice(0, asStr.indexOf("\n    }\n}"))
    .matchAll(/=>\s*\{?\s*"([a-z0-9_]+)"/g),
].map((m) => m[1]);
if (ours.length === 0) {
  throw new Error("found no reason codes in reason.rs");
}

const known = new Set();
function collect(dir) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) {
      collect(path);
    } else if (/\.(c|m)?js$/.test(name)) {
      for (const m of readFileSync(path, "utf8").matchAll(/"([a-z0-9_]+)"/g)) {
        known.add(m[1]);
      }
    }
  }
}
collect(new URL("./node_modules/@x402/stellar/dist", import.meta.url).pathname);
collect(new URL("./node_modules/@x402/core/dist", import.meta.url).pathname);

// From x402-foundation/x402 at 8d9eac76ccbb50105f4a3b0b13fd41b728c5a493:
// specs/x402-specification-v2.md section 9 (shared by every scheme) and
// specs/schemes/exact/scheme_exact_stellar.md. Neither file ships in the
// npm packages, so the codes are listed here.
const specCodes = [
  "insufficient_funds",
  "invalid_network",
  "invalid_payload",
  "invalid_payment_requirements",
  "invalid_scheme",
  "unsupported_scheme",
  "invalid_x402_version",
  "invalid_transaction_state",
  "unexpected_verify_error",
  "unexpected_settle_error",
  "settlement_pending",
  "invalid_exact_stellar_payload_fee_exceeds_maximum",
];
for (const code of specCodes) {
  known.add(code);
}

const missing = ours.filter((code) => !known.has(code));
if (missing.length > 0) {
  console.error(
    `reason codes not in the x402 spec or the @x402 packages: ${missing.join(", ")}`,
  );
  process.exit(1);
}
console.log(
  `all ${ours.length} reason codes match the x402 spec or the pinned @x402 packages`,
);
