// Checks that every x402 reason code sorocharge-x402 sends on the wire
// (crates/sorocharge-x402/src/reason.rs) is one the pinned reference
// implementation uses: @x402/stellar for the Stellar `exact` scheme and
// @x402/core for the codes shared by every scheme (issue #421). A code that
// is not in either package would be one no other x402 client knows.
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

const missing = ours.filter((code) => !known.has(code));
if (missing.length > 0) {
  console.error(
    `reason codes not used by @x402/stellar or @x402/core: ${missing.join(", ")}`,
  );
  process.exit(1);
}
console.log(
  `all ${ours.length} reason codes match the pinned @x402 reference packages`,
);
