# Fuzzing `sorocharge-signer`

This directory holds the [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz)
harness for `sorocharge-signer`'s untrusted-input boundaries:

- `verify_entry` — arbitrary bytes are decoded as a `SorobanAuthorizationEntry`
  and fed through `SignedEntry::from_xdr` and `verify_entry`.
- `verify_transfer_effects` — arbitrary event-string vectors and addresses are
  fed into `verify_transfer_effects`, which decodes base64 `DiagnosticEvent`
  XDR from an RPC simulation response. Inputs shaped like the committed
  `sac_*_events.json` fixtures use their own fields; any other bytes derive
  arbitrary addresses, an amount and event strings.

The contract under test is only that these never panic — malformed input
must come back as a typed `SorochargeError`, never as a crash in the process
that embeds the library.

## Toolchain

`cargo-fuzz` needs **nightly** Rust (for the sanitizer/libFuzzer runtime).
That requirement is scoped to this directory by `fuzz/rust-toolchain.toml`; it
does **not** change the library's own stable toolchain pin (`rust-version` in
`../Cargo.toml`), and `fuzz/` is detached from the root workspace so
`cargo build/test --workspace` never tries to compile it.

## Run it locally

```sh
rustup toolchain install nightly        # once
cargo install cargo-fuzz                # once

# From inside this `fuzz/` directory, so `fuzz/rust-toolchain.toml`
# (nightly) is honored even when your default toolchain is stable:
cd crates/sorocharge-signer/fuzz
cargo fuzz run verify_entry             # runs until it finds a crash (Ctrl-C to stop)
cargo fuzz run verify_entry -- -max_total_time=60   # bounded 60-second run
cargo fuzz run verify_transfer_effects -- -max_total_time=60
```

A crash is written to `fuzz/artifacts/verify_entry/` (i.e.
`artifacts/verify_entry/` from inside this directory); reproduce it with:

```sh
cargo fuzz run verify_entry artifacts/verify_entry/<crash-file>
```

## Corpus

`fuzz/corpus/verify_entry/` is seeded with the real golden-vector fixtures
from `tests/golden_vectors/fixtures/` — each file is the raw XDR bytes of the
fixture's `unsigned_entry_xdr_base64` / `signed_entry_xdr_base64`, so the
fuzzer starts from entries the reference SDK actually produced (including the
one valid, signed entry that reaches full signature verification).

`fuzz/corpus/verify_transfer_effects/` contains verbatim copies of the three
committed `sac_*_events.json` fixtures (`sac_native_transfer_events.json`,
`sac_issuer_mint_events.json`, `sac_issuer_burn_events.json`), so the fuzzer
starts from real testnet SAC transfer/mint/burn events.

To extend the corpus:

1. Add or edit a fixture under `tests/golden_vectors/fixtures/` (see
   `tests/golden_vectors/generate.mjs`).
2. Re-decode its base64 field into `fuzz/corpus/verify_entry/`:

   ```sh
   python3 - <<'PY'
   import base64, json, pathlib
   f = json.loads(pathlib.Path("tests/golden_vectors/fixtures/<name>.json").read_text())
   raw = base64.b64decode(f["signed_entry_xdr_base64"])  # or unsigned_entry_xdr_base64
   pathlib.Path("crates/sorocharge-signer/fuzz/corpus/verify_entry/<name>").write_bytes(raw)
   PY
   ```

3. Commit the new corpus file. Any raw bytes that decode are also welcome as
   corpus entries — the committed fixtures are just a high-quality starting
   point.

## Corpus replay on every pull request, and crash regressions

The nightly `fuzz` job searches for new failures. The `fuzz-corpus` job in
`.github/workflows/ci.yml` runs on every push and pull request and does
something cheaper: for every target that `cargo fuzz list` reports in each of
the three crates, it replays the committed corpus once, without mutating it:

```sh
cargo fuzz run <target> corpus/<target> -- -runs=0
```

The job fails on any crash, and it also fails if a target has no committed
corpus, since there would be nothing to replay. Run the same command locally
from inside a crate's `fuzz/` directory to check before you push.

When the nightly job finds a crash:

1. Download the `fuzz-crash-<crate>-<target>` artifact from the failed run.
   The job uploads it on failure, and the log also prints the input as
   `Base64: ...`.
2. Reproduce it: `cargo fuzz run <target> <path-to-crash-file>`.
3. Fix the bug, and in the same pull request commit the input to
   `fuzz/corpus/<target>/`, named by its SHA-1 as libFuzzer names corpus
   entries (`sha1sum <file>`).

From then on every pull request replays that input, so the crash cannot come
back unnoticed. The first entry made this way is
`sorocharge-mpp/fuzz/corpus/roundtrip_payment_challenge/e79cf030b2ca90ae28edc41db3149b9fca95b07a`
(see that crate's README).
