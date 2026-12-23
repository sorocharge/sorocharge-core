# The merge gate

Every pull request into `main`, from anyone, has to pass the same five
required checks. A contributor's own extra checks are not part of this.

| Check | What it proves |
|---|---|
| `malware-scan` | No known supply-chain indicators, no new process spawning or encoded payloads, no ClamAV hit, and no change to the scanner or its allowlist without a maintainer. |
| `build-test` | `cargo fmt`, `cargo clippy -D warnings`, the build, the full test suite and the rustdoc check pass. |
| `golden-vectors` | The reference generators (`@stellar/stellar-sdk`, `@x402/stellar`) reproduce the committed fixtures unchanged, and the Rust output matches every fixture byte for byte. |
| `deny` | No dependency has a known security advisory or a licence outside the allowed list (`cargo deny check`). |
| `auto-merge` | A maintainer approved the pull request's latest commit, and the four checks above are green on it. |

Branch protection requires exactly these five. The `auto-merge` check is
set by [`scripts/merge_gate.py`](../scripts/merge_gate.py), which
[`merge-gate.yml`](../.github/workflows/merge-gate.yml) runs from `main`.
It never runs a pull request's own code, so a pull request cannot change
how it is judged. Maintainers are listed in
[`.github/merge-gate.json`](../.github/merge-gate.json).

## How a pull request gets merged

1. The contributor opens the pull request. `auto-merge` shows as pending:
   "Waiting for @ciscokwiz to approve: comment /approve".
2. A maintainer approves **the latest commit**, in any of three ways:
   - Comment `/approve` on its own. It approves the commit that was the
     pull request's latest when the comment was written; a push after it
     needs a new `/approve`. This also works on a pull request opened from
     the maintainer's own account, which GitHub does not let its author
     approve as a review.
   - Or comment `/approve <first 7 characters of the latest commit>`, for
     example `/approve 1a2b3c4`, to name the commit.
   - Or, on the pull request, open **Files changed**, press **Review
     changes**, choose **Approve** and press **Submit review**.
3. Once the other four checks are green on that commit, the gate sets
   `auto-merge` to green and merges the pull request with a merge commit.
   An approval by comment is picked up at once; an Approve review is picked
   up within about 10 minutes, or at once if a check finishes after it.

A push after the approval needs a new approval, because an approval covers
only the commit it was given for. A maintainer's "Request changes" review blocks the merge until they
approve.

The gate never merges a pull request that changes
`.github/workflows/`: GitHub does not let the Actions token change workflow
files. When such a pull request is approved and green, `auto-merge` says so,
and a maintainer presses **Merge** themselves. Look closely at what it
changes in CI before approving it, because a pull request can edit the
workflow that runs its own checks.

## Branch protection

Under **Settings → Branches**, the rule for `main` requires these five
status checks: `malware-scan`, `build-test`, `golden-vectors`, `deny` and
`auto-merge`. Required approvals stay at 0, because the gate itself
enforces the maintainer's approval and a maintainer cannot approve their
own pull request. GitHub only offers a check in that list after it has
run once on a recent commit.
