# postfiatd quantum migration readiness

Signature, KEM, key-exchange, storage, and versioning inventory of
postfiatd at pinned commit `0085a1ff885d6a446369cf73a4430f75af22be55`,
with a deterministic ML-DSA / ML-KEM / hybrid benchmark and negative
harness against liboqs 0.16.0 (commit `5a1a854b`), a hybrid design, and a
rollout decision.

## Contents
- `docs/assessment.md` — inventory analysis, hybrid design, rollout decision
- `docs/findings.md` — severity-rated findings and remediation
- `docs/claim-index.md` — claim-by-claim evidence mapping
  (SOURCE / MEASURED / UNSUPPORTED)
- `tools/inventory.py` — stdlib inventory scanner (file:line surfaces)
- `tools/harness.c` — ML-DSA/ML-KEM/hybrid benchmark + negative harness
- `tools/run_harness.sh` — build + run harness (`OQS_PREFIX`, default `~/_oqs`)
- `evidence/inventory.json` — unedited inventory output
- `evidence/harness-output.txt` — unedited harness output (full SHA-256
  digests of signatures/ciphertexts/envelope; timings vary per run,
  digests and pass/fail outcomes are reproducible)
- `evidence/fresh-clone-transcript.txt` — fresh-clone verification transcript
- `SHA256SUMS` — SHA-256 of every file in this pack except `SHA256SUMS` itself

## Primary digest
The primary digest of this pack is defined as **SHA-256 of the file
`SHA256SUMS`** (i.e. `sha256sum SHA256SUMS`). It is recorded outside the
pack, because a file cannot contain its own digest. Verify with:

```sh
sha256sum -c SHA256SUMS   # every listed file
sha256sum SHA256SUMS      # primary digest
```

## Reproduce
```sh
python3 tools/inventory.py --root <postfiatd-checkout-at-pinned-commit> --out /tmp/inventory.json
OQS_PREFIX=<liboqs-0.16.0-install> sh tools/run_harness.sh
```
Inventory: Python 3 standard library only. Harness: C11, liboqs 0.16.0,
OpenSSL libcrypto (Ed25519/X25519 classical components).

CI (`.github/workflows/ci.yml`) reruns the harness and diffs it against
`evidence/harness-output.txt`, excluding the environment-/timing-dependent
lines: `BENCH` lines (per-run timings) and the `openssl_version=` line
(recorded under OpenSSL 3.0.13; other machines ship a different OpenSSL).
All SHA-256 digests — including those on `BENCH` lines — are extracted and
compared separately, and every remaining line must match exactly.
