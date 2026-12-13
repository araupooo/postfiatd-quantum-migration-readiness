# Claim index

Labels: SOURCE = pinned-source file:line in `evidence/inventory.json` or
cited directly; MEASURED = `evidence/harness-output.txt` (liboqs 0.16.0,
deterministic RNG, 43 checks / 0 fails); UNSUPPORTED = not established
by this pack.

| ID | Claim | Label | Evidence |
|---|---|---|---|
| C-01 | Only secp256k1/ed25519 key types exist | SOURCE | `KeyType.h:28-31`; signature count 1,721 |
| C-02 | Public keys fixed 33 B, lead-byte dispatch, fail-closed unknown types | SOURCE | `PublicKey.h:65`; `PublicKey.cpp:224-237,245,288-317` |
| C-03 | Secret keys fixed 32 B; sign/derive dispatch on KeyType | SOURCE | `SecretKey.h:52,147,160-165` |
| C-04 | Zero KEM/ML-KEM/liboqs/post-quantum code in pinned tree | SOURCE | kem count 0 / 4,395 entries, 1,383 files |
| C-05 | Peer TLS allows anonymous DH, verify_none; node key classical | SOURCE | `make_SSLContext.h:29`; `make_SSLContext.cpp:385-393`; `PeerImp.cpp:1794` |
| C-06 | Signing fields variable-length in storage formats | SOURCE | `STValidation.cpp:72-73`; `InnerObjectFormats.cpp:43,89`; `STTx.cpp:270,317` |
| C-07 | Amendment lifecycle exists as activation gate | SOURCE | `Feature.h:42-88`; versioning count 2,009 |
| C-08 | ML-DSA-44/65/87 sizes and mean timings as tabled | MEASURED | BENCH sig lines, harness output |
| C-09 | ML-KEM-512/768/1024 sizes and mean timings as tabled | MEASURED | BENCH kem lines, harness output |
| C-10 | Tamper/wrong-key/tampered-message/truncated/zero signatures rejected (all ML-DSA sets) | MEASURED | 15 CHECK lines PASS |
| C-11 | Tampered/wrong-key/zero ciphertexts implicitly rejected (all ML-KEM sets) | MEASURED | 12 CHECK lines PASS |
| C-12 | Hybrid envelope 3,383 B, 52.9x legacy; downgrade/malformed/legacy-only rejected | MEASURED | HYBRID sig line + 9 CHECK lines PASS |
| C-13 | Hybrid KEM combiner agreement; both components contribute; tamper changes secret | MEASURED | HYBRID kem line + 4 CHECK lines PASS |
| C-14 | Harness digests reproducible across runs (timings vary) | MEASURED | seeded RNG; full SHA-256 printed per BENCH/HYBRID line |
| C-15 | Production postfiatd throughput/latency with PQ verification integrated | UNSUPPORTED | no compiled-node integration built or run |
| C-16 | Ledger growth / fee-market / propagation impact at network scale | UNSUPPORTED | per-object sizes measured; network effects not modelled |
| C-17 | liboqs 0.16.0 suitability as production/FIPS-validated module | UNSUPPORTED | research library; no audit or FIPS claim made |
| C-18 | Quantum timeline / date by which migration must complete | UNSUPPORTED | no timeline evidence in this pack |
| C-19 | Side-channel resistance of measured implementations | UNSUPPORTED | no side-channel testing performed |
| C-20 | Account-ID / address compatibility of a future tagged key encoding | UNSUPPORTED | design direction only; no encoding implemented |
