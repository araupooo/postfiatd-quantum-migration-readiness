# Quantum migration readiness assessment

Pinned source: postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
PQ library: liboqs 0.16.0 (commit `5a1a854b`), local build.
Method: `tools/inventory.py` scans `include/` + `src/` (`*.h/*.hpp/*.cpp`,
1,383 files), assigning each matching line to the first matching category
(priority: kem, signature, key_exchange, storage, versioning);
`tools/harness.c` benchmarks and negative-tests ML-DSA, ML-KEM, and hybrid
constructions with a seeded deterministic RNG. Unedited outputs:
`evidence/inventory.json`, `evidence/harness-output.txt`.

## 1. Inventory summary

| Category | Entries | Reading |
|---|---:|---|
| kem | 0 | No KEM / ML-KEM / Kyber / liboqs / post-quantum code at all |
| signature | 1,721 | secp256k1 + ed25519 only, woven through the whole tree |
| key_exchange | 71 | TLS/SSL context, anonymous DH, peer handshake |
| storage | 594 | `sfSigningPubKey`/`sfSignature`/SignerList/validation fields |
| versioning | 2,009 | Amendment/feature gating is the upgrade mechanism |
| total | 4,395 | 1,383 files scanned |

## 2. Signature surface

- Exactly two key types exist: `KeyType::secp256k1 = 0`,
  `KeyType::ed25519 = 1` (`include/xrpl/protocol/KeyType.h:28-31`).
  `keyTypeFromString`/`to_string` in the same file know no other names.
- Public keys are fixed-size: `PublicKey::size_ = 33`
  (`include/xrpl/protocol/PublicKey.h:65`); the class comment
  (`PublicKey.h:49-58`) documents only the 33-byte compressed secp256k1
  form (lead byte `0x02`/`0x03`) and the `0xED`-prefixed ed25519 form.
- Type dispatch is by lead byte at exactly 33 bytes:
  `publicKeyType` (`src/libxrpl/protocol/PublicKey.cpp:224-237`) returns
  ed25519 for `0xED`, secp256k1 for `0x02`/`0x03`, `nullopt` otherwise.
  There is no length-prefixed or algorithm-tagged key encoding to extend
  in place: an ML-DSA-65 public key is 1,952 bytes (measured, §5), 59x
  the fixed buffer.
- Secret keys are fixed 32-byte arrays
  (`include/xrpl/protocol/SecretKey.h:52`); `generateKeyPair`
  (`SecretKey.h:147`), `signDigest` (`SecretKey.h:160-165`) dispatch on
  `KeyType`. An ML-DSA-65 secret key is 4,032 bytes (measured); even the
  32-byte ML-DSA seed form would need a new derivation path, since the
  existing seed-to-key derivation is classical-curve specific.
- Verification: `verifyDigest` requires secp256k1
  (`src/libxrpl/protocol/PublicKey.cpp:245`, LogicError otherwise);
  `verify` (`PublicKey.cpp:288-317`) branches secp256k1 (sha512Half +
  ECDSA) vs ed25519 (`ed25519_sign_open`), `false` for anything else.
  Unknown key types fail closed today — good for migration safety, but
  it also means a PQ signature is unverifiable by every current node,
  so activation must be amendment-gated (§4), never opportunistic.
- The 1,721 signature-category entries show the blast radius: account,
  validation, signer-list, node-identity, and RPC paths all consume
  `PublicKey`/`SecretKey`/`KeyType`. This is a protocol-wide type
  change, not a leaf-module swap.

## 3. KEM and key-exchange surface

- KEM category: **0 entries**. No ML-KEM, Kyber, liboqs, encaps/decaps,
  or post-quantum reference exists in the pinned tree. There is no KEM
  abstraction to extend; peer confidentiality rests entirely on TLS.
- Key exchange is TLS with anonymous Diffie-Hellman:
  `make_SSLContext` is documented "Create a self-signed SSL context that
  allows anonymous Diffie Hellman"
  (`include/xrpl/basics/make_SSLContext.h:29`) and implemented with
  `initAnonymous` + `verify_none`
  (`src/libxrpl/basics/make_SSLContext.cpp:385-393`). Peer identity is
  established separately in the overlay handshake by node public key
  (secp256k1-checked, `src/xrpld/overlay/detail/PeerImp.cpp:1794`).
  Harvest-now-decrypt-later exposure therefore applies to peer traffic
  confidentiality, while authentication exposure is the classical
  node/validator/account keys themselves.
- Consequence: hybrid key exchange (X25519 + ML-KEM-768, §6) is a new
  subsystem (new handshake fields, new negotiation), whereas hybrid
  signatures extend an existing, well-defined verification surface.
  Signatures are the correct first migration target; KEM follows for
  transport.

## 4. Storage and versioning surface

- Signed objects store variable-length fields: `sfSigningPubKey` and
  `sfSignature` are `soeREQUIRED` in validation and signer inner formats
  (`src/libxrpl/protocol/STValidation.cpp:72-73`,
  `src/libxrpl/protocol/InnerObjectFormats.cpp:43,89,103`), and
  `STTx` reads them as blobs (`src/libxrpl/protocol/STTx.cpp:270,317,429,528`).
  The serialization layer can carry larger keys/signatures without a
  format break; the constraints are the fixed-size `PublicKey` type,
  account-ID derivation from the 33-byte key, fee/size accounting, and
  ledger-state growth — not field encoding.
- Size impact (measured §5): ML-DSA-65 signature 3,309 B vs 64 B ed25519
  (52x); hybrid envelope 3,383 B (52.9x). Every signed transaction and
  validation grows by ~3.3 KB; signer-list entries additionally carry a
  1,952 B public key each. Storage/bandwidth budgeting must precede
  activation, not follow it.
- Versioning: 2,009 amendment/feature entries. `Feature.h` documents the
  amendment lifecycle (Supported/Unsupported/Retired, amendment-blocked
  state for old binaries, `include/xrpl/protocol/Feature.h:42-88`).
  This is a mature, ledger-coordinated activation mechanism and is the
  natural gate for a new key type: nodes that do not understand it
  become amendment-blocked rather than silently mis-verifying.
- What versioning does **not** provide: per-message algorithm
  negotiation. Key-type dispatch is by lead byte at fixed length (§2),
  so a new type needs a new lead-byte/length convention plus amendment
  gating; there is no in-band downgrade negotiation to abuse today, and
  the hybrid design (§6) must keep it that way (pinned version+mask,
  both components required).

## 5. Measured PQ primitives (liboqs 0.16.0, deterministic harness)

Unedited output: `evidence/harness-output.txt` (43 checks, 0 fails).
Timings are single-machine means and vary per run; sizes and SHA-256
digests are reproducible (seeded xorshift64* RNG via
`OQS_randombytes_custom_algorithm`).

| Algorithm | pk | sk | sig/ct | keygen µs | sign/encaps µs | verify/decaps µs |
|---|---:|---:|---:|---:|---:|---:|
| ML-DSA-44 | 1,312 | 2,560 | 2,420 | 27.4 | 93.6 | 30.7 |
| ML-DSA-65 | 1,952 | 4,032 | 3,309 | 51.0 | 146.2 | 48.9 |
| ML-DSA-87 | 2,592 | 4,896 | 4,627 | 71.6 | 192.2 | 71.0 |
| ML-KEM-512 | 800 | 1,632 | 768 | 8.0 | 9.0 | 12.2 |
| ML-KEM-768 | 1,184 | 2,400 | 1,088 | 13.6 | 14.2 | 19.0 |
| ML-KEM-1024 | 1,568 | 3,168 | 1,568 | 18.7 | 19.4 | 25.6 |

ML-DSA-65 verify (~49 µs) is the same order as classical verification
budgets; size is the bottleneck (§4).

Negative results (all PASS = correctly rejected / implicit rejection):
tampered signature, wrong key, tampered message, truncated signature,
and zero signature rejected for all three ML-DSA parameter sets;
tampered ciphertext, wrong key, and zero ciphertext produce a
non-matching shared secret (implicit rejection, no error oracle) for
all three ML-KEM parameter sets.

## 6. Hybrid design

Signature envelope v1 (implemented and tested in `tools/harness.c`):
`[0x01 version][0x03 both-required mask][u32be len][Ed25519 sig]
[u32be len][ML-DSA-65 sig]`, 3,383 bytes total. Verification requires
the pinned version and mask, exact lengths, and **both** component
signatures valid over the same message. Tested rejections: tampered
classical part, tampered PQ part, classical-only mask (`0x01`),
PQ-only mask (`0x02`), legacy version byte (`0x00`), truncated
envelope, legacy-only 64-byte signature (compatibility gate), malformed
length field. Downgrade is structurally impossible without changing
the pinned header, and any header change fails verification.

KEM combiner (implemented and tested): X25519 + ML-KEM-768,
`SHA256("hybrid-kem-v1" || ss_x25519 || ss_mlkem768)`. Tested: combined
secret agreement across parties; zeroing either component changes the
combined secret (both contribute); tampered ML-KEM ciphertext changes
the combined secret. Domain-separation string versions the combiner.

Design rules carried into implementation:
1. Both-required, always. No either/or acceptance path, in code or in
   configuration; a config flag that permits classical-only reopens
   downgrade.
2. Algorithm identity lives in the envelope header + amendment state,
   never in unauthenticated negotiation.
3. Exact-length parsing; trailing/truncated bytes reject.
4. Classical component stays until PQ-only is amendment-activated;
   removing it is itself an amendment, not a config change.

## 7. Rollout decision

Decision: **hybrid-first, signatures before transport, amendment-gated,
ML-DSA-65 + Ed25519 / ML-KEM-768 + X25519 (Category 3).**

1. Phase 0 (now): inventory + harness (this pack). No protocol change.
2. Phase 1: variable-length key type. Introduce an algorithm-tagged,
   length-prefixed public-key encoding alongside the 33-byte form;
   account-ID derivation versioned explicitly. Gate: amendment,
   default off. Exit criteria: old nodes amendment-block, never
   mis-verify (fail-closed behaviour in §2 preserved).
3. Phase 2: hybrid signatures for validator validations first
   (small, known signer set; highest authentication value), then
   account transactions. Both-required envelope (§6). Budget ledger
   growth at ~3.3 KB per signed object before activation.
4. Phase 3: hybrid key exchange for peer transport (X25519 +
   ML-KEM-768 combiner, §6), replacing anonymous-DH-only TLS
   confidentiality; node-identity authentication moves to hybrid
   signatures in the same phase.
5. Phase 4: PQ-only, only by a later amendment after hybrid has run
   a full amendment cycle without incident; classical-only acceptance
   is removed by that amendment, not before.

Rejected alternatives: PQ-only flag day (breaks every existing key and
node at once; no fallback if ML-DSA implementation flaws emerge);
classical-only until a quantum break is imminent (signature forgery is
not retroactively fixable — keys must rotate before, not after);
ML-DSA-44/ML-KEM-512 as defaults (Category 1 margin is thin for a
long-lived ledger; measured cost of Category 3 is ~1.4x size, same
order compute); ML-DSA-87/ML-KEM-1024 as defaults (Category 5 size
cost buys margin the hybrid classical component already hedges).

## 8. Limits

Single-machine timings; no compiled postfiatd integration was built or
run; no live-network, ledger-growth, or fee-market measurement;
liboqs is a research-grade library and production use needs its own
audit/FIPS-module decision. See `docs/claim-index.md` UNSUPPORTED rows.
