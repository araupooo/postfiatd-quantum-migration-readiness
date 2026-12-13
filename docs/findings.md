# Findings

Severity scale: Critical / High / Medium / Low / Informational.
Evidence: `evidence/inventory.json` (file:line), `evidence/harness-output.txt`.

## F-01 High — No post-quantum signature path exists; key type is fixed-size classical
`KeyType` has exactly secp256k1/ed25519
(`include/xrpl/protocol/KeyType.h:28-31`); `PublicKey` is a fixed
33-byte buffer (`include/xrpl/protocol/PublicKey.h:65`) dispatched by
lead byte (`src/libxrpl/protocol/PublicKey.cpp:224-237`); `SecretKey`
is 32 bytes (`include/xrpl/protocol/SecretKey.h:52`). ML-DSA-65 needs
1,952 B pk / 4,032 B sk / 3,309 B sig (measured). All account,
validator, signer-list, and node authentication is quantum-vulnerable
with no migration hook in the type system.
Remediation: assessment §7 phases 1-2 (tagged variable-length key
encoding, amendment-gated hybrid signatures).

## F-02 High — No KEM/key-exchange abstraction; peer confidentiality is anonymous DH
KEM inventory category: 0 of 4,395 entries. TLS context allows
anonymous Diffie-Hellman with `verify_none`
(`include/xrpl/basics/make_SSLContext.h:29`,
`src/libxrpl/basics/make_SSLContext.cpp:385-393`); peer authentication
is a separate classical node key
(`src/xrpld/overlay/detail/PeerImp.cpp:1794`). Harvest-now-decrypt-later
applies to peer traffic; there is no hybrid-KEM insertion point.
Remediation: assessment §7 phase 3 (X25519 + ML-KEM-768 combiner,
tested in harness).

## F-03 Medium — Size growth is unbudgeted: ~52x per signature
Hybrid envelope measured at 3,383 B vs 64 B legacy (52.9x); ML-DSA-65
public keys add 1,952 B per signer-list/validation key. Serialization
fields are variable-length (`src/libxrpl/protocol/STValidation.cpp:72-73`)
so nothing breaks structurally, but ledger growth, propagation
bandwidth, and fee accounting have no PQ allowance at the pinned commit.
Remediation: budget ~3.3 KB/signed object before phase-2 activation;
revisit fee/size limits in the same amendment.

## F-04 Medium — Fail-closed verification makes activation all-or-nothing
Unknown key types verify as `false` and digest verification hard-requires
secp256k1 (`src/libxrpl/protocol/PublicKey.cpp:245,288-317`). Safe
against silent mis-verification, but any PQ-signed object is invalid to
every pre-amendment node: rollout must be amendment-coordinated, and
mixed-version operation cannot carry PQ signatures opportunistically.
Remediation: amendment gating per assessment §7; never ship PQ signing
ahead of the amendment.

## F-05 Low — No per-message algorithm negotiation (downgrade surface is absent, keep it absent)
Dispatch is lead-byte + fixed length; there is no negotiated algorithm
field to downgrade. The hybrid envelope design preserves this with a
pinned version+mask and both-required verification; harness tests
reject classical-only/PQ-only masks, legacy version, truncation, and
legacy-only signatures. Risk is future: adding negotiation or an
either/or config flag would create the downgrade path that does not
exist today.
Remediation: design rules in assessment §6 as implementation invariants.

## F-06 Informational — Compute cost is not the migration blocker
ML-DSA-65 verify ~48.9 µs, ML-KEM-768 decaps ~19.0 µs (single machine,
liboqs 0.16.0). Parameter-set choice should be driven by security
category and size, not CPU. Timings are indicative only (claim index).

## F-07 Informational — Amendment mechanism is a suitable activation gate
2,009 versioning entries; documented Supported/Unsupported/Retired
lifecycle and amendment-blocked behaviour for old binaries
(`include/xrpl/protocol/Feature.h:42-88`). No new governance machinery
is needed for PQ activation.
