#!/usr/bin/env python3
"""Inventory signature/KEM/key-exchange/storage/versioning surfaces.

Stdlib only. Scans include/ and src/ (*.h, *.hpp, *.cpp) of a postfiatd
checkout, assigns each matching line to the first matching category
(priority order below), emits deterministic sorted JSON.
Usage: inventory.py --root <checkout> --out <file>
"""
import argparse, json, re, sys
from pathlib import Path

CATEGORIES = [
    ("kem", r"ML[-_ ]?KEM|Kyber|liboqs|OQS_KEM|OQS_KEM_encaps|OQS_KEM_decaps|post[- ]quantum|\bKEM\b"),
    ("signature", r"KeyType|PublicKey|SecretKey|signDigest|verifyDigest|secp256k1|ed25519|Ed25519|generateKeyPair|derivePublicKey|ML[-_ ]?DSA|Dilithium"),
    ("key_exchange", r"ECDH|Diffie|key.?exchange|async_handshake|ssl_context|TLS|NodeIdentity|nodepubkey|TMHello|Handshake"),
    ("storage", r"sfSigningPubKey|sfSignature|sfRegularKey|SignerList|sfSigner|sfMasterKey|STValidation|signingHash|getSigningHash"),
    ("versioning", r"[Aa]mendment|feature[A-Z]\w+|protocolVersion|ApiVersion|amendmentBlocked|Rules\s*\("),
]

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--root", required=True); ap.add_argument("--out", required=True)
    a = ap.parse_args(); root = Path(a.root)
    pats = [(n, re.compile(p)) for n, p in CATEGORIES]
    entries = {n: [] for n, _ in CATEGORIES}; files = 0
    for sub in ("include", "src"):
        d = root / sub
        if not d.is_dir(): continue
        for f in sorted(d.rglob("*")):
            if f.suffix not in (".h", ".hpp", ".cpp") or not f.is_file(): continue
            files += 1
            try: lines = f.read_text(errors="replace").splitlines()
            except OSError: continue
            rel = str(f.relative_to(root))
            for i, line in enumerate(lines, 1):
                for name, pat in pats:
                    if pat.search(line):
                        entries[name].append({"file": rel, "line": i, "text": line.strip()[:160]})
                        break
    out = {
        "pinned_commit": "0085a1ff885d6a446369cf73a4430f75af22be55",
        "files_scanned": files,
        "patterns": {n: p for n, p in CATEGORIES},
        "counts": {n: len(v) for n, v in entries.items()},
        "total_entries": sum(len(v) for v in entries.values()),
        "entries": entries,
    }
    Path(a.out).write_text(json.dumps(out, indent=1, sort_keys=False) + "\n")
    print(f"files_scanned={files} total_entries={out['total_entries']} counts={out['counts']}")

if __name__ == "__main__": main()
