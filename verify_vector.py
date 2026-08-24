#!/usr/bin/env python3
"""Check that this tool really does open a real Etergis export.

testdata/export_vector.json was produced by the Etergis app's own encryption
code. This script opens it with etergis_recover.py, which was written from
the public whitepaper instead, and compares the recovered text against what
the app encrypted. Two implementations built separately, agreeing, is the
only version of a recovery claim worth anything.

It watches the other direction too. That test export is committed and stays
put, so if a change ever stopped old data from opening, this fails. People
can be unreachable for years before their information is delivered, and
quietly breaking data already written is the one failure this cannot have.

Newer items need ML-KEM-768, from OpenSSL 3.5+ or `pip install kyber-py`.
With neither, those checks say SKIP out loud instead of passing quietly, and
the older half still runs.

Usage:  python3 verify_vector.py [path/to/export_vector.json]
Exit:   0 pass, with any skips named. 1 fail.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from etergis_recover import recover  # noqa: E402


def mlkem_available() -> bool:
    """True when ML-KEM-768 decapsulation can run by either supported path."""
    openssl = shutil.which("openssl")
    if openssl:
        try:
            out = subprocess.run(
                [openssl, "list", "-kem-algorithms"],
                capture_output=True, text=True, timeout=30,
            ).stdout
            if "ML-KEM-768" in out:
                return True
        except Exception:
            pass
    try:
        import kyber_py.ml_kem  # noqa: F401
        return True
    except ImportError:
        return False


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        HERE, "testdata", "export_vector.json"
    )
    if not os.path.exists(path):
        print(f"FAIL: no vector at {path}\n"
              "Generate it with:  cd apps/client && flutter test "
              "test/export_vector_generator_test.dart")
        return 1

    with open(path, "rb") as fh:
        vector = json.load(fh)

    passphrase = vector.get("vector_passphrase")
    expected = vector.get("expected_plaintext") or {}
    if not passphrase or not expected:
        print("FAIL: vector is missing vector_passphrase / expected_plaintext")
        return 1

    have_mlkem = mlkem_available()
    hybrid_ids = {
        s["id"] for s in vector.get("secrets", [])
        if (s.get("owner_dek_wrap_version") or "") == "3"
    }

    try:
        recovered, failures = recover(vector, passphrase)
    except Exception as exc:
        # Opening the key envelope is the first thing that can fail, and a
        # wrong passphrase lands here. A traceback would bury the answer.
        reason = str(exc).strip() or type(exc).__name__
        print(f"FAIL could not open the vault key envelope: {reason}")
        print("     (wrong passphrase, or the vector's key_material is damaged)")
        return 1
    by_id = {r.secret_id: r for r in recovered}

    problems: list[str] = []
    skipped: list[str] = []
    checked = 0

    for sid, want in expected.items():
        if sid in hybrid_ids and not have_mlkem:
            skipped.append(f"{sid} (hybrid v3; no ML-KEM-768 available: need OpenSSL 3.5+ or pip install kyber-py)")
            continue
        got = by_id.get(sid)
        if got is None:
            problems.append(f"{sid}: not recovered")
            continue
        pairs = [
            ("body", got.body),
            ("message", got.message),
            ("attachment", got.attachments[0][1] if got.attachments else None),
        ]
        for name, actual in pairs:
            if name not in want:
                continue
            checked += 1
            actual_text = actual.decode("utf-8") if actual is not None else None
            if actual_text != want[name]:
                problems.append(
                    f"{sid}.{name}: expected {want[name]!r}, got {actual_text!r}"
                )

    for line in failures:
        sid = line.split(":", 1)[0]
        if sid in hybrid_ids and not have_mlkem:
            continue
        problems.append(f"decrypt error {line}")

    for line in skipped:
        print(f"SKIP {line}")
    if problems:
        for line in problems:
            print(f"FAIL {line}")
        return 1

    print(f"PASS. Opened a real Etergis export and recovered all {checked} "
          f"pieces of text exactly as the app encrypted them.")
    if skipped:
        print("Note: the newer post-quantum items were skipped here. To cover "
              "them, install OpenSSL 3.5+ or run: pip install kyber-py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
