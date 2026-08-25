#!/usr/bin/env python3
"""Decrypt an Etergis data export without Etergis.

Point it at the JSON from Settings, Your data, give it your vault passphrase,
and it prints or writes what is inside. No network, no account.

    python3 etergis_recover.py etergis-export-2026-08-24.json
    python3 etergis_recover.py export.json --out ./recovered

A product that promises to reach your people when you cannot has to outlive
the company selling it. Every construction below is specified in the public
whitepaper at https://etergis.com/whitepaper, and this file was written from
that document rather than from the app's source, which is the only way to
show the document is enough on its own.

Install:
    pip install cryptography argon2-cffi
Newer items also need ML-KEM-768, from OpenSSL 3.5+ or `pip install kyber-py`.
Older items need neither.

Exit codes: 0 everything opened, 3 some of it, 2 none.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Any

try:
    from argon2.low_level import Type as Argon2Type, hash_secret_raw
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError as exc:  # pragma: no cover - dependency guidance
    sys.exit(
        f"Missing dependency: {exc.name}\n"
        "Install both with:  pip install cryptography argon2-cffi"
    )

# --- Constants, all from the whitepaper's specification ---------------------
ENVELOPE_AAD = b"etergis-private-key-v2"
HKDF_SALT_V2 = b"etergis.salt.v2"
HKDF_INFO_V2 = b"etergis.kek.recipient-wrap.v2"
HKDF_INFO_V3 = b"etergis.kek.recipient-wrap.v3"
WRAP_AAD_V2 = b"etergis.aad.recipient-wrap.v2"
WRAP_AAD_V3 = b"etergis.aad.recipient-wrap.v3"
MLKEM_768_OID = "2.16.840.1.101.3.4.4.2"


def b64d(value: str | None, field: str) -> bytes:
    """Standard padded base64, as the export's encoding note specifies."""
    if not value:
        raise ValueError(f"missing required field: {field}")
    return base64.b64decode(value)


def aes_gcm_open(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes,
                 aad: bytes) -> bytes:
    """AES-256-GCM with a DETACHED tag, which is how Etergis stores them."""
    return AESGCM(key).decrypt(nonce, ciphertext + tag, aad)


# --- Step 1: the key envelopes ---------------------------------------------
def open_envelope(envelope_b64: str, passphrase: str) -> bytes:
    """Open an EnvelopeV2 document and return the private key bytes.

    The envelope is base64(JSON) and self-describing: it carries its own
    Argon2id parameters and salt, so this function needs no constants
    beyond the shared AAD. Both key envelopes (X25519 seed, ML-KEM secret
    key) use this same format under the same passphrase.
    """
    if not envelope_b64:
        # An account that never finished vault setup exports with no key
        # envelope at all. Without this the base64 decoder raised a type
        # error about NoneType, which tells the reader nothing about what
        # went wrong or whether their passphrase was even the problem.
        raise ValueError(
            "this export contains no vault key, so there is nothing here to "
            "unlock. That happens when the account never finished setting up "
            "a vault, which also means it holds no encrypted information"
        )
    env = json.loads(base64.b64decode(envelope_b64))
    if env.get("v") != 2:
        raise ValueError(f"unsupported envelope version: {env.get('v')!r}")
    if env.get("kdf") != "argon2id":
        raise ValueError(f"unsupported KDF: {env.get('kdf')!r}")
    if env.get("aad") != ENVELOPE_AAD.decode():
        raise ValueError("envelope AAD mismatch (domain separation violation)")

    p = env["kdf_params"]
    kek = hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=b64d(env.get("salt_b64"), "salt_b64"),
        time_cost=int(p["t"]),
        memory_cost=int(p["m"]),   # KiB, as stored
        parallelism=int(p["p"]),
        hash_len=int(p["len"]),
        type=Argon2Type.ID,
    )
    return aes_gcm_open(
        kek,
        b64d(env.get("nonce_b64"), "nonce_b64"),
        b64d(env.get("ciphertext_b64"), "ciphertext_b64"),
        b64d(env.get("tag_b64"), "tag_b64"),
        ENVELOPE_AAD,
    )


# --- Step 2: ML-KEM-768 decapsulation, for v3 (hybrid) wraps ---------------
def _pkcs8_mlkem768(secret_key: bytes) -> bytes:
    """Wrap a raw ML-KEM-768 secret key as PKCS#8 DER for the OpenSSL CLI.

    Hand-rolled DER because the structure is fixed and tiny: a SEQUENCE of
    version 0, an AlgorithmIdentifier holding the ML-KEM-768 OID, and the
    key as an OCTET STRING. Pulling in an ASN.1 library for 30 bytes of
    header would work against this file's it-still-runs-in-a-decade goal.
    """
    def der_len(n: int) -> bytes:
        if n < 0x80:
            return bytes([n])
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(raw)]) + raw

    def tlv(tag: int, payload: bytes) -> bytes:
        return bytes([tag]) + der_len(len(payload)) + payload

    def oid_der(dotted: str) -> bytes:
        parts = [int(x) for x in dotted.split(".")]
        body = bytes([parts[0] * 40 + parts[1]])
        for part in parts[2:]:
            chunk = [part & 0x7F]
            part >>= 7
            while part:
                chunk.append((part & 0x7F) | 0x80)
                part >>= 7
            body += bytes(reversed(chunk))
        return tlv(0x06, body)

    version = tlv(0x02, b"\x00")
    alg_id = tlv(0x30, oid_der(MLKEM_768_OID))
    # The private key OCTET STRING carries the raw key inside another
    # OCTET STRING, per the ML-KEM PKCS#8 encoding.
    priv = tlv(0x04, tlv(0x04, secret_key))
    return tlv(0x30, version + alg_id + priv)


def _openssl_has_mlkem(openssl: str) -> bool:
    try:
        out = subprocess.run(
            [openssl, "list", "-kem-algorithms"],
            capture_output=True, text=True, timeout=30,
        ).stdout
    except Exception:
        return False
    return "ML-KEM-768" in out


def mlkem768_decap(secret_key: bytes, ciphertext: bytes) -> bytes:
    """Decapsulate ML-KEM-768. Returns the 32-byte shared secret.

    Prefers OpenSSL 3.5+, the most widely deployed hardened implementation.
    Falls back to the pure-Python `kyber-py` package when OpenSSL is absent
    or too old, so recovery still works on an air-gapped or elderly machine.

    On the fallback: it is a reference implementation, not side-channel
    hardened. That trade is acceptable here and nowhere else, because this
    is a one-shot offline decryption of your own data on your own machine,
    with no attacker positioned to time it. Both paths were verified to
    produce identical shared secrets. Note also that a wrong decapsulation
    cannot pass silently: it yields a wrong key encryption key, and the
    AES-GCM tag check downstream fails loudly.
    """
    openssl = shutil.which("openssl")
    if not openssl or not _openssl_has_mlkem(openssl):
        try:
            from kyber_py.ml_kem import ML_KEM_768
        except ImportError:
            raise RuntimeError(
                "This export contains post-quantum (v3) wraps. Install "
                "OpenSSL 3.5+ (check: openssl list -kem-algorithms), or "
                "run: pip install kyber-py . Classical (v2) items still "
                "recover without either."
            ) from None
        return ML_KEM_768.decaps(secret_key, ciphertext)
    with tempfile.TemporaryDirectory() as tmp:
        key_path = os.path.join(tmp, "mlkem.der")
        ct_path = os.path.join(tmp, "ct.bin")
        ss_path = os.path.join(tmp, "ss.bin")
        with open(key_path, "wb") as fh:
            fh.write(_pkcs8_mlkem768(secret_key))
        with open(ct_path, "wb") as fh:
            fh.write(ciphertext)
        proc = subprocess.run(
            [openssl, "pkeyutl", "-decap", "-inkey", key_path,
             "-keyform", "DER", "-in", ct_path, "-secret", ss_path],
            capture_output=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                "OpenSSL could not decapsulate the ML-KEM ciphertext: "
                + proc.stderr.decode(errors="replace").strip()
            )
        with open(ss_path, "rb") as fh:
            return fh.read()


# --- Step 3: unwrap the owner's DEK ----------------------------------------
def unwrap_owner_dek(secret: dict[str, Any], x25519_seed: bytes,
                     mlkem_secret_key: bytes | None) -> bytes:
    """Recover a secret's DEK from the owner's wrap (v2 classical or v3 hybrid)."""
    version = (secret.get("owner_dek_wrap_version") or "").strip()
    eph_pub = b64d(secret.get("owner_dek_ephemeral_pub_b64"),
                   "owner_dek_ephemeral_pub_b64")
    ss_x25519 = X25519PrivateKey.from_private_bytes(x25519_seed).exchange(
        X25519PublicKey.from_public_bytes(eph_pub)
    )

    if version == "3":
        if not mlkem_secret_key:
            raise RuntimeError(
                "hybrid (v3) wrap but this export has no ML-KEM key envelope"
            )
        mlkem_ct = b64d(secret.get("owner_dek_mlkem_ct_b64"),
                        "owner_dek_mlkem_ct_b64")
        ss_mlkem = mlkem768_decap(mlkem_secret_key, mlkem_ct)
        ikm = ss_x25519 + ss_mlkem
        salt = eph_pub + mlkem_ct[:32]
        info, aad = HKDF_INFO_V3, WRAP_AAD_V3
    else:
        ikm, salt = ss_x25519, HKDF_SALT_V2
        info, aad = HKDF_INFO_V2, WRAP_AAD_V2

    kek = HKDF(algorithm=SHA256(), length=32, salt=salt, info=info).derive(ikm)
    return aes_gcm_open(
        kek,
        b64d(secret.get("owner_dek_nonce_b64"), "owner_dek_nonce_b64"),
        b64d(secret.get("owner_wrapped_dek_b64"), "owner_wrapped_dek_b64"),
        b64d(secret.get("owner_dek_tag_b64"), "owner_dek_tag_b64"),
        aad,
    )


# --- Step 4: content -------------------------------------------------------
def content_aad(secret_id: str) -> bytes:
    """The binding is byte-exact on the id as exported (lowercase, hyphenated)."""
    return f"etergis.aad.secret-content.v2|{secret_id}".encode("utf-8")


def decrypt_part(part: dict[str, Any], keys: tuple[str, str, str], dek: bytes,
                 aad: bytes) -> bytes | None:
    ct_key, nonce_key, tag_key = keys
    if not part.get(ct_key):
        return None
    return aes_gcm_open(
        dek,
        b64d(part.get(nonce_key), nonce_key),
        b64d(part.get(ct_key), ct_key),
        b64d(part.get(tag_key), tag_key),
        aad,
    )


def safe_name(value: str, fallback: str) -> str:
    """Turn a title or filename from the export into a safe path segment.

    Everything here arrives from the file being read, so it is untrusted:
    strip directory separators, drop the characters Windows refuses, and cap
    the length. A name that empties out becomes the fallback rather than a
    dotfile or a blank.
    """
    name = os.path.basename((value or "").strip()).replace("\\", "")
    for ch in '<>:"|?*\0':
        name = name.replace(ch, "")
    name = name.strip(". ")
    return name[:80] or fallback


@dataclass
class Recovered:
    secret_id: str
    title: str | None
    body: bytes | None
    message: bytes | None
    attachments: list[tuple[str, bytes]]


def recover(export: dict[str, Any], passphrase: str) -> tuple[list[Recovered], list[str]]:
    km = export.get("key_material") or {}
    seed = open_envelope(km.get("private_key_envelope_b64"), passphrase)

    mlkem_secret_key = None
    if km.get("mlkem_private_key_envelope_b64"):
        mlkem_secret_key = open_envelope(
            km["mlkem_private_key_envelope_b64"], passphrase
        )

    recovered: list[Recovered] = []
    failures: list[str] = []
    for secret in export.get("secrets") or []:
        sid = str(secret.get("id"))
        try:
            dek = unwrap_owner_dek(secret, seed, mlkem_secret_key)
            aad = content_aad(sid)
            body = decrypt_part(
                secret, ("ciphertext_b64", "nonce_b64", "tag_b64"), dek, aad
            )
            message = decrypt_part(
                secret,
                ("recipient_message_b64", "recipient_message_nonce_b64",
                 "recipient_message_tag_b64"),
                dek, aad,
            )
            files = []
            for att in secret.get("attachments") or []:
                data = decrypt_part(
                    att, ("ciphertext_b64", "nonce_b64", "tag_b64"), dek, aad
                )
                if data is not None:
                    files.append((att.get("filename") or f"{att.get('id')}.bin", data))
            recovered.append(
                Recovered(sid, secret.get("title"), body, message, files)
            )
        except Exception as exc:
            # InvalidTag and friends stringify to nothing, which produced
            # blank failure lines. Name the type when there is no message.
            reason = str(exc).strip() or type(exc).__name__
            if type(exc).__name__ == "InvalidTag":
                reason = ("authentication failed (InvalidTag): the wrap or "
                          "content has been altered, or a field is mismatched")
            failures.append(f"{sid}: {reason}")
    return recovered, failures


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Decrypt an Etergis data export offline."
    )
    ap.add_argument("export", help="path to the export JSON")
    ap.add_argument("--out", help="write recovered files to this directory "
                                  "instead of printing")
    ap.add_argument("--passphrase-env",
                    help="read the vault passphrase from this env var "
                         "instead of prompting (for scripted use)")
    args = ap.parse_args()

    with open(args.export, "rb") as fh:
        export = json.load(fh)

    fmt = export.get("format")
    if fmt and not str(fmt).startswith("etergis-export/"):
        print(f"warning: unrecognized export format {fmt!r}", file=sys.stderr)

    if args.passphrase_env:
        passphrase = os.environ.get(args.passphrase_env, "")
        if not passphrase:
            print(f"env var {args.passphrase_env} is empty", file=sys.stderr)
            return 2
    else:
        passphrase = getpass.getpass("Vault passphrase: ")

    try:
        recovered, failures = recover(export, passphrase)
    except Exception as exc:
        # The overwhelmingly likely cause is a wrong passphrase: the tag
        # check on the key envelope is the first thing that fails.
        # A wrong passphrase fails the envelope's tag check and stringifies
        # to nothing useful, so say the likely cause out loud rather than
        # printing an empty reason.
        reason = str(exc).strip() or "the passphrase did not open it"
        print(f"Could not open your vault key: {reason}", file=sys.stderr)
        if "no vault key" not in reason:
            print("Check the passphrase for a leading or trailing space, and "
                  "for a capital letter your phone may have added.",
                  file=sys.stderr)
        return 2

    for position, item in enumerate(recovered, start=1):
        title = item.title or "(untitled)"
        if args.out:
            # Folders are named for the item, not its id. Someone opening
            # this in a file manager during a bad week should see "Home
            # access" and not a row of identical-looking UUIDs. The number
            # keeps the order stable and two same-named items apart.
            folder = os.path.join(
                args.out, f"{position:02d} {safe_name(title, 'item')}"
            )
            os.makedirs(folder, exist_ok=True)
            if item.body is not None:
                with open(os.path.join(folder, "information.txt"), "wb") as fh:
                    fh.write(item.body)
            if item.message is not None:
                path = os.path.join(folder, "message for your contact.txt")
                with open(path, "wb") as fh:
                    fh.write(item.message)
            for name, data in item.attachments:
                # Names come from the export, so they get the same treatment
                # as any untrusted string before touching the filesystem.
                with open(os.path.join(folder, safe_name(name, "attachment")), "wb") as fh:
                    fh.write(data)
            print(f"{title}  ->  {folder}")
        else:
            print(f"\n=== {title}  [{item.secret_id}] ===")
            if item.body is not None:
                print(item.body.decode("utf-8", errors="replace"))
            if item.message is not None:
                print("--- message for your contact ---")
                print(item.message.decode("utf-8", errors="replace"))
            for name, data in item.attachments:
                print(f"--- attachment: {name} ({len(data)} bytes, use --out) ---")

    print(f"\nRecovered {len(recovered)} item(s).", file=sys.stderr)
    for line in failures:
        print(f"FAILED {line}", file=sys.stderr)

    if failures:
        return 3 if recovered else 2
    return 0 if recovered else 2


if __name__ == "__main__":
    raise SystemExit(main())
