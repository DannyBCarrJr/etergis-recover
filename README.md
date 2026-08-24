# etergis-recover

You have a file named something like `etergis-export-2026-08-24.json`, and you
need what is inside it. This opens it.

It runs on your own computer. It contacts nobody, needs no account, and does
not require Etergis to still exist. That last part is the point.

## Open your export

You need Python 3.9 or newer. Four commands:

```bash
git clone https://github.com/DannyBCarrJr/etergis-recover.git
cd etergis-recover
pip install cryptography argon2-cffi
python3 etergis_recover.py /path/to/your-export.json
```

It asks for your vault passphrase and prints what it finds.

If your export has attachments, or you would rather have files than screen
output, point it at a folder:

```bash
python3 etergis_recover.py /path/to/your-export.json --out ./recovered
```

That writes one folder per item, named for the item rather than its id.
Inside each: `information.txt` with the contents, `message for your
contact.txt` if you left one, and every attached file under its own name.

## What you need before you start

**Your vault passphrase.** Not your Etergis login password. The vault
passphrase is the separate one you were asked to write down and keep safe,
and it is the only thing that opens this file.

If you do not have it, stop here. Nothing in this repository will help you,
and nothing anywhere else will either. That is not a limitation somebody
forgot to fix. Etergis never receives your vault passphrase, so there is no
copy of it to recover, no reset link, and no support address that can do
anything about it. The same design that stops a company employee, a stolen
backup, or a court order from reading your information also stops you when
the passphrase is gone.

**Where to get the export.** In Etergis: Settings, then Your data, then
Export. Do that now rather than later. An export you already have is worth
more than a service you assume will be there.

## If something goes wrong

**"Could not open your vault key."** Almost always the passphrase. Check for
a leading or trailing space, and for a capital letter your phone added. The
passphrase is used exactly as typed, spaces included.

**"This export contains post-quantum (v3) wraps."** Your newer items use a
second algorithm that older systems do not carry. Fix it with either:

```bash
pip install kyber-py                    # works anywhere
openssl list -kem-algorithms | grep ML-KEM-768   # or use OpenSSL 3.5+
```

**Some items opened and some did not.** The tool reports each failure with
the item's id and keeps going, so a single damaged entry never costs you the
rest. Exit code 3 means partial, 2 means nothing opened, 0 means everything.

## Why you should not simply trust this

Recovery tools are easy to promise and rarely checked. Two things here are
checkable, and you do not have to take my word for either.

**It was written from the published specification, not from the app.** Every
construction it uses is documented in the
[Etergis whitepaper](https://etergis.com/whitepaper): the key derivation and
its parameters, the exact strings mixed into each step, and which stored
field is which. A recovery tool that needs the app's source code is not a
recovery story, because you will not have the source code either.

**It is tested against the real app, on every change.** `testdata/` holds an
export produced by the Etergis client's actual encryption code. This
repository's CI decrypts it with the tool here and checks the recovered text
matches, character for character. Two implementations that were written
separately, agreeing, is the only version of this claim worth anything. Run
it yourself:

```bash
pip install cryptography argon2-cffi kyber-py
python3 verify_vector.py
```

The same test guards a second thing. That export file is committed and never
regenerated casually, so if a future change to Etergis stopped old data from
opening, this test fails. People can be unreachable for years before their
information is delivered. Quietly breaking data already written is the one
failure this kind of product must never have.

## What it actually does

Three steps, no cleverness anywhere.

1. **Opens your key.** Your export carries your private keys, each sealed in
   an envelope that holds its own settings. Your passphrase goes through
   Argon2id, which is deliberately slow, and the result unlocks them.
2. **Unwraps each item's key.** Older items use X25519. Newer ones combine
   X25519 with ML-KEM-768, a post-quantum algorithm, and mix both results
   together so an attacker has to break both.
3. **Decrypts the contents.** AES-256-GCM, with each item's id bound into the
   encryption so ciphertext cannot be moved from one item to another.

Nothing here is secret. If keeping the method secret were what made your data
safe, the design would already be broken.

## Scope

This opens the **owner's** copy of everything, which is what an export
contains. If you are a recipient who received a delivery link instead, that
uses a separate passphrase your sender gave you, and you open it through the
link rather than here.

## License

MIT. Copy it, fork it, mirror it, ship it inside something else. Forking this
is a reasonable thing to do: a recovery tool that lives in exactly one place
has the same problem as a spare key kept in the house it opens.
