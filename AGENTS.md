# etergis-recover, working notes

Public, MIT. The offline recovery tool for Etergis data exports.

## What this repo is for

Etergis tells people their information stays recoverable without Etergis. This
repo is the part that makes that true rather than merely stated. It is public
so it can be forked, mirrored, and archived by people who need nothing from
Carr Digital, which is the only way a recovery tool survives the thing it
recovers from.

## Where the tool actually lives

The private Etergis repo holds the same three files under
`tools/etergis-recover/`, and that copy is the one wired into Etergis CI,
because the test export is generated there by the client's own crypto
(`apps/client/test/export_vector_generator_test.dart`).

**Changes flow private to public.** Edit there, verify there, copy across,
push both. Do not fix a bug only here: the copy with the CI check is the one
that stops a format regression, and a public tool that quietly disagrees with
it is worse than no public tool.

`testdata/export_vector.json` is committed and stays put. Regenerate it only
for a deliberate format change. A vector that changes and still passes proves
nothing; a committed one that starts failing is the alarm doing its job.

## Rules

- **No real user data, ever.** The test export is synthetic, with a passphrase
  printed in the file itself. Nothing in this repo comes from a real account.
- **Written from the whitepaper, not the app.** The tool must stay
  implementable from public documentation alone. If something here can only be
  understood by reading the Etergis source, the whitepaper has a gap and the
  fix belongs there.
- **Dependencies stay boring.** `cryptography` and `argon2-cffi`, plus
  optional `kyber-py`. Anything exotic is a thing that will not install in
  2032, which is the year that matters.
- **Plain language in the README.** The reader may be having the worst week of
  their life and is not here to admire the cryptography.

## Verify

```bash
pip install cryptography argon2-cffi kyber-py
python3 verify_vector.py
```

Runs on push and monthly, on the oldest and newest supported Python.
