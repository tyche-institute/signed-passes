# Signed Passes, witness tool 0.2

A small command-line tool for owners of SatNOGS ground stations.
SatNOGS (Satellite Networked Open Ground Station) is an open network of amateur satellite ground stations.

The tool does 3 things:

- `keygen` makes a key pair for the station owner.
- `make` writes a record of 1 observation and signs it with the owner's key.
- `verify` checks such a record. It works offline. Anyone can run it.

The record format is the draft schema `../docs/witness-record.schema.json` (DRAFT 0.1).

## Try it in 2 minutes

On Linux, with Python 3.9.2 or later and the system's own `cryptography` package.
On Debian, Ubuntu and Raspberry Pi OS, install what is missing with `sudo apt install git python3-cryptography`.
Nothing is installed with pip:

    git clone https://github.com/tyche-institute/signed-passes
    cd signed-passes/witness
    python3 witness.py verify --public-key demo/demo-public-key.json \
        --waterfall demo/synthetic-waterfall.png --metadata demo/synthetic-observation.json \
        demo/synthetic-demo.json

It prints a line that starts with `valid: ed25519 signature by key 2df0db1d12602a75...` and ends with exit code 0.
The demonstration record is synthetic (see «Demonstration record» below).
`python3 witness.py --version` says whether this Python can also sign and check with ML-DSA-65.
`sh self-check.sh` makes a key and a record, checks them, and must end with `round trip ok`.

## What changed in version 0.2

- An Ed25519 key, the default, now works with an older `cryptography` package, such as many systems' own package.
  Version 0.1 stopped at once there. ML-DSA-65 and hybrid keys still need a `cryptography` package that has ML-DSA.
- Where ML-DSA is missing, `verify` never calls an ML-DSA-65 or hybrid record valid.
  When the ML-DSA signature itself would have to be checked, it prints 1 line and ends with exit code 2.
  It still ends with exit code 1 (invalid) when the record names another key or algorithm, when the signature has the wrong length, or when the Ed25519 half of a hybrid signature does not verify: these are decided without ML-DSA.
- `--version` is new. It tries to make a key of each kind that the package offers, to find out what this Python can sign.
- `make` no longer leaves a partial record file behind when writing it fails.
- An integer of more than 4,300 digits in a key, record or metadata file is refused on every Python; older Pythons have no such limit of their own.
- The record format and the key files are unchanged (DRAFT 0.1). Files made by version 0.1 work with version 0.2, and the other way round.
The tool checks that the schema file is exactly that draft (by its SHA-256 digest; SHA means Secure Hash Algorithm) and refuses any other.

## What a signed record shows, and what it does not

A signature names a key, not a person or a place.

A valid record shows that the holder of a key vouched for these bytes and these times:
the waterfall, audio and IQ (in-phase and quadrature) files with these digests, these decoded frames, this pass, this station id.

It does not show that the signal was received on air, where the station is, or that the station clock was right.
The times in the record are `start` and `end` from the SatNOGS network metadata, copied unchanged: the observation window the network scheduled.
They are not read from the station's clock or from the recording.
(The draft schema calls them the times the station reports; in this version they are the scheduled times.)
The owner states the clock source; the tool cannot check it.
Who holds a key is a separate question. The verifier must get the owner's public key by a route they trust.

A signature binds the owner only if the public key was made honestly, for example by `keygen`.
A public key can also be built on purpose so that anyone can make records that verify under it, without any private key.
`verify` refuses every such Ed25519 key (points of small order).
ML-DSA is the Module-Lattice-Based Digital Signature Algorithm of FIPS 204 (Federal Information Processing Standard 204).
FIPS 204 defines no check of an ML-DSA public key except its length (section 3.6.2), and `verify` makes no other: under such an `ml-dsa-65` key, a valid record says nothing about who made it.
A `hybrid-ed25519-ml-dsa-65` record also needs a real Ed25519 signature.

## Try it as a station owner, in 5 steps

You need Python 3.9.2 or later and the `cryptography` package.

For an Ed25519 key, the default, the system's own package is enough (on Debian, Ubuntu and Raspberry Pi OS: `python3-cryptography`).
No virtual environment and no pip are needed: go to this folder, `witness/`, and start at step 1.

For an ML-DSA-65 or hybrid key you need a `cryptography` package that has ML-DSA; system packages are often older and have none (`python3 witness.py --version` tells).
`requirements.txt` asks for version 51.0.0 or later, the version the tests use.
Install it in a virtual environment, from the repository root:

```
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
cd witness
```

On Windows, run `.venv\Scripts\activate` instead of the second line; only `verify` works there.

On 32-bit Raspberry Pi OS, pip may have to build `cryptography` from source; this has not been tried.

`python3 witness.py --version` shows what this Python can sign.
Without ML-DSA, `keygen` of an ML-DSA-65 or hybrid key, `make` with such a key, and `verify` of such a record whose ML-DSA signature has to be checked print 1 line and end with exit code 2.

`jsonschema` (version 4 or later) is used for the schema check if it is installed.
Without it, or with an older version, a small built-in check of the same schema is used.

Run the commands below in this folder, `witness/`.

1. Make your key pair. Keep `owner.key` private: never commit it or copy it into a shared folder. Share `owner.pub`.

   ```
   python3 witness.py keygen --private owner.key --public owner.pub
   ```

   The default algorithm is Ed25519. For a post-quantum key add `--alg ml-dsa-65`, or `--alg hybrid-ed25519-ml-dsa-65` for both.

2. Save the observation's metadata as JSON (JavaScript Object Notation): the object the SatNOGS network API (application programming interface) returns for 1 observation.
   For example `curl -f -o obs.json https://network.satnogs.org/api/observations/1234567/`, with your observation's number in place of 1234567.
   With `-f`, `curl` stops with an error on a wrong number, instead of saving the error reply as `obs.json`.
   A list of observations is refused.

3. Before the SatNOGS client deletes them, copy the waterfall image and, if you have them, the audio and IQ files.
   If frames were decoded, put them in a text file: 1 frame per line, in hexadecimal.

4. Make and sign the record. Say what you know about your station:

   ```
   python3 witness.py make --key owner.key --metadata obs.json --waterfall waterfall.png \
       --audio audio.ogg --frames frames.txt --crc-ok 12 \
       --station-id 1234 --grid KO29hk --callsign N0CALL --clock-source ntp \
       --out record.json
   ```

   Use `--no-frames` instead of `--frames` when nothing was decoded.
   Add `--iq FILE` if you have an IQ recording.
   `--crc-ok` is how many of the frames passed their CRC (cyclic redundancy check). The tool takes this number as the owner gives it.

5. Anyone with your public key can check the record, with or without the files:

   ```
   python3 witness.py verify record.json --public-key owner.pub --waterfall waterfall.png --frames frames.txt
   ```

`verify` prints 1 line and ends with one of these exit codes:

| Exit code | Meaning |
|---|---|
| 0 | valid (the line lists which digests and metadata fields were checked) |
| 1 | signature invalid |
| 2 | usage or file error |
| 3 | schema invalid |
| 4 | digest or metadata mismatch (the line names each one) |

Exit code 1 means only that the signature does not verify under the given key.
This includes a signature value of the wrong length, and an Ed25519 public key that is not a point on the curve.
A signature that this Python cannot check, because its `cryptography` package has no ML-DSA, gives 2, never 1 and never 0.
Other bad input never gives 1: a malformed record gives 3; a malformed key or metadata file gives 2.
Key, record and metadata files larger than 16 MiB (mebibytes), that is 16,777,216 bytes, are refused with 2.

A digest is checked only when you give the file. A file you give whose digest is not in the record is a mismatch.

`--metadata` checks `satellite.tle_sha256` against `tle1` and `tle2` in the file.
It also compares `observation.id`, `station.id`, `satellite.norad`, `pass.start_utc`, `pass.end_utc` and `radio.center_hz` with the file, filled as `make` fills them (see below).
`radio.mode` is left out of this comparison, because `make --mode` can set it by hand.

`verify` accepts a record with `frames.crc_ok` above `frames.count`, or with `pass.end_utc` before `pass.start_utc`, because the DRAFT 0.1 schema allows both.
`make` refuses to write such records.

## How each field is filled

From the SatNOGS metadata, the tool reads these fields only:
`id`, `ground_station`, `norad_cat_id`, `start`, `end`, `tle1`, `tle2`, `center_frequency`, `observation_frequency`, `transmitter_mode`, `transmitter_baud`.
`id` and `ground_station` must be integers or text, and `norad_cat_id` must be an integer.
Any other type stops `make` and `verify --metadata` with exit code 2.

- `observation.network` is always `satnogs`. `observation.id` is `id` as text.
- `station.id` is what the owner states. It must equal `ground_station` in the metadata, or the tool stops.
- `station.grid`, `station.callsign` and `pass.clock_source` are what the owner states.
- `satellite.norad` is `norad_cat_id`.
- `satellite.tle_sha256` is SHA-256 of `tle1`, a line feed, `tle2`, a line feed, in ASCII (American Standard Code for Information Interchange), as given. The name line (`tle0`) is not included. This is the TLE (two-line element set) in the network's metadata. The tool cannot see whether the station used another one.
- `pass.start_utc` and `pass.end_utc` are `start` and `end`, unchanged.
- `radio.center_hz` is `center_frequency`, or `observation_frequency` when `center_frequency` is null. In the local copies we read, `center_frequency` was always null. Both frequencies must be integers; a whole number written with a zero fraction, such as 437775000.0, is read as 437775000.
- `radio.mode` is `transmitter_mode`, followed by a space and `transmitter_baud` when that is a whole number, for example `GFSK 38400`. `transmitter_mode` must be text. `--mode` sets it by hand.
- `artifacts.*_sha256` is SHA-256 of each file's bytes.
- `frames.list_sha256` is SHA-256 of the frames, 1 lower-case hex frame per line, each line ending in a line feed. No frames: SHA-256 of 0 bytes.
- `doppler.fit` is `not_done` unless the owner states otherwise with `--doppler-fit`, `--doppler-rms-hz` and `--doppler-points`.
- `frames.signed_frames` is never written.

## Signature

The signature covers the JCS form of the record without its `signature` member.
JCS is the JSON Canonicalization Scheme, RFC 8785 (RFC means Request for Comments).
The tool implements JCS itself, in about 120 lines (the section "RFC 8785 (JCS)" in `witness.py`).

- `key_id` is SHA-256 of the raw public key bytes.
- `value` is base64url without padding.
- `ed25519`: Ed25519 (RFC 8032). Deterministic: the same record and key give the same signature.
- `ml-dsa-65`: ML-DSA-65 (FIPS 204), with the empty context string, from the `cryptography` package. Randomised.
- `hybrid-ed25519-ml-dsa-65`: the Ed25519 signature followed by the ML-DSA-65 signature, over the same bytes. The public key is the 32-byte Ed25519 key followed by the 1952-byte ML-DSA-65 key. Both must verify. The schema names this algorithm but leaves open how the 2 parts are joined; this joining is our choice.
  The 2 parts are ordinary signatures over the same bytes, and nothing ties them together.
  Anyone can cut a hybrid record into a valid `ed25519` record and a valid `ml-dsa-65` record, each checked with a key file made from the matching half of the public key.
  A record counts as hybrid only when it is checked with the hybrid public key file.

`alg` and `key_id` are not covered by the signature, because the schema signs the record without the `signature` member.
So `verify` takes the algorithm from the public key file, not from the record, and refuses a record whose `alg` or `key_id` differ from that key.

Key files are small JSON files written by `keygen`.
The private key file is created new (never overwritten) with mode 0600, and `make` refuses it if others can read it.
It is not encrypted. Protect it like an SSH (Secure Shell) key.

## What is not implemented from RFC 8785

The canonical form is complete for every JSON value: objects, arrays, strings, numbers, `true`, `false`, `null`.
Numbers use the ECMAScript rules (RFC 8785 section 3.2.2.3). We tested them against the RFC 8785 Appendix B values and, during development, against 30,000 values formatted by Node.js.

The tool refuses, instead of guessing:

- numbers written as integers (no fraction, no exponent) larger than 2^53 in absolute value. RFC 8785 reads every number as an IEEE 754 double (a 64-bit floating-point number; IEEE is the Institute of Electrical and Electronics Engineers). Python reads such integers exactly, and the 2 readings can differ: 2^53 + 1 has no double, and RFC 8785 writes 2^60 as 1152921504606847000. A number written with a fraction or an exponent is read as the nearest double, as RFC 8785 requires: `9007199254740993.0` is read as 9007199254740992;
- NaN (not a number) and Infinity;
- strings with a lone surrogate (not I-JSON, the Internet JSON profile of RFC 7493);
- duplicate member names when reading a record.

## Schema checks beyond plain JSON Schema

- `"format": "date-time"` is only an annotation in JSON Schema 2020-12. The tool also requires RFC 3339 date-times there, written with the digits 0 to 9 only. Years 0001 to 9999 only (the range of Python's datetime).
- JSON Schema patterns follow ECMAScript, where `$` matches only at the very end. Python's `$` also matches before a final line feed. The tool refuses such strings.

## Demonstration record

`demo/synthetic-demo.json` is a demonstration record of a made-up observation.
It shows only that the format and the tool work. It is not a record signed by any station's owner.

- Every station field is made up: station 0, grid JJ00, no call sign, clock source `unknown`. The pass times are made up too, and the pass geometry (rise and set azimuth, highest altitude) is removed, because it depends on where the original station is.
- The satellite, orbit and transmitter fields come from a public SatNOGS observation of PRETTY (catalogue number 58023). Its observation, station, owner and archive fields were replaced; see `demo/synthetic-observation.json`.
- `demo/synthetic-observation.json` is adapted from SatNOGS Network data (https://network.satnogs.org/), which the SatNOGS project of the Libre Space Foundation distributes under the Creative Commons Attribution-ShareAlike licence (https://network.satnogs.org/about/). We changed it as described above. This file is licensed under the Creative Commons Attribution-ShareAlike 4.0 International licence (CC BY-SA 4.0, https://creativecommons.org/licenses/by-sa/4.0/), not under the MIT License (named after the Massachusetts Institute of Technology); see `../NOTICE`.
- `demo/synthetic-waterfall.png` is generated noise, not a recording.
- There are no decoded frames, so the record says 0 frames.
- The record is signed with a throw-away Ed25519 key. Its private half was deleted after signing; the public key is `demo/demo-public-key.json`.

Check it from this folder:

    python3 witness.py verify --public-key demo/demo-public-key.json \
        --waterfall demo/synthetic-waterfall.png --metadata demo/synthetic-observation.json \
        demo/synthetic-demo.json

We do not publish records of real stations without their owners' consent.

## Limits of version 0.2

- It runs apart from the SatNOGS client: the owner points it at the files before the client deletes them.
- Nothing is uploaded anywhere. Records stay on the station, unless the owner shares them.
- There is no key registry, no time stamp and no revocation. Tyche Institute holds no key.
- Frames are given as hex text, 1 per line; SatNOGS decoded-data files must be converted to that first.
- It checks no frame CRCs and no signed frames, and fits no Doppler curve: this version records what the owner states.
- `keygen` and `make` need Linux, macOS or another POSIX (Portable Operating System Interface) system. On Windows, Python shows every file as readable by others, because Windows access rights are invisible to it, so the tool cannot check that the private key file is private; `keygen` and `make` stop there with a 1-line error. `verify` runs on any system with Python and `cryptography`.
- The record format is a draft. It has not been agreed with the SatNOGS project or anyone else.
- The code has not had an outside review.

## Run the tests

Tested with Python 3.12.3, `cryptography` 51.0.0, `jsonschema` 4.26.0 and `pytest` 9.1.1 on Linux.
Without ML-DSA, the tests have passed with Python 3.11 and `cryptography` 46.0.5, and with Python 3.12 and the system package of Ubuntu 24.04 (`cryptography` 41.0.7).
The CI workflow (`../.github/workflows/tests.yml`) also runs them with `cryptography` 38.0.4 and 43.0.0, and runs a command-line round trip with Python 3.9 and `cryptography` 3.3.2; see its latest results.
Run in this folder (`witness/`):

```
python3 -I -B -m pytest -q -p no:cacheprovider
```

Expected result: `224 passed`. Without `jsonschema`: `217 passed, 7 skipped` (the built-in schema check is tested either way).
With a `cryptography` package that has no ML-DSA: `208 passed, 16 skipped`; without `jsonschema` 4 as well: `201 passed, 23 skipped`.
pytest can come from the system package (`python3-pytest`).
From the repository root, the same command also runs the 40 tests of the prototype: `264 passed` (`256 passed, 8 skipped` without `jsonschema`).
The prototype needs ML-DSA: without it, run the tests in this folder only, because from the repository root the run stops when it loads the prototype's tests.

Without pytest, `sh self-check.sh` runs a command-line round trip with an Ed25519 key: the demonstration record, a record made by version 0.1, a new key and record, a changed record and another owner's key. It must end with `round trip ok`.

## Licence

MIT License, the same as the Signed Passes prototype; see `../LICENSE`.
Exception: `demo/synthetic-observation.json` is under CC BY-SA 4.0; see `../NOTICE`.

Tyche Institute is a non-profit research association in Tallinn, Estonia.
