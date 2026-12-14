# Signed Passes, prototype 0

Optional signatures for amateur satellite telemetry sent in AX.25 frames.

AX.25 is the Amateur X.25 link-layer protocol used for amateur packet radio.
Many amateur satellites send their telemetry as AX.25 UI (unnumbered information) frames.
A receiver cannot tell who sent such a frame: the call sign is plain text,
and the only check value is a 16-bit FCS (frame check sequence) against transmission errors.

This prototype adds a few extra frames after a batch of telemetry frames.
These extra frames carry a digital signature over the batch.
A listener who has the team's public key can then check
that the frames were signed with that key and were not altered on the way.

A valid signature shows that the holder of a key signed these bytes.
It does not show who transmitted them, or when, or whether the telemetry values are right.

## Try the witness tool in 2 minutes

The witness tool in `witness/` lets the owner of a SatNOGS (Satellite Networked Open Ground Station) ground station sign a record of one observation, and lets anyone check it offline.
On Linux, with Python 3.9.2 or later and the system's own `cryptography` package. On Debian, Ubuntu and Raspberry Pi OS, install what is missing with `sudo apt install git python3-cryptography`. Nothing is installed with pip:

    git clone https://github.com/tyche-institute/signed-passes
    cd signed-passes/witness
    python3 witness.py verify --public-key demo/demo-public-key.json \
        --waterfall demo/synthetic-waterfall.png --metadata demo/synthetic-observation.json \
        demo/synthetic-demo.json

It prints a line that starts with `valid: ed25519 signature by key 2df0db1d12602a75...` and ends with exit code 0.
The demonstration record is synthetic. To sign a record of your own observation, see `witness/README.md`.

## Status

Prototype 0: a desk experiment.
Nothing has been transmitted.
Not for flight.
The code has not had an outside review.

## What it is, and what it is not

- Signing is optional. Telemetry frames go out unchanged. The signature frames are extra frames that any receiver may ignore.
- Nothing is encrypted.
- Unsigned frames are not rejected. The library never drops or blocks a frame. It only reports what it could check.
- There is no key registry and no service. The person who runs the check supplies the public keys.
- Tyche Institute keeps no keys and transmits nothing.
- It is a Python library with tests and a benchmark, and a command-line witness tool for station owners in `witness/`. There is no station software plugin yet.

## Signature options

- Ed25519, an Edwards-curve signature (RFC 8032; RFC means Request for Comments). Not post-quantum.
- ML-DSA-44 and ML-DSA-65: ML-DSA is the Module-Lattice-Based Digital Signature Algorithm (FIPS 204, Federal Information Processing Standard 204). Post-quantum.
- LMS (Leighton-Micali Hash-Based Signatures) with SHA-256/192 (RFC 8554 and RFC 9858; SHA means Secure Hash Algorithm). Post-quantum and stateful: each one-time key may sign only once. LMS is written in pure Python here (`lms_m24.py`).
- A hybrid of Ed25519 and LMS. Both halves must verify.

Ed25519 and ML-DSA come from the `cryptography` Python package.

## The two modes

**Chain mode.**
1 signature over a SHA-256 hash chain of all frames in the batch.
This gives the smallest overhead.
The receiver must get every frame. If 1 frame is lost, the batch cannot be checked, and the report cannot say which frame is missing.

**Manifest mode.**
The signer sends a list of 16-byte digests of the frames, in transmit order, plus 1 signature over that list.
Each received frame is checked on its own, and missing frames are named by position.
Frames received by several ground stations can be merged before the check.
This costs 16 bytes per frame, plus frame headers.

## Run the tests

Tested with Python 3.12.3 and `cryptography` 51.0.0 on Linux.

```
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt pytest jsonschema
python3 -I -B -m pytest -q -p no:cacheprovider
```

Expected result: `264 passed`: 40 tests of the prototype and 224 of the witness tool (`witness/test_witness.py`).
8 tests need `jsonschema`; without it, they are skipped: `256 passed, 8 skipped`.
The prototype needs a `cryptography` package that has ML-DSA; the witness tool with an Ed25519 key does not (see `witness/README.md`).

The tests cover: the CRC-16/X.25 (cyclic redundancy check) check value; AX.25 address encoding;
every algorithm in both modes; altered, injected and reordered frames;
a batch moved to another pass number; an unknown key; a signature from another key with a copied key id;
a lost signature frame; a stray signature fragment with an out-of-range index; a pass with no signature frames; loss in manifest mode;
2 stations that together cover a pass; repeated reception of the same frames;
LMS one-time keys that are never reused; LMS state record checks;
2 RFC 9858 test vectors (`kat_rfc9858.json`, copied from RFC 9858 Appendix A); the hybrid needing both halves;
a sample witness record checked against the draft schema; and, in `witness/test_witness.py`, the witness tool (see `witness/README.md`).

The tests use a small LMS key (height 5, 32 one-time keys) to stay fast.
The full-size LMS keys (height 10) are signed and checked only by the benchmark.

## Run the benchmark

```
python3 -I -B bench.py > bench-out.json
```

This prints JSON (JavaScript Object Notation) to standard output and rewrites `bench-table.md` in the same folder.
It writes the LMS state files to a new temporary folder.

## Sizes and air time

Measured on 5 December 2026 on one desktop computer:
12th Gen Intel Core i9-12900K, Linux, Python 3.12.3, OpenSSL 4.1.1.
Not measured on a Raspberry Pi or on any flight computer.

Sample batch: 60 AX.25 UI frames with 128-byte information fields.
The sample frames use the made-up label `TYSAT1` in the sender field; it is not a real station.
That is 8880 bytes on air: 59.2 s at 1200 bit/s, 7.4 s at 9600 bit/s.

Air time is computed from frame sizes, not measured on air.
The model counts each frame's bytes, the FCS and 2 flags.
It ignores bit stuffing, preamble, scrambler and FEC (forward error correction), so real air time is somewhat longer.
1200 bit/s is AFSK (audio frequency-shift keying); 9600 bit/s is the G3RUH modem standard.

| Algorithm | Mode | Signature, bytes | Signature frames | Added bytes on air | Added vs batch | Added air time, 1200 / 9600 bit/s | Verify batch, ms |
|---|---|---|---|---|---|---|---|
| ed25519 | chain | 64 | 1 | 106 | 1.2 % | 0.71 s / 0.088 s | 0.13 |
| ed25519 | manifest | 64 | 5 | 1186 | 13.4 % | 7.91 s / 0.988 s | 0.13 |
| ml-dsa-44 | chain | 2420 | 10 | 2732 | 30.8 % | 18.21 s / 2.277 s | 0.11 |
| ml-dsa-44 | manifest | 2420 | 14 | 3812 | 42.9 % | 25.41 s / 3.177 s | 0.11 |
| ml-dsa-65 | chain | 3309 | 14 | 3741 | 42.1 % | 24.94 s / 3.118 s | 0.13 |
| ml-dsa-65 | manifest | 3309 | 18 | 4821 | 54.3 % | 32.14 s / 4.018 s | 0.14 |
| lms-m24-h10-w4 | chain | 1500 | 7 | 1722 | 19.4 % | 11.48 s / 1.435 s | 0.55 |
| lms-m24-h10-w4 | manifest | 1500 | 11 | 2802 | 31.6 % | 18.68 s / 2.335 s | 0.35 |
| lms-m24-h10-w8 | chain | 900 | 4 | 1032 | 11.6 % | 6.88 s / 0.86 s | 2.08 |
| lms-m24-h10-w8 | manifest | 900 | 8 | 2112 | 23.8 % | 14.08 s / 1.76 s | 2.53 |
| hybrid ed25519+lms-m24-h10-w4 | chain | 1564 | 7 | 1786 | 20.1 % | 11.91 s / 1.488 s | 0.39 |
| hybrid ed25519+lms-m24-h10-w4 | manifest | 1564 | 11 | 2866 | 32.3 % | 19.11 s / 2.388 s | 0.39 |

Times are medians on that computer. The full table, with public key sizes and signing times, is in `bench-table.md`.
The raw output is in `bench-out.json`.
An LMS key of height 10 has 1024 one-time keys, so it can sign 1024 batches.

## Witness record (draft)

`docs/witness-record.schema.json` is a draft JSON schema.
It describes a record of one satellite pass, written and signed by the ground station owner with the owner's own key.
`docs/witness-record.example.json` is sample data, not a real station or key; remove its `_note` field before validating.

Witness tool 0.2 is in `witness/`: it makes a key, builds a record of one observation from SatNOGS observation metadata and the station's files, signs it, and checks a record offline. With an Ed25519 key it needs only the system's own `cryptography` package. It runs beside the station software and changes nothing in it; nothing is uploaded anywhere. See `witness/README.md`.

## Known limits

1. A frame carries no pass number and no time. A byte-for-byte identical frame from another pass is accepted if the same frame was in the signed list. A whole recorded batch, sent again later, still verifies: prototype 0 signs no time. The pass number is supplied by the person who runs the check.
2. In chain mode, merging frames from several stations fails if the order of first reception differs from the transmit order. For merged receptions, use manifest mode only.
3. Manifest digests are SHA-256 cut to 16 bytes, with no random value. Forging a frame to match a given digest needs a second preimage of this 128-bit digest. A collision needs about 2^64 work. A collision matters if the signer, or anyone who can influence frames the signer will sign, prepares 2 frames with the same digest.
4. The air model has no bit stuffing, preamble, scrambler or FEC. The frame format ("SP1") is an internal draft. It has not been agreed with anyone.
5. LMS in pure Python is for measurements and tests only. A flight computer would need an implementation in C.
6. Signing speed on board, memory for the LMS tree (2047 nodes × 24 bytes, about 49 kilobytes for height 10) and energy use were not measured.
7. LMS state. Signing is refused when the state record is missing or names another key. Prototype 0 does not detect 2 cases: a key copied to a second machine with its own new record, and a record restored from an old backup. Both reuse one-time keys, and after a reuse LMS gives no guarantees (RFC 8554 section 1.1). RFC 8554 section 9.2 suggests a two-level key whose lower level lives only in memory; prototype 0 does not do this. A hybrid does not remove this risk: after a reuse, only the Ed25519 half protects, and it is not post-quantum.
8. Signature frames have no loss tolerance. If any signature frame (or, in manifest mode, any digest-list frame) is lost, the batch cannot be checked. One forged signature frame can also block the check.
9. Repeated identical frames, common in beacons, are not handled. In chain mode, a fully received batch that contains a repeated frame fails ("mismatch"). In manifest mode, 1 received copy confirms every position of that frame.
10. In manifest mode, a batch is reported as "verified" even when extra unsigned frames were received. They are only counted (`foreign_frames`).
11. Digests cover the whole frame, including the address field. A frame relayed by a digipeater changes a bit in its address and is then reported as unsigned.
12. LMS signatures are sent in raw LMS form, not in the 1-level HSS (Hierarchical Signature System) form. ML-DSA uses the default empty context string.
13. Signature frames always use information fields of up to 256 bytes (the AX.25 default maximum). The size is not a parameter, so radios that use shorter frames cannot be served yet.
14. Nothing was measured on a Raspberry Pi.

## What is planned next

The plans below depend on funding. None of this exists yet.

- A library in C and Python, with both modes and the signature options above.
- 2 verifiers, one in Python and one in C written from the specification by a different person; open test vectors, valid and broken.
- A frame-format specification: signed bytes, signing time, salted 24-byte digests, repeated signature frames, one fingerprint format.
- The two-level LMS key, with its lower level only in memory.
- The signing time of the satellite in the signed data, so that the verifier can report "fresh", "stale" or "time not checked".
- The witness tool after version 0.2: taking decoded frames from a packet-radio modem over KISS (the simple protocol between a computer and a terminal node controller, or TNC) or over the network (TCP or UDP, the Transmission Control Protocol or the User Datagram Protocol), and running unattended beside both versions of the SatNOGS client in use, 1.x and 2.x.
- Ground-to-ground tests on air by a licensed radio amateur, on the 2 m and 70 cm bands, at 1200 and 9600 bit/s.
- Sign and check times measured on a Raspberry Pi.

## Licence

Everything in this repository is under the MIT License (named after the Massachusetts Institute of Technology), see `LICENSE`, except 2 files.
`kat_rfc9858.json` holds test cases A.1 and A.4 copied from RFC 9858 Appendix A (Copyright (c) 2025 IETF Trust and the persons identified as the document authors).
`witness/demo/synthetic-observation.json` is adapted from SatNOGS Network data, distributed under the Creative Commons Attribution-ShareAlike licence; it is under the Creative Commons Attribution-ShareAlike 4.0 International licence (CC BY-SA 4.0).
Neither file is under the MIT License; their notices are in `NOTICE`.

Tyche Institute is a non-profit research association in Tallinn, Estonia: https://tyche.institute/
