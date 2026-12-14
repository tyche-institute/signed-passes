"""Tests for witness tool 0.2. Run: python3 -I -B -m pytest -q -p no:cacheprovider (from this folder).

With a cryptography package that has no ML-DSA (many systems' own package),
the tests that need ML-DSA are skipped and the rest must pass.
"""
import copy
import errno
import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
import tracemalloc

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import witness as W  # noqa: E402

SCHEMA = W.load_schema()

# SAMPLE metadata in the shape of the SatNOGS network API observation object: made-up id, station, times and TLE lines;
# satellite number and radio fields as in demo/synthetic-observation.json.
SAMPLE_META = {
    "id": 900001, "ground_station": 4242, "norad_cat_id": 58023,
    "start": "2026-11-18T12:00:00Z", "end": "2026-11-18T12:11:00Z",
    "tle0": "0 SAMPLE",
    "tle1": "1 SAMPLE TLE LINE 1, NOT A REAL ORBIT",
    "tle2": "2 SAMPLE TLE LINE 2, NOT A REAL ORBIT",
    "center_frequency": None, "observation_frequency": 137740000,
    "transmitter_mode": "GFSK", "transmitter_baud": 38400.0,
}


# ---------------------------------------------------------------- RFC 8785 canonicalization

# RFC 8785 Appendix B: IEEE 754 bit patterns and their required serialization.
RFC8785_NUMBERS = [
    ("0000000000000000", "0"), ("8000000000000000", "0"),
    ("0000000000000001", "5e-324"), ("8000000000000001", "-5e-324"),
    ("7fefffffffffffff", "1.7976931348623157e+308"), ("ffefffffffffffff", "-1.7976931348623157e+308"),
    ("4340000000000000", "9007199254740992"), ("c340000000000000", "-9007199254740992"),
    ("4430000000000000", "295147905179352830000"),
    ("44b52d02c7e14af5", "9.999999999999997e+22"), ("44b52d02c7e14af6", "1e+23"),
    ("44b52d02c7e14af7", "1.0000000000000001e+23"),
    ("444b1ae4d6e2ef4e", "999999999999999700000"), ("444b1ae4d6e2ef4f", "999999999999999900000"),
    ("444b1ae4d6e2ef50", "1e+21"),
    ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"), ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("41b3de4355555553", "333333333.3333332"), ("41b3de4355555554", "333333333.33333325"),
    ("41b3de4355555555", "333333333.3333333"), ("41b3de4355555556", "333333333.3333334"),
    ("41b3de4355555557", "333333333.33333343"),
    ("becbf647612f3696", "-0.0000033333333333333333"), ("43143ff3c1cb0959", "1424953923781206.2"),
]


@pytest.mark.parametrize("bits,text", RFC8785_NUMBERS)
def test_jcs_numbers_rfc8785_appendix_b(bits, text):
    x = struct.unpack(">d", bytes.fromhex(bits))[0]
    assert W.jcs(x) == text.encode()


@pytest.mark.parametrize("bits", ["7fffffffffffffff", "7ff0000000000000", "fff0000000000000"])
def test_jcs_refuses_nan_and_infinity(bits):  # RFC 8785 Appendix B: NaN and Infinity are errors
    with pytest.raises(W.JcsError):
        W.jcs(struct.unpack(">d", bytes.fromhex(bits))[0])


def test_jcs_rfc8785_section_3_2_2_example():
    src = (b'{"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],'
           b' "string": "\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/",'
           b' "literals": [null, true, false]}')
    want = ('{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
            '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}').encode("utf-8")
    assert W.jcs(W.parse_json(src)) == want


def test_jcs_rfc8785_section_3_2_3_sorting():
    src = (b'{"\\u20ac": "Euro Sign", "\\r": "Carriage Return", "\\ufb33": "Hebrew Letter Dalet With Dagesh",'
           b' "1": "One", "\\ud83d\\ude00": "Emoji: Grinning Face", "\\u0080": "Control",'
           b' "\\u00f6": "Latin Small Letter O With Diaeresis"}')
    out = json.loads(W.jcs(W.parse_json(src)))
    assert list(out.values()) == ["Carriage Return", "One", "Control", "Latin Small Letter O With Diaeresis",
                                  "Euro Sign", "Emoji: Grinning Face", "Hebrew Letter Dalet With Dagesh"]


def test_jcs_control_characters_and_literals():
    assert W.jcs("\x00\x1f\x7f\u2028") == b'"\\u0000\\u001f\x7f\xe2\x80\xa8"'
    assert W.jcs({"b": [1, 2.5, -0.0], "a": {}}) == b'{"a":{},"b":[1,2.5,0]}'
    assert W.jcs(35.0) == b"35"


@pytest.mark.parametrize("bad", [2 ** 53 + 1, -(2 ** 53) - 1, "\ud800", {1: "x"}, b"bytes", {1, 2}])
def test_jcs_refuses_what_it_cannot_canonicalize(bad):
    with pytest.raises(W.JcsError):
        W.jcs(bad)


@pytest.mark.parametrize("src", [b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}', b'\xff{}', b'{"a":'])
def test_strict_parser_refuses(src):
    with pytest.raises(W.JcsError):
        W.parse_json(src)


# ---------------------------------------------------------------- keys

def test_key_id_is_sha256_of_raw_public_key():
    # RFC 8032 section 7.1, TEST 1: secret key and public key
    sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    key = W.PrivateKey("ed25519", ed_seed=sk)
    assert key.public_bytes() == pk
    assert W.public_key_json(key)["key_id"] == hashlib.sha256(pk).hexdigest()


def test_private_key_file_is_owner_only_and_never_overwritten(tmp_path):
    priv, pub = tmp_path / "k.key", tmp_path / "k.pub"
    assert W.main(["keygen", "--private", str(priv), "--public", str(pub)]) == 0
    assert stat.S_IMODE(os.stat(priv).st_mode) == 0o600
    assert W.read_private_key(str(priv)).alg == "ed25519"
    assert W.main(["keygen", "--private", str(priv), "--public", str(tmp_path / "other.pub")]) == W.EXIT_USAGE
    os.chmod(priv, 0o644)
    with pytest.raises(W.WitnessError, match="read by others"):
        W.read_private_key(str(priv))


def test_keygen_prints_key_id_of_written_public_key(tmp_path, capsys):
    W.main(["keygen", "--private", str(tmp_path / "k"), "--public", str(tmp_path / "k.pub")])
    alg, pk = W.read_public_key(str(tmp_path / "k.pub"))
    assert capsys.readouterr().out.strip() == "key id " + hashlib.sha256(pk).hexdigest()


# ---------------------------------------------------------------- fixtures

# Tests that sign or check with ML-DSA-65 need a cryptography package that has it.
NEEDS_ML = pytest.mark.skipif(W.mldsa is None, reason="this Python's cryptography package has no ML-DSA")
ALGS = [a if a == "ed25519" else pytest.param(a, marks=NEEDS_ML) for a in W.ALGS]


@pytest.fixture
def files(tmp_path):
    (tmp_path / "meta.json").write_text(json.dumps(SAMPLE_META))
    (tmp_path / "wf.png").write_bytes(b"SAMPLE waterfall bytes, not an image" * 100)
    (tmp_path / "audio.ogg").write_bytes(b"SAMPLE audio")
    (tmp_path / "iq.raw").write_bytes(b"SAMPLE iq")
    (tmp_path / "frames.txt").write_text("C0FFEE00\n8a8aa6\n")
    return tmp_path


def make_keys(tmp_path, alg, name="owner"):
    priv, pub = tmp_path / f"{name}-{alg}.key", tmp_path / f"{name}-{alg}.pub"
    assert W.main(["keygen", "--alg", alg, "--private", str(priv), "--public", str(pub)]) == 0
    return str(priv), str(pub)


def make_record(f, priv, out="rec.json", extra=()):
    args = ["make", "--key", priv, "--metadata", str(f / "meta.json"), "--waterfall", str(f / "wf.png"),
            "--audio", str(f / "audio.ogg"), "--iq", str(f / "iq.raw"),
            "--frames", str(f / "frames.txt"), "--crc-ok", "2",
            "--station-id", "4242", "--grid", "KO29hk", "--callsign", "ES0SAMPLE",
            "--clock-source", "ntp", "--doppler-fit", "ok", "--doppler-rms-hz", "35.25",
            "--doppler-points", "120", "--out", str(f / out), *extra]
    assert W.main(args) == 0
    return f / out


def verify(f, rec, pub, *extra):
    return W.main(["verify", str(rec), "--public-key", pub, *extra])


ALL_FILES = ["--waterfall", "wf.png", "--audio", "audio.ogg", "--iq", "iq.raw", "--frames", "frames.txt",
             "--metadata", "meta.json"]


def all_files(f):
    return [str(f / a) if not a.startswith("--") else a for a in ALL_FILES]


# ---------------------------------------------------------------- round trip

@pytest.mark.parametrize("alg", ALGS)
def test_round_trip(files, alg, capsys):
    priv, pub = make_keys(files, alg)
    rec = make_record(files, priv)
    record = json.loads(rec.read_text())
    assert W.schema_errors(record, SCHEMA) == []
    assert W.schema_errors(record, SCHEMA, use_jsonschema=False) == []
    capsys.readouterr()
    assert verify(files, rec, pub, *all_files(files)) == W.EXIT_VALID
    out = capsys.readouterr().out
    assert out.startswith("valid:") and out.count("\n") == 1
    for name in ("waterfall_sha256", "audio_sha256", "iq_sha256", "frames.list_sha256", "satellite.tle_sha256"):
        assert name in out


def test_record_contents(files):
    priv, _ = make_keys(files, "ed25519")
    r = json.loads(make_record(files, priv).read_text())
    assert r["observation"] == {"network": "satnogs", "id": "900001"}
    assert r["radio"] == {"center_hz": 137740000, "mode": "GFSK 38400"}
    assert r["pass"] == {"start_utc": "2026-11-18T12:00:00Z", "end_utc": "2026-11-18T12:11:00Z",
                         "clock_source": "ntp"}
    assert r["frames"] == {"count": 2, "crc_ok": 2,
                           "list_sha256": hashlib.sha256(b"c0ffee00\n8a8aa6\n").hexdigest()}
    assert r["satellite"]["tle_sha256"] == hashlib.sha256(
        (SAMPLE_META["tle1"] + "\n" + SAMPLE_META["tle2"] + "\n").encode()).hexdigest()
    assert r["artifacts"]["waterfall_sha256"] == hashlib.sha256((files / "wf.png").read_bytes()).hexdigest()
    assert r["doppler"] == {"fit": "ok", "rms_hz": 35.25, "points": 120}
    assert W.signed_bytes(r) == W.jcs({k: v for k, v in r.items() if k != "signature"})
    assert b'"rms_hz":35.25' in W.signed_bytes(r)


def test_no_frames_hashes_the_empty_list(files):
    priv, _ = make_keys(files, "ed25519")
    W.main(["make", "--key", priv, "--metadata", str(files / "meta.json"), "--waterfall", str(files / "wf.png"),
            "--no-frames", "--station-id", "4242", "--grid", "KO29", "--clock-source", "unknown",
            "--out", str(files / "r0.json")])
    r = json.loads((files / "r0.json").read_text())
    assert r["frames"] == {"count": 0, "crc_ok": 0, "list_sha256": hashlib.sha256(b"").hexdigest()}
    assert "callsign" not in r["station"] and "audio_sha256" not in r["artifacts"]
    assert r["doppler"] == {"fit": "not_done"}


# ---------------------------------------------------------------- tampering

# For every signed member: a different value that is still schema-valid, so only the signature can catch it.
CHANGES = {
    ("observation", "network"): "other", ("observation", "id"): "900002",
    ("station", "id"): "4243", ("station", "grid"): "KO29hl", ("station", "callsign"): "ES0SAMPLF",
    ("satellite", "norad"): 58024, ("satellite", "tle_sha256"): "0" * 64,
    ("pass", "start_utc"): "2026-11-18T12:00:01Z", ("pass", "end_utc"): "2026-11-18T12:11:01Z",
    ("pass", "clock_source"): "gnss_pps",
    ("radio", "center_hz"): 137740001, ("radio", "mode"): "GFSK 9600",
    ("artifacts", "waterfall_sha256"): "1" * 64, ("artifacts", "audio_sha256"): "2" * 64,
    ("artifacts", "iq_sha256"): "3" * 64,
    ("frames", "count"): 3, ("frames", "crc_ok"): 1, ("frames", "list_sha256"): "4" * 64,
    ("doppler", "fit"): "poor", ("doppler", "rms_hz"): 35.5, ("doppler", "points"): 121,
}


@pytest.mark.parametrize("alg", ALGS)
def test_any_changed_field_breaks_the_signature(files, alg):
    priv, pub = make_keys(files, alg)
    record = json.loads(make_record(files, priv).read_text())
    _, pk = W.read_public_key(pub)
    leaves = {(a, b) for a in record if a not in ("v", "signature") for b in record[a]}
    assert leaves == set(CHANGES)  # every signed leaf is covered
    for (a, b), new in CHANGES.items():
        r = copy.deepcopy(record)
        r[a][b] = new
        assert W.schema_errors(r, SCHEMA) == []
        code, msg = W.verify_record(json.dumps(r).encode(), alg, pk, SCHEMA)
        assert (code, msg) == (W.EXIT_SIGNATURE, "signature invalid"), (a, b)
    for a, b in [("station", "callsign"), ("artifacts", "iq_sha256"), ("doppler", "rms_hz")]:
        r = copy.deepcopy(record)
        del r[a][b]  # removing an optional member also breaks it
        assert W.verify_record(json.dumps(r).encode(), alg, pk, SCHEMA)[0] == W.EXIT_SIGNATURE
    # reordering members and re-indenting does NOT break it (JCS)
    shuffled = json.dumps({k: record[k] for k in reversed(list(record))}, indent=7).encode()
    assert W.verify_record(shuffled, alg, pk, SCHEMA)[0] == W.EXIT_VALID


def test_signature_value_tampering(files):
    priv, pub = make_keys(files, "ed25519")
    record = json.loads(make_record(files, priv).read_text())
    _, pk = W.read_public_key(pub)
    v = record["signature"]["value"]
    record["signature"]["value"] = ("B" if v[0] != "B" else "C") + v[1:]
    assert W.verify_record(json.dumps(record).encode(), "ed25519", pk, SCHEMA)[0] == W.EXIT_SIGNATURE


@pytest.mark.parametrize("which,flag", [("wf.png", "--waterfall"), ("audio.ogg", "--audio"),
                                        ("iq.raw", "--iq"), ("frames.txt", "--frames"), ("meta.json", "--metadata")])
def test_changed_artifact_gives_digest_mismatch(files, which, flag, capsys):
    priv, pub = make_keys(files, "ed25519")
    rec = make_record(files, priv)
    p = files / which
    if which == "frames.txt":
        p.write_text("c0ffee01\n8a8aa6\n")
    elif which == "meta.json":
        p.write_text(json.dumps(dict(SAMPLE_META, tle2=SAMPLE_META["tle2"][:-1] + "6")))
    else:
        p.write_bytes(p.read_bytes() + b"\x00")
    capsys.readouterr()
    assert verify(files, rec, pub, flag, str(p)) == W.EXIT_DIGEST
    name = {"--waterfall": "waterfall_sha256", "--audio": "audio_sha256", "--iq": "iq_sha256",
            "--frames": "frames.list_sha256", "--metadata": "satellite.tle_sha256"}[flag]
    assert capsys.readouterr().out.strip() == f"digest mismatch: {name}"


def test_artifact_given_but_not_in_record_is_a_mismatch(files, capsys):
    priv, pub = make_keys(files, "ed25519")
    W.main(["make", "--key", priv, "--metadata", str(files / "meta.json"), "--waterfall", str(files / "wf.png"),
            "--no-frames", "--station-id", "4242", "--grid", "KO29", "--clock-source", "ntp",
            "--out", str(files / "r0.json")])
    capsys.readouterr()
    assert verify(files, files / "r0.json", pub, "--audio", str(files / "audio.ogg")) == W.EXIT_DIGEST
    assert "audio_sha256" in capsys.readouterr().out


@pytest.mark.parametrize("alg", ALGS)
def test_wrong_key(files, alg, capsys):
    priv, _ = make_keys(files, alg)
    _, other_pub = make_keys(files, alg, name="other")
    rec = make_record(files, priv)
    assert verify(files, rec, other_pub) == W.EXIT_SIGNATURE
    # a record that copies the other key's id: the signature still fails
    r = json.loads(rec.read_text())
    _, opk = W.read_public_key(other_pub)
    r["signature"]["key_id"] = W.key_id(opk)
    capsys.readouterr()
    assert W.verify_record(json.dumps(r).encode(), alg, opk, SCHEMA) == (W.EXIT_SIGNATURE, "signature invalid")


@NEEDS_ML
def test_hybrid_cannot_be_downgraded_to_ed25519(files):
    priv, pub = make_keys(files, "hybrid-ed25519-ml-dsa-65")
    r = json.loads(make_record(files, priv).read_text())
    _, pk = W.read_public_key(pub)
    sig = W.unb64u(r["signature"]["value"])
    r["signature"]["alg"] = "ed25519"
    r["signature"]["value"] = W.b64u(sig[:64])  # the Ed25519 half alone is a valid Ed25519 signature
    code, msg = W.verify_record(json.dumps(r).encode(), "hybrid-ed25519-ml-dsa-65", pk, SCHEMA)
    assert code == W.EXIT_SIGNATURE and "ed25519" in msg
    # with the hybrid key, a missing ML-DSA half also fails
    r["signature"]["alg"] = "hybrid-ed25519-ml-dsa-65"
    assert W.verify_record(json.dumps(r).encode(), "hybrid-ed25519-ml-dsa-65", pk, SCHEMA)[0] == W.EXIT_SIGNATURE


# ---------------------------------------------------------------- schema

@pytest.mark.parametrize("path", [("v",), ("signature",), ("frames",), ("station", "grid"), ("pass", "clock_source"),
                                  ("artifacts", "waterfall_sha256"), ("signature", "key_id")])
def test_missing_required_field(files, path, capsys):
    priv, pub = make_keys(files, "ed25519")
    r = json.loads(make_record(files, priv).read_text())
    target = r
    for p in path[:-1]:
        target = target[p]
    del target[path[-1]]
    (files / "bad.json").write_text(json.dumps(r))
    capsys.readouterr()
    assert verify(files, files / "bad.json", pub) == W.EXIT_SCHEMA
    out = capsys.readouterr().out
    assert out.startswith("schema invalid:") and repr(path[-1]) in out


BAD_VALUES = [
    (("station", "id"), "abc\n"),               # Python "$" would accept the final newline
    (("pass", "start_utc"), "2026-11-31T10:00:00Z"),  # no 31 November
    (("pass", "end_utc"), "yesterday"),
    (("station", "grid"), "KO29HK"),
    (("radio", "center_hz"), 0),
    (("satellite", "norad"), True),
    (("extra",), 1),
]


@pytest.mark.parametrize("path,value", BAD_VALUES)
@pytest.mark.parametrize("use_js", [True, False])
def test_schema_rejects(files, path, value, use_js):
    priv, _ = make_keys(files, "ed25519")
    r = json.loads(make_record(files, priv).read_text())
    target = r
    for p in path[:-1]:
        target = target[p]
    target[path[-1]] = value
    if use_js and W.jsonschema is None:
        pytest.skip("jsonschema not installed")
    assert W.schema_errors(r, SCHEMA, use_jsonschema=use_js) != []


def test_schema_file_is_the_published_draft():
    with open(W.SCHEMA_PATH, "rb") as f:
        assert hashlib.sha256(f.read()).hexdigest() == W.SCHEMA_SHA256


def test_duplicate_member_is_refused(files, capsys):
    priv, pub = make_keys(files, "ed25519")
    text = make_record(files, priv).read_text()
    (files / "dup.json").write_text(text.replace('"v": "0.1",', '"v": "0.1", "v": "0.1",', 1))
    capsys.readouterr()
    assert verify(files, files / "dup.json", pub) == W.EXIT_SCHEMA
    assert "duplicate" in capsys.readouterr().out


# ---------------------------------------------------------------- make refuses bad input

@pytest.mark.parametrize("extra,meta_change,msg", [
    (["--station-id", "1"], {}, "ground_station"),
    ([], {"end": "2026-11-18T11:00:00Z"}, "before start"),
    ([], {"tle1": None}, "tle1"),
    (["--crc-ok", "3"], {}, "crc_ok"),
    ([], {"observation_frequency": 137740000.5}, "integer"),  # a fraction; 137.74e6 is the same number as 137740000
])
def test_make_refuses(files, extra, meta_change, msg, capsys):
    priv, _ = make_keys(files, "ed25519")
    (files / "meta.json").write_text(json.dumps(dict(SAMPLE_META, **meta_change)))
    args = ["make", "--key", priv, "--metadata", str(files / "meta.json"), "--waterfall", str(files / "wf.png"),
            "--frames", str(files / "frames.txt"), "--crc-ok", "2", "--station-id", "4242", "--grid", "KO29",
            "--clock-source", "ntp", "--out", str(files / "x.json")] + extra
    capsys.readouterr()
    assert W.main(args) == W.EXIT_USAGE
    assert msg in capsys.readouterr().out
    assert not (files / "x.json").exists()


@pytest.mark.parametrize("content", ["c0ffee\n\n", "abc\n", "zz\n", "c0 ff\n"])
def test_bad_frames_file_refused(tmp_path, content):
    (tmp_path / "f.txt").write_text(content)
    with pytest.raises(W.WitnessError):
        W.read_frames(str(tmp_path / "f.txt"))


# ---------------------------------------------------------------- determinism

@pytest.mark.parametrize("alg", ALGS)
def test_determinism(files, alg):
    priv, _ = make_keys(files, alg)
    a = json.loads(make_record(files, priv, "a.json").read_text())
    b = json.loads(make_record(files, priv, "b.json").read_text())
    if alg == "ed25519":
        assert a == b  # Ed25519 signatures are deterministic (RFC 8032)
    else:
        assert a["signature"]["value"] != b["signature"]["value"]  # ML-DSA here is randomised
        a["signature"].pop("value"), b["signature"].pop("value")
        assert a == b


# ---------------------------------------------------------------- what verify checks and how it compares

def test_count_written_as_float_still_matches(files):
    priv, pub = make_keys(files, "ed25519")
    r = json.loads(make_record(files, priv).read_text())
    r["frames"]["count"] = 2.0  # the same JCS bytes as 2, so the signature still holds
    (files / "f.json").write_text(json.dumps(r))
    assert verify(files, files / "f.json", pub, "--frames", str(files / "frames.txt")) == W.EXIT_VALID
    (files / "one.txt").write_text("c0ffee00\n")
    assert verify(files, files / "f.json", pub, "--frames", str(files / "one.txt")) == W.EXIT_DIGEST


def test_metadata_of_another_observation_is_a_mismatch(files, capsys):
    priv, pub = make_keys(files, "ed25519")
    rec = make_record(files, priv)
    other = dict(SAMPLE_META, id=900777, ground_station=1111, start="2026-11-18T14:02:10Z",
                 end="2026-11-18T14:12:40Z", observation_frequency=145000000)  # the same TLE
    (files / "other.json").write_text(json.dumps(other))
    capsys.readouterr()
    assert verify(files, rec, pub, "--metadata", str(files / "other.json")) == W.EXIT_DIGEST
    assert capsys.readouterr().out == ("metadata mismatch: observation.id, station.id, pass.start_utc, pass.end_utc, "
                                       "radio.center_hz\n")
    (files / "other.json").write_text(json.dumps(dict(SAMPLE_META, norad_cat_id=58024, tle2="2 OTHER")))
    assert verify(files, rec, pub, "--metadata", str(files / "other.json")) == W.EXIT_DIGEST
    assert capsys.readouterr().out == "digest mismatch: satellite.tle_sha256; metadata mismatch: satellite.norad\n"


def test_own_metadata_matches_also_with_a_mode_set_by_hand(files, capsys):
    priv, pub = make_keys(files, "ed25519")
    rec = make_record(files, priv, "m.json", extra=["--mode", "FM"])
    (files / "float.json").write_text(json.dumps(dict(SAMPLE_META, id=900001.0, ground_station=4242.0,
                                                      norad_cat_id=58023.0)))  # the same JSON numbers
    for meta in ("meta.json", "float.json"):
        capsys.readouterr()
        assert verify(files, rec, pub, "--metadata", str(files / meta)) == W.EXIT_VALID
        assert capsys.readouterr().out.endswith(
            "digests checked: satellite.tle_sha256; metadata checked: observation.id, station.id, satellite.norad, "
            "pass.start_utc, pass.end_utc, radio.center_hz\n")


def test_verify_follows_the_schema_for_crc_ok_and_pass_times(files):
    # The DRAFT 0.1 schema allows crc_ok > count and end before start; verify reports such a record valid
    # (the README says so), while make refuses to write one (test_make_refuses).
    priv, pub = make_keys(files, "ed25519")
    r = json.loads(make_record(files, priv).read_text())
    del r["signature"]
    r["frames"]["crc_ok"] = 50
    r["pass"]["end_utc"] = "2026-11-18T10:00:00Z"
    signed = W.sign_record(r, W.read_private_key(priv), SCHEMA)
    _, pk = W.read_public_key(pub)
    assert W.verify_record(json.dumps(signed).encode(), "ed25519", pk, SCHEMA)[0] == W.EXIT_VALID


# ---------------------------------------------------------------- RFC 3339 date-times: ASCII digits, years 0001 to 9999

def other_digits(text: str, zero: int) -> str:
    """The same text with its ASCII digits written in another script (zero: the code point of that script's 0)."""
    return "".join(chr(zero + int(c)) if c in "0123456789" else c for c in text)


ARABIC_INDIC, FULLWIDTH = 0x0660, 0xFF10


@pytest.mark.parametrize("text", [other_digits("2026-11-18T12:00:00Z", ARABIC_INDIC),
                                  other_digits("2026", FULLWIDTH) + "-11-18T12:00:00Z",
                                  "2026-11-18T12:00:00." + other_digits("3", ARABIC_INDIC) + "Z",
                                  "2026-11-18T12:00:00+" + other_digits("00", ARABIC_INDIC) + ":00",
                                  "0000-01-01T00:00:00Z", 5, None])
def test_rfc3339_refuses_other_digits_year_0_and_non_text(text):
    assert W.parse_rfc3339(text) is None


def test_rfc3339_still_reads_ordinary_forms():
    assert W.parse_rfc3339("2026-11-18t12:00:00.5+02:00").isoformat() == "2026-11-18T12:00:00.500000+02:00"
    assert W.parse_rfc3339("2026-11-18T12:00:00z").isoformat() == "2026-11-18T12:00:00+00:00"


def test_times_with_other_digits_are_refused_by_make_and_verify(files, capsys):
    priv, pub = make_keys(files, "ed25519")
    start = other_digits("2026-11-18T12:00:00Z", ARABIC_INDIC)
    (files / "meta.json").write_text(json.dumps(dict(SAMPLE_META, start=start)))
    capsys.readouterr()
    assert W.main(["make", "--key", priv, "--metadata", str(files / "meta.json"), "--waterfall", str(files / "wf.png"),
                   "--no-frames", "--station-id", "4242", "--grid", "KO29", "--clock-source", "ntp",
                   "--out", str(files / "x.json")]) == W.EXIT_USAGE
    assert "RFC 3339" in capsys.readouterr().out and not (files / "x.json").exists()
    # a record signed outside make, with such a start: verify calls it schema invalid
    (files / "meta.json").write_text(json.dumps(SAMPLE_META))
    r = json.loads(make_record(files, priv).read_text())
    del r["signature"]
    r["pass"]["start_utc"] = start
    key = W.read_private_key(priv)
    r["signature"] = {"alg": "ed25519", "key_id": W.key_id(key.public_bytes()),
                      "value": W.b64u(key.sign(W.signed_bytes(r)))}
    (files / "r.json").write_text(json.dumps(r))
    capsys.readouterr()
    assert verify(files, files / "r.json", pub) == W.EXIT_SCHEMA
    assert "is not an RFC 3339 date-time" in capsys.readouterr().out


# ---------------------------------------------------------------- RFC 8785 refusals and their messages

def test_large_integers_are_refused_with_the_reason():
    with pytest.raises(W.JcsError, match=r"larger than 2\^53 in absolute value; RFC 8785 reads numbers as IEEE 754"):
        W.jcs(W.parse_json(b"9007199254740993"))
    with pytest.raises(W.JcsError):  # exact as a double, but RFC 8785 would write it as 1152921504606847000
        W.jcs(2 ** 60)
    # a number written with a fraction or an exponent is read as the nearest double, as RFC 8785 requires
    assert W.jcs(W.parse_json(b"9007199254740993.0")) == b"9007199254740992"
    assert W.jcs(W.parse_json(b"9.007199254740993e15")) == b"9007199254740992"


@pytest.mark.parametrize("obj", [{"\ud800": 1}, {"a": 1, "\udc00": 2}])
def test_lone_surrogate_member_name_is_a_jcs_error(obj):
    with pytest.raises(W.JcsError, match="lone surrogate"):
        W.jcs(obj)


# ---------------------------------------------------------------- keys under which anyone could sign

# libsodium's blocklist of Ed25519 public keys of small order: every encoding, sign bit cleared.
SMALL_ORDER_HEX = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]
SMALL_ORDER = [bytes.fromhex(h) for h in SMALL_ORDER_HEX]
SMALL_ORDER_ENCODINGS = SMALL_ORDER + [b[:31] + bytes([b[31] | 0x80]) for b in SMALL_ORDER]  # 14: both sign bits

# Exact arithmetic on the Edwards curve of Ed25519 (RFC 8032 section 5.1), to check the list independently.
P25519 = 2 ** 255 - 19
D25519 = -121665 * pow(121666, P25519 - 2, P25519) % P25519


def ed_point(encoding: bytes):
    """The point (x, y) of a 32-byte encoding, with y reduced mod p and the even x (the sign bit is ignored)."""
    y = (int.from_bytes(encoding, "little") & ((1 << 255) - 1)) % P25519
    w = (y * y - 1) * pow(D25519 * y * y + 1, P25519 - 2, P25519) % P25519
    x = pow(w, (P25519 + 3) // 8, P25519)
    if (x * x - w) % P25519:
        x = x * pow(2, (P25519 - 1) // 4, P25519) % P25519  # times a square root of -1
    assert (x * x - w) % P25519 == 0, "not on the curve"
    return (x if x % 2 == 0 else P25519 - x) % P25519, y


def ed_add(p, q):
    (x1, y1), (x2, y2) = p, q
    t = D25519 * x1 * x2 * y1 * y2 % P25519
    return ((x1 * y2 + y1 * x2) * pow(1 + t, P25519 - 2, P25519) % P25519,
            (y1 * y2 + x1 * x2) * pow(1 - t, P25519 - 2, P25519) % P25519)


def even_x(p):
    return (p[0] if p[0] % 2 == 0 else P25519 - p[0]) % P25519, p[1]


def test_small_order_list_is_exactly_the_points_of_order_dividing_8():
    identity = (0, 1)
    listed = {ed_point(b) for b in SMALL_ORDER}
    for p in listed:  # 8 * p is the identity
        q = p
        for _ in range(3):
            q = ed_add(q, q)
        assert q == identity
    t = ed_point(SMALL_ORDER[2])  # a point of order 8 generates all 8 points of small order
    multiples, q = set(), identity
    for k in range(1, 9):
        q = ed_add(q, t)
        assert (q == identity) == (k == 8)
        multiples.add(even_x(q))
    assert multiples == listed


@pytest.mark.parametrize("encoding", SMALL_ORDER_ENCODINGS, ids=lambda b: b.hex()[:8] + b.hex()[-2:])
def test_small_order_ed25519_keys_are_refused(encoding, tmp_path):
    # Only the length of the ML-DSA half is looked at here, so any 1,952 bytes do where ML-DSA is missing.
    ml_pub = W.PrivateKey("ml-dsa-65", ml_seed=bytes(32)).public_bytes() if W.mldsa is not None else bytes(W.ML_PUB)
    for alg, pk in (("ed25519", encoding), ("hybrid-ed25519-ml-dsa-65", encoding + ml_pub)):
        assert W.weak_public_key(alg, pk) == "Ed25519 public key of small order"
        p = tmp_path / f"{alg}.pub"
        p.write_text(json.dumps({"witness_public_key": "0.1", "alg": alg, "key_id": W.key_id(pk),
                                 "public_key": W.b64u(pk)}))
        with pytest.raises(W.WitnessError, match="small order; anyone could make a signature"):
            W.read_public_key(str(p))


def test_small_order_key_forgery_is_refused(files, capsys):
    pk = bytes([1]) + bytes(31)  # the identity point: R = identity, S = 0 verifies for every message
    assert not W.verify_signature("ed25519", pk, b"any record", pk + bytes(32))
    if W.mldsa is not None:
        ml = W.PrivateKey("ml-dsa-65", ml_seed=bytes(32))  # a real ML-DSA-65 signature does not rescue the hybrid
        assert not W.verify_signature("hybrid-ed25519-ml-dsa-65", pk + ml.public_bytes(), b"any record",
                                      pk + bytes(32) + ml.sign(b"any record"))
    # the same without ML-DSA: the weak Ed25519 half makes it invalid before ML-DSA is needed
    assert not W.verify_signature("hybrid-ed25519-ml-dsa-65", pk + bytes(W.ML_PUB), b"any record",
                                  pk + bytes(32) + bytes(W.ML_SIG))
    priv, _ = make_keys(files, "ed25519")
    r = json.loads(make_record(files, priv).read_text())
    r["station"] = {"id": "4242", "grid": "KO29hk", "callsign": "ES0FAKE"}
    r["signature"] = {"alg": "ed25519", "key_id": W.key_id(pk), "value": W.b64u(pk + bytes(32))}
    (files / "forged.json").write_text(json.dumps(r))
    (files / "weak.pub").write_text(json.dumps({"witness_public_key": "0.1", "alg": "ed25519",
                                                "key_id": W.key_id(pk), "public_key": W.b64u(pk)}))
    capsys.readouterr()
    assert verify(files, files / "forged.json", str(files / "weak.pub")) == W.EXIT_USAGE
    assert "small order" in capsys.readouterr().out


def test_honest_keys_are_not_called_weak():
    for _ in range(1000):
        assert W.weak_public_key("ed25519", W.PrivateKey.generate("ed25519").public_bytes()) is None
    for alg in ("ml-dsa-65", "hybrid-ed25519-ml-dsa-65") if W.mldsa is not None else ():
        assert W.weak_public_key(alg, W.PrivateKey.generate(alg).public_bytes()) is None


@NEEDS_ML
def test_hybrid_halves_are_ordinary_signatures(files):
    # The README states this: a hybrid record can be cut into 2 valid single-algorithm records,
    # so a record counts as hybrid only when it is checked with the hybrid public key file.
    priv, pub = make_keys(files, "hybrid-ed25519-ml-dsa-65")
    r = json.loads(make_record(files, priv).read_text())
    _, pk = W.read_public_key(pub)
    sig = W.unb64u(r["signature"]["value"])
    for alg, half_pk, half_sig in (("ed25519", pk[:32], sig[:64]), ("ml-dsa-65", pk[32:], sig[64:])):
        part = copy.deepcopy(r)
        part["signature"] = {"alg": alg, "key_id": W.key_id(half_pk), "value": W.b64u(half_sig)}
        assert W.verify_record(json.dumps(part).encode(), alg, half_pk, SCHEMA)[0] == W.EXIT_VALID
        assert W.verify_record(json.dumps(part).encode(), "hybrid-ed25519-ml-dsa-65", pk, SCHEMA)[0] == W.EXIT_SIGNATURE


# ---------------------------------------------------------------- what exit code 1 also includes (README)

@pytest.mark.parametrize("alg", ALGS)
def test_signature_value_of_the_wrong_length_gives_exit_1(files, alg, capsys):
    # A wrong length is a signature that does not verify (FIPS 204 section 3.6.2: verification returns false).
    priv, pub = make_keys(files, alg)
    r = json.loads(make_record(files, priv).read_text())
    r["signature"]["value"] = "AAAA"  # schema-valid base64url of 3 bytes
    (files / "short.json").write_text(json.dumps(r))
    capsys.readouterr()
    assert verify(files, files / "short.json", pub) == W.EXIT_SIGNATURE
    assert capsys.readouterr().out == "signature invalid\n"


def test_ed25519_public_key_off_the_curve_loads_and_gives_exit_1(files, capsys):
    y = 2
    x2 = (y * y - 1) * pow(D25519 * y * y + 1, P25519 - 2, P25519) % P25519
    assert pow(x2, (P25519 - 1) // 2, P25519) == P25519 - 1  # x^2 = x2 has no solution: no point has y = 2
    pk = y.to_bytes(32, "little")
    (files / "off.pub").write_text(json.dumps({"witness_public_key": "0.1", "alg": "ed25519",
                                               "key_id": W.key_id(pk), "public_key": W.b64u(pk)}))
    assert W.read_public_key(str(files / "off.pub")) == ("ed25519", pk)
    priv, _ = make_keys(files, "ed25519")
    r = json.loads(make_record(files, priv).read_text())
    r["signature"]["key_id"] = W.key_id(pk)
    (files / "r.json").write_text(json.dumps(r))
    capsys.readouterr()
    assert verify(files, files / "r.json", str(files / "off.pub")) == W.EXIT_SIGNATURE
    assert capsys.readouterr().out == "signature invalid\n"


# ---------------------------------------------------------------- bad input: 1 line, and never exit code 1

DEEP = "[" * 100_000 + "]" * 100_000  # deeper than Python's recursion limit


def run_main(capsys, args):
    capsys.readouterr()
    code = W.main(args)
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and len(out) < 1100, out[:200]
    assert code != W.EXIT_SIGNATURE, out  # exit code 1 means "signature invalid"
    return code, out


@pytest.mark.parametrize("content", [DEEP, '{"v": ' + "1" * 5000 + "}"], ids=["deep", "long-integer"])
def test_malformed_record_is_schema_invalid(files, content, capsys):
    _, pub = make_keys(files, "ed25519")
    (files / "bad.json").write_text(content)
    code, out = run_main(capsys, ["verify", str(files / "bad.json"), "--public-key", pub])
    assert code == W.EXIT_SCHEMA and out.startswith(("schema invalid: not JSON", "schema invalid: not accepted"))


def test_schema_check_out_of_stack_is_schema_invalid(files, monkeypatch, capsys):
    priv, pub = make_keys(files, "ed25519")
    rec = make_record(files, priv)

    def out_of_stack(*args, **kwargs):  # as jsonschema, writing a deeply nested value into its message
        raise RecursionError("maximum recursion depth exceeded while getting the repr of an object")
    monkeypatch.setattr(W, "schema_errors", out_of_stack)
    assert run_main(capsys, ["verify", str(rec), "--public-key", pub]) == (W.EXIT_SCHEMA,
                                                                           "schema invalid: nested too deeply\n")


def deepest_json_array() -> int:
    """The deepest nesting of arrays that json.loads reads in this interpreter (bisection)."""
    reads, fails = 1, 1 << 18
    while fails - reads > 1:
        depth = (reads + fails) // 2
        try:
            json.loads("[" * depth + "]" * depth)
            reads = depth
        except RecursionError:
            fails = depth
    return reads


def test_records_nested_just_within_the_parser_limit_are_schema_invalid(files, capsys):
    # json.loads reads them, but jsonschema can run out of stack while it writes the value into its message.
    # Measured on Python 3.12.3 with jsonschema 4.26.0: depths 9994 to 9997 of 9997. The band depends on the stack.
    _, pub = make_keys(files, "ed25519")
    limit = deepest_json_array()
    for depth in range(limit - 12, limit + 3):
        (files / "deep.json").write_text("[" * depth + "]" * depth)
        code, out = run_main(capsys, ["verify", str(files / "deep.json"), "--public-key", pub])
        assert code == W.EXIT_SCHEMA and out.startswith("schema invalid: "), (depth, out[:100])


@pytest.mark.parametrize("member,value", [("pass.start_utc", "0000-01-01T00:00:00Z"), ("frames.count", 2 ** 60)])
def test_out_of_range_record_value_is_schema_invalid(files, member, value, capsys):
    priv, pub = make_keys(files, "ed25519")
    r = json.loads(make_record(files, priv).read_text())
    part, name = member.split(".")
    r[part][name] = value
    (files / "bad.json").write_text(json.dumps(r))
    code, out = run_main(capsys, ["verify", str(files / "bad.json"), "--public-key", pub])
    assert code == W.EXIT_SCHEMA


@pytest.mark.parametrize("value", [None, 5, [], {}])
def test_malformed_public_key_file_is_a_usage_error(files, value, capsys):
    priv, pub = make_keys(files, "ed25519")
    rec = make_record(files, priv)
    with open(pub, encoding="ascii") as f:
        d = json.load(f)
    d["public_key"] = value
    (files / "bad.pub").write_text(json.dumps(d))
    assert run_main(capsys, ["verify", str(rec), "--public-key", str(files / "bad.pub")])[0] == W.EXIT_USAGE
    (files / "deep.pub").write_text(DEEP)
    assert run_main(capsys, ["verify", str(rec), "--public-key", str(files / "deep.pub")])[0] == W.EXIT_USAGE


@pytest.mark.parametrize("content", ["5", '"tle1 tle2"', '["tle1"]', json.dumps(dict(SAMPLE_META, tle1=5)),
                                     json.dumps(dict(SAMPLE_META, tle1="café")), DEEP],
                         ids=["number", "text", "array", "tle1-number", "tle1-non-ascii", "deep"])
def test_malformed_metadata_in_verify_is_a_usage_error(files, content, capsys):
    priv, pub = make_keys(files, "ed25519")
    rec = make_record(files, priv)  # the signature is valid; only the metadata file is bad
    (files / "bad-meta.json").write_text(content)
    code, out = run_main(capsys, ["verify", str(rec), "--public-key", pub, "--metadata", str(files / "bad-meta.json")])
    assert code == W.EXIT_USAGE and out.startswith("error: ")


@pytest.mark.parametrize("change", [{"norad_cat_id": "58023"}, {"norad_cat_id": True}, {"norad_cat_id": [58023]},
                                    {"norad_cat_id": 58023.5}, {"id": [900001]}, {"id": {"id": 900001}},
                                    {"id": True}, {"id": 900001.5}, {"ground_station": [4242]},
                                    {"ground_station": {"id": 4242}}, {"ground_station": False}])
def test_wrongly_typed_metadata_gives_2_in_verify_as_in_make(files, change, capsys):
    # Not exit code 4 ("metadata mismatch"): "58023" is the record's own number, written as text.
    name = next(iter(change))
    priv, pub = make_keys(files, "ed25519")
    rec = make_record(files, priv)  # made from the right metadata: the signature is valid
    (files / "bad-meta.json").write_text(json.dumps(dict(SAMPLE_META, **change)))
    code, out = run_main(capsys, ["verify", str(rec), "--public-key", pub, "--metadata", str(files / "bad-meta.json")])
    assert code == W.EXIT_USAGE and out.startswith(f"error: metadata: {name} "), out
    code, out = run_main(capsys, ["make", "--key", priv, "--metadata", str(files / "bad-meta.json"),
                                  "--waterfall", str(files / "wf.png"), "--no-frames", "--station-id", "4242",
                                  "--grid", "KO29", "--clock-source", "ntp", "--out", str(files / "x.json")])
    assert code == W.EXIT_USAGE and out.startswith(f"error: metadata: {name} "), out
    assert not (files / "x.json").exists()


def test_integers_written_with_a_zero_fraction_are_read_as_integers(files):
    priv, _ = make_keys(files, "ed25519")
    (files / "meta.json").write_text(json.dumps(dict(SAMPLE_META, id=900001.0, ground_station=4242.0,
                                                     norad_cat_id=58023.0)))  # the same JSON numbers
    r = json.loads(make_record(files, priv).read_text())
    assert (r["observation"]["id"], r["station"]["id"]) == ("900001", "4242")
    assert type(r["satellite"]["norad"]) is int and r["satellite"]["norad"] == 58023


def test_deeply_nested_metadata_values_are_named_not_shown():
    deep = []
    for _ in range(100_000):  # deeper than repr() can go
        deep = [deep]
    for name in ("id", "ground_station", "norad_cat_id", "observation_frequency"):
        with pytest.raises(W.WitnessError, match="is a JSON array, not an integer"):
            W.metadata_values(dict(SAMPLE_META, **{name: deep}))


@pytest.mark.parametrize("change", [{"start": 5}, {"tle1": 5}, {"transmitter_baud": 10 ** 400},
                                    {"start": "0000-01-01T00:00:00Z"}, {"ground_station": [4242]},
                                    {"transmitter_mode": True}, {"transmitter_mode": 5}])
def test_malformed_metadata_in_make_is_a_usage_error(files, change, capsys):
    priv, _ = make_keys(files, "ed25519")
    (files / "meta.json").write_text(json.dumps(dict(SAMPLE_META, **change)))
    code, out = run_main(capsys, ["make", "--key", priv, "--metadata", str(files / "meta.json"),
                                  "--waterfall", str(files / "wf.png"), "--no-frames", "--station-id", "4242",
                                  "--grid", "KO29", "--clock-source", "ntp", "--out", str(files / "x.json")])
    assert code == W.EXIT_USAGE and not (files / "x.json").exists()


def test_malformed_private_key_file_is_a_usage_error(files, capsys):
    p = files / "bad.key"
    p.write_text(json.dumps({"witness_private_key": "0.1", "alg": "ed25519", "ed25519_seed": 5}))
    os.chmod(p, 0o600)
    code, _ = run_main(capsys, ["make", "--key", str(p), "--metadata", str(files / "meta.json"),
                                "--waterfall", str(files / "wf.png"), "--no-frames", "--station-id", "4242",
                                "--grid", "KO29", "--clock-source", "ntp", "--out", str(files / "x.json")])
    assert code == W.EXIT_USAGE


@NEEDS_ML
def test_openssl_without_ml_dsa_gives_exit_2(files, monkeypatch, capsys):
    priv, pub = make_keys(files, "ml-dsa-65")
    rec = make_record(files, priv)

    def unsupported(*args, **kwargs):  # as cryptography does when built against an OpenSSL older than 3.5
        raise W.UnsupportedAlgorithm("ML-DSA-65 is not supported by this backend.")
    # Only the public classes the tool calls are replaced, not cryptography's internals.
    monkeypatch.setattr(W.mldsa.MLDSA65PrivateKey, "from_seed_bytes", unsupported)
    monkeypatch.setattr(W.mldsa.MLDSA65PublicKey, "from_public_bytes", unsupported)
    code, out = run_main(capsys, ["verify", str(rec), "--public-key", pub])
    assert code == W.EXIT_USAGE and "ML-DSA-65 is not supported" in out
    code, _ = run_main(capsys, ["make", "--key", priv, "--metadata", str(files / "meta.json"),
                                "--waterfall", str(files / "wf.png"), "--no-frames", "--station-id", "4242",
                                "--grid", "KO29", "--clock-source", "ntp", "--out", str(files / "x.json")])
    assert code == W.EXIT_USAGE and not (files / "x.json").exists()
    code, _ = run_main(capsys, ["keygen", "--alg", "ml-dsa-65", "--private", str(files / "n.key"),
                                "--public", str(files / "n.pub")])
    assert code == W.EXIT_USAGE and not (files / "n.key").exists() and not (files / "n.pub").exists()


def test_unexpected_error_exits_2_not_1(files, monkeypatch, capsys):
    priv, pub = make_keys(files, "ed25519")
    rec = make_record(files, priv)

    def broken(*args, **kwargs):
        raise RuntimeError("broken")
    monkeypatch.setattr(W, "verify_record", broken)
    code, out = run_main(capsys, ["verify", str(rec), "--public-key", pub])
    assert (code, out) == (W.EXIT_USAGE, "error: input not understood (RuntimeError: broken)\n")


def run_isolated(code: str, *paths) -> subprocess.CompletedProcess:
    """Python code in a new interpreter (-I -B), with `paths` and then this folder first on sys.path."""
    prog = f"import sys; sys.path[:0] = {[*map(str, paths), HERE]!r}; {code}"
    return subprocess.run([sys.executable, "-I", "-B", "-c", prog], capture_output=True, text=True, timeout=120)


def test_no_cryptography_package_gives_1_line_and_exit_2():
    p = run_isolated("sys.modules['cryptography'] = None; import witness")
    assert (p.returncode, p.stderr) == (W.EXIT_USAGE, "")
    # No pip command in the message: on Debian 12, Ubuntu 24.04 and their derivatives pip refuses a system-wide
    # install (PEP 668). The system package is enough for Ed25519.
    assert p.stdout == ("error: witness tool needs the Python package cryptography; on Debian, Ubuntu and Raspberry Pi OS "
                        "install it with: sudo apt install python3-cryptography (see README.md)\n")


# ---------------------------------------------------------------- a cryptography package without ML-DSA
# (many systems' own package): Ed25519 works, and an ML-DSA signature is never judged

# How the module is hidden: newer cryptography packages import mldsa for their own use, so it is hidden
# only after the package has loaded; then the tool's own import of it fails, as it does with an older package.
# This hides the module only. It does not stand in for an old package's Ed25519 calls: those are tested
# by running these tests with old packages (see .github/workflows/tests.yml).
HIDE_ML = ("import cryptography.hazmat.primitives.serialization, cryptography.hazmat.primitives.asymmetric as _a; "
           "sys.modules['cryptography.hazmat.primitives.asymmetric.mldsa'] = None; _a.__dict__.pop('mldsa', None); "
           "import witness; ")
NO_ML_LINE = "error: " + W.NO_ML_DSA + "\n"


def run_without_ml(args, *paths) -> subprocess.CompletedProcess:
    """witness.main(args) in a new interpreter whose cryptography package has no mldsa module."""
    return run_isolated(HIDE_ML + f"assert witness.mldsa is None; sys.exit(witness.main({[*map(str, args)]!r}))", *paths)


def test_without_ml_dsa_the_published_demo_verifies():
    p = run_without_ml(["verify", os.path.join(HERE, "demo", "synthetic-demo.json"),
                        "--public-key", os.path.join(HERE, "demo", "demo-public-key.json"),
                        "--waterfall", os.path.join(HERE, "demo", "synthetic-waterfall.png"),
                        "--metadata", os.path.join(HERE, "demo", "synthetic-observation.json")])
    assert (p.returncode, p.stderr) == (W.EXIT_VALID, "")
    assert p.stdout.startswith("valid: ed25519 signature by key ")


def test_without_ml_dsa_an_ed25519_owner_can_do_everything(files, capsys):
    priv, pub, rec = files / "o.key", files / "o.pub", files / "o.json"
    p = run_without_ml(["keygen", "--private", priv, "--public", pub])
    assert (p.returncode, p.stderr) == (W.EXIT_VALID, "") and p.stdout.startswith("key id ")
    p = run_without_ml(["make", "--key", priv, "--metadata", files / "meta.json", "--waterfall", files / "wf.png",
                        "--frames", files / "frames.txt", "--crc-ok", "2", "--station-id", "4242",
                        "--grid", "KO29hk", "--clock-source", "ntp", "--out", rec])
    assert (p.returncode, p.stderr) == (W.EXIT_VALID, "")
    p = run_without_ml(["verify", rec, "--public-key", pub, "--waterfall", files / "wf.png",
                        "--frames", files / "frames.txt", "--metadata", files / "meta.json"])
    assert (p.returncode, p.stderr) == (W.EXIT_VALID, "") and p.stdout.startswith("valid: ed25519 signature")
    # the same record and key, checked by this interpreter (with ML-DSA where the package has it)
    assert verify(files, rec, str(pub)) == W.EXIT_VALID
    # and the other way round: made here, checked there
    here_priv, here_pub = make_keys(files, "ed25519", name="here")
    here_rec = make_record(files, here_priv, out="here.json")
    p = run_without_ml(["verify", here_rec, "--public-key", here_pub, *all_files(files)])
    assert (p.returncode, p.stderr) == (W.EXIT_VALID, "")


@pytest.mark.parametrize("alg", ["ml-dsa-65", "hybrid-ed25519-ml-dsa-65"])
def test_without_ml_dsa_keygen_of_such_a_key_is_refused_in_1_line(tmp_path, alg):
    p = run_without_ml(["keygen", "--alg", alg, "--private", tmp_path / "k.key", "--public", tmp_path / "k.pub"])
    assert (p.returncode, p.stdout, p.stderr) == (W.EXIT_USAGE, NO_ML_LINE, "")
    assert list(tmp_path.iterdir()) == []


def record_with_unchecked_ml_dsa(files, alg, *, break_ed25519=False):
    """A schema-valid record whose ML-DSA part is random bytes of the right length, and its public key file.
    The Ed25519 half of the hybrid one is a real signature of the record (unless break_ed25519).
    No ML-DSA is needed to build it."""
    ed_priv, ed_pub = make_keys(files, "ed25519", name=f"half-{alg}-{break_ed25519}")
    r = json.loads(make_record(files, ed_priv, out=f"base-{alg}-{break_ed25519}.json").read_text())
    ed_pk, ed_sig = W.read_public_key(ed_pub)[1], W.unb64u(r["signature"]["value"])
    if break_ed25519:
        ed_sig = bytes([ed_sig[0] ^ 1]) + ed_sig[1:]
    ml_pk, ml_sig = os.urandom(W.ML_PUB), os.urandom(W.ML_SIG)
    pk, sig = (ml_pk, ml_sig) if alg == "ml-dsa-65" else (ed_pk + ml_pk, ed_sig + ml_sig)
    r["signature"] = {"alg": alg, "key_id": W.key_id(pk), "value": W.b64u(sig)}
    rec, pub = files / f"unchecked-{alg}-{break_ed25519}.json", files / f"unchecked-{alg}-{break_ed25519}.pub"
    rec.write_text(json.dumps(r))
    pub.write_text(json.dumps({"witness_public_key": "0.1", "alg": alg, "key_id": W.key_id(pk),
                               "public_key": W.b64u(pk)}))
    return rec, pub, r


@pytest.mark.parametrize("alg", ["ml-dsa-65", "hybrid-ed25519-ml-dsa-65"])
def test_without_ml_dsa_a_record_that_needs_it_is_neither_valid_nor_invalid(files, alg, capsys):
    rec, pub, _ = record_with_unchecked_ml_dsa(files, alg)
    p = run_without_ml(["verify", rec, "--public-key", pub])
    assert (p.returncode, p.stdout, p.stderr) == (W.EXIT_USAGE, NO_ML_LINE, "")
    # With ML-DSA the same record is judged: its ML-DSA part is random bytes, so it is invalid.
    capsys.readouterr()
    code = W.main(["verify", str(rec), "--public-key", str(pub)])
    want = (W.EXIT_SIGNATURE, "signature invalid\n") if W.mldsa is not None else (W.EXIT_USAGE, NO_ML_LINE)
    assert (code, capsys.readouterr().out) == want


def test_without_ml_dsa_a_hybrid_record_with_a_bad_ed25519_half_is_invalid(files):
    rec, pub, _ = record_with_unchecked_ml_dsa(files, "hybrid-ed25519-ml-dsa-65", break_ed25519=True)
    p = run_without_ml(["verify", rec, "--public-key", pub])
    assert (p.returncode, p.stdout, p.stderr) == (W.EXIT_SIGNATURE, "signature invalid\n", "")


@pytest.mark.parametrize("alg", ["ml-dsa-65", "hybrid-ed25519-ml-dsa-65"])
def test_without_ml_dsa_a_signature_of_the_wrong_length_is_invalid(files, alg):
    rec, pub, r = record_with_unchecked_ml_dsa(files, alg)
    r["signature"]["value"] = W.b64u(W.unb64u(r["signature"]["value"])[:-1])
    rec.write_text(json.dumps(r))
    p = run_without_ml(["verify", rec, "--public-key", pub])
    assert (p.returncode, p.stdout, p.stderr) == (W.EXIT_SIGNATURE, "signature invalid\n", "")


@NEEDS_ML
@pytest.mark.parametrize("alg", ["ml-dsa-65", "hybrid-ed25519-ml-dsa-65"])
def test_without_ml_dsa_real_records_and_keys_of_that_kind_are_refused_in_1_line(files, alg):
    priv, pub = make_keys(files, alg)
    rec = make_record(files, priv)
    p = run_without_ml(["verify", rec, "--public-key", pub, *all_files(files)])
    assert (p.returncode, p.stdout, p.stderr) == (W.EXIT_USAGE, NO_ML_LINE, "")
    p = run_without_ml(["make", "--key", priv, "--metadata", files / "meta.json", "--waterfall", files / "wf.png",
                        "--no-frames", "--station-id", "4242", "--grid", "KO29", "--clock-source", "ntp",
                        "--out", files / "x.json"])
    assert (p.returncode, p.stdout, p.stderr) == (W.EXIT_USAGE, NO_ML_LINE, "")
    assert not (files / "x.json").exists()


def test_private_key_with_material_for_another_algorithm_is_refused_before_ml_dsa_is_needed(monkeypatch):
    monkeypatch.setattr(W, "mldsa", None)  # so that the order of the 2 checks shows on every Python
    with pytest.raises(W.WitnessError, match="key material does not match algorithm ed25519"):
        W.PrivateKey("ed25519", ed_seed=bytes(32), ml_seed=bytes(32))
    with pytest.raises(W.WitnessError, match="key material does not match algorithm ml-dsa-65"):
        W.PrivateKey("ml-dsa-65", ed_seed=bytes(32))
    with pytest.raises(W.WitnessError, match="ML-DSA-65 cannot be used or checked here"):
        W.PrivateKey("ml-dsa-65", ml_seed=bytes(32))


# RFC 8032 section 7.1, TEST 1: the same answer from every version of the cryptography package.
RFC8032_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC8032_PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
RFC8032_SIGNATURE = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                                  "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")


def test_ed25519_known_answer_rfc8032():
    key = W.PrivateKey("ed25519", ed_seed=RFC8032_SEED)
    assert key.public_bytes() == RFC8032_PUBLIC
    assert key.sign(b"") == RFC8032_SIGNATURE  # Ed25519 signatures are deterministic
    assert W.unb64u(key.to_json()["ed25519_seed"]) == RFC8032_SEED
    assert W.verify_signature("ed25519", RFC8032_PUBLIC, b"", RFC8032_SIGNATURE)
    assert not W.verify_signature("ed25519", RFC8032_PUBLIC, b"x", RFC8032_SIGNATURE)


def test_tool_is_0_2_and_files_stay_format_0_1(files):
    # Tool 0.2 reads and writes the files of tool 0.1: the record format and the key files did not change.
    assert (W.VERSION, W.FORMAT) == ("0.2", "0.1")
    priv, pub = make_keys(files, "ed25519")
    rec = make_record(files, priv)
    assert json.loads(open(priv).read())["witness_private_key"] == "0.1"
    assert json.loads(open(pub).read())["witness_public_key"] == "0.1"
    assert json.loads(rec.read_text())["v"] == "0.1"
    # There is no key file format "0.2": such a file is refused, not guessed at.
    for path, member in ((priv, "witness_private_key"), (pub, "witness_public_key")):
        d = json.loads(open(path).read())
        d[member] = "0.2"
        other = files / ("other-" + os.path.basename(path))
        other.write_text(json.dumps(d))
        os.chmod(other, 0o600)
        with pytest.raises(W.WitnessError, match=r"is not a witness tool (private|public) key file \(format 0\.1\)"):
            (W.read_private_key if member == "witness_private_key" else W.read_public_key)(str(other))


@pytest.mark.skipif(os.name == "nt", reason="a POSIX shell script")
def test_self_check_script_ends_with_round_trip_ok():
    p = subprocess.run(["sh", "self-check.sh", sys.executable], cwd=HERE, capture_output=True, text=True, timeout=120)
    assert (p.returncode, p.stderr) == (0, "")
    lines = p.stdout.splitlines()
    assert lines[-1] == "round trip ok"
    assert lines[-3:-1] == ["signature invalid", lines[-2]] and lines[-2].startswith("signature invalid: record names key ")


MADE_BY_0_1 = os.path.join(HERE, "testdata", "made-by-0.1")


def test_files_made_by_tool_0_1_still_verify(capsys):
    demo = os.path.join(HERE, "demo")
    extra = ["--waterfall", os.path.join(demo, "synthetic-waterfall.png"),
             "--metadata", os.path.join(demo, "synthetic-observation.json")]
    capsys.readouterr()
    code = W.main(["verify", os.path.join(MADE_BY_0_1, "ed25519-record.json"),
                   "--public-key", os.path.join(MADE_BY_0_1, "ed25519-public-key.json"), *extra])
    assert code == W.EXIT_VALID and capsys.readouterr().out.startswith("valid: ed25519 signature by key ")
    code = W.main(["verify", os.path.join(MADE_BY_0_1, "hybrid-record.json"),
                   "--public-key", os.path.join(MADE_BY_0_1, "hybrid-public-key.json"), *extra])
    out = capsys.readouterr().out
    if W.mldsa is not None:
        assert code == W.EXIT_VALID and out.startswith("valid: hybrid-ed25519-ml-dsa-65 signature by key ")
    else:  # not judged where ML-DSA is missing
        assert (code, out) == (W.EXIT_USAGE, NO_ML_LINE)


def version_line(capsys) -> str:
    capsys.readouterr()
    with pytest.raises(SystemExit) as e:
        W.main(["--version"])
    assert e.value.code == 0
    return capsys.readouterr().out


def test_version_says_what_this_python_can_really_sign(monkeypatch, capsys):
    # Found by making a key, not by looking at a module name.
    can = W.can_sign()
    assert can["ed25519"] == "yes"
    assert can["ml-dsa-65"] == ("yes" if W.mldsa is not None
                                else "no (this cryptography package has no ML-DSA; see README.md)")
    assert version_line(capsys) == (f"witness tool 0.2; record format DRAFT 0.1; Ed25519: {can['ed25519']}; "
                                    f"ML-DSA-65: {can['ml-dsa-65']}\n")

    def unsupported(*args, **kwargs):  # as cryptography does when its OpenSSL lacks the algorithm
        raise W.UnsupportedAlgorithm("not supported by this backend")
    with monkeypatch.context() as m:
        m.setattr(W.ed25519.Ed25519PrivateKey, "from_private_bytes", unsupported)
        assert W.can_sign()["ed25519"] == "no (the OpenSSL of this cryptography package has no Ed25519)"

    def broken(*args, **kwargs):  # anything unexpected: still 1 line and exit code 0, never a traceback
        raise RuntimeError("broken")
    with monkeypatch.context() as m:
        m.setattr(W.ed25519.Ed25519PrivateKey, "from_private_bytes", broken)
        assert version_line(capsys).startswith("witness tool 0.2; record format DRAFT 0.1; Ed25519: no (RuntimeError); ")
    with monkeypatch.context() as m:
        m.setattr(W, "mldsa", None)
        assert version_line(capsys).endswith("ML-DSA-65: no (this cryptography package has no ML-DSA; see README.md)\n")


@NEEDS_ML
def test_version_says_no_when_the_module_is_there_but_openssl_has_no_ml_dsa(monkeypatch, capsys):
    def unsupported(*args, **kwargs):
        raise W.UnsupportedAlgorithm("ML-DSA-65 is not supported by this backend.")
    monkeypatch.setattr(W.mldsa.MLDSA65PrivateKey, "from_seed_bytes", unsupported)
    assert version_line(capsys).endswith("; Ed25519: yes; ML-DSA-65: no (the OpenSSL of this cryptography package "
                                         "has no ML-DSA; see README.md)\n")

    def broken(*args, **kwargs):
        raise RuntimeError("broken")
    monkeypatch.setattr(W.mldsa.MLDSA65PrivateKey, "from_seed_bytes", broken)
    assert version_line(capsys).endswith("; Ed25519: yes; ML-DSA-65: no (RuntimeError)\n")


# ---------------------------------------------------------------- integers of any length, on every Python

def test_integer_length_limit_is_the_same_on_every_python():
    assert W.parse_json(b'{"a": ' + b"1" * 4300 + b"}")["a"] == int("1" * 4300)
    assert W.parse_json(b'{"a": -' + b"1" * 4300 + b"}")["a"] == -int("1" * 4300)
    for text in (b"1" * 4301, b"-" + b"1" * 4301, b"9" * 1_000_000):  # refused before any conversion
        with pytest.raises(W.JcsError, match="an integer of more than 4300 digits"):
            W.parse_json(b'{"a": ' + text + b"}")
    # digits inside a string are text, not an integer
    assert W.parse_json(b'{"a": "' + b"1" * 5000 + b'"}')["a"] == "1" * 5000


def test_make_write_error_leaves_no_record_behind(files, monkeypatch, capsys):
    priv, _ = make_keys(files, "ed25519")
    out = files / "x.json"
    real_open = open

    class FullDisk:
        def __init__(self, f):
            self.f = f

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.f.close()

        def write(self, text):
            self.f.write(text[:10])  # a part of the record is on the disk when the write fails
            self.f.flush()
            raise OSError(errno.ENOSPC, "No space left on device")

    def open_out(path, mode="r", *args, **kwargs):
        f = real_open(path, mode, *args, **kwargs)
        return FullDisk(f) if os.fspath(path) == str(out) and "x" in mode else f
    monkeypatch.setattr(W, "open", open_out, raising=False)
    code, msg = run_main(capsys, ["make", "--key", priv, "--metadata", str(files / "meta.json"),
                                  "--waterfall", str(files / "wf.png"), "--no-frames", "--station-id", "4242",
                                  "--grid", "KO29", "--clock-source", "ntp", "--out", str(out)])
    assert code == W.EXIT_USAGE and "No space left" in msg
    assert not out.exists()


def test_jsonschema_older_than_4_falls_back_to_the_builtin_check(tmp_path):
    (tmp_path / "jsonschema.py").write_text("# stand-in for jsonschema 3.2: no Draft202012Validator\n"
                                            "__version__ = '3.2.0'\n\n\nclass Draft7Validator:\n    pass\n")
    demo = os.path.join(HERE, "demo")
    p = run_isolated("import witness; print(witness.jsonschema); sys.exit(witness.main(['verify', "
                     f"{os.path.join(demo, 'synthetic-demo.json')!r}, '--public-key', "
                     f"{os.path.join(demo, 'demo-public-key.json')!r}]))", tmp_path)
    assert (p.returncode, p.stderr) == (W.EXIT_VALID, "")
    assert p.stdout.splitlines()[0] == "None" and p.stdout.splitlines()[1].startswith("valid: ")


# ---------------------------------------------------------------- files: sizes, modes, never overwrite, nothing left behind

def test_oversized_json_file_is_refused(files, monkeypatch, capsys):
    priv, pub = make_keys(files, "ed25519")
    rec = make_record(files, priv)
    monkeypatch.setattr(W, "MAX_JSON_BYTES", 500)  # records are about 1,200 bytes, public key files about 200
    code, out = run_main(capsys, ["verify", str(rec), "--public-key", pub])
    assert code == W.EXIT_USAGE and "is larger than 500 bytes" in out


def test_long_input_values_are_cut_in_messages(files, capsys):
    priv, pub = make_keys(files, "ed25519")
    r = json.loads(make_record(files, priv).read_text())
    r["observation"]["id"] = "A" * 1_000_000
    (files / "long.json").write_text(json.dumps(r))
    code, out = run_main(capsys, ["verify", str(files / "long.json"), "--public-key", pub])
    assert code == W.EXIT_SCHEMA and len(out) < 400


def test_control_characters_from_metadata_are_escaped(files, capsys):
    priv, _ = make_keys(files, "ed25519")
    (files / "meta.json").write_text(json.dumps(dict(SAMPLE_META, ground_station="\x1b[31mRED")))
    code, out = run_main(capsys, ["make", "--key", priv, "--metadata", str(files / "meta.json"),
                                  "--waterfall", str(files / "wf.png"), "--no-frames", "--station-id", "4242",
                                  "--grid", "KO29", "--clock-source", "ntp", "--out", str(files / "x.json")])
    assert code == W.EXIT_USAGE and "\x1b" not in out and "'\\x1b[31mRED'" in out


def test_private_key_mode_is_checked_on_the_file_actually_read(tmp_path, monkeypatch):
    priv = tmp_path / "k.key"
    assert W.main(["keygen", "--private", str(priv), "--public", str(tmp_path / "k.pub")]) == W.EXIT_VALID
    os.chmod(priv, 0o644)
    fake = os.stat_result((stat.S_IFREG | 0o600,) + tuple(os.stat(priv))[1:])
    with monkeypatch.context() as m:
        m.setattr(W.os, "stat", lambda *args, **kwargs: fake)  # a check by name would see a private file
        with pytest.raises(W.WitnessError, match="read by others"):
            W.read_private_key(str(priv))


@pytest.mark.parametrize("case", ["public exists", "private exists", "same file", "public folder missing"])
def test_keygen_leaves_no_new_or_changed_file_when_it_fails(tmp_path, case, capsys):
    priv, pub = tmp_path / "k.key", tmp_path / "k.pub"
    if case == "public exists":
        pub.write_text("old public key")
    elif case == "private exists":
        priv.write_text("old private key")
        os.chmod(priv, 0o600)
    elif case == "same file":
        pub = priv
    else:
        pub = tmp_path / "missing" / "k.pub"
    before = {p: p.read_bytes() for p in tmp_path.rglob("*")}
    code, _ = run_main(capsys, ["keygen", "--private", str(priv), "--public", str(pub)])
    assert code == W.EXIT_USAGE
    assert {p: p.read_bytes() for p in tmp_path.rglob("*")} == before


def test_keygen_write_errors_leave_nothing(tmp_path, monkeypatch, capsys):
    priv, pub = tmp_path / "k.key", tmp_path / "k.pub"

    def full_disk(*args, **kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")
    for target in (W.os, W.json):  # writing the private key, then writing the public key, fails
        with monkeypatch.context() as m:
            m.setattr(target, "write" if target is W.os else "dumps", full_disk)
            code, out = run_main(capsys, ["keygen", "--private", str(priv), "--public", str(pub)])
        assert code == W.EXIT_USAGE and "No space left" in out
        assert list(tmp_path.iterdir()) == []


def test_keygen_completes_short_writes(tmp_path, monkeypatch):
    priv, pub = tmp_path / "k.key", tmp_path / "k.pub"
    real_write = os.write
    with monkeypatch.context() as m:
        m.setattr(W.os, "write", lambda fd, data: real_write(fd, bytes(data[:10])))  # 10 bytes per call
        alg = "hybrid-ed25519-ml-dsa-65" if W.mldsa is not None else "ed25519"  # the longest key file there is
        assert W.main(["keygen", "--alg", alg, "--private", str(priv), "--public", str(pub)]) == W.EXIT_VALID
    assert W.read_private_key(str(priv)).public_bytes() == W.read_public_key(str(pub))[1]


def test_make_refuses_an_existing_out_file_before_hashing(files, monkeypatch, capsys):
    priv, _ = make_keys(files, "ed25519")
    (files / "x.json").write_text("existing")

    def no_hashing(path):
        raise AssertionError("hashed before the refusal")
    monkeypatch.setattr(W, "sha256_file", no_hashing)
    code, out = run_main(capsys, ["make", "--key", priv, "--metadata", str(files / "meta.json"),
                                  "--waterfall", str(files / "wf.png"), "--no-frames", "--station-id", "4242",
                                  "--grid", "KO29", "--clock-source", "ntp", "--out", str(files / "x.json")])
    assert (code, out) == (W.EXIT_USAGE, f"error: {files / 'x.json'} exists; make never overwrites a file\n")
    assert (files / "x.json").read_text() == "existing"


def test_empty_frames_path_is_a_missing_file_not_zero_frames(files, capsys):
    priv, _ = make_keys(files, "ed25519")  # as with --frames "$FRAMES" and FRAMES unset
    code, out = run_main(capsys, ["make", "--key", priv, "--metadata", str(files / "meta.json"),
                                  "--waterfall", str(files / "wf.png"), "--frames", "", "--station-id", "4242",
                                  "--grid", "KO29", "--clock-source", "ntp", "--out", str(files / "x.json")])
    assert code == W.EXIT_USAGE and "No such file" in out and not (files / "x.json").exists()


def test_long_frame_line_needs_no_memory_per_character(tmp_path):
    p = tmp_path / "long.txt"
    p.write_text("ab" * 500_000 + "\n")  # 1 frame of 1,000,000 hex characters
    tracing = tracemalloc.is_tracing()
    if tracing:
        tracemalloc.reset_peak()
    else:
        tracemalloc.start()
    try:
        frames = W.read_frames(str(p))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        if not tracing:
            tracemalloc.stop()
    assert frames == ["ab" * 500_000]
    assert peak < 20_000_000  # copies of the line: a few MB; a repeated group in re needed about 60 MB


@pytest.mark.parametrize("cmd", ["keygen", "make"])
def test_keygen_and_make_stop_on_windows(files, monkeypatch, cmd, capsys):
    priv, _ = make_keys(files, "ed25519")
    args = {"keygen": ["keygen", "--private", str(files / "w.key"), "--public", str(files / "w.pub")],
            "make": ["make", "--key", priv, "--metadata", str(files / "meta.json"), "--waterfall",
                     str(files / "wf.png"), "--no-frames", "--station-id", "4242", "--grid", "KO29",
                     "--clock-source", "ntp", "--out", str(files / "x.json")]}[cmd]
    with monkeypatch.context() as m:
        m.setattr(W.os, "name", "nt")
        code, out = run_main(capsys, args)
    assert (code, out) == (W.EXIT_USAGE, "error: keygen and make need Linux, macOS or another POSIX system; "
                                         "verify also works on Windows\n")
    assert not any((files / n).exists() for n in ("w.key", "w.pub", "x.json"))


# ---------------------------------------------------------------- the published repository

REPO = os.path.dirname(HERE)


def test_schema_is_read_from_the_docs_folder_beside_this_one():
    published = os.path.join(REPO, "docs", "witness-record.schema.json")
    assert os.path.normpath(W.SCHEMA_PATH) == published
    assert W.build_parser().parse_args(["verify", "r.json", "--public-key", "k.pub"]).schema == W.SCHEMA_PATH
    # The path does not depend on which files exist: with the published file "missing" and any other
    # schema file "present", the tool still names the published one (and then refuses to run without it).
    p = run_isolated("import os.path; real = os.path.exists; "
                     f"os.path.exists = lambda p: os.path.normpath(p) != {published!r} "
                     "if str(p).endswith('witness-record.schema.json') else real(p); "
                     "import witness; print(os.path.normpath(witness.SCHEMA_PATH))")
    assert (p.returncode, p.stdout, p.stderr) == (0, published + "\n", "")


def test_git_never_converts_the_schema_line_endings():
    with open(os.path.join(REPO, ".gitattributes"), encoding="utf-8") as f:
        assert "docs/witness-record.schema.json -text" in f.read().splitlines()


def test_git_ignores_private_key_files():
    with open(os.path.join(REPO, ".gitignore"), encoding="utf-8") as f:
        assert "*.key" in f.read().splitlines()


@pytest.mark.parametrize("name", ["witness/witness.py", "witness/test_witness.py", "witness/README.md",
                                  "README.md", "NOTICE"])
def test_text_files_have_no_invisible_characters(name):
    with open(os.path.join(REPO, name), encoding="utf-8") as f:
        text = f.read()
    assert [hex(ord(c)) for c in text if c != "\n" and not c.isprintable()] == []


# ---------------------------------------------------------------- the published demonstration record

DEMO = os.path.join(HERE, "demo")


def test_published_demo_verifies(capsys):
    assert W.main(["verify", os.path.join(DEMO, "synthetic-demo.json"),
                   "--public-key", os.path.join(DEMO, "demo-public-key.json"),
                   "--waterfall", os.path.join(DEMO, "synthetic-waterfall.png"),
                   "--metadata", os.path.join(DEMO, "synthetic-observation.json")]) == W.EXIT_VALID
    assert capsys.readouterr().out.startswith("valid: ed25519 signature by key ")


def test_demo_metadata_holds_nothing_that_points_to_a_station():
    with open(os.path.join(DEMO, "synthetic-observation.json"), encoding="utf-8") as f:
        meta = json.load(f)
    assert (meta["id"], meta["ground_station"], meta["station_name"], meta["observer"]) == (
        0, 0, "example (synthetic)", "example")
    assert (meta["station_lat"], meta["station_lng"], meta["station_alt"]) == (0.5, 0.5, 0)
    assert (meta["start"], meta["end"]) == ("2026-11-18T12:00:00Z", "2026-11-18T12:11:00Z")  # made-up times
    for name in ("rise_azimuth", "set_azimuth", "max_altitude",  # pass geometry depends on the station's place
                 "archive_url", "waterfall", "payload", "client_version", "client_metadata", "vetted_user"):
        assert meta[name] is None, name
    assert meta["demoddata"] == []


def test_whole_number_float_frequency_is_read_as_integer():
    meta = dict(SAMPLE_META, center_frequency=None, observation_frequency=137740000.0)
    assert W.metadata_values(meta)["radio.center_hz"] == 137740000


def test_wrong_type_message_uses_json_spelling():
    assert "true" in str(W._wrong_type("id", True, "an integer or text"))
    assert '"x"' in str(W._wrong_type("id", "x", "an integer"))
