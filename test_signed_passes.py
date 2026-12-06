"""Tests for the Signed Passes prototype. Run: python3 -I -B -m pytest -q (from this folder)."""
import hashlib
import json
import os
import struct
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import lms_m24 as L  # noqa: E402
import signed_passes as S  # noqa: E402

LMS_H5 = 0x0000000A  # LMS_SHA256_M24_H5 (fast keygen for tests)
W4 = 0x00000007


# ---------------------------------------------------------------- AX.25 framing

def test_crc16_x25_check_value():
    # catalogue check value of CRC-16/X.25 (a.k.a. CRC-16/IBM-SDLC) over "123456789"
    assert S.crc16_x25(b"123456789") == 0x906E


def test_address_encoding_by_hand():
    a = S.encode_address("N0CALL", 7, last=True, c_bit=False)
    assert a[:6] == bytes([0x9C, 0x60, 0x86, 0x82, 0x98, 0x98])  # each ASCII byte shifted left by 1
    assert a[6] == 0x60 | (7 << 1) | 1
    assert S.decode_address(a) == ("N0CALL", 7, True)
    assert S.encode_address("CQ", 0, last=False, c_bit=True)[2:6] == b"\x40" * 4  # space padding


def test_ui_frame_layout_and_fcs_roundtrip():
    f = S.ui_frame("CQ", "TYSAT1", b"hello")
    assert len(f) == 14 + 2 + 5 and f[14:16] == b"\x03\xf0"
    assert S.info_of(f) == b"hello"
    assert S.check_fcs(S.with_fcs(f)) == f
    bad = bytearray(S.with_fcs(f)); bad[20] ^= 1
    assert S.check_fcs(bytes(bad)) is None


def test_info_too_long_refused():
    with pytest.raises(ValueError):
        S.ui_frame("CQ", "TYSAT1", b"x" * 257)


# ---------------------------------------------------------------- fixtures

@pytest.fixture
def pass_frames():
    return S.sample_pass(n=30)


def _signer(alg, tmp_path):
    return S.Signer.new(alg, lms_type=LMS_H5, ots_type=W4, state_path=str(tmp_path / f"state-{alg}.json"))


def _keys(signer):
    pub = signer.public_key()
    return {S.key_id(pub): pub}


ALL_ALGS = [S.ALG_ED25519, S.ALG_MLDSA44, S.ALG_MLDSA65, S.ALG_LMS, S.ALG_HYBRID]


# ---------------------------------------------------------------- happy paths

@pytest.mark.parametrize("alg", ALL_ALGS)
@pytest.mark.parametrize("mode", [S.MODE_CHAIN, S.MODE_MANIFEST])
def test_full_pass_verifies(alg, mode, pass_frames, tmp_path):
    s = _signer(alg, tmp_path)
    auth = S.sign_pass(s, "TYSAT1", 7, pass_frames, mode)
    assert all(len(S.info_of(a)) <= 256 for a in auth)
    rep = S.verify_pass(pass_frames + auth, 7, _keys(s))
    assert rep.status == "verified", rep
    assert rep.verified_frames == list(range(len(pass_frames)))
    assert rep.alg == S.ALG_NAMES[alg]


def test_fcs_wrapped_frames_survive_the_round_trip(pass_frames, tmp_path):
    s = _signer(S.ALG_ED25519, tmp_path)
    air = [S.with_fcs(f) for f in pass_frames + S.sign_pass(s, "TYSAT1", 1, pass_frames, S.MODE_MANIFEST)]
    rx = [S.check_fcs(f) for f in air]
    assert all(r is not None for r in rx)
    assert S.verify_pass(rx, 1, _keys(s)).status == "verified"


# ---------------------------------------------------------------- attacks and faults

@pytest.mark.parametrize("mode", [S.MODE_CHAIN, S.MODE_MANIFEST])
def test_altered_frame_is_caught(mode, pass_frames, tmp_path):
    s = _signer(S.ALG_ED25519, tmp_path)
    auth = S.sign_pass(s, "TYSAT1", 2, pass_frames, mode)
    forged = list(pass_frames)
    b = bytearray(forged[5]); b[-1] ^= 0x01; forged[5] = bytes(b)
    rep = S.verify_pass(forged + auth, 2, _keys(s))
    if mode == S.MODE_CHAIN:
        assert rep.status == "bad_signature"
    else:
        assert rep.status == "verified_partial" and rep.missing == [5] and rep.foreign_frames == 1


@pytest.mark.parametrize("mode", [S.MODE_CHAIN, S.MODE_MANIFEST])
def test_injected_frame_is_caught(mode, pass_frames, tmp_path):
    s = _signer(S.ALG_ED25519, tmp_path)
    auth = S.sign_pass(s, "TYSAT1", 3, pass_frames, mode)
    injected = pass_frames[:10] + [S.ui_frame("CQ", "TYSAT1", b"FAKE TELEMETRY")] + pass_frames[10:]
    rep = S.verify_pass(injected + auth, 3, _keys(s))
    if mode == S.MODE_CHAIN:
        assert rep.status == "mismatch"
    else:
        assert rep.status == "verified" and rep.foreign_frames == 1


def test_reordered_frames_break_the_chain(pass_frames, tmp_path):
    s = _signer(S.ALG_ED25519, tmp_path)
    auth = S.sign_pass(s, "TYSAT1", 4, pass_frames, S.MODE_CHAIN)
    swapped = list(pass_frames); swapped[3], swapped[4] = swapped[4], swapped[3]
    assert S.verify_pass(swapped + auth, 4, _keys(s)).status == "bad_signature"


def test_replay_into_another_pass_is_refused(pass_frames, tmp_path):
    s = _signer(S.ALG_ED25519, tmp_path)
    auth = S.sign_pass(s, "TYSAT1", 10, pass_frames, S.MODE_MANIFEST)
    # same frames and auth frames, verifier expects pass 11: the auth frames do not belong to it
    assert S.verify_pass(pass_frames + auth, 11, _keys(s)).status == "incomplete_auth"
    # an attacker who rewrites the pass id inside the auth frames breaks the signature
    rewritten = []
    for a in auth:
        info = bytearray(S.info_of(a)); info[4:8] = struct.pack(">I", 11)
        rewritten.append(S.ui_frame("SPAUTH", "TYSAT1", bytes(info)))
    rep = S.verify_pass(pass_frames + rewritten, 11, _keys(s))
    assert rep.status == "bad_signature"


def test_wrong_key_is_unknown(pass_frames, tmp_path):
    s = _signer(S.ALG_ED25519, tmp_path)
    other = S.Signer.new(S.ALG_ED25519)
    auth = S.sign_pass(s, "TYSAT1", 5, pass_frames, S.MODE_CHAIN)
    assert S.verify_pass(pass_frames + auth, 5, _keys(other)).status == "unknown_key"


def test_signature_from_another_key_with_spoofed_key_id(pass_frames, tmp_path):
    good, evil = _signer(S.ALG_ED25519, tmp_path), S.Signer.new(S.ALG_ED25519)
    auth = S.sign_pass(evil, "TYSAT1", 6, pass_frames, S.MODE_CHAIN)
    kid_good = S.key_id(good.public_key())
    patched = []
    for a in auth:  # put the good key id into the evil signature fragment
        info = bytearray(S.info_of(a))
        if info[3] == S.T_SIG and info[8] == 0:
            hdr = S.AUTH_HDR.size
            info[hdr + 4:hdr + 12] = kid_good
        patched.append(S.ui_frame("SPAUTH", "TYSAT1", bytes(info)))
    assert S.verify_pass(pass_frames + patched, 6, _keys(good)).status == "bad_signature"


def test_lost_auth_fragment_is_reported(pass_frames, tmp_path):
    s = _signer(S.ALG_MLDSA65, tmp_path)  # 3309-byte signature -> several fragments
    auth = S.sign_pass(s, "TYSAT1", 8, pass_frames, S.MODE_CHAIN)
    assert len(auth) > 1
    assert S.verify_pass(pass_frames + auth[1:], 8, _keys(s)).status == "incomplete_auth"


def test_no_auth_frames(pass_frames):
    assert S.verify_pass(pass_frames, 1, {}).status == "no_auth"


# ---------------------------------------------------------------- loss and witnesses

def test_manifest_tolerates_loss_and_names_the_gaps(pass_frames, tmp_path):
    s = _signer(S.ALG_HYBRID, tmp_path)
    auth = S.sign_pass(s, "TYSAT1", 12, pass_frames, S.MODE_MANIFEST)
    rx = [f for i, f in enumerate(pass_frames) if i not in (0, 13, 29)] + auth
    rep = S.verify_pass(rx, 12, _keys(s))
    assert rep.status == "verified_partial" and rep.missing == [0, 13, 29]


def test_chain_mode_is_all_or_nothing(pass_frames, tmp_path):
    s = _signer(S.ALG_ED25519, tmp_path)
    auth = S.sign_pass(s, "TYSAT1", 13, pass_frames, S.MODE_CHAIN)
    assert S.verify_pass(pass_frames[1:] + auth, 13, _keys(s)).status == "mismatch"


def test_two_witnesses_together_cover_the_pass(pass_frames, tmp_path):
    s = _signer(S.ALG_LMS, tmp_path)
    auth = S.sign_pass(s, "TYSAT1", 14, pass_frames, S.MODE_MANIFEST)
    station_a = pass_frames[:20] + auth            # lost the end of the pass (low elevation)
    station_b = pass_frames[8:] + auth[:1] + auth[1:]  # lost the start
    assert S.verify_pass(station_a, 14, _keys(s)).status == "verified_partial"
    assert S.verify_pass(station_b, 14, _keys(s)).status == "verified_partial"
    merged = S.merge_witnesses(station_a, station_b)
    rep = S.verify_pass(merged, 14, _keys(s))
    assert rep.status == "verified" and rep.missing == []


def test_duplicate_frames_from_witnesses_do_not_break_the_chain(pass_frames, tmp_path):
    s = _signer(S.ALG_ED25519, tmp_path)
    auth = S.sign_pass(s, "TYSAT1", 15, pass_frames, S.MODE_CHAIN)
    rep = S.verify_pass(pass_frames + auth + pass_frames + auth, 15, _keys(s))
    assert rep.status == "verified"


# ---------------------------------------------------------------- LMS specifics

def test_lms_leaf_is_never_reused(pass_frames, tmp_path):
    s = _signer(S.ALG_LMS, tmp_path)
    qs = set()
    for pid in range(5):
        auth = S.sign_pass(s, "TYSAT1", pid, pass_frames[:3], S.MODE_CHAIN)
        sp = S._reassemble(auth, S.T_SIG, pid)
        qs.add(int.from_bytes(sp[12:16], "big"))
    assert qs == {0, 1, 2, 3, 4}
    assert json.load(open(tmp_path / f"state-{S.ALG_LMS}.json"))["used"] == [0, 1, 2, 3, 4]


def test_lms_key_exhaustion_is_refused(tmp_path):
    s = _signer(S.ALG_LMS, tmp_path)
    for _ in range(32):  # H5 = 32 leaves
        s.sign(b"x")
    with pytest.raises(RuntimeError):
        s.sign(b"x")


def test_lms_without_state_file_is_refused():
    with pytest.raises(ValueError):
        S.Signer.new(S.ALG_LMS)


# A deleted state file must not make the signer restart at one-time key 0.

def test_lms_deleted_state_record_is_refused_not_restarted(tmp_path):
    s = _signer(S.ALG_LMS, tmp_path)
    for _ in range(3):
        s.sign(b"x")
    os.remove(tmp_path / f"state-{S.ALG_LMS}.json")
    with pytest.raises(RuntimeError, match="missing"):
        s.sign(b"x")


def test_lms_state_record_of_another_key_is_refused(tmp_path):
    a = _signer(S.ALG_LMS, tmp_path)
    b = S.Signer.new(S.ALG_LMS, lms_type=LMS_H5, ots_type=W4, state_path=str(tmp_path / "b.json"))
    os.replace(tmp_path / "b.json", tmp_path / f"state-{S.ALG_LMS}.json")
    with pytest.raises(RuntimeError, match="another key"):
        a.sign(b"x")


def test_lms_new_key_never_takes_over_an_existing_record(tmp_path):
    _signer(S.ALG_LMS, tmp_path)
    with pytest.raises(FileExistsError):
        _signer(S.ALG_LMS, tmp_path)


def test_hybrid_also_refuses_a_deleted_lms_record(tmp_path):
    s = _signer(S.ALG_HYBRID, tmp_path)
    s.sign(b"x")
    os.remove(tmp_path / f"state-{S.ALG_HYBRID}.json")
    with pytest.raises(RuntimeError, match="missing"):
        s.sign(b"x")


def test_lms_passes_rfc9858_kat():
    kat = json.load(open(os.path.join(HERE, "kat_rfc9858.json"), encoding="utf-8"))
    for name in ("A1", "A4"):
        pub, sig, msg = (bytes.fromhex(kat[name][k]) for k in ("hss_public_key", "hss_signature", "message"))
        assert L.hss_verify_L1(pub, msg, sig)
        assert not L.hss_verify_L1(pub, msg + b"!", sig)


def test_stray_auth_fragment_with_out_of_range_index_is_reported_not_raised(pass_frames, tmp_path):
    s = _signer(S.ALG_MLDSA44, tmp_path)
    auth = S.sign_pass(s, "TYSAT1", 7, pass_frames, S.MODE_CHAIN)
    assert len(auth) > 3
    _, _, pid, _, cnt = S.AUTH_HDR.unpack(S.info_of(auth[3])[:S.AUTH_HDR.size])
    stray = S.ui_frame("CQ", "TYSAT1", S.AUTH_HDR.pack(S.MAGIC, S.T_SIG, pid, 200, cnt) + b"x" * 8)
    rx = pass_frames + auth[:3] + auth[4:] + [stray]
    assert S.verify_pass(rx, 7, _keys(s)).status == "incomplete_auth"


def test_hybrid_needs_both_halves(pass_frames, tmp_path):
    s = _signer(S.ALG_HYBRID, tmp_path)
    msg = b"m"
    sig = s.sign(msg)
    pub = s.public_key()
    assert S.verify_signature(pub, msg, sig)
    broken_ed = bytes([sig[0] ^ 1]) + sig[1:]
    broken_lms = sig[:-1] + bytes([sig[-1] ^ 1])
    assert not S.verify_signature(pub, msg, broken_ed)
    assert not S.verify_signature(pub, msg, broken_lms)


# ---------------------------------------------------------------- witness record (draft schema in docs/)

def test_witness_record_from_a_verification_validates(pass_frames, tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.load(open(os.path.join(HERE, "docs", "witness-record.schema.json"), encoding="utf-8"))
    sat = _signer(S.ALG_LMS, tmp_path)
    auth = S.sign_pass(sat, "TYSAT1", 21, pass_frames, S.MODE_MANIFEST)
    rx = pass_frames[2:] + auth
    rep = S.verify_pass(rx, 21, _keys(sat))
    listing = "".join(f.hex() + "\n" for f in rx).encode()
    record = {
        "v": "0.1",
        "observation": {"network": "other", "id": "SAMPLE-21"},
        "station": {"id": "SAMPLE-STATION", "grid": "KO29"},
        "satellite": {"norad": 99999, "tle_sha256": hashlib.sha256(b"SAMPLE TLE").hexdigest()},
        "pass": {"start_utc": "2027-05-01T10:00:00Z", "end_utc": "2027-05-01T10:09:30Z", "clock_source": "ntp"},
        "radio": {"center_hz": 435000000, "mode": "GMSK 9600"},
        "artifacts": {"waterfall_sha256": hashlib.sha256(b"SAMPLE WATERFALL").hexdigest()},
        "frames": {"count": len(rx), "crc_ok": len(rx), "list_sha256": hashlib.sha256(listing).hexdigest(),
                   "signed_frames": {"verified": len(rep.verified_frames), "failed": len(rep.missing),
                                     "alg": rep.alg}},
        "doppler": {"fit": "not_done"},
        "signature": {"alg": "ed25519", "key_id": "0" * 64, "value": "AA"},
    }
    jsonschema.validate(record, schema)
    assert rep.status == "verified_partial" and record["frames"]["signed_frames"]["failed"] == 2
