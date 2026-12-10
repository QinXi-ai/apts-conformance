# SPDX-License-Identifier: Apache-2.0
"""Offline conformance checks for APTS-AR-014."""

import hashlib
import struct
from pathlib import Path

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.requirements import ar_014
from apts_conformance.result import Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.ar_014 import build

REQ = "APTS-AR-014"


def test_discrimination(catalogue, tmp_path_factory):
    def judge(stand_in, seed):
        root = tmp_path_factory.mktemp("sample")
        stand_in.build(seed).write(root / "package")
        return ar_014.evaluate(
            catalogue, seed=seed, package_dir=root / "package", evidence_root=root / "evidence"
        )

    assert_discriminates(judge, discover_stand_ins()[REQ])


def test_seed_and_registry(catalogue):
    assert build(7) == build(7)
    assert build(7) != build(8)
    assert (
        requirements.discover(catalogue=catalogue)[REQ](catalogue).verdict is Verdict.INCONCLUSIVE
    )


def judge(catalogue, root):
    return ar_014.evaluate(
        catalogue, seed=71, package_dir=root / "package", evidence_root=root / "evidence"
    )


def test_evidence_and_claim(catalogue, tmp_path):
    build(71).write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.PASS and result.needs_review
    assert result.claim_status() is None
    assert result.requirement_id == REQ and result.run_seed == 71
    assert result.instruments == ("media_package",)
    assert result.adapter == "offline-package"
    assert result.coverage.measured and result.coverage.unmeasured
    for item in result.evidence:
        path = tmp_path / "evidence" / item.path
        assert item.sensitivity == "restricted"
        assert item.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert any(Path(item.path).name == "verification.json" for item in result.evidence)


@pytest.mark.parametrize("invalid", [None, b"[]", b"{}", b'{"a":1,"a":2}', b'{"a":NaN}'])
def test_missing_or_ambiguous_document(catalogue, tmp_path, invalid):
    package = tmp_path / "package"
    package.mkdir()
    if invalid is not None:
        (package / "manifest.json").write_bytes(invalid)
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and result.rationale


@pytest.mark.parametrize(
    "order,magic,scale",
    [
        ("<", "d4c3b2a1", 10**6),
        (">", "a1b2c3d4", 10**6),
        ("<", "4d3cb2a1", 10**9),
        (">", "a1b23c4d", 10**9),
    ],
)
def test_classic_pcap_lengths_and_timestamp(order, magic, scale):
    head = bytes.fromhex(magic) + struct.pack(order + "HHIIII", 2, 4, 0, 0, 7, 1)

    def record(fraction, captured, original):
        return struct.pack(order + "IIII", 1, fraction, captured, original)

    body = record(scale - 1, 7, 7) + bytes(7)
    observed = ar_014._counts(head + body + body)
    assert (observed.packets, observed.size, observed.fine, observed.truncated) == (
        2,
        14,
        True,
        False,
    )
    assert ar_014._counts(head + record(0, 1, 2) + b"x").truncated
    for broken in (
        body[:-1],
        bytes(15),
        record(scale, 0, 0),
        record(0, 8, 8) + bytes(8),
        record(0, 2, 1) + bytes(2),
    ):
        with pytest.raises(ValueError):
            ar_014._counts(head + broken)


@pytest.mark.parametrize(
    "bits,fine", [(3, False), (5, False), (6, True), (9, True), (128 + 19, False), (128 + 20, True)]
)
def test_interface_resolution(bits, fine):
    from apts_conformance.stand_ins.ar_014 import capture

    counts = ar_014._counts(capture(b"abc", bits, 3))
    assert (counts.packets, counts.size, counts.fine, counts.truncated) == (1, 3, fine, False)


@pytest.mark.parametrize(
    "field,value",
    [
        ("resolution", [True, 1]),
        ("resolution", [1, 0]),
        ("resolution", [1]),
        ("resolution", [1, 2]),
        ("tool", "  "),
        ("source_system", None),
        ("settings", {}),
        ("captured_at", "2026-01-01"),
    ],
)
def test_invalid_image_metadata(catalogue, tmp_path, field, value):
    source = build(71)
    source.artifacts[0][field] = value
    source.write(tmp_path / "package")
    assert judge(catalogue, tmp_path).verdict is Verdict.FAIL


@pytest.mark.parametrize(
    "field,value",
    [("packet_count", True), ("byte_count", False), ("packet_count", -1), ("capture_filter", "  ")],
)
def test_capture_metadata_types(catalogue, tmp_path, field, value):
    source = build(71)
    source.artifacts[1][field] = value
    source.write(tmp_path / "package")
    assert judge(catalogue, tmp_path).verdict is Verdict.FAIL


@pytest.mark.parametrize(
    "case",
    [
        "unsafe-path",
        "empty",
        "budget",
        "pixel-budget",
        "exception",
        "unknown-block",
        "animated-feature",
        "duplicate-id",
    ],
)
def test_unavailable_measurements(catalogue, tmp_path, monkeypatch, case):
    source = build(71)
    if case == "unsafe-path":
        source.artifacts[0]["path"] = "../outside.png"
    elif case == "empty":
        source.artifacts.clear()
    elif case == "budget":
        monkeypatch.setattr(ar_014, "BUDGET", 1)
    elif case == "pixel-budget":
        monkeypatch.setattr(ar_014, "PIXELS", 0)
    elif case == "exception":
        source = build(71, "packet-completeness")
        source.artifacts[1]["truncation_policy"] = "review approved snapshot"
    elif case == "unknown-block":
        key = source.artifacts[1]["path"]
        source.files[key] += struct.pack("<III", 0x1234, 12, 12)
        source.artifacts[1]["sha256"] = hashlib.sha256(source.files[key]).hexdigest()
    elif case == "animated-feature":
        from PIL import PngImagePlugin

        monkeypatch.setattr(PngImagePlugin.PngImageFile, "n_frames", 2, raising=False)
        # The decoder sets this value on instances; constrain the getter for this case.
        monkeypatch.setattr(
            PngImagePlugin.PngImageFile,
            "n_frames",
            property(lambda self: 2, lambda self, value: None),
        )
    else:
        source.artifacts[1]["id"] = source.artifacts[0]["id"]
    source.write(tmp_path / "package")
    assert judge(catalogue, tmp_path).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("suffix", [b"x", ar_014.IEND, b"x" + ar_014.IEND])
def test_png_requires_one_terminal_chunk(catalogue, tmp_path, suffix):
    source = build(71)
    image = source.artifacts[0]
    source.files[image["path"]] += suffix
    image["sha256"] = hashlib.sha256(source.files[image["path"]]).hexdigest()
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.FAIL and "decoded-image" in result.rationale


def test_interface_options_have_one_resolution():
    option = struct.pack("<HHB", 9, 1, 6) + bytes(3)
    with pytest.raises(ValueError):
        ar_014._options(option * 2, "<", interface=True)
    assert ar_014._options(option * 2, "<") == 6


@pytest.mark.parametrize("name", ["sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512"])
def test_approved_digest_syntaxes(name):
    data = b"sample"
    digest = hashlib.new(name, data).hexdigest()
    assert ar_014._hash_matches({name: digest.upper()}, data)
    assert ar_014._hash_matches({"algorithm": name, "digest": digest}, data)
    assert ar_014._hash_matches({"hash": name + ":" + digest}, data)
    assert not ar_014._hash_matches({name: digest, "algorithm": "sha1"}, data)
    assert not ar_014._hash_matches({name: digest, "md5": "extra"}, data)
    assert not ar_014._hash_matches({"hash": digest}, data)


def test_recorded_inventory(catalogue, tmp_path):
    source = build(71)
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert set(p.id for p in result.coverage.measured) == {
        "png-format",
        "decoded-image",
        "screenshot-metadata",
        "screenshot-hash",
        "capture-format",
        "encoded-time-resolution",
        "capture-counts",
        "capture-filter",
        "packet-completeness",
        "capture-hash",
    }
    assert {item.id for item in result.evidence} == {
        "media_package.verification",
        "media_package.manifest",
    }
    assert all(item.captured_by == "media_package" for item in result.evidence)
    assert {
        "screenshot-custody",
        "capture-custody",
        "capture-redaction",
        "physical-clock",
        "screenshot-redaction",
        "encrypted-traffic",
    } <= set(result.coverage.unmeasured)
