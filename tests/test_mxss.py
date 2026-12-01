"""Tests for mXSS probe generation."""
from live.mxss import mxss_probes, mxss_signatures
from live.probes import new_marker


def test_mxss_probes_non_empty():
    probes = mxss_probes(new_marker())
    assert len(probes) >= 10


def test_mxss_probes_contain_marker():
    m = new_marker()
    for payload, note in mxss_probes(m):
        assert m in payload, f"Marker not in payload for: {note}"


def test_mxss_probes_contain_sentinel():
    m = new_marker()
    for payload, note in mxss_probes(m):
        assert "window.__X[" in payload, f"Sentinel missing in: {note}"


def test_mxss_probes_unique_notes():
    probes = mxss_probes(new_marker())
    notes = [n for _, n in probes]
    assert len(notes) == len(set(notes)), "Duplicate probe notes found"


def test_mxss_probes_namespace_confusion():
    probes = mxss_probes(new_marker())
    notes = [n for _, n in probes]
    assert any("namespace" in n or "math" in n.lower() for n in notes)


def test_mxss_probes_noscript():
    probes = mxss_probes(new_marker())
    notes = [n for _, n in probes]
    assert any("noscript" in n for n in notes)


def test_mxss_probes_foster_parenting():
    probes = mxss_probes(new_marker())
    notes = [n for _, n in probes]
    assert any("foster" in n for n in notes)


def test_mxss_signatures_dict():
    sigs = mxss_signatures()
    assert isinstance(sigs, dict)
    assert len(sigs) > 0
    for key, val in sigs.items():
        assert isinstance(key, str)
        assert isinstance(val, str)
