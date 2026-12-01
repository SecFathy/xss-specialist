"""Tests for the Kev live training pipeline."""
import json
import tempfile
from pathlib import Path
from xss_decision.train_kev_live import load_records, split_records, prepare_suite


def _sample_records():
    """Generate sample training records for testing."""
    records = []
    for i in range(20):
        records.append(json.dumps({
            "state": {"task": "triage", "url": f"/page{i}", "parameter": "q"},
            "questions": {"exploitable": {"type": "noul", "label": i % 3 == 0}},
        }))
    for i in range(10):
        records.append(json.dumps({
            "state": {"task": "strategy", "reflection_context": "html_text",
                      "context_window": f"<div>test{i}</div>"},
            "questions": {"best_probe": {"type": "choice", "label": "img-onerror",
                          "criteria": ["img-onerror", "svg-onload"]}},
        }))
    for i in range(5):
        records.append(json.dumps({
            "state": {"task": "escalate", "reflection_context": "html_text"},
            "questions": {"escalation": {"type": "choice", "label": "evasion"}},
        }))
    for i in range(8):
        records.append(json.dumps({
            "state": {"task": "analyze", "context_window": f"<p>test{i}</p>",
                      "auto_classified_as": "html_text"},
            "questions": {"true_context": {"type": "choice", "label": "html_text"}},
        }))
    for i in range(5):
        records.append(json.dumps({
            "state": {"task": "interpret", "reflection_context": "html_text"},
            "questions": {"exploitable": {"type": "noul", "label": True}},
        }))
    return "\n".join(records) + "\n"


def test_load_records():
    with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as f:
        f.write(_sample_records())
        path = f.name
    records = load_records(path)
    assert len(records) == 48
    tasks = {r["state"]["task"] for r in records}
    assert tasks == {"triage", "strategy", "escalate", "analyze", "interpret"}
    Path(path).unlink()


def test_split_records():
    with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as f:
        f.write(_sample_records())
        path = f.name
    records = load_records(path)
    splits = split_records(records)
    assert "train" in splits
    assert "calibration" in splits
    assert "test" in splits
    total = sum(len(v) for v in splits.values())
    assert total == len(records)
    # Train should have ~80%
    assert len(splits["train"]) > len(splits["test"])
    Path(path).unlink()


def test_prepare_suite():
    with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as f:
        f.write(_sample_records())
        path = f.name
    records = load_records(path)
    with tempfile.TemporaryDirectory() as tmpdir:
        suite_dir = str(Path(tmpdir) / "suite")
        manifest = prepare_suite(records, suite_dir)
        assert manifest["stats"]["total_records"] == 48
        assert Path(suite_dir, "manifest.json").exists()
        assert Path(suite_dir, "train.jsonl").exists()
        assert Path(suite_dir, "calibration.jsonl").exists()
        assert Path(suite_dir, "test.jsonl").exists()
        # Verify train.jsonl is valid JSONL
        for line in Path(suite_dir, "train.jsonl").read_text().strip().split("\n"):
            r = json.loads(line)
            assert "state" in r
            assert "questions" in r
    Path(path).unlink()


def test_load_records_skips_malformed():
    data = '{"state": {"task": "triage"}, "questions": {}}\n{"bad": true}\n'
    with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as f:
        f.write(data)
        path = f.name
    records = load_records(path)
    assert len(records) == 1
    Path(path).unlink()
