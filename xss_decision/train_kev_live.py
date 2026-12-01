"""Train the Kev decision model on live scanner data.

Takes the training records from livebench (648+ records across 5 tasks)
and fine-tunes a Kev checkpoint for real-time XSS decision-making.

This is the bridge between the scanner's training data export and the
upstream Kev trainer. It:
1. Reads livebench training JSONL
2. Validates and enriches records
3. Splits into train/calibration/test
4. Calls kev.train for each decision task
5. Merges into one multi-task checkpoint

Usage:
    # Requires Python 3.12/3.13 (PyTorch doesn't support 3.14 yet)
    python3.12 -m xss_decision.train_kev_live \
        --data reports/live_assessments/livebench_v2/kev_training.jsonl \
        --out runs/kev-xss-v1 \
        --epochs 3 --lr 1e-5

    # Then use the checkpoint in the scanner:
    python -m live.assess --target URL --kev runs/kev-xss-v1
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import random
import sys
from collections import Counter
from pathlib import Path

log = logging.getLogger("xss.kev_train")

TASKS = ["triage", "analyze", "strategy", "escalate", "interpret"]


def load_records(path: str) -> list[dict]:
    """Load and validate training records from livebench export."""
    records = []
    for line in Path(path).read_text().strip().split("\n"):
        if not line.strip():
            continue
        r = json.loads(line)
        if "state" not in r or "questions" not in r:
            log.warning("Skipping malformed record: %s", line[:100])
            continue
        task = r["state"].get("task", "unknown")
        if task not in TASKS:
            log.warning("Unknown task type: %s", task)
            continue
        records.append(r)
    return records


def split_records(records: list[dict], seed: int = 42,
                  train_ratio: float = 0.8, cal_ratio: float = 0.1) -> dict:
    """Split records into train/calibration/test by task to ensure
    balanced representation of each decision type."""
    rng = random.Random(seed)
    by_task = {}
    for r in records:
        task = r["state"]["task"]
        by_task.setdefault(task, []).append(r)

    splits = {"train": [], "calibration": [], "test": []}
    for task, task_records in by_task.items():
        rng.shuffle(task_records)
        n = len(task_records)
        n_train = int(n * train_ratio)
        n_cal = int(n * cal_ratio)
        splits["train"].extend(task_records[:n_train])
        splits["calibration"].extend(task_records[n_train:n_train + n_cal])
        splits["test"].extend(task_records[n_train + n_cal:])

    return splits


def prepare_suite(records: list[dict], out_dir: str, seed: int = 42) -> dict:
    """Create a frozen training suite compatible with kev.train."""
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)

    splits = split_records(records, seed=seed)
    manifest = {
        "schema_version": "xss-kev-live-v1",
        "source": "livebench-scanner-export",
        "tasks": TASKS,
        "stats": {
            "total_records": len(records),
            "by_task": dict(Counter(r["state"]["task"] for r in records)),
        },
        "splits": {},
    }

    for split_name, split_records_list in splits.items():
        fname = f"{split_name}.jsonl"
        raw = "\n".join(json.dumps(r, separators=(",", ":")) for r in split_records_list) + "\n"
        (root / fname).write_text(raw)
        manifest["splits"][split_name] = {
            "file": fname,
            "n": len(split_records_list),
            "sha256": hashlib.sha256(raw.encode()).hexdigest(),
            "by_task": dict(Counter(r["state"]["task"] for r in split_records_list)),
        }

    (root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    log.info("Suite prepared: %d records -> %s", len(records), out_dir)
    return manifest


def train(data_path: str, out_dir: str, *,
          init_from: str = "jaredpalmer/kev-0.8b@9a45d25eb2ab761841196625383fa1dff0e56c1e",
          epochs: int = 3, lr: float = 1e-5, batch: int = 4,
          device: str = "mps", seed: int = 42) -> dict:
    """Full training pipeline: load → split → prepare → train."""

    # 1. Load and validate
    records = load_records(data_path)
    if not records:
        raise ValueError(f"No valid records in {data_path}")

    task_counts = Counter(r["state"]["task"] for r in records)
    log.info("Loaded %d records: %s", len(records), dict(task_counts))

    # 2. Prepare suite
    suite_dir = str(Path(out_dir) / "suite")
    manifest = prepare_suite(records, suite_dir, seed=seed)
    train_file = str(Path(suite_dir) / manifest["splits"]["train"]["file"])

    # 3. Train with kev
    try:
        from kev.checkpoint import Checkpoint
    except ImportError:
        print("\n" + "=" * 60)
        print("ERROR: 'kev' package not installed.")
        print()
        print("The kev trainer requires Python 3.12 or 3.13 (PyTorch")
        print("doesn't have wheels for Python 3.14 yet).")
        print()
        print("To train, create a Python 3.12 venv:")
        print()
        print("  python3.12 -m venv .venv-train")
        print("  source .venv-train/bin/activate")
        print('  pip install "kev @ git+https://github.com/jaredpalmer/kev.git@6d02f5d066cd34958dfd15ffa5d2f6f0f4c21a63"')
        print("  python -m xss_decision.train_kev_live \\")
        print(f"      --data {data_path} --out {out_dir}")
        print()
        print(f"Suite prepared at: {suite_dir}")
        print(f"Training data: {train_file}")
        print("=" * 60)
        return {"status": "suite_prepared", "suite_dir": suite_dir,
                "manifest": manifest, "needs_kev": True}

    checkpoint_dir = str(Path(out_dir) / "checkpoint")
    if Path(checkpoint_dir).exists():
        raise ValueError(f"Checkpoint already exists: {checkpoint_dir}")

    parent = Checkpoint(init_from)
    # Fail fast if the parent checkpoint has no valid adapter config.
    json.loads(Path(parent.file("adapter_config.json")).read_text())

    command = [
        sys.executable, "-m", "kev.train",
        "--data", train_file,
        "--base", parent.meta.base,
        "--base_revision", parent.meta.base_revision,
        "--init_from", parent.path,
        "--lora", str(parent.meta.lora),
        "--head_dim", str(parent.meta.head_dim),
        "--lora_placement", parent.meta.lora_placement,
        "--option_isolation", str(int(parent.meta.option_isolation)),
        "--special_embeddings", str(int(parent.meta.special_embeddings)),
        "--weights_dtype", parent.meta.weights_dtype,
        "--epochs", str(epochs),
        "--lr", str(lr),
        "--batch", str(batch),
        "--accum", "2",
        "--dtype", "fp32",
        "--checkpointing", "1",
        "--device", device,
        "--p_none", "0",
        "--p_none_distract", "0",
        "--p_distract", "0",
        "--perm_kl", "0.1",
        "--perm_frac", "0.3",
        "--max_state", "2048",
        "--seed", str(seed),
        "--out", checkpoint_dir,
    ]

    import subprocess
    log_path = Path(out_dir) / "training.log"
    log.info("Starting training: %s", " ".join(command))
    with log_path.open("w") as logf:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
        for line in proc.stdout:
            print(line, end="", flush=True)
            logf.write(line)
            logf.flush()
        if proc.wait():
            raise RuntimeError(f"Training failed; see {log_path}")

    # 4. Save provenance
    provenance = {
        "source_data": data_path,
        "suite_manifest": manifest,
        "init_from": init_from,
        "epochs": epochs,
        "lr": lr,
        "batch": batch,
        "device": device,
        "seed": seed,
        "checkpoint": checkpoint_dir,
    }
    Path(checkpoint_dir, "xss_live_provenance.json").write_text(
        json.dumps(provenance, indent=2) + "\n"
    )

    return {"status": "trained", "checkpoint": checkpoint_dir,
            "manifest": manifest, "provenance": provenance}


def main():
    logging.basicConfig(level=logging.INFO, format="%(name)s %(message)s")
    ap = argparse.ArgumentParser(
        description="Train Kev decision model on live scanner data")
    ap.add_argument("--data", required=True,
                    help="Path to livebench training JSONL")
    ap.add_argument("--out", required=True,
                    help="Output directory for suite + checkpoint")
    ap.add_argument("--init-from",
                    default="jaredpalmer/kev-0.8b@9a45d25eb2ab761841196625383fa1dff0e56c1e",
                    help="Parent checkpoint to warm-start from")
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--lr", type=float, default=1e-5)
    ap.add_argument("--batch", type=int, default=4)
    ap.add_argument("--device", choices=["cpu", "mps", "cuda"], default="mps")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    result = train(args.data, args.out, init_from=args.init_from,
                   epochs=args.epochs, lr=args.lr, batch=args.batch,
                   device=args.device, seed=args.seed)
    print(json.dumps(result, indent=2, default=str))


if __name__ == "__main__":
    main()
