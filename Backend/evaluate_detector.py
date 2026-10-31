"""Evaluate the local rule detector against the curated JSONL benchmark.

This script reads only the benchmark file and detector code. It never imports
the database module, writes scan records, or accesses network resources.
"""

import json
from collections import defaultdict
from pathlib import Path

from detector import analyze_message


DATASET = Path(__file__).parent / "data" / "synthetic_messages.jsonl"


def _metrics(records):
    tp = sum(r["expected_label"] == "Suspicious" and r["predicted"] == "Suspicious" for r in records)
    tn = sum(r["expected_label"] == "Benign" and r["predicted"] == "Benign" for r in records)
    fp = sum(r["expected_label"] == "Benign" and r["predicted"] == "Suspicious" for r in records)
    fn = sum(r["expected_label"] == "Suspicious" and r["predicted"] == "Benign" for r in records)
    count = len(records)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "n": count, "TP": tp, "TN": tn, "FP": fp, "FN": fn,
        "accuracy": (tp + tn) / count if count else 0.0,
        "precision": precision,
        "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
    }


def _load_dataset():
    records = []
    seen_ids = set()
    with DATASET.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            required = {"id", "message", "channel", "language", "expected_label", "expected_category", "expected_signals", "sender"}
            if not required.issubset(row):
                raise ValueError(f"Line {line_number}: missing fields {sorted(required - row.keys())}")
            if row["id"] in seen_ids:
                raise ValueError(f"Line {line_number}: duplicate ID {row['id']}")
            if row["expected_label"] not in {"Benign", "Suspicious"}:
                raise ValueError(f"Line {line_number}: invalid expected label")
            if row["channel"] not in {"SMS", "Email", "WhatsApp"}:
                raise ValueError(f"Line {line_number}: unsupported channel {row['channel']}")
            seen_ids.add(row["id"])
            analysis = analyze_message(row["message"], sender=row["sender"], channel=row["channel"])
            row["predicted"] = "Suspicious" if analysis["status"] == "Threat" else "Benign"
            row["analysis"] = analysis
            records.append(row)
    if not records:
        raise ValueError("Dataset is empty")
    return records


def _report_group(title, records):
    print(f"\n{title} (n={len(records)})")
    print("                         Predicted Benign  Predicted Suspicious")
    metrics = _metrics(records)
    print(f"Expected Benign                   {metrics['TN']:>4}                  {metrics['FP']:>4}")
    print(f"Expected Suspicious               {metrics['FN']:>4}                  {metrics['TP']:>4}")
    print("Accuracy {accuracy:.3f} | Precision {precision:.3f} | Recall {recall:.3f} | F1 {f1:.3f} | FPR {false_positive_rate:.3f}".format(**metrics))
    return metrics


def _signal_is_present(expected, actual):
    # Sender-domain inconsistency is a specific form of brand impersonation.
    if expected == "brand_impersonation":
        return bool({"brand_impersonation", "sender_domain_mismatch"} & actual)
    return expected in actual


def main():
    records = _load_dataset()
    overall = _report_group("Overall confusion matrix", records)
    for dimension in ("language", "channel", "expected_category"):
        print(f"\nBy {dimension}:")
        groups = defaultdict(list)
        for row in records:
            groups[row[dimension] or "Benign / no threat category"].append(row)
        for key in sorted(groups):
            m = _metrics(groups[key])
            print(f"  {key}: n={m['n']} TP={m['TP']} TN={m['TN']} FP={m['FP']} FN={m['FN']} accuracy={m['accuracy']:.3f} precision={m['precision']:.3f} recall={m['recall']:.3f} F1={m['f1']:.3f} FPR={m['false_positive_rate']:.3f}")

    expected = sum(len(row["expected_signals"]) for row in records)
    matched = sum(_signal_is_present(signal, {item["signal"] for item in row["analysis"]["evidence"]}) for row in records for signal in row["expected_signals"])
    print(f"\nExpected signal matches: {matched}/{expected} ({matched / expected:.3f})" if expected else "\nNo expected signals specified.")
    if expected:
        for row in records:
            actual = {item["signal"] for item in row["analysis"]["evidence"]}
            missing = sorted(signal for signal in set(row["expected_signals"]) if not _signal_is_present(signal, actual))
            if missing:
                print(f"  Signal miss {row['id']}: expected {', '.join(missing)}; found {', '.join(sorted(actual)) or 'none'}")
    errors = [row for row in records if row["expected_label"] != row["predicted"]]
    print("\nMisclassified examples:")
    if not errors:
        print("  None")
    for row in errors:
        print(f"  {row['id']} expected={row['expected_label']} predicted={row['predicted']} score={row['analysis']['score']}/100: {row['message']}")
    print(f"\nEvaluated {overall['n']} synthetic examples. Results measure this curated benchmark only, not real-world effectiveness.")


if __name__ == "__main__":
    main()
