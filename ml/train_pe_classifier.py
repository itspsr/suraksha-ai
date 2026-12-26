#!/usr/bin/env python3
"""Train a PE static-feature classifier for SurakshaAI.

STATUS: no production model has been trained yet (see MODEL_CARD.md).
This script is the training pipeline, ready for a labelled dataset.

Usage:
    python3 train_pe_classifier.py --data features.csv --out model.json
    python3 train_pe_classifier.py --demo          # synthetic smoke test ONLY

CSV format: header row with the FEATURE_NAMES columns below plus `label`
(1 = malicious, 0 = benign). Features must be extracted with the Rust
`suraksha_scan::pe::extract_pe_features` so train/serve skew is impossible.
Training data must come from public labelled PE feature datasets only —
never collect or upload user files.

Backend: scikit-learn if installed, otherwise a pure-numpy logistic
regression. Export: ONNX if onnx/skl2onnx are available, otherwise JSON
weights (the Rust side can evaluate logistic regression from JSON).
No accuracy number is printed for --demo synthetic data as if it were real.
"""

import argparse
import csv
import json
import sys

# Must match crates/suraksha-scan/src/pe.rs FEATURE_NAMES exactly.
FEATURE_NAMES = [
    "file_size_log2",
    "overall_entropy",
    "num_sections",
    "max_section_entropy",
    "mean_section_entropy",
    "executable_sections",
    "writable_executable_sections",
    "has_overlay",
    "overlay_ratio",
    "is_dll",
    "is_64bit",
    "import_dll_count",
    "entry_in_last_section",
    "max_virtual_raw_ratio",
    "suspicious_section_name",
    "timestamp_zero_or_future",
    "size_of_image_log2",
    "header_ratio",
]


def load_csv(path):
    import numpy as np

    rows, labels = [], []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        missing = [c for c in FEATURE_NAMES + ["label"] if c not in reader.fieldnames]
        if missing:
            sys.exit(f"CSV is missing required columns: {missing}")
        for row in reader:
            rows.append([float(row[c]) for c in FEATURE_NAMES])
            labels.append(int(row["label"]))
    return np.array(rows), np.array(labels)


def demo_data(n=2000, seed=42):
    """Synthetic, clearly-labelled smoke-test data. NOT real malware data;
    metrics on it mean nothing about real-world detection."""
    import numpy as np

    rng = np.random.default_rng(seed)
    y = rng.integers(0, 2, n)
    X = rng.normal(0, 1, (n, len(FEATURE_NAMES)))
    X[y == 1, 1] += 1.5  # overall_entropy higher for the fake 'malicious' class
    X[y == 1, 3] += 1.5  # max_section_entropy
    return X, y


def train_numpy_logreg(X, y, epochs=500, lr=0.1, l2=1e-4):
    """Pure-numpy logistic regression fallback (no sklearn needed)."""
    import numpy as np

    mu, sigma = X.mean(axis=0), X.std(axis=0) + 1e-9
    Xs = (X - mu) / sigma
    w = np.zeros(X.shape[1])
    b = 0.0
    for _ in range(epochs):
        p = 1.0 / (1.0 + np.exp(-(Xs @ w + b)))
        grad_w = Xs.T @ (p - y) / len(y) + l2 * w
        grad_b = float((p - y).mean())
        w -= lr * grad_w
        b -= lr * grad_b
    return w, b, mu, sigma


def evaluate(w, b, mu, sigma, X, y):
    import numpy as np

    p = 1.0 / (1.0 + np.exp(-(((X - mu) / sigma) @ w + b)))
    pred = (p >= 0.5).astype(int)
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    return {
        "accuracy": float((pred == y).mean()),
        "false_positive_rate": fp / max(int((y == 0).sum()), 1),
        "false_negative_rate": fn / max(int((y == 1).sum()), 1),
        "n": int(len(y)),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", help="labelled feature CSV (see module docstring)")
    ap.add_argument("--demo", action="store_true", help="synthetic smoke test only")
    ap.add_argument("--out", default="model.json", help="output model path")
    args = ap.parse_args()

    if not args.data and not args.demo:
        print(
            "No training data supplied and no production model exists yet.\n"
            "Provide --data features.csv from a public labelled PE dataset,\n"
            "or --demo for a synthetic pipeline smoke test (not a real model)."
        )
        return 2

    import numpy as np

    X, y = load_csv(args.data) if args.data else demo_data()
    # Deterministic 80/20 split.
    idx = np.random.default_rng(0).permutation(len(y))
    cut = int(0.8 * len(y))
    tr, te = idx[:cut], idx[cut:]

    backend = "numpy-logreg"
    try:
        from sklearn.linear_model import LogisticRegression

        clf = LogisticRegression(max_iter=1000).fit(X[tr], y[tr])
        # Fold sklearn's internal handling into plain weights on raw features:
        # standardise manually so the exported model matches the numpy path.
        mu, sigma = X[tr].mean(axis=0), X[tr].std(axis=0) + 1e-9
        clf = LogisticRegression(max_iter=1000).fit((X[tr] - mu) / sigma, y[tr])
        w, b = clf.coef_[0], float(clf.intercept_[0])
        backend = "sklearn-logreg"
    except ImportError:
        print("scikit-learn not installed; using pure-numpy logistic regression.")
        w, b, mu, sigma = train_numpy_logreg(X[tr], y[tr])

    metrics = evaluate(w, b, mu, sigma, X[te], y[te])
    if args.demo:
        print(f"[demo/synthetic] pipeline smoke test metrics (meaningless): {metrics}")
    else:
        print(f"held-out metrics: {metrics}")
        print("Before shipping: report false-positive rate on clean software "
              "in MODEL_CARD.md; ML is one Brain signal, never a sole trigger.")

    model = {
        "format": "suraksha-pe-logreg-json-v1",
        "backend": backend,
        "trained_on": "synthetic-demo" if args.demo else args.data,
        "production_ready": False,
        "feature_names": FEATURE_NAMES,
        "weights": [float(v) for v in w],
        "bias": float(b),
        "feature_mean": [float(v) for v in mu],
        "feature_std": [float(v) for v in sigma],
        "held_out_metrics": metrics,
    }

    # ONNX export only if the tooling is actually present.
    try:
        import onnx  # noqa: F401
        from skl2onnx import convert_sklearn  # noqa: F401

        print("ONNX tooling present, but JSON weights are the canonical export "
              "for this logistic model; convert at packaging time if needed.")
    except ImportError:
        print("onnx/skl2onnx not available; exporting JSON weights instead "
              "(no ONNX file was created).")

    with open(args.out, "w") as f:
        json.dump(model, f, indent=2)
    print(f"wrote {args.out} (production_ready=false)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
