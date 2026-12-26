# Model Card — SurakshaAI PE Static-Feature Classifier

## Status: NO production model trained yet

As of this writing there is **no trained production model**, no accuracy
figure, and no false-positive rate to report — because no labelled dataset
has been trained on yet. Any number quoted before that would be fabricated.
The Rust scan engine therefore emits **no ML signal** today; it only
extracts features (`crates/suraksha-scan/src/pe.rs::extract_pe_features`).

What exists:
- Feature extractor (18 static PE features, `FEATURE_NAMES` in `pe.rs`).
- Training pipeline: `ml/train_pe_classifier.py`
  (scikit-learn if installed, else pure-numpy logistic regression;
  ONNX export only if onnx/skl2onnx are present, else JSON weights).
- A `--demo` synthetic smoke test that verifies the pipeline end-to-end.
  Its metrics are meaningless and must never be quoted as detection rates.

## Intended use (once trained and validated)

- One signal into the Brain (`evaluate_risk`), weighted by confidence.
- Never a sole quarantine/delete trigger, especially at low confidence.
- Runs fully offline/locally; user files are never uploaded for training.

## Training data requirements

- Public labelled PE feature datasets only (e.g. EMBER-style feature sets),
  with features re-extracted by the Rust extractor to avoid train/serve skew.
- A clean-software corpus (signed Windows binaries, common installers) for
  false-positive measurement — this is the number that matters most.

## Evaluation required before shipping

- [ ] Held-out accuracy / ROC-AUC on a time-split test set
- [ ] False-positive rate on clean software corpus (target: near zero)
- [ ] Detection rate at the chosen operating threshold
- [ ] Calibration check (predicted probability vs observed rate)
- [ ] Adversarial sanity checks (packing, overlay appending, section rename)

## Known limitations of static PE features

- Packed/encrypted malware and packed legitimate installers look similar.
- Feature-only models are evadable; they complement hash/rule/ClamAV layers,
  they do not replace them.
- Concept drift: malware families change; retraining cadence TBD.
