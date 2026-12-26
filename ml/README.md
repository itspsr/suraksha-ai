# ML (Phase 2+)

Python training/experiments for the Windows-PE static-feature classifier,
exported to ONNX and run locally by the Rust scan engine (offline).
Training data: public labelled PE feature datasets only — never collect or
upload user files. Model card must report false-positive rate on clean
software before shipping; ML is one signal into the Brain, never a sole
delete/quarantine trigger at low confidence.
