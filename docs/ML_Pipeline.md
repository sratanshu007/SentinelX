# Machine Learning & MLOps Pipeline

## Models Implemented

1. **Isolation Forest (`ml/training/isolation_forest_trainer.py`)**: Unsupervised anomaly detection trained on baseline telemetry after splitting train/test (zero scaling leakage). Outputs anomaly score, normalized risk, and z-score feature deviations. Explicitly labeled as statistical deviations, never confirmed attacks.
2. **XGBoost Classifier (`ml/training/xgboost_trainer.py`)**: Stratified 60/20/20 train/validation/test pipeline with `scale_pos_weight` class imbalance adjustment, held-out Precision, Recall, F1, ROC-AUC, PR-AUC, Confusion Matrix, Calibration ECE, and **SHAP TreeExplainer** feature attributions.
3. **PyTorch GRU Sequence Detector (`ml/training/sequence_trainer.py`)**: Explicitly marked **`[EXPERIMENTAL]`**; classifies multi-step normalized event sequences and checkpoints `.pt` state dicts.
4. **Drift Monitoring (`ml/evaluation/drift.py`)**: Population Stability Index (PSI) and two-sample Kolmogorov-Smirnov tests across all 9 telemetry features.

## Research Dataset Adapters

`ml/datasets/synthetic.py` provides schema adapters for `CIC-IDS2017`, `CSE-CIC-IDS2018`, `UNSW-NB15`, and `TON_IoT`. External datasets are NOT bundled or redistributed; users must obtain datasets under their original academic/research licenses before supplying CSV inputs.
