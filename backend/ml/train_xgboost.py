"""
SecureAI Shield — XGBoost Training Script
Train and evaluate the phishing URL classifier.
"""

import os
import sys
import json
import pandas as pd
import numpy as np
from datetime import datetime

# Add parent directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.phishing.feature_pipeline import extract_features, FEATURE_NAMES


def load_and_extract_features(csv_path: str) -> tuple:
    """Load CSV and extract features for all URLs."""
    df = pd.read_csv(csv_path)
    print(f"Loading {csv_path}: {len(df)} samples")

    features_list = []
    labels = []

    for _, row in df.iterrows():
        try:
            feats = extract_features(row["url"])
            features_list.append([feats.get(name, 0.0) for name in FEATURE_NAMES])
            labels.append(int(row["label"]))
        except Exception as e:
            print(f"  Skipping URL: {e}")
            continue

    X = np.array(features_list)
    y = np.array(labels)
    print(f"  Extracted {X.shape[0]} samples, {X.shape[1]} features")
    return X, y


def train_model():
    """Train the XGBoost phishing classifier."""
    try:
        import xgboost as xgb
        from sklearn.metrics import (
            accuracy_score, precision_score, recall_score, f1_score,
            roc_auc_score, confusion_matrix, classification_report,
        )
        import joblib
    except ImportError as e:
        print(f"Missing dependency: {e}")
        print("Install with: pip install xgboost scikit-learn joblib")
        return

    data_dir = os.path.join(os.path.dirname(__file__), "data")
    model_dir = os.path.join(os.path.dirname(__file__), "models")
    os.makedirs(model_dir, exist_ok=True)

    # Check if data exists, generate if not
    train_path = os.path.join(data_dir, "train.csv")
    if not os.path.exists(train_path):
        print("Training data not found. Generating synthetic data...")
        from generate_synthetic_data import generate_dataset, save_dataset
        save_dataset(generate_dataset(8000, 0.4), train_path)
        save_dataset(generate_dataset(1000, 0.4), os.path.join(data_dir, "validation.csv"))
        save_dataset(generate_dataset(1000, 0.4), os.path.join(data_dir, "test.csv"))

    # Load data
    X_train, y_train = load_and_extract_features(train_path)
    X_val, y_val = load_and_extract_features(os.path.join(data_dir, "validation.csv"))
    X_test, y_test = load_and_extract_features(os.path.join(data_dir, "test.csv"))

    # Calculate class weight for imbalanced data
    n_pos = sum(y_train == 1)
    n_neg = sum(y_train == 0)
    scale_pos_weight = n_neg / n_pos if n_pos > 0 else 1.0

    print(f"\nClass distribution: {n_neg} safe, {n_pos} phishing (ratio: {scale_pos_weight:.2f})")

    # Train XGBoost
    print("\nTraining XGBoost classifier...")
    model = xgb.XGBClassifier(
        n_estimators=200,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        scale_pos_weight=scale_pos_weight,
        eval_metric="logloss",
        random_state=42,
        use_label_encoder=False,
    )

    model.fit(
        X_train, y_train,
        eval_set=[(X_val, y_val)],
        verbose=True,
    )

    # Evaluate on test set
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    roc_auc = roc_auc_score(y_test, y_prob)
    cm = confusion_matrix(y_test, y_pred)

    print(f"\n{'='*50}")
    print(f"EVALUATION RESULTS")
    print(f"{'='*50}")
    print(f"Accuracy:  {accuracy:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall:    {recall:.4f}")
    print(f"F1 Score:  {f1:.4f}")
    print(f"ROC-AUC:   {roc_auc:.4f}")
    print(f"\nConfusion Matrix:")
    print(f"  TN={cm[0][0]:4d}  FP={cm[0][1]:4d}")
    print(f"  FN={cm[1][0]:4d}  TP={cm[1][1]:4d}")
    print(f"\n{classification_report(y_test, y_pred, target_names=['Safe', 'Phishing'])}")

    # Save model
    model_path = os.path.join(model_dir, "xgboost_phishing.joblib")
    joblib.dump(model, model_path)
    print(f"\nModel saved: {model_path}")

    # Save model metadata
    metadata = {
        "model_name": "XGBoost Phishing Classifier",
        "version": "1.0.0",
        "training_date": datetime.utcnow().isoformat(),
        "features": FEATURE_NAMES,
        "feature_count": len(FEATURE_NAMES),
        "training_samples": len(y_train),
        "metrics": {
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "roc_auc": round(roc_auc, 4),
        },
        "hyperparameters": {
            "n_estimators": 200,
            "max_depth": 6,
            "learning_rate": 0.1,
        },
    }
    metadata_path = os.path.join(model_dir, "model_metadata.json")
    with open(metadata_path, "w") as f:
        json.dump(metadata, f, indent=2)
    print(f"Metadata saved: {metadata_path}")

    # Feature importance
    importance = model.feature_importances_
    feat_importance = sorted(
        zip(FEATURE_NAMES, importance),
        key=lambda x: x[1],
        reverse=True,
    )
    print(f"\nTop 10 Features:")
    for name, imp in feat_importance[:10]:
        print(f"  {name:30s} {imp:.4f}")


if __name__ == "__main__":
    train_model()
