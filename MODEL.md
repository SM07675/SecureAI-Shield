# SecureAI Shield — Machine Learning & AI Models

## 1. Primary Phishing Model (XGBoost)
- **Algorithm:** Extreme Gradient Boosting (`XGBClassifier`)
- **Features Extracted:** 32 numerical lexical, structural, and page-level signals:
  - `url_length`, `hostname_length`, `path_depth`, `num_subdomains`
  - `num_dots`, `num_hyphens`, `num_slashes`, `num_at_symbols`
  - `has_ip_address`, `is_suspicious_tld`, `has_punycode`
  - `num_phishing_keywords`, `entropy`, `digit_ratio`
  - `password_fields`, `hidden_iframes`, `external_form_actions`
- **Explainability:** TreeExplainer SHAP attribution generates mathematical feature contribution scores for every prediction.

## 2. Behavioral Anomaly Model (Isolation Forest)
- **Algorithm:** Isolation Forest (`sklearn.ensemble.IsolationForest`)
- **Baseline Feature Vector:** `[visits_per_hour, risky_site_ratio, failed_logins, download_volume_mb, off_hours_ratio]`
- **Purpose:** Identifies compromised accounts, insider data exfiltration, or anomalous activity patterns.

## 3. Transformer Character-Level Model (Abstract Interface)
- **Architecture:** Character-level subword URL classification returning `[safe_probability, phishing_probability, suspicious_probability]`.
- **Abstraction:** Decoupled via `BaseTransformerClassifier` interface for seamless replacement with ONNX or PyTorch weights.

## 4. Model Training & Evaluation
```bash
cd backend
python ml/generate_synthetic_data.py
python ml/train_xgboost.py
```
Outputs model weights to `backend/ml/models/xgboost_phishing.joblib` and metadata metrics to `backend/ml/models/model_metadata.json`.
