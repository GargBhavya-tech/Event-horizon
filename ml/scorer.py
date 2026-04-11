"""
ml/scorer.py — XGBoost multi-feature risk tier scorer.
Train:   python ml/scorer.py --train
Predict: from ml.scorer import RiskScorer
"""
import argparse
import json
import os
import re
import pickle
import numpy as np
from sklearn.metrics import classification_report, precision_score
from sklearn.preprocessing import LabelEncoder

from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent

RISK_TIERS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
RISK2IDX = {r: i for i, r in enumerate(RISK_TIERS)}
IDX2RISK = {i: r for r, i in RISK2IDX.items()}

CHECKPOINT_PATH = str(ROOT_DIR / 'checkpoints' / 'risk_scorer.pkl')
ENCODER_PATH = str(ROOT_DIR / 'checkpoints' / 'risk_encoder.pkl')

URGENCY_PATTERNS = [
    r'\b48\s*hr', r'\b72\s*hr', r'\b24\s*hr', r'limited time',
    r'auction', r'deadline', r'clock', r'expires', r'bidding',
]
VOLUME_PATTERNS = [
    r'(\d+\.?\d*)\s*m\b',      # millions
    r'(\d+\.?\d*)\s*k\b',      # thousands
    r'(\d+)\s*(records|accounts|logins|users|profiles)',
    r'(\d+\.?\d*)\s*(gb|tb)\b',
]
ORG_KEYWORDS = {
    'financial': ['bank', 'financial', 'credit union', 'investment', 'hedge fund', 'exchange'],
    'healthcare': ['hospital', 'healthcare', 'medical', 'clinic', 'pharmacy', 'patient'],
    'government': ['government', 'federal', 'agency', 'military', 'defense', 'intelligence'],
    'critical_infra': ['power grid', 'scada', 'utility', 'water', 'pipeline', 'telecom'],
    'tech': ['software', 'tech company', 'cloud', 'saas', 'startup', 'developer'],
}


def extract_features(text: str, bert_result: dict, similarity_count: int = 0) -> np.ndarray:
    """Extract 9 features for XGBoost scoring."""
    text_lower = text.lower()
    words = text_lower.split()

    # F1: BERT confidence (0–1)
    bert_confidence = bert_result.get('confidence', 0.5)

    # F2: keyword density (threat keywords / total words)
    threat_kws = [
        'exploit', 'breach', 'dump', 'ransomware', 'credentials', 'zero-day',
        'backdoor', 'rootkit', 'botnet', 'phishing', 'fullz', 'exfil', 'encrypt',
        'ransom', 'shell', 'payload', 'inject', 'bypass', 'admin', 'privilege',
    ]
    kw_count = sum(1 for w in words if w in threat_kws)
    keyword_density = kw_count / max(len(words), 1)

    # F3: price/crypto mention (0 or 1)
    has_price = float(bool(re.search(r'\$[\d,]+|\d+\s*(btc|xmr|monero|bitcoin)', text_lower)))

    # F4: data volume score (normalized log scale)
    volume_score = 0.0
    for pat in VOLUME_PATTERNS:
        m = re.search(pat, text_lower)
        if m:
            try:
                val = float(m.group(1))
                if 'tb' in pat or 'gb' in pat:
                    val *= 1000
                volume_score = min(np.log1p(val) / 15.0, 1.0)
                break
            except (IndexError, ValueError):
                pass

    # F5: urgency signals count (normalized)
    urgency_count = sum(1 for p in URGENCY_PATTERNS if re.search(p, text_lower))
    urgency_score = min(urgency_count / 3.0, 1.0)

    # F6: high-value org type mentioned
    org_score = 0.0
    org_weights = {'critical_infra': 1.0, 'government': 0.9, 'financial': 0.8,
                   'healthcare': 0.7, 'tech': 0.5}
    for org_type, keywords in ORG_KEYWORDS.items():
        if any(kw in text_lower for kw in keywords):
            org_score = max(org_score, org_weights.get(org_type, 0.3))

    # F7: benign inverse probability (from BERT)
    benign_prob = bert_result.get('all_probs', {}).get('benign', 0.5)
    non_benign = 1.0 - benign_prob

    # F8: category severity baseline
    cat = bert_result.get('category', 'benign')
    severity_map = {
        'ransomware': 1.0, 'zero_day': 1.0, 'insider': 0.9,
        'credentials': 0.7, 'pii': 0.7, 'fraud': 0.6,
        'ddos': 0.5, 'benign': 0.0,
    }
    category_severity = severity_map.get(cat, 0.3)

    # F9: historical similarity count (normalized)
    similarity_score = min(similarity_count / 10.0, 1.0)

    return np.array([
        bert_confidence,
        keyword_density,
        has_price,
        volume_score,
        urgency_score,
        org_score,
        non_benign,
        category_severity,
        similarity_score,
    ], dtype=np.float32).reshape(1, -1)


class RiskScorer:
    def __init__(self, checkpoint_path: str = CHECKPOINT_PATH):
        if os.path.exists(checkpoint_path):
            with open(checkpoint_path, 'rb') as f:
                self.model = pickle.load(f)
            print(f"[RiskScorer] Loaded from {checkpoint_path}")
        else:
            print(f"[RiskScorer] No checkpoint found. Using rule-based fallback.")
            self.model = None

    def score(self, text: str, bert_result: dict, similarity_count: int = 0) -> dict:
        features = extract_features(text, bert_result, similarity_count)

        if self.model is not None:
            pred_idx = int(self.model.predict(features)[0])
            proba = self.model.predict_proba(features)[0]
            risk_tier = IDX2RISK[pred_idx]
            risk_score = float(proba.max())
            tier_probs = {IDX2RISK[i]: float(p) for i, p in enumerate(proba)}
        else:
            # Rule-based fallback
            cat = bert_result.get('category', 'benign')
            fallback = {
                'ransomware': 'CRITICAL', 'zero_day': 'CRITICAL', 'insider': 'CRITICAL',
                'credentials': 'HIGH', 'pii': 'HIGH', 'fraud': 'HIGH',
                'ddos': 'MEDIUM', 'benign': 'LOW',
            }
            risk_tier = fallback.get(cat, 'MEDIUM')
            risk_score = bert_result.get('confidence', 0.7)
            tier_probs = {t: 0.25 for t in RISK_TIERS}
            tier_probs[risk_tier] = risk_score

        return {
            'risk_tier': risk_tier,
            'risk_score': risk_score,
            'tier_probs': tier_probs,
            'features': features[0].tolist(),
        }


def train():
    """Train XGBoost risk scorer on labelled dataset."""
    try:
        import xgboost as xgb
    except ImportError:
        print("Install xgboost: pip install xgboost")
        return

    print("Loading dataset...")
    with open('data/train_split.json') as f:
        train_data = json.load(f)
    with open('data/val_split.json') as f:
        val_data = json.load(f)

    def build_xy(samples):
        X, y = [], []
        for s in samples:
            # Simulate BERT output with ground truth category
            bert_mock = {
                'category': s['category'],
                'confidence': np.random.uniform(0.7, 0.98),
                'all_probs': {c: 0.1 for c in ['credentials', 'ransomware', 'zero_day',
                                                  'fraud', 'pii', 'ddos', 'insider', 'benign']},
            }
            bert_mock['all_probs'][s['category']] = bert_mock['confidence']
            bert_mock['all_probs']['benign'] = 1.0 - bert_mock['confidence'] if s['category'] != 'benign' else bert_mock['confidence']
            features = extract_features(s['text'], bert_mock)
            X.append(features[0])
            y.append(RISK2IDX[s['risk_tier']])
        return np.array(X), np.array(y)

    X_train, y_train = build_xy(train_data)
    X_val, y_val = build_xy(val_data)

    model = xgb.XGBClassifier(
        n_estimators=200,
        max_depth=4,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        use_label_encoder=False,
        eval_metric='mlogloss',
        random_state=42,
    )
    model.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)

    y_pred = model.predict(X_val)
    precision = precision_score(y_val, y_pred, average='weighted')
    print(f"Val Weighted Precision: {precision:.4f}")
    print(classification_report(y_val, y_pred, target_names=RISK_TIERS))

    os.makedirs('checkpoints', exist_ok=True)
    with open(CHECKPOINT_PATH, 'wb') as f:
        pickle.dump(model, f)
    print(f"Saved to {CHECKPOINT_PATH}")

    with open('checkpoints/scorer_metrics.json', 'w') as f:
        json.dump({'val_precision': precision}, f, indent=2)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--train', action='store_true')
    args = parser.parse_args()
    if args.train:
        train()
