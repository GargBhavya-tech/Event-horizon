"""
train_pipeline.py — Full ML training pipeline for Event Horizon.
Trains:
  1. Fine-tuned BERT threat classifier  → checkpoints/threat_bert/
  2. XGBoost risk tier scorer           → checkpoints/risk_scorer.pkl

Run from: Event-horizon/ directory
  python train_pipeline.py

Or skip BERT (faster, uses rule-based fallback):
  python train_pipeline.py --skip-bert
"""
import argparse
import json
import os
import re
import sys
import time
import pickle
import numpy as np
from pathlib import Path

# ── Path resolution ────────────────────────────────────────────────────────────
ROOT = Path(__file__).parent.resolve()
DATA_CANDIDATES = [
    ROOT / "Synthethicdata",          # inside Event-horizon/
    ROOT.parent / "data",             # sibling data/ folder (Hacknite/data/)
    ROOT / "data",                    # legacy location
]

def find_data_dir() -> Path:
    for p in DATA_CANDIDATES:
        if (p / "train_split.json").exists():
            return p
    raise FileNotFoundError(
        "Could not find train_split.json in any of:\n" +
        "\n".join(f"  {p}" for p in DATA_CANDIDATES)
    )

CHECKPOINTS = ROOT / "checkpoints"
CHECKPOINTS.mkdir(exist_ok=True)

# ── Banner ─────────────────────────────────────────────────────────────────────
def banner(title: str):
    line = "=" * 60
    print(f"\n{line}")
    print(f"  {title}")
    print(f"{line}\n")

def step(msg: str):
    print(f"  ▶  {msg}")

def ok(msg: str):
    print(f"  ✔  {msg}")

def warn(msg: str):
    print(f"  ⚠  {msg}")

# ── BERT Training ──────────────────────────────────────────────────────────────
def train_bert(data_dir: Path, epochs: int = 4, batch_size: int = 16, max_len: int = 256):
    banner("PHASE 1 / 2 — Fine-tuning BERT Classifier")

    try:
        import torch
        from torch.utils.data import Dataset, DataLoader
        from torch.optim import AdamW
        from transformers import (
            BertTokenizer,
            BertForSequenceClassification,
            get_linear_schedule_with_warmup,
        )
        from sklearn.metrics import classification_report, f1_score
    except ImportError as e:
        warn(f"Missing dependency: {e}")
        warn("Install with: pip install torch transformers scikit-learn")
        return False

    # Add root to sys.path so ml.preprocessor resolves
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from ml.preprocessor import DarkWebPreprocessor

    CATEGORIES = ['credentials', 'ransomware', 'zero_day', 'fraud',
                  'pii', 'ddos', 'insider', 'benign']
    CAT2IDX = {c: i for i, c in enumerate(CATEGORIES)}
    IDX2CAT  = {i: c for c, i in CAT2IDX.items()}

    BERT_CKPT = CHECKPOINTS / "threat_bert"

    step(f"Loading data from {data_dir}")
    with open(data_dir / "train_split.json") as f:
        train_data = json.load(f)
    with open(data_dir / "val_split.json") as f:
        val_data = json.load(f)

    # Filter to only samples with valid categories (handles adversarial samples)
    train_data = [s for s in train_data if s.get('category') in CAT2IDX]
    val_data   = [s for s in val_data   if s.get('category') in CAT2IDX]
    ok(f"Train: {len(train_data)} samples | Val: {len(val_data)} samples")

    class ThreatDataset(Dataset):
        def __init__(self, samples, tokenizer, preprocessor):
            self.samples    = samples
            self.tokenizer  = tokenizer
            self.preprocessor = preprocessor

        def __len__(self):
            return len(self.samples)

        def __getitem__(self, idx):
            s    = self.samples[idx]
            text = self.preprocessor.preprocess(s['text'])
            enc  = self.tokenizer(
                text,
                max_length=max_len,
                truncation=True,
                padding='max_length',
                return_tensors='pt',
            )
            label = CAT2IDX[s['category']]
            return {
                'input_ids':      enc['input_ids'].squeeze(),
                'attention_mask': enc['attention_mask'].squeeze(),
                'label':          torch.tensor(label, dtype=torch.long),
            }

    device      = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    step(f"Device: {device}")

    tokenizer   = BertTokenizer.from_pretrained('bert-base-uncased')
    preprocessor = DarkWebPreprocessor()
    model       = BertForSequenceClassification.from_pretrained(
        'bert-base-uncased', num_labels=len(CATEGORIES)
    )
    model.to(device)

    train_loader = DataLoader(
        ThreatDataset(train_data, tokenizer, preprocessor),
        batch_size=batch_size, shuffle=True, num_workers=0
    )
    val_loader = DataLoader(
        ThreatDataset(val_data, tokenizer, preprocessor),
        batch_size=batch_size, num_workers=0
    )

    optimizer     = AdamW(model.parameters(), lr=2e-5, weight_decay=0.01)
    total_steps   = len(train_loader) * epochs
    scheduler     = get_linear_schedule_with_warmup(
        optimizer,
        num_warmup_steps=total_steps // 10,
        num_training_steps=total_steps
    )

    best_f1 = 0.0
    step(f"Starting training: {epochs} epochs × {len(train_loader)} batches")
    print()

    for epoch in range(epochs):
        # ── Train epoch ──
        model.train()
        total_loss = 0.0
        t0 = time.time()
        for i, batch in enumerate(train_loader):
            optimizer.zero_grad()
            out = model(
                input_ids=batch['input_ids'].to(device),
                attention_mask=batch['attention_mask'].to(device),
                labels=batch['label'].to(device),
            )
            out.loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            total_loss += out.loss.item()
            if (i + 1) % 10 == 0:
                print(f"    Epoch {epoch+1}/{epochs} | Batch {i+1}/{len(train_loader)} | Loss: {out.loss.item():.4f}", end='\r')

        # ── Validation ──
        model.eval()
        all_preds, all_labels = [], []
        with torch.no_grad():
            for batch in val_loader:
                out   = model(
                    input_ids=batch['input_ids'].to(device),
                    attention_mask=batch['attention_mask'].to(device),
                )
                preds = out.logits.argmax(dim=-1).cpu().numpy()
                all_preds.extend(preds)
                all_labels.extend(batch['label'].numpy())

        f1      = f1_score(all_labels, all_preds, average='weighted')
        avg_loss = total_loss / len(train_loader)
        elapsed  = time.time() - t0
        print(f"    Epoch {epoch+1}/{epochs} | Loss: {avg_loss:.4f} | Val F1: {f1:.4f} | {elapsed:.0f}s")

        if f1 > best_f1:
            best_f1 = f1
            BERT_CKPT.mkdir(parents=True, exist_ok=True)
            model.save_pretrained(str(BERT_CKPT))
            tokenizer.save_pretrained(str(BERT_CKPT))
            print(f"      💾 Saved best model → {BERT_CKPT} (F1={f1:.4f})")

    print()
    print("  === Final Classification Report ===")
    print(classification_report(all_labels, all_preds, target_names=CATEGORIES))

    metrics = {
        'best_val_f1': best_f1,
        'categories': CATEGORIES,
        'epochs': epochs,
        'train_samples': len(train_data),
        'val_samples': len(val_data),
    }
    with open(CHECKPOINTS / "bert_metrics.json", 'w') as f:
        json.dump(metrics, f, indent=2)
    ok(f"Best Val F1: {best_f1:.4f} — metrics saved to checkpoints/bert_metrics.json")
    return True


# ── XGBoost Training ───────────────────────────────────────────────────────────
def train_xgboost(data_dir: Path):
    banner("PHASE 2 / 2 — Training XGBoost Risk Scorer")

    try:
        import xgboost as xgb
        from sklearn.metrics import classification_report, precision_score
    except ImportError as e:
        warn(f"Missing dependency: {e}")
        warn("Install with: pip install xgboost scikit-learn")
        return False

    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from ml.scorer import extract_features, RISK_TIERS, RISK2IDX, IDX2RISK, CHECKPOINT_PATH, ENCODER_PATH

    step(f"Loading data from {data_dir}")
    with open(data_dir / "train_split.json") as f:
        train_data = json.load(f)
    with open(data_dir / "val_split.json") as f:
        val_data = json.load(f)

    # Filter to valid risk tiers
    train_data = [s for s in train_data if s.get('risk_tier') in RISK2IDX]
    val_data   = [s for s in val_data   if s.get('risk_tier') in RISK2IDX]
    ok(f"Train: {len(train_data)} samples | Val: {len(val_data)} samples")

    CATEGORIES = ['credentials', 'ransomware', 'zero_day', 'fraud',
                  'pii', 'ddos', 'insider', 'benign']

    def build_xy(samples):
        X, y = [], []
        for s in samples:
            cat = s.get('category', 'benign')
            if cat not in CATEGORIES:
                cat = 'benign'
            conf = np.random.uniform(0.70, 0.97)
            bert_mock = {
                'category': cat,
                'confidence': conf,
                'all_probs': {c: (1 - conf) / (len(CATEGORIES) - 1) for c in CATEGORIES},
            }
            bert_mock['all_probs'][cat] = conf
            bert_mock['all_probs']['benign'] = (
                1.0 - conf if cat != 'benign' else conf
            )
            feats = extract_features(s['text'], bert_mock)
            X.append(feats[0])
            y.append(RISK2IDX[s['risk_tier']])
        return np.array(X, dtype=np.float32), np.array(y)

    step("Extracting features …")
    X_train, y_train = build_xy(train_data)
    X_val,   y_val   = build_xy(val_data)
    ok(f"Feature matrix: train={X_train.shape} | val={X_val.shape}")

    step("Training XGBoost …")
    model = xgb.XGBClassifier(
        n_estimators=300,
        max_depth=5,
        learning_rate=0.08,
        subsample=0.85,
        colsample_bytree=0.85,
        min_child_weight=3,
        gamma=0.1,
        eval_metric='mlogloss',
        random_state=42,
        verbosity=0,
    )
    model.fit(
        X_train, y_train,
        eval_set=[(X_val, y_val)],
        verbose=False,
    )

    y_pred  = model.predict(X_val)
    precision = precision_score(y_val, y_pred, average='weighted')
    print()
    print("  === Risk Tier Classification Report ===")
    print(classification_report(y_val, y_pred, target_names=RISK_TIERS))

    # Save model
    ckpt_path = ROOT / CHECKPOINT_PATH
    ckpt_path.parent.mkdir(parents=True, exist_ok=True)
    with open(ckpt_path, 'wb') as f:
        pickle.dump(model, f)
    ok(f"Model saved → {ckpt_path}")

    metrics = {
        'val_weighted_precision': precision,
        'risk_tiers': RISK_TIERS,
        'n_estimators': 300,
        'train_samples': len(train_data),
        'val_samples': len(val_data),
    }
    with open(CHECKPOINTS / "scorer_metrics.json", 'w') as fp:
        json.dump(metrics, fp, indent=2)
    ok(f"Val Weighted Precision: {precision:.4f} — metrics saved to checkpoints/scorer_metrics.json")
    return True


# ── Entry point ────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="Event Horizon ML Training Pipeline")
    parser.add_argument('--skip-bert',  action='store_true', help='Skip BERT training (faster)')
    parser.add_argument('--skip-xgb',  action='store_true', help='Skip XGBoost training')
    parser.add_argument('--bert-epochs', type=int, default=4, help='BERT epochs (default: 4)')
    parser.add_argument('--bert-batch', type=int, default=16, help='BERT batch size (default: 16)')
    args = parser.parse_args()

    banner("EVENT HORIZON — ML Training Pipeline")

    try:
        data_dir = find_data_dir()
        ok(f"Data directory: {data_dir}")
    except FileNotFoundError as e:
        print(f"\n  ERROR: {e}")
        sys.exit(1)

    bert_ok = True
    xgb_ok  = True

    if not args.skip_bert:
        bert_ok = train_bert(data_dir, epochs=args.bert_epochs, batch_size=args.bert_batch)
    else:
        warn("Skipping BERT training (--skip-bert). Server will use base BERT fallback.")

    if not args.skip_xgb:
        xgb_ok = train_xgboost(data_dir)
    else:
        warn("Skipping XGBoost training (--skip-xgb). Server will use rule-based scorer.")

    banner("Training Summary")
    print(f"  BERT Classifier : {'✔ Trained' if bert_ok else '⚠ Skipped / Failed'}")
    print(f"  XGBoost Scorer  : {'✔ Trained' if xgb_ok else '⚠ Skipped / Failed'}")
    print()
    print("  Checkpoints saved to:")
    for p in CHECKPOINTS.iterdir():
        print(f"    {p.relative_to(ROOT)}")
    print()
    print("  ── Start the server with: ──────────────────────────────")
    print("  cd Event-horizon")
    print("  uvicorn server.main:app --reload --port 8000")
    print("  ────────────────────────────────────────────────────────")
    print()


if __name__ == "__main__":
    main()
