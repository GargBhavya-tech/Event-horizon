"""
ml/classifier.py — Fine-tuned BERT threat classifier.
Train:   python ml/classifier.py --train
Predict: from ml.classifier import ThreatClassifier
"""
import argparse
import json
import os
import numpy as np
import torch
from torch.utils.data import Dataset, DataLoader
from transformers import (
    BertTokenizer,
    BertForSequenceClassification,
    get_linear_schedule_with_warmup,
)
from torch.optim import AdamW
from sklearn.metrics import classification_report, f1_score
from ml.preprocessor import DarkWebPreprocessor

from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent

CATEGORIES = ['credentials', 'ransomware', 'zero_day', 'fraud', 'pii', 'ddos', 'insider', 'benign']
CAT2IDX = {c: i for i, c in enumerate(CATEGORIES)}
IDX2CAT = {i: c for c, i in CAT2IDX.items()}

CHECKPOINT_DIR = str(ROOT_DIR / 'checkpoints' / 'threat_bert')
MAX_LEN = 256
BATCH_SIZE = 16
EPOCHS = 4
LR = 2e-5


class ThreatDataset(Dataset):
    def __init__(self, samples: list, tokenizer: BertTokenizer, preprocessor: DarkWebPreprocessor):
        self.samples = samples
        self.tokenizer = tokenizer
        self.preprocessor = preprocessor

    def __len__(self):
        return len(self.samples)

    def __getitem__(self, idx):
        s = self.samples[idx]
        text = self.preprocessor.preprocess(s['text'])
        enc = self.tokenizer(
            text,
            max_length=MAX_LEN,
            truncation=True,
            padding='max_length',
            return_tensors='pt',
        )
        label = CAT2IDX[s['category']]
        return {
            'input_ids': enc['input_ids'].squeeze(),
            'attention_mask': enc['attention_mask'].squeeze(),
            'label': torch.tensor(label, dtype=torch.long),
        }


class ThreatClassifier:
    """Loads fine-tuned BERT and classifies threat posts."""

    def __init__(self, checkpoint_dir: str = CHECKPOINT_DIR):
        self.preprocessor = DarkWebPreprocessor()
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')

        if os.path.exists(checkpoint_dir):
            self.tokenizer = BertTokenizer.from_pretrained(checkpoint_dir)
            self.model = BertForSequenceClassification.from_pretrained(checkpoint_dir)
        else:
            # Fall back to base model (untrained) — works for demo without training
            print(f"[WARN] No checkpoint at {checkpoint_dir}. Loading base BERT (untrained).")
            self.tokenizer = BertTokenizer.from_pretrained('bert-base-uncased')
            self.model = BertForSequenceClassification.from_pretrained(
                'bert-base-uncased', num_labels=len(CATEGORIES)
            )

        self.model.to(self.device)
        self.model.eval()

    def classify(self, text: str) -> dict:
        """Returns category, confidence, and full probability distribution."""
        processed = self.preprocessor.preprocess(text)
        enc = self.tokenizer(
            processed,
            max_length=MAX_LEN,
            truncation=True,
            padding='max_length',
            return_tensors='pt',
        )
        input_ids = enc['input_ids'].to(self.device)
        attention_mask = enc['attention_mask'].to(self.device)

        with torch.no_grad():
            outputs = self.model(input_ids=input_ids, attention_mask=attention_mask)

        probs = torch.softmax(outputs.logits, dim=-1)[0].cpu().numpy()
        pred_idx = int(probs.argmax())

        return {
            'category': IDX2CAT[pred_idx],
            'confidence': float(probs[pred_idx]),
            'all_probs': {IDX2CAT[i]: float(p) for i, p in enumerate(probs)},
        }

    def classify_batch(self, texts: list[str]) -> list[dict]:
        return [self.classify(t) for t in texts]


def train():
    """Fine-tune BERT on the synthetic threat dataset."""
    print("Loading dataset...")
    with open('data/train_split.json') as f:
        train_data = json.load(f)
    with open('data/val_split.json') as f:
        val_data = json.load(f)

    tokenizer = BertTokenizer.from_pretrained('bert-base-uncased')
    preprocessor = DarkWebPreprocessor()
    model = BertForSequenceClassification.from_pretrained(
        'bert-base-uncased', num_labels=len(CATEGORIES)
    )
    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    model.to(device)
    print(f"Training on {device} | {len(train_data)} train | {len(val_data)} val")

    train_loader = DataLoader(
        ThreatDataset(train_data, tokenizer, preprocessor),
        batch_size=BATCH_SIZE, shuffle=True
    )
    val_loader = DataLoader(
        ThreatDataset(val_data, tokenizer, preprocessor),
        batch_size=BATCH_SIZE
    )

    optimizer = AdamW(model.parameters(), lr=LR, weight_decay=0.01)
    total_steps = len(train_loader) * EPOCHS
    scheduler = get_linear_schedule_with_warmup(
        optimizer, num_warmup_steps=total_steps // 10, num_training_steps=total_steps
    )

    best_f1 = 0.0
    for epoch in range(EPOCHS):
        model.train()
        total_loss = 0
        for batch in train_loader:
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

        # Validation
        model.eval()
        all_preds, all_labels = [], []
        with torch.no_grad():
            for batch in val_loader:
                out = model(
                    input_ids=batch['input_ids'].to(device),
                    attention_mask=batch['attention_mask'].to(device),
                )
                preds = out.logits.argmax(dim=-1).cpu().numpy()
                all_preds.extend(preds)
                all_labels.extend(batch['label'].numpy())

        f1 = f1_score(all_labels, all_preds, average='weighted')
        avg_loss = total_loss / len(train_loader)
        print(f"Epoch {epoch+1}/{EPOCHS} | Loss: {avg_loss:.4f} | Val F1: {f1:.4f}")

        if f1 > best_f1:
            best_f1 = f1
            os.makedirs(CHECKPOINT_DIR, exist_ok=True)
            model.save_pretrained(CHECKPOINT_DIR)
            tokenizer.save_pretrained(CHECKPOINT_DIR)
            print(f"  Saved best model (F1={f1:.4f})")

    print("\n=== Final Classification Report ===")
    print(classification_report(all_labels, all_preds, target_names=CATEGORIES))
    print(f"Best Val F1: {best_f1:.4f}")

    # Save metrics
    metrics = {'best_val_f1': best_f1, 'categories': CATEGORIES}
    with open('checkpoints/bert_metrics.json', 'w') as f:
        json.dump(metrics, f, indent=2)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--train', action='store_true')
    args = parser.parse_args()
    if args.train:
        train()
    else:
        print("Usage: python ml/classifier.py --train")
