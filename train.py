"""
train.py — One-shot training script. Run before starting the server.
Usage: python train.py
"""
import os
import sys
import json

def main():
    print("=" * 60)
    print("EVENT HORIZON — Training Pipeline")
    print("=" * 60)

    # Step 1: Generate dataset
    print("\n[1/3] Generating synthetic dataset...")
    import data.generate_dataset as gen
    gen.generate_dataset()

    # Step 2: Train BERT classifier
    print("\n[2/3] Training BERT classifier...")
    try:
        from ml.classifier import train as train_bert
        train_bert()
    except Exception as e:
        print(f"  BERT training failed: {e}")
        print("  Continuing with base BERT (untrained)...")

    # Step 3: Train XGBoost scorer
    print("\n[3/3] Training XGBoost risk scorer...")
    try:
        from ml.scorer import train as train_scorer
        train_scorer()
    except Exception as e:
        print(f"  XGBoost training failed: {e}")
        print("  Continuing with rule-based scorer...")

    print("\n" + "=" * 60)
    print("Training complete. Start server with:")
    print("  uvicorn server.main:app --reload --port 8000")
    print("=" * 60)

if __name__ == "__main__":
    main()
