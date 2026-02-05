import sys
import os

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from src.phishing_detector import generate_sample_data, PhishingDetector

print("=" * 60)
print("Phishing Website Detection System - Training")
print("=" * 60)

print("\n[1] Generating sample dataset...")
df = generate_sample_data()
print(f"Generated {len(df)} samples")

print("\n[2] Training phishing detection model...")
detector = PhishingDetector()
X, y = detector.prepare_data(df)
X_test, y_test, y_pred = detector.train(X, y)

print("\n[3] Saving model...")
detector.save_model('models/phishing_detector.pkl')

print("\n" + "=" * 60)
print("Training Complete!")
print("=" * 60)

input("\nPress Enter to exit...")
