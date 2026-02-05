#!/usr/bin/env python3
"""
Phishing URL Detector CLI
Author: Randika Nawarathne
"""

import sys
import os
import pickle
import numpy as np

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.feature_extraction import extract_url_features

MODEL_PATH = 'models/phishing_detector.pkl'

def load_model():
    if os.path.exists(MODEL_PATH):
        with open(MODEL_PATH, 'rb') as f:
            return pickle.load(f)
    return None

def predict_url(url, model_data):
    """Predict if a URL is phishing."""
    features = extract_url_features(url)
    
    feature_names = ['url_length', 'hostname_length', 'path_length', 'num_dots',
                    'num_hyphens', 'num_underscores', 'num_slashes', 'num_digits',
                    'num_special_chars', 'has_https', 'has_ip_address', 'has_at_symbol',
                    'has_double_slash', 'has_port', 'num_subdomains', 'suspicious_words',
                    'is_shortener', 'domain_length', 'domain_entropy', 'extension']
    
    X = np.array([[features[f] for f in feature_names]])
    X_scaled = model_data['scaler'].transform(X)
    
    prediction = model_data['model'].predict(X_scaled)[0]
    probability = model_data['model'].predict_proba(X_scaled)[0]
    
    return {
        'url': url,
        'is_phishing': bool(prediction),
        'confidence': float(max(probability)),
        'phishing_prob': float(probability[1]),
        'legitimate_prob': float(probability[0]),
        'features': features
    }

def main():
    print("=" * 60)
    print("Phishing URL Detector - CLI Tool")
    print("=" * 60)
    
    model_data = load_model()
    if model_data is None:
        print("Error: Model not found. Please train first:")
        print("  python src/phishing_detector.py")
        sys.exit(1)
    
    print("Model loaded successfully!")
    print("\nEnter URLs to analyze (Ctrl+C to exit):\n")
    
    while True:
        try:
            url = input("URL> ").strip()
            
            if not url:
                continue
            
            result = predict_url(url, model_data)
            
            print("\n" + "-" * 60)
            print(f"URL: {result['url']}")
            
            if result['is_phishing']:
                print("Result: [PHISHING]")
            else:
                print("Result: [LEGITIMATE]")
            
            print(f"Confidence: {result['confidence']:.2%}")
            print(f"  - Phishing: {result['phishing_prob']:.2%}")
            print(f"  - Legitimate: {result['legitimate_prob']:.2%}")
            
            print("\nKey Indicators:")
            f = result['features']
            indicators = []
            if f['has_ip_address']: indicators.append("Uses IP address")
            if f['has_at_symbol']: indicators.append("Contains @ symbol")
            if f['has_https'] == 0: indicators.append("No HTTPS")
            if f['is_shortener']: indicators.append("URL shortener")
            if f['suspicious_words'] > 0: indicators.append(f"Contains {f['suspicious_words']} suspicious words")
            if f['num_hyphens'] > 2: indicators.append("Multiple hyphens in domain")
            
            if indicators:
                for ind in indicators:
                    print(f"  - {ind}")
            else:
                print("  - No suspicious indicators detected")
            
            print("-" * 60 + "\n")
            
        except KeyboardInterrupt:
            print("\n\nGoodbye!")
            break
        except Exception as e:
            print(f"Error: {e}\n")

if __name__ == "__main__":
    main()
