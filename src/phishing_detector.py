"""
Phishing Website Detection System
Author: Randika Nawarathne
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report, confusion_matrix
import pickle
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.feature_extraction import extract_url_features

class PhishingDetector:
    def __init__(self):
        self.model = None
        self.scaler = StandardScaler()
        self.feature_names = ['url_length', 'hostname_length', 'path_length', 'num_dots',
                             'num_hyphens', 'num_underscores', 'num_slashes', 'num_digits',
                             'num_special_chars', 'has_https', 'has_ip_address', 'has_at_symbol',
                             'has_double_slash', 'has_port', 'num_subdomains', 'suspicious_words',
                             'is_shortener', 'domain_length', 'domain_entropy', 'extension']
    
    def prepare_data(self, df, is_labeled=True):
        """Prepare data for training."""
        X = df[self.feature_names].values
        
        if is_labeled and 'label' in df.columns:
            y = df['label'].values
            return X, y
        return X
    
    def train(self, X, y):
        """Train the phishing detection model."""
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        self.model = GradientBoostingClassifier(
            n_estimators=100,
            max_depth=5,
            learning_rate=0.1,
            random_state=42
        )
        self.model.fit(X_train_scaled, y_train)
        
        y_pred = self.model.predict(X_test_scaled)
        
        print("Model Performance:")
        print(f"Accuracy: {accuracy_score(y_test, y_pred):.4f}")
        print(f"Precision: {precision_score(y_test, y_pred):.4f}")
        print(f"Recall: {recall_score(y_test, y_pred):.4f}")
        print(f"F1-Score: {f1_score(y_test, y_pred):.4f}")
        print("\nClassification Report:")
        print(classification_report(y_test, y_pred))
        print("\nConfusion Matrix:")
        print(confusion_matrix(y_test, y_pred))
        
        return X_test_scaled, y_test, y_pred
    
    def predict(self, url):
        """Predict if a URL is phishing."""
        features = extract_url_features(url)
        X = np.array([[features[f] for f in self.feature_names]])
        X_scaled = self.scaler.transform(X)
        
        prediction = self.model.predict(X_scaled)[0]
        probability = self.model.predict_proba(X_scaled)[0]
        
        return {
            'url': url,
            'is_phishing': bool(prediction),
            'confidence': float(max(probability)),
            'phishing_probability': float(probability[1]),
            'legitimate_probability': float(probability[0])
        }
    
    def save_model(self, filepath):
        """Save the trained model."""
        with open(filepath, 'wb') as f:
            pickle.dump({'model': self.model, 'scaler': self.scaler}, f)
        print(f"Model saved to {filepath}")
    
    def load_model(self, filepath):
        """Load a trained model."""
        with open(filepath, 'rb') as f:
            data = pickle.load(f)
            self.model = data['model']
            self.scaler = data['scaler']
        print(f"Model loaded from {filepath}")

def generate_sample_data():
    """Generate sample data for demonstration."""
    np.random.seed(42)
    n_samples = 1000
    
    data = {
        'url': [],
        'label': []
    }
    
    phishing_urls = [
        "http://secure-banking-login.com/verify",
        "https://paypal-verify.account-update.net/login",
        "http://192.168.1.1/login",
        "https://bit.ly/3xK9mN2",
        "http://amazon.com-verify.secure-login.org",
        "https://banking-secure-login.com@evil.com",
        "http://login.microsoft-office365.com/update",
        "https://account-verify.net/gmail/login",
        "http://paypal-security.com/confirm",
        "https://apple-id-verify.com/signon"
    ]
    
    legitimate_urls = [
        "https://www.google.com",
        "https://www.amazon.com",
        "https://www.microsoft.com",
        "https://www.github.com",
        "https://www.stackoverflow.com",
        "https://www.apple.com",
        "https://www.facebook.com",
        "https://www.twitter.com",
        "https://www.linkedin.com",
        "https://www.reddit.com"
    ]
    
    for i in range(n_samples // 2):
        url = np.random.choice(phishing_urls) + f"?ref={i}"
        data['url'].append(url)
        data['label'].append(1)
    
    for i in range(n_samples // 2):
        url = legitimate_urls[i % len(legitimate_urls)] + f"?page={i}"
        data['url'].append(url)
        data['label'].append(0)
    
    df = pd.DataFrame(data)
    
    feature_list = []
    for url in df['url']:
        features = extract_url_features(url)
        feature_list.append(features)
    
    features_df = pd.DataFrame(feature_list)
    df = pd.concat([df, features_df], axis=1)
    
    return df

if __name__ == "__main__":
    print("=" * 60)
    print("Phishing Website Detection System")
    print("=" * 60)
    
    print("\n[1] Generating sample dataset...")
    df = generate_sample_data()
    print(f"Generated {len(df)} samples")
    print(f"Phishing URLs: {df['label'].sum()}")
    print(f"Legitimate URLs: {len(df) - df['label'].sum()}")
    
    print("\n[2] Training phishing detection model...")
    detector = PhishingDetector()
    X, y = detector.prepare_data(df)
    X_test, y_test, y_pred = detector.train(X, y)
    
    print("\n[3] Saving model...")
    os.makedirs('models', exist_ok=True)
    detector.save_model('models/phishing_detector.pkl')
    
    print("\n[4] Testing predictions...")
    test_urls = [
        "https://www.google.com",
        "http://secure-paypal-login.com/verify",
        "https://github.com",
        "http://192.168.1.1:8080/login",
        "https://amazon.com"
    ]
    
    for url in test_urls:
        result = detector.predict(url)
        status = "PHISHING" if result['is_phishing'] else "LEGITIMATE"
        print(f"\nURL: {url}")
        print(f"Prediction: {status} (Confidence: {result['confidence']:.2%})")
    
    print("\n" + "=" * 60)
    print("Phishing Detection System - Training Complete!")
    print("=" * 60)
