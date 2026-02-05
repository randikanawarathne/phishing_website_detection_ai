import unittest
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.feature_extraction import extract_url_features

class TestFeatureExtraction(unittest.TestCase):
    
    def test_legitimate_url_features(self):
        url = "https://www.google.com/search?q=test"
        features = extract_url_features(url)
        self.assertEqual(features['has_https'], 1)
        self.assertGreater(features['num_dots'], 1)
        
    def test_phishing_url_features(self):
        url = "http://secure-login.com-verify.ru/update"
        features = extract_url_features(url)
        self.assertEqual(features['has_https'], 0)
        self.assertGreater(features['num_hyphens'], 1)
        
    def test_url_with_ip_address(self):
        url = "http://192.168.1.1/login"
        features = extract_url_features(url)
        self.assertEqual(features['has_ip_address'], 1)
        
    def test_url_shortener_detection(self):
        url = "https://bit.ly/3xK9mN2"
        features = extract_url_features(url)
        self.assertEqual(features['is_shortener'], 1)
        
    def test_suspicious_keywords(self):
        url = "https://secure-banking-login.com/verify/password"
        features = extract_url_features(url)
        self.assertGreater(features['suspicious_words'], 0)
        
    def test_feature_vector_consistency(self):
        urls = [
            "https://www.google.com",
            "http://phishing.com/verify",
            "https://github.com/user/repo"
        ]
        feature_keys = set(extract_url_features(urls[0]).keys())
        for url in urls[1:]:
            self.assertEqual(set(extract_url_features(url).keys()), feature_keys)

if __name__ == "__main__":
    unittest.main(verbosity=2)
