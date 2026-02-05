"""
URL Feature Extraction for Phishing Detection
Author: Randika Nawarathne
"""

from urllib.parse import urlparse
import re
import math

def extract_url_features(url):
    """Extract features from a URL for phishing detection."""
    features = {}
    
    try:
        parsed = urlparse(url)
        
        features['url_length'] = len(url)
        features['hostname_length'] = len(parsed.hostname) if parsed.hostname else 0
        features['path_length'] = len(parsed.path)
        features['num_dots'] = url.count('.')
        features['num_hyphens'] = url.count('-')
        features['num_underscores'] = url.count('_')
        features['num_slashes'] = url.count('/')
        features['num_digits'] = sum(c.isdigit() for c in url)
        features['num_special_chars'] = len(re.findall(r'[^a-zA-Z0-9]', url))
        
        features['has_https'] = 1 if parsed.scheme == 'https' else 0
        features['has_ip_address'] = 1 if re.match(r'\d+\.\d+\.\d+\.\d+', parsed.hostname or '') else 0
        features['has_at_symbol'] = 1 if '@' in url else 0
        features['has_double_slash'] = 1 if '//' in url[8:] else 0
        features['has_port'] = 1 if parsed.port else 0
        
        domain = parsed.hostname or ''
        subdomain_count = domain.count('.') - 1 if domain.count('.') > 1 else 0
        features['num_subdomains'] = max(0, subdomain_count)
        
        suspicious_words = ['login', 'signin', 'verify', 'secure', 'account', 'update', 
                          'banking', 'confirm', 'password', 'credential', 'suspend']
        features['suspicious_words'] = sum(1 for word in suspicious_words if word in url.lower())
        
        shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd']
        features['is_shortener'] = 1 if any(s in url.lower() for s in shorteners) else 0
        
        if domain:
            features['domain_length'] = len(domain)
            features['domain_entropy'] = calculate_entropy(domain)
        else:
            features['domain_length'] = 0
            features['domain_entropy'] = 0
        
        features['extension'] = get_extension(parsed.path)
        
    except Exception as e:
        for key in ['url_length', 'hostname_length', 'path_length', 'num_dots', 
                   'num_hyphens', 'num_underscores', 'num_slashes', 'num_digits',
                   'num_special_chars', 'has_https', 'has_ip_address', 'has_at_symbol',
                   'has_double_slash', 'has_port', 'num_subdomains', 'suspicious_words',
                   'is_shortener', 'domain_length', 'domain_entropy']:
            features[key] = 0
        features['extension'] = 0
    
    return features

def calculate_entropy(text):
    """Calculate entropy of a string to detect random-looking domains."""
    if not text:
        return 0
    prob = [float(text.count(c)) / len(text) for c in set(text)]
    entropy = -sum(p * math.log2(p) for p in prob if p > 0)
    return entropy

def get_extension(path):
    """Map file extension to numeric value."""
    extensions = {'.html': 1, '.htm': 1, '.php': 2, '.asp': 3, '.jsp': 4, 
                  '.json': 5, '.xml': 6, '.js': 7, '.css': 8, '.txt': 9}
    for ext, val in extensions.items():
        if path.lower().endswith(ext):
            return val
    return 0

if __name__ == "__main__":
    test_urls = [
        "https://www.google.com",
        "http://secure-banking-login.com/verify",
        "https://amazon.com",
        "http://192.168.1.1/login",
        "https://bit.ly/abc123"
    ]
    
    for url in test_urls:
        features = extract_url_features(url)
        print(f"\nURL: {url}")
        print(f"Features: {features}")
