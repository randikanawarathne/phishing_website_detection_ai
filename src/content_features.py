import pandas as pd
import requests
from bs4 import BeautifulSoup
import re
from collections import Counter
import warnings
warnings.filterwarnings('ignore')

def extract_content_features(url):
    """Extract content-based features from a webpage."""
    features = {}
    
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        response = requests.get(url, headers=headers, timeout=10, verify=False)
        soup = BeautifulSoup(response.content, 'html.parser')
        
        features['num_forms'] = len(soup.find_all('form'))
        features['num_inputs'] = len(soup.find_all('input'))
        features['num_scripts'] = len(soup.find_all('script'))
        features['num_iframes'] = len(soup.find_all('iframe'))
        features['num_external_links'] = len(soup.find_all('a', href=True))
        
        https_links = 0
        http_links = 0
        for link in soup.find_all('a', href=True):
            href = link['href'].lower()
            if href.startswith('https'):
                https_links += 1
            elif href.startswith('http'):
                http_links += 1
        
        features['https_links'] = https_links
        features['http_links'] = http_links
        features['https_ratio'] = https_links / (https_links + http_links + 1)
        
        forms = soup.find_all('form')
        password_fields = 0
        for form in forms:
            for input_tag in form.find_all('input'):
                input_type = input_tag.get('type', '').lower()
                if input_type == 'password':
                    password_fields += 1
        features['password_fields'] = password_fields
        
        title = soup.find('title')
        features['title_length'] = len(title.text) if title else 0
        
        forms_with_action = len([f for f in forms if f.get('action')])
        features['forms_with_action'] = forms_with_action
        
        external_scripts = 0
        for script in soup.find_all('script', src=True):
            src = script['src']
            if src.startswith('http') and not url in src:
                external_scripts += 1
        features['external_scripts'] = external_scripts
        
    except Exception as e:
        for key in ['num_forms', 'num_inputs', 'num_scripts', 'num_iframes',
                   'num_external_links', 'https_links', 'http_links', 'https_ratio',
                   'password_fields', 'title_length', 'forms_with_action', 'external_scripts']:
            features[key] = 0
    
    return features

def combine_url_content_features(url_features, content_features):
    """Combine URL and content features into a single feature vector."""
    combined = {}
    combined.update(url_features)
    combined.update(content_features)
    return combined
