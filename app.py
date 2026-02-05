"""
Phishing URL Detector - Streamlit Dashboard
Author: Randika Nawarathne
"""

import streamlit as st
import pandas as pd
import numpy as np
import pickle
import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from src.feature_extraction import extract_url_features

st.set_page_config(
    page_title="Phishing URL Detector",
    page_icon="shield",
    layout="centered"
)

MODEL_PATH = 'models/phishing_detector.pkl'

@st.cache_resource
def load_model():
    if os.path.exists(MODEL_PATH):
        with open(MODEL_PATH, 'rb') as f:
            return pickle.load(f)
    return None

def predict_phishing(url, model_data):
    """Make prediction for a single URL."""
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
        'features': features,
        'is_phishing': bool(prediction),
        'confidence': float(max(probability)),
        'phishing_prob': float(probability[1]),
        'legitimate_prob': float(probability[0])
    }

st.title("Phishing URL Detector")
st.markdown("""
This AI-powered tool analyzes URLs to detect potential phishing websites.
Enter a URL below to check if it's safe or potentially malicious.
""")

model_data = load_model()

if model_data is None:
    st.warning("WARNING: Model not found. Please train the model first by running:")
    st.code("python src/phishing_detector.py", language="bash")
else:
    url_input = st.text_input("Enter URL to analyze:", placeholder="https://example.com")
    
    if url_input:
        with st.spinner("Analyzing URL..."):
            result = predict_phishing(url_input, model_data)
        
        st.divider()
        
        col1, col2 = st.columns(2)
        
        with col1:
            if result['is_phishing']:
                st.error("PHISHING DETECTED")
            else:
                st.success("LEGITIMATE")
        
        with col2:
            confidence = result['confidence'] * 100
            st.metric("Confidence", f"{confidence:.1f}%")
        
        st.divider()
        
        st.subheader("Analysis Details")
        
        prob_col1, prob_col2 = st.columns(2)
        prob_col1.progress(result['legitimate_prob'], "Legitimate Probability")
        prob_col2.progress(result['phishing_prob'], "Phishing Probability")
        
        with st.expander("View Extracted Features"):
            features_df = pd.DataFrame([result['features']])
            st.dataframe(features_df.T, use_container_width=True)
        
        st.divider()
        
        st.subheader("Safety Tips")
        if result['is_phishing']:
            st.warning("""
            WARNING: This URL shows characteristics commonly associated with phishing sites.
            
            **Recommendations:**
            - Do NOT enter any personal information
            - Do NOT download any files
            - Report this URL to your IT security team
            - If you were tricked, change your passwords immediately
            """)
        else:
            st.info("""
            This URL appears legitimate based on URL characteristics.
            
            **Always remember:**
            - Still verify the website content
            - Check for HTTPS in the address bar
            - Look for typos in the domain name
            - Be cautious of unsolicited emails asking for information
            """)

st.divider()
st.markdown("""
**Phishing Detection Project**
- URL-based feature extraction
- Gradient Boosting ML model
- Real-time analysis
""")
