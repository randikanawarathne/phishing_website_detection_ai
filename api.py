#!/usr/bin/env python3
"""
Phishing Website Detection API
FastAPI-based REST API for phishing detection
Author: Randika Nawarathne
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, HttpUrl
from typing import Optional
import pickle
import numpy as np
import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from src.feature_extraction import extract_url_features

app = FastAPI(
    title="Phishing Detection API",
    description="Detect phishing websites using ML",
    version="1.0.0"
)

class URLRequest(BaseModel):
    url: str

class URLResponse(BaseModel):
    url: str
    is_phishing: bool
    confidence: float
    phishing_probability: float
    legitimate_probability: float

class HealthResponse(BaseModel):
    status: str
    model_loaded: bool

model = None
scaler = None
feature_names = ['url_length', 'hostname_length', 'path_length', 'num_dots',
                'num_hyphens', 'num_underscores', 'num_slashes', 'num_digits',
                'num_special_chars', 'has_https', 'has_ip_address', 'has_at_symbol',
                'has_double_slash', 'has_port', 'num_subdomains', 'suspicious_words',
                'is_shortener', 'domain_length', 'domain_entropy', 'extension']

def load_model():
    global model, scaler
    model_path = 'models/phishing_detector.pkl'
    if os.path.exists(model_path):
        with open(model_path, 'rb') as f:
            data = pickle.load(f)
            model = data['model']
            scaler = data['scaler']
        return True
    return False

@app.on_event("startup")
async def startup_event():
    load_model()

@app.get("/", tags=["Root"])
async def root():
    return {"message": "Phishing Detection API", "docs": "/docs"}

@app.get("/health", response_model=HealthResponse, tags=["Health"])
async def health_check():
    return {
        "status": "healthy" if model else "model_not_loaded",
        "model_loaded": model is not None
    }

@app.post("/predict", response_model=URLResponse, tags=["Prediction"])
async def predict_phishing(request: URLRequest):
    if model is None:
        raise HTTPException(status_code=503, detail="Model not loaded")
    
    try:
        features = extract_url_features(request.url)
        X = np.array([[features[f] for f in feature_names]])
        X_scaled = scaler.transform(X)
        
        prediction = model.predict(X_scaled)[0]
        probability = model.predict_proba(X_scaled)[0]
        
        return {
            "url": request.url,
            "is_phishing": bool(prediction),
            "confidence": float(max(probability)),
            "phishing_probability": float(probability[1]),
            "legitimate_probability": float(probability[0])
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/batch_predict", tags=["Prediction"])
async def batch_predict(urls: list[str]):
    if model is None:
        raise HTTPException(status_code=503, detail="Model not loaded")
    
    results = []
    for url in urls:
        try:
            features = extract_url_features(url)
            X = np.array([[features[f] for f in feature_names]])
            X_scaled = scaler.transform(X)
            
            prediction = model.predict(X_scaled)[0]
            probability = model.predict_proba(X_scaled)[0]
            
            results.append({
                "url": url,
                "is_phishing": bool(prediction),
                "confidence": float(max(probability)),
                "phishing_probability": float(probability[1])
            })
        except Exception as e:
            results.append({
                "url": url,
                "error": str(e)
            })
    
    return {"predictions": results}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
