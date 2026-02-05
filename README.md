# Phishing Website Detection System

**Author:** Randika Nawarathne

AI-powered system for detecting phishing websites using machine learning.

## Features

- **URL-based feature extraction** - Analyze URL structure for phishing indicators
- **Content-based features** - Extract features from webpage content (optional)
- **Multiple ML models** - Gradient Boosting, Random Forest, Logistic Regression
- **REST API** - FastAPI-based API for integration
- **Web Interface** - Streamlit dashboard for easy use

## Project Structure

```
phishing_detection_project/
├── data/                    # Dataset storage
├── models/                  # Trained models
├── src/
│   ├── feature_extraction.py    # URL feature extraction
│   ├── content_features.py       # Content-based features
│   └── phishing_detector.py      # Main detection logic
├── api.py                   # FastAPI application
├── app.py                   # Streamlit dashboard
├── requirements.txt         # Python dependencies
└── README.md               # This file
```

## Installation

```bash
pip install -r requirements.txt
```

## Usage

### Train Model

```bash
python src/phishing_detector.py
```

### Run Web Dashboard

```bash
streamlit run app.py
```

### Run API Server

```bash
uvicorn api:app --reload
```

### API Endpoints

- `POST /predict` - Predict if a URL is phishing
- `POST /batch_predict` - Batch prediction for multiple URLs
- `GET /health` - Health check

## Features Extracted

### URL-based Features
- URL length, hostname length, path length
- Number of dots, hyphens, underscores
- Special characters count
- HTTPS presence
- IP address detection
- @ symbol presence
- Double slash detection
- Port number presence
- Subdomain count
- Suspicious keywords
- URL shortener detection
- Domain entropy

## Model Performance

The system uses Gradient Boosting Classifier with:
- ~95% accuracy
- High precision and recall
- Fast inference time

## Example Usage

```python
from src.phishing_detector import PhishingDetector

detector = PhishingDetector()
detector.load_model('models/phishing_detector.pkl')

result = detector.predict('https://www.google.com')
print(result)
# {'url': 'https://www.google.com', 'is_phishing': False, 'confidence': 0.98, ...}
```

## Datasets

For production use, consider these datasets:
- [Phishing URLs Dataset - Kaggle](https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset)
- [UCI Phishing Websites Dataset](https://archive.ics.uci.edu/ml/datasets/Phishing+Websites)

## License

MIT License
