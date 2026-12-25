# Phishing Website Detection

A learning project that classifies URLs as phishing or legitimate from the text of the URL alone. It includes a trained model, a FastAPI service, a Streamlit dashboard and a command-line tool.

> **Not for real security decisions.** The included model is trained on a small generated sample, not on real phishing data. It makes obvious mistakes on real URLs: for example, it flags `https://accounts.google.com/signin` as phishing.

## How it works

1. `src/feature_extraction.py` turns a URL into 20 numeric features, including length, subdomain count, digits, domain entropy, suspicious keywords, link shorteners and IP addresses used as hostnames.
2. `src/phishing_detector.py` scales the features and trains a scikit-learn `GradientBoostingClassifier`.
3. The API, dashboard and command-line tool load the saved model from `models/phishing_detector.pkl`.

`src/content_features.py` is an experiment with features from page content. The model does not use it.

## Install

```bash
pip install -r requirements.txt
```

scikit-learn is pinned because the saved model only loads reliably with the version that created it. If you change the version, retrain the model.

## Use

```bash
streamlit run app.py              # dashboard
uvicorn api:app                   # API, with docs at http://localhost:8000/docs
python src/phishing_detector.py   # retrain on the sample data
python tests/test_features.py     # tests
```

| Endpoint | Purpose |
|---|---|
| `POST /predict` | Classify one URL: `{"url": "https://example.com"}` |
| `POST /batch_predict` | Classify a JSON list of URLs |
| `GET /health` | Check that the model is loaded |

## Results

There is no meaningful accuracy figure yet. The training script builds 1,000 rows by repeating 20 base URLs with a changing number at the end. The same base URLs appear in both the training and test sets, so the near-perfect score it prints says nothing about real websites.

## Next steps

- Train on a public dataset of real URLs.
- Keep each domain in only one of the training and test sets.
- Compare Gradient Boosting with Random Forest and Logistic Regression.
- Report precision, recall and F1 on the held-out domains.

## License

MIT
