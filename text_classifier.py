# text_classifier.py
# SAFE AI WRAPPER – NEVER CRASHES BACKEND

import pickle
import os

MODEL_PATH = "text_model.pkl"

_model = None
_model_loaded = False

def _load_model():
    global _model, _model_loaded

    if _model_loaded:
        return

    if not os.path.exists(MODEL_PATH):
        _model_loaded = True
        return

    try:
        with open(MODEL_PATH, "rb") as f:
            _model = pickle.load(f)
    except Exception as e:
        print("⚠ AI MODEL DISABLED:", e)
        _model = None

    _model_loaded = True


def predict(text: str) -> float:
    """
    Returns scam probability between 0.0 – 1.0
    FAIL-SAFE: always returns a float
    """
    _load_model()

    if _model is None:
        return 0.0

    try:
        if hasattr(_model, "predict_proba"):
            return float(_model.predict_proba([text])[0][1])
        if hasattr(_model, "predict"):
            return float(_model.predict([text])[0])
    except:
        return 0.0

    return 0.0
