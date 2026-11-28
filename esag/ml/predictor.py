"""Offline inference and EventBus helpers for the E-SAG phishing ML module."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

from esag.events import bus
from esag.ml.train_eval import LABEL_MEANINGS, MODEL_PATH, OUTPUT_JSON
from esag.types import EventType, PhishingCheckEvent

FEATURE_NAMES: tuple[str, ...] = (
    "SFH",
    "popUpWidnow",
    "SSLfinal_State",
    "Request_URL",
    "URL_of_Anchor",
    "web_traffic",
    "URL_Length",
    "age_of_domain",
    "having_IP_Address",
)
VALID_FEATURE_VALUES: frozenset[int] = frozenset({-1, 0, 1})


def load_results(results_path: Path = OUTPUT_JSON) -> dict[str, Any]:
    """Load the precomputed ML evaluation report JSON for the GUI."""
    if not results_path.exists():
        raise FileNotFoundError(
            f"ML results file not found at {results_path}. "
            "Run `python -m esag.ml.train_eval` to generate it."
        )
    return json.loads(results_path.read_text(encoding="utf-8"))


def load_model(model_path: Path = MODEL_PATH) -> Any:
    """Load the serialized scikit-learn phishing classifier."""
    if not model_path.exists():
        raise FileNotFoundError(
            f"Trained model not found at {model_path}. "
            "Run `python -m esag.ml.train_eval` to generate it."
        )
    return joblib.load(model_path)


def _validate_features(features: dict[str, int]) -> dict[str, int]:
    missing = [name for name in FEATURE_NAMES if name not in features]
    if missing:
        raise ValueError(f"Missing required phishing features: {missing}")

    cleaned: dict[str, int] = {}
    for name in FEATURE_NAMES:
        raw_val = features[name]
        if isinstance(raw_val, bool) or not isinstance(raw_val, int):
            raise ValueError(
                f"Feature '{name}' must be an int in {{-1, 0, 1}}, got {raw_val!r}"
            )
        if raw_val not in VALID_FEATURE_VALUES:
            raise ValueError(
                f"Feature '{name}' must be in {{-1, 0, 1}}, got {raw_val!r}"
            )
        cleaned[name] = raw_val
    return cleaned


def predict_features(
    features: dict[str, int],
    model_path: Path = MODEL_PATH,
) -> dict[str, Any]:
    """Classify a single 9-feature UCI phishing vector using the saved model."""
    cleaned = _validate_features(features)
    model = load_model(model_path)

    ordered_cols = list(getattr(model, "feature_names_in_", FEATURE_NAMES))
    row_df = pd.DataFrame([[cleaned[col] for col in ordered_cols]], columns=ordered_cols)

    pred_int = int(model.predict(row_df)[0])
    pred_code = str(pred_int)

    probabilities: dict[str, float] = {}
    if hasattr(model, "predict_proba"):
        raw_probs = model.predict_proba(row_df)[0]
        for cls_val, prob in zip(model.classes_, raw_probs):
            probabilities[str(int(cls_val))] = round(float(prob), 4)
        confidence = probabilities.get(pred_code, 1.0)
    else:
        confidence = 1.0

    return {
        "predicted_label": pred_code,
        "predicted_label_name": LABEL_MEANINGS.get(pred_code, pred_code),
        "is_phishing": pred_code == "-1",
        "confidence": confidence,
        "probabilities": probabilities,
    }


def check_phishing(
    features: dict[str, int],
    url: str = "offline-feature-sample",
    model_path: Path = MODEL_PATH,
    emit_event: bool = True,
) -> dict[str, Any]:
    """Predict phishing class and optionally emit PhishingCheckEvent on the EventBus."""
    result = predict_features(features, model_path=model_path)
    result["url"] = url

    if emit_event:
        event = PhishingCheckEvent(
            event_type=EventType.PHISHING_CHECK,
            source="esag.ml",
            url=url,
            is_phishing=result["is_phishing"],
            confidence=result["confidence"],
        )
        bus.emit(event)

    return result
