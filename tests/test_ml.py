import json
from pathlib import Path

import pytest

from esag.events import bus
from esag.ml.predictor import (
    FEATURE_NAMES,
    check_phishing,
    load_model,
    load_results,
    predict_features,
)
from esag.ml.train_eval import (
    DATA_DIR,
    LABEL_MEANINGS,
    MODEL_PATH,
    OUTPUT_JSON,
    load_dataset,
    preprocess_dataset,
    run_experiment,
)
from esag.types import PhishingCheckEvent

EXPECTED_MODELS = {
    "Naive Bayes",
    "Decision Tree",
    "Random Forest",
    "Logistic Regression",
}


def test_load_and_preprocess_dataset() -> None:
    """Verify the UCI ARFF dataset loads and deduplicates cleanly."""
    df = load_dataset(DATA_DIR)
    assert df.shape == (1353, 10)

    X, y, stats = preprocess_dataset(df)
    assert stats["dataset_rows_raw"] == 1353
    assert stats["duplicates_removed"] == 629
    assert stats["dataset_rows_clean"] == 724
    assert len(X) == 724
    assert len(y) == 724
    assert list(X.columns) == [
        "SFH",
        "popUpWidnow",
        "SSLfinal_State",
        "Request_URL",
        "URL_of_Anchor",
        "web_traffic",
        "URL_Length",
        "age_of_domain",
        "having_IP_Address",
    ]


def test_run_experiment_generates_metrics_and_confusion_matrices(
    tmp_path: Path,
) -> None:
    """Verify held-out evaluation outputs metrics, confusion matrices, samples, and notes."""
    out_file = tmp_path / "ml_results.json"
    model_file = tmp_path / "phishing_model.pkl"
    results = run_experiment(output_path=out_file, model_path=model_file)

    assert out_file.exists()
    assert model_file.exists()
    persisted = json.loads(out_file.read_text(encoding="utf-8"))
    assert persisted == results

    assert results["train_rows"] == 579
    assert results["test_rows"] == 145
    assert results["label_meanings"] == LABEL_MEANINGS
    assert results["best_model"] in EXPECTED_MODELS
    assert set(results["models"].keys()) == EXPECTED_MODELS

    for metrics in results["models"].values():
        for key in ("accuracy", "precision", "recall", "f1_score"):
            assert 0.0 <= metrics[key] <= 1.0

        cm = metrics["confusion_matrix"]
        assert len(cm) == 3
        assert all(len(row) == 3 for row in cm)
        assert sum(sum(row) for row in cm) == results["test_rows"]

    samples = results["sample_examples"]
    assert len(samples) == 5
    actual_labels = {sample["actual_label"] for sample in samples}
    assert actual_labels == {"-1", "0", "1"}

    for sample in samples:
        assert set(sample["features"].keys()) == set(results["features"])
        assert sample["actual_label"] in LABEL_MEANINGS
        assert sample["predicted_label"] in LABEL_MEANINGS
        assert set(sample["predictions_by_model"].keys()) == EXPECTED_MODELS

    assert len(results["limitations"]) >= 3


def test_checked_in_ml_results_json_is_valid() -> None:
    """Verify the exported ml_results.json and phishing_model.pkl artifacts exist and load."""
    assert OUTPUT_JSON.exists()
    assert MODEL_PATH.exists()

    data = load_results()
    assert data == json.loads(OUTPUT_JSON.read_text(encoding="utf-8"))
    assert data["label_meanings"] == LABEL_MEANINGS
    assert set(data["models"].keys()) == EXPECTED_MODELS
    assert len(data["sample_examples"]) == 5
    assert data["limitations"]

    model = load_model()
    assert hasattr(model, "predict")


def test_predict_features_and_check_phishing_emits_event() -> None:
    """Verify saved-model prediction and PhishingCheckEvent emission on the EventBus."""
    sample = load_results()["sample_examples"][0]
    features = sample["features"]

    prediction = predict_features(features)
    assert prediction["predicted_label"] == sample["predicted_label"]
    assert prediction["predicted_label_name"] == LABEL_MEANINGS[prediction["predicted_label"]]
    assert prediction["is_phishing"] == (prediction["predicted_label"] == "-1")
    assert 0.0 <= prediction["confidence"] <= 1.0
    assert pytest.approx(sum(prediction["probabilities"].values()), abs=1e-3) == 1.0

    received: list[PhishingCheckEvent] = []

    def handler(event: PhishingCheckEvent) -> None:
        received.append(event)

    bus.subscribe(PhishingCheckEvent, handler)
    try:
        emitted_result = check_phishing(
            features, url="https://example.test/demo", emit_event=True
        )
    finally:
        bus.unsubscribe(PhishingCheckEvent, handler)

    assert emitted_result["url"] == "https://example.test/demo"
    assert len(received) == 1
    assert received[0].url == "https://example.test/demo"
    assert received[0].is_phishing == prediction["is_phishing"]
    assert received[0].confidence == prediction["confidence"]


def test_predict_features_validates_inputs() -> None:
    """Verify invalid or incomplete feature dictionaries fail with ValueError."""
    valid_features = {name: 0 for name in FEATURE_NAMES}

    incomplete = dict(valid_features)
    incomplete.pop("SFH")
    with pytest.raises(ValueError, match="Missing required phishing features"):
        predict_features(incomplete)

    out_of_range = dict(valid_features, SFH=2)
    with pytest.raises(ValueError, match="must be in"):
        predict_features(out_of_range)

    bool_value = dict(valid_features, SFH=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="must be an int"):
        predict_features(bool_value)
