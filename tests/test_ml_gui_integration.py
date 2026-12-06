"""Integration tests for E-SAG Phishing ML GUI page and AppController EventBus wiring."""

from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from database.database import create_database
from esag.app_controller import AppController
from esag.events import bus
from esag.types import AlertEvent, AppConfig, EventType, PhishingCheckEvent


def test_app_controller_emits_alert_only_for_phishing_checks() -> None:
    """Verify AppController converts phishing PhishingCheckEvent into AlertEvent."""
    controller = AppController()
    received_alerts: list[AlertEvent] = []

    def on_alert(event: AlertEvent) -> None:
        received_alerts.append(event)

    bus.subscribe(AlertEvent, on_alert)
    bus.subscribe(PhishingCheckEvent, controller._on_phishing_check)
    try:
        bus.emit(
            PhishingCheckEvent(
                event_type=EventType.PHISHING_CHECK,
                source="esag.ml",
                url="https://legit.example",
                is_phishing=False,
                confidence=0.95,
            )
        )
        assert received_alerts == []

        bus.emit(
            PhishingCheckEvent(
                event_type=EventType.PHISHING_CHECK,
                source="esag.ml",
                url="https://phish.example",
                is_phishing=True,
                confidence=0.91,
            )
        )
        assert len(received_alerts) == 1
        assert received_alerts[0].rule_name == "Phishing ML Classifier"
        assert "https://phish.example" in received_alerts[0].message
    finally:
        bus.unsubscribe(PhishingCheckEvent, controller._on_phishing_check)
        bus.unsubscribe(AlertEvent, on_alert)


def test_main_window_phishing_ml_page_renders_and_predicts() -> None:
    """Verify MainWindow includes Phishing ML page, loads benchmarks, and runs checks."""
    from esag.gui.main_window import MainWindow

    create_database()
    app = QApplication.instance() or QApplication([])
    assert app is not None

    window = MainWindow(AppConfig(), bus)
    try:
        assert window.pages.count() == 7
        nav_labels = [window.navigation.item(i).text() for i in range(window.navigation.count())]
        assert "Phishing ML" in nav_labels

        page = window.phishing_page
        assert page.card_best_model.text() == "Decision Tree"
        assert page.models_table.rowCount() == 4
        assert page.sample_selector.count() == 5

        result = page.run_phishing_check()
        assert result is not None
        assert result["predicted_label"] in {"-1", "0", "1"}
        assert result["predicted_label_name"] in page.result_label.text()
    finally:
        window.close()
