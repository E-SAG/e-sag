
"""E-SAG Application Controller. Wires all modules via Event Bus."""
import sys
import threading
import time
from pathlib import Path

from PySide6.QtWidgets import QApplication

from .events import bus
from .config import load_config, save_config
from .types import (
    AppConfig,
    EventType,
    FileCreatedEvent,
    FileModifiedEvent,
    FileDeletedEvent,
    FileMovedEvent,
    AlertEvent,
    AlertSeverity,
    PhishingCheckEvent,
)

from monitoring.file_monitor import start_all_folders, stop_all_folders
from monitoring.folder_manager import get_monitored_folders
from database.database import create_database
from esag.ml.train_eval import MODEL_PATH, OUTPUT_JSON, run_experiment


class AppController:
    def __init__(self):
        self.config: AppConfig = load_config()
        self.running = False
        self.gui = None
        self._monitor_thread: threading.Thread | None = None

    def start(self) -> None:
        """Initialize database, start monitors, launch GUI."""
        print("[E-SAG] Starting...")

        create_database()

        # Generate ML artifacts if they are missing.
        self._ensure_ml_artifacts()

        # Restore saved folders without deleting them.
        self._sync_watched_folders()

        self._start_file_monitor()
        self._setup_subscriptions()
        self._launch_gui()

        self.stop()

    def _sync_watched_folders(self) -> None:
        """Load saved watched folders without deleting them."""
        folders = get_monitored_folders()

        for folder in folders:
            if not Path(folder).exists():
                print(f"Warning: Watched folder does not exist: {folder}")
                continue

            print(f"Restoring watched folder: {folder}")

    def _start_file_monitor(self) -> None:
        """Start watchdog observers in background thread."""
        self.running = True
        self._monitor_thread = threading.Thread(
            target=self._monitor_loop,
            daemon=True
        )
        self._monitor_thread.start()

    def _monitor_loop(self) -> None:
        """Start all saved folder observers and keep them alive."""
        start_all_folders()
        while self.running:
            time.sleep(self.config.refresh_interval_sec)

    def _setup_subscriptions(self) -> None:
        """Wire file events and phishing checks to their handlers."""
        bus.subscribe(FileCreatedEvent, self._on_file_event)
        bus.subscribe(FileModifiedEvent, self._on_file_event)
        bus.subscribe(FileDeletedEvent, self._on_file_event)
        bus.subscribe(FileMovedEvent, self._on_file_event)
        bus.subscribe(AlertEvent, self._on_alert)
        bus.subscribe(PhishingCheckEvent, self._on_phishing_check)

    def _ensure_ml_artifacts(self) -> None:
        """Generate ML report and model if they are missing."""
        if not OUTPUT_JSON.exists() or not MODEL_PATH.exists():
            run_experiment(output_path=OUTPUT_JSON, model_path=MODEL_PATH)

    def _on_phishing_check(self, event: PhishingCheckEvent) -> None:
        """Emit an alert when phishing indicators are detected."""
        if not event.is_phishing:
            return

        bus.emit(
            AlertEvent(
                event_type=EventType.ALERT,
                source="esag.ml",
                rule_name="Phishing ML Classifier",
                severity=AlertSeverity.WARNING,
                message=(
                    f"Phishing indicators detected for {event.url} "
                    f"(confidence: {event.confidence:.1%})"
                ),
                details={
                    "url": event.url,
                    "confidence": event.confidence,
                },
            )
        )

    def _on_file_event(self, event) -> None:
        """Persist file event to SQLite."""
        from database.database import insert_event

        try:
            insert_event(
                event.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                event.event_type.value,
                str(event.path),
                str(event.dest_path) if event.dest_path else None,
                event.is_directory,
            )
        except Exception as e:
            print(f"DB insert error: {e}")

    def _on_alert(self, event: AlertEvent) -> None:
        """Forward alert to GUI if loaded."""
        if self.gui and hasattr(self.gui, "add_alert"):
            self.gui.add_alert(event)

    def stop(self) -> None:
        """Stop monitors and save config."""
        print("[E-SAG] Stopping...")
        self.running = False
        stop_all_folders()
        save_config(self.config)

        if self._monitor_thread:
            self._monitor_thread.join(timeout=2)

    def _launch_gui(self) -> None:
        """Create and run PySide6 application."""
        app = QApplication.instance() or QApplication(sys.argv)
        from .gui.main_window import MainWindow

        self.gui = MainWindow(self.config, bus)
        self.gui.show()
        app.exec()


def main() -> None:
    controller = AppController()
    controller.start()


if __name__ == "__main__":
    main()
