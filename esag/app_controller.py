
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
)

from monitoring.file_monitor import start_all_folders, stop_all_folders, ACTIVE_OBSERVERS
from monitoring.folder_manager import get_monitored_folders
from database.database import create_database
from esag.ml.train_eval import run_experiment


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
        """Background loop: start_all_folders, keep alive."""
        start_all_folders()
        while self.running:
            time.sleep(self.config.refresh_interval_sec)

    def _setup_subscriptions(self) -> None:
        """Wire event handlers: rule engine, DB persistence, GUI updates."""
        bus.subscribe(FileCreatedEvent, self._on_file_event)
        bus.subscribe(FileModifiedEvent, self._on_file_event)
        bus.subscribe(FileDeletedEvent, self._on_file_event)
        bus.subscribe(FileMovedEvent, self._on_file_event)
        bus.subscribe(AlertEvent, self._on_alert)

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
        """Stop monitors, save config."""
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
