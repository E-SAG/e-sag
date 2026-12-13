from database.database import get_recent_events, get_event_statistics
"""E-SAG Main Window — Endpoint Security & Access Guard."""

from pathlib import Path
from datetime import datetime

from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QStackedWidget, QTableWidget, QTableWidgetItem,
    QPushButton, QLabel, QFileDialog, QMessageBox,
    QHeaderView, QFrame, QListWidget, QListWidgetItem,
    QAbstractItemView, QScrollArea, QSizePolicy
)
from PySide6.QtCore import Qt, QTimer, Signal, QObject
from PySide6.QtGui import QAction, QColor, QFont, QPainter, QPen

from ..config import add_watched_folder, remove_watched_folder
from ..types import AppConfig, AlertEvent, FileCreatedEvent
from .phishing_page import PhishingMLPage


class EventChart(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(220)

        self.events = {
            "Created": 0,
            "Modified": 0,
            "Deleted": 0,
            "Moved": 0,
        }

    def update_events(self, statistics):
        self.events = {
            "Created": statistics.get("CREATED", 0),
            "Modified": statistics.get("MODIFIED", 0),
            "Deleted": statistics.get("DELETED", 0),
            "Moved": statistics.get("MOVED", 0),
        }
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        width = self.width()
        height = self.height()

        left = 45
        bottom = height - 40
        chart_height = height - 90
        chart_width = width - 75

        maximum = max(self.events.values(), default=0)
        maximum = max(maximum, 1)

        painter.setPen(QPen(QColor("#888888"), 1))
        painter.drawLine(left, bottom, width - 20, bottom)

        bar_width = min(65, chart_width // 6)
        spacing = (chart_width - 4 * bar_width) // 5

        for index, (name, value) in enumerate(self.events.items()):
            x = left + spacing + index * (bar_width + spacing)
            bar_height = int((value / maximum) * chart_height)

            painter.setBrush(QColor("#3498db"))
            painter.setPen(Qt.PenStyle.NoPen)

            painter.drawRect(
                x, bottom - bar_height, bar_width, bar_height
            )

            painter.setPen(QColor("#dddddd"))
            painter.drawText(
                x - 10, bottom + 22, bar_width + 20, 20,
                Qt.AlignmentFlag.AlignCenter, name
            )

            painter.setPen(QColor("#ffffff"))
            label_y = max(5, bottom - bar_height - 25)

            painter.drawText(
                x - 10, label_y, bar_width + 20, 20,
                Qt.AlignmentFlag.AlignCenter, str(value)
            )

        painter.end()


class AlertSignal(QObject):
    event_received = Signal(object)



class MainWindow(QMainWindow):
    
    def __init__(self, config: AppConfig, event_bus):
        super().__init__()

        self.config = config
        self.bus = event_bus

        self.alert_signal = AlertSignal()
        self.alert_signal.event_received.connect(self._on_event_gui)

        self.setWindowTitle("E-SAG | Endpoint Security & Access Guard")
        self.resize(1350, 850)
        self.setMinimumSize(950, 600)

        self._apply_style()
        self._setup_menu()
        self._build_interface()
        self._setup_status_bar()
        self._subscribe_events()

        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self._refresh_monitors)
        self.refresh_timer.start(
            max(1, config.refresh_interval_sec) * 1000
        )
    def _apply_style(self):
        self.setStyleSheet("""
            QMainWindow, QWidget {
                background-color: #0B1220;
                color: #E5E7EB;
                font-family: Segoe UI;
                font-size: 10pt;
            }

            QFrame#Sidebar {
                background-color: #111B2E;
                border-right: 1px solid #263449;
            }

            QLabel#Brand {
                color: #60A5FA;
                font-size: 20pt;
                font-weight: bold;
                padding: 15px;
            }

            QLabel#PageTitle {
                color: #F8FAFC;
                font-size: 21pt;
                font-weight: bold;
            }

            QLabel#Subtitle {
                color: #94A3B8;
                font-size: 10pt;
            }

            QListWidget {
                background-color: transparent;
                border: none;
                outline: none;
                padding: 8px;
            }

            QListWidget::item {
                padding: 13px;
                margin: 3px;
                border-radius: 7px;
                color: #CBD5E1;
            }

            QListWidget::item:selected {
                background-color: #1D4ED8;
                color: white;
            }

            QListWidget::item:hover {
                background-color: #1E293B;
            }

            QFrame#MetricCard, QFrame#Panel {
                background-color: #142033;
                border: 1px solid #263449;
                border-radius: 12px;
            }

            QLabel#MetricTitle {
               background-color: transparent;
               color: #94A3B8;
               font-size: 10pt;
               padding: 0px;
            }

            QLabel#MetricValue {
               background-color: transparent;
               color: #F8FAFC;
               font-size: 25pt;
               font-weight: bold;
               padding: 0px;
            }

            QTableWidget {
                background-color: #111B2E;
                alternate-background-color: #162338;
                color: #E5E7EB;
                border: 1px solid #263449;
                border-radius: 8px;
                gridline-color: #263449;
                selection-background-color: #1D4ED8;
                selection-color: white;
            }

            QHeaderView::section {
                background-color: #1E293B;
                color: #93C5FD;
                padding: 10px;
                border: none;
                font-weight: bold;
            }

            QPushButton {
                background-color: #2563EB;
                color: white;
                border: none;
                border-radius: 7px;
                padding: 9px 15px;
                font-weight: bold;
            }

            QPushButton:hover {
                background-color: #3B82F6;
            }

            QPushButton#RemoveButton {
                background-color: #7F1D1D;
            }

            QPushButton#RemoveButton:hover {
                background-color: #B91C1C;
            }

            QStatusBar {
                background-color: #111B2E;
                color: #94A3B8;
            }

           QScrollBar:vertical {
                background: #0F172A;
                width: 12px;
                margin: 0px;
                border-left: 1px solid #263449;
            }

            QScrollBar::handle:vertical {
                background: #60A5FA;
                min-height: 30px;
                border-radius: 6px;
                margin: 2px;
            }

            QScrollBar::handle:vertical:hover {
                background: #93C5FD;
            }

            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
                height: 0px;
                background: none;
            }

            QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
                background: none;
            }

            QComboBox, QLineEdit {
                background-color: #111B2E;
                color: #E5E7EB;
                border: 1px solid #263449;
                border-radius: 6px;
                padding: 6px 10px;
            }

            QComboBox QAbstractItemView {
                background-color: #111B2E;
                color: #E5E7EB;
                selection-background-color: #1D4ED8;
            }
        """)

    # ---------------------------------------------------------
    # MENU
    # ---------------------------------------------------------

    def _setup_menu(self):
        menubar = self.menuBar()

        file_menu = menubar.addMenu("&File")
        settings_menu = menubar.addMenu("&Settings")

        add_action = QAction("Add Watched Folder", self)
        add_action.triggered.connect(self._add_folder_dialog)
        file_menu.addAction(add_action)

        refresh_action = QAction("Refresh Dashboard", self)
        refresh_action.triggered.connect(self._refresh_dashboard)
        settings_menu.addAction(refresh_action)

        quit_action = QAction("Quit", self)
        quit_action.triggered.connect(self.close)
        file_menu.addAction(quit_action)

    # ---------------------------------------------------------
    # MAIN INTERFACE
    # ---------------------------------------------------------

    def _build_interface(self):
        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(220)

        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(10, 15, 10, 15)

        brand = QLabel("E-SAG")
        brand.setObjectName("Brand")
        side_layout.addWidget(brand)

        subtitle = QLabel("ENDPOINT SECURITY")
        subtitle.setObjectName("Subtitle")
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        side_layout.addWidget(subtitle)

        side_layout.addSpacing(25)

        self.navigation = QListWidget()
        self.navigation.setSpacing(5)

        pages = [
            "Dashboard",
            "Processes",
            "Network",
            "File Events",
            "Alerts",
            "Phishing ML",
            "Settings"
        ]

        for page in pages:
            self.navigation.addItem(QListWidgetItem(page))

        side_layout.addWidget(self.navigation)
        side_layout.addStretch()

        version = QLabel("E-SAG  |  Desktop")
        version.setObjectName("Subtitle")
        version.setAlignment(Qt.AlignmentFlag.AlignCenter)
        side_layout.addWidget(version)

        # Main content
        self.pages = QStackedWidget()

        self.dashboard_page = self._create_dashboard()
        self.processes_page = self._create_table_page(
            "Processes",
            ["PID", "Name", "CPU %", "Memory (MB)", "Path"],
            "processes_table"
        )
        self.network_page = self._create_table_page(
            "Network Connections",
            ["PID", "Protocol", "Local Address", "Remote Address", "Status"],
            "network_table"
        )
        self.file_events_page = self._create_table_page(
            "File Activity",
            ["Time", "Type", "Path", "Destination", "Directory"],
            "file_events_table"
        )
        self.alerts_page = self._create_table_page(
            "Security Alerts",
            ["Time", "Severity", "Rule", "Message"],
            "alerts_table"
        )
        self.phishing_page = PhishingMLPage(self.config)
        self.settings_page = self._create_settings_page()

        for page in [
            self.dashboard_page,
            self.processes_page,
            self.network_page,
            self.file_events_page,
            self.alerts_page,
            self.phishing_page,
            self.settings_page
        ]:
            self.pages.addWidget(page)

        self.navigation.currentRowChanged.connect(
            self.pages.setCurrentIndex
        )
        self.navigation.setCurrentRow(0)

        root.addWidget(sidebar)
        root.addWidget(self.pages, 1)

        self.setCentralWidget(central)

    # ---------------------------------------------------------
    # PAGE HEADER
    # ---------------------------------------------------------

    def _page_header(self, title, description):
        layout = QVBoxLayout()

        title_label = QLabel(title)
        title_label.setObjectName("PageTitle")

        description_label = QLabel(description)
        description_label.setObjectName("Subtitle")

        layout.addWidget(title_label)
        layout.addWidget(description_label)
        layout.addSpacing(12)

        return layout

    # ---------------------------------------------------------
    # DASHBOARD
    # ---------------------------------------------------------

    
    def _create_dashboard(self):
        page = QWidget()
        outer_layout = QVBoxLayout(page)
        outer_layout.setContentsMargins(0, 0, 0, 0)

        # Scrollable dashboard content
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(15)

        layout.addLayout(self._page_header(
            "Security Dashboard",
            "Overview of monitored folders and security activity."
        ))

        # Summary cards
        metrics = QHBoxLayout()
        metrics.setSpacing(15)

        self.metric_folders = self._metric_card(
            metrics, "Watched Folders", "0"
        )
        self.metric_events = self._metric_card(
            metrics, "File Events", "0"
        )
        self.metric_alerts = self._metric_card(
            metrics, "Security Alerts", "0"
        )

        layout.addLayout(metrics)

        # Event counters
        event_metrics = QHBoxLayout()
        event_metrics.setSpacing(15)

        self.metric_created = self._metric_card(
            event_metrics, "Created", "0"
        )
        self.metric_modified = self._metric_card(
            event_metrics, "Modified", "0"
        )
        self.metric_deleted = self._metric_card(
            event_metrics, "Deleted", "0"
        )
        self.metric_moved = self._metric_card(
            event_metrics, "Moved", "0"
        )

        layout.addLayout(event_metrics)

        # Event chart
        chart_title = QLabel("File Event Statistics")
        chart_title.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        layout.addWidget(chart_title)

        self.event_chart = EventChart()
        self.event_chart.setMinimumHeight(180)
        self.event_chart.setMaximumHeight(190)
        layout.addWidget(self.event_chart)

        # Recent activity panel
        panel = QFrame()
        panel.setObjectName("Panel")

        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(18, 18, 18, 18)

        panel_title = QLabel("Recent File Activity")
        panel_title.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        panel_layout.addWidget(panel_title)

        self.recent_activity = QTableWidget(0, 3)
        self.recent_activity.setHorizontalHeaderLabels(
            ["Time", "Event", "Path"]
        )
        self._style_table(self.recent_activity)

        panel.setMinimumHeight(340)
        self.recent_activity.setMinimumHeight(260)
        self.recent_activity.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Expanding
        )
        self.recent_activity.verticalHeader().setDefaultSectionSize(34)
        self.recent_activity.setVerticalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded
        )

        panel_layout.addWidget(self.recent_activity)
        layout.addSpacing(5)
        layout.addWidget(panel, 1)

        self.monitoring_label = QLabel(
            "Monitoring configuration is loaded."
        )
        self.monitoring_label.setObjectName("Subtitle")
        layout.addWidget(self.monitoring_label)

        layout.addStretch()

        scroll.setWidget(content)
        outer_layout.addWidget(scroll)

        return page


    def _metric_card(self, parent_layout, title, value):
        card = QFrame()
        card.setObjectName("MetricCard")

        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 14, 18, 14)
        card_layout.setSpacing(8)

        title_label = QLabel(title)
        title_label.setObjectName("MetricTitle")
        title_label.setStyleSheet("background: transparent;")
        title_label.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)

        value_label = QLabel(value)
        value_label.setObjectName("MetricValue")
        value_label.setStyleSheet("background: transparent;")
        value_label.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        value_label.setMinimumHeight(55)

        card_layout.addWidget(title_label)
        card_layout.addWidget(value_label)

        parent_layout.addWidget(card, 1)
        return value_label

    def _create_table_page(self, title, headers, attribute_name):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(25, 25, 25, 25)

        layout.addLayout(self._page_header(
            title,
            "Live information will appear here when the relevant collector is available."
        ))

        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        self._style_table(table)

        setattr(self, attribute_name, table)
        layout.addWidget(table)

        return page

    def _style_table(self, table):
        table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        table.setAlternatingRowColors(True)
        table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        table.verticalHeader().setVisible(False)

        # ---------------------------------------------------------
        # SETTINGS
        # ---------------------------------------------------------

    def _create_settings_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(25, 25, 25, 25)

        layout.addLayout(self._page_header(
            "Settings",
            "Manage folders monitored by E-SAG."
        ))

        panel = QFrame()
        panel.setObjectName("Panel")
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(18, 18, 18, 18)

        panel_layout.addWidget(QLabel("Watched Folders"))

        self.folders_list = QTableWidget(0, 2)
        self.folders_list.setHorizontalHeaderLabels(
            ["Folder Path", "Action"]
        )
        self._style_table(self.folders_list)
        panel_layout.addWidget(self.folders_list)

        add_button = QPushButton("+ Add Watched Folder")
        add_button.clicked.connect(self._add_folder_dialog)
        panel_layout.addWidget(add_button)

        layout.addWidget(panel)
        self._refresh_folders_list()

        return page

        # ---------------------------------------------------------
        # EVENTS
        # ---------------------------------------------------------

    def _subscribe_events(self):
        self.bus.subscribe(
            FileCreatedEvent,
            lambda event: self.alert_signal.event_received.emit(event)
        )
        self.bus.subscribe(
            AlertEvent,
            lambda event: self.alert_signal.event_received.emit(event)
        )

    def _on_event_gui(self, event):
        if isinstance(event, AlertEvent):
            self._add_alert_row(event)
        elif isinstance(event, FileCreatedEvent):
            self._add_file_event_row(event)
        self._refresh_dashboard()

    def add_alert(self, event: AlertEvent):
        """Called by the application controller."""
        self.alert_signal.event_received.emit(event)

        # ---------------------------------------------------------
        # ALERTS
        # ---------------------------------------------------------

    def _add_alert_row(self, event):
        table = self.alerts_table
        row = table.rowCount()
        table.insertRow(row)

        values = [
            event.timestamp.strftime("%H:%M:%S"),
            event.severity.value.upper(),
            event.rule_name,
            event.message
        ]

        color = {
            "info": "#60A5FA",
            "warning": "#FBBF24",
            "critical": "#F87171"
        }.get(event.severity.value.lower(), "#E5E7EB")

        for column, value in enumerate(values):
            item = QTableWidgetItem(str(value))
            item.setForeground(QColor(color))
            table.setItem(row, column, item)

        table.scrollToBottom()

        # ---------------------------------------------------------
        # FILE EVENTS
        # ---------------------------------------------------------

    def _add_file_event_row(self, event):
        table = self.file_events_table
        row = table.rowCount()
        table.insertRow(row)

        values = [
            event.timestamp.strftime("%H:%M:%S"),
            event.event_type.value,
            str(event.path),
            str(event.dest_path) if event.dest_path else "",
            "Yes" if event.is_directory else "No"
        ]

        for column, value in enumerate(values):
            table.setItem(
                row, column, QTableWidgetItem(str(value))
            )

        recent = self.recent_activity
        recent_row = recent.rowCount()
        recent.insertRow(recent_row)

        recent_values = [
            event.timestamp.strftime("%H:%M:%S"),
            event.event_type.value,
            str(event.path)
        ]

        for column, value in enumerate(recent_values):
            recent.setItem(
                recent_row, column, QTableWidgetItem(str(value))
            )

        recent.scrollToBottom()
        table.scrollToBottom()

        # ---------------------------------------------------------
        # FOLDER MANAGEMENT
        # ---------------------------------------------------------

    def _refresh_folders_list(self):
        if not hasattr(self, "folders_list"):
            return

        table = self.folders_list
        table.setRowCount(0)

        for folder in self.config.watched_folders:
            row = table.rowCount()
            table.insertRow(row)
            table.setItem(row, 0, QTableWidgetItem(str(folder)))

            remove_button = QPushButton("Remove")
            remove_button.setObjectName("RemoveButton")
            remove_button.clicked.connect(
                lambda checked=False, p=folder: self._remove_folder(p)
            )
            table.setCellWidget(row, 1, remove_button)

    def _add_folder_dialog(self):
        folder = QFileDialog.getExistingDirectory(
            self,
            "Select Folder to Watch"
        )

        if not folder:
            return

        path = Path(folder)

        if path in self.config.watched_folders:
            QMessageBox.information(
                self,
                "Already Added",
                "This folder is already being watched."
            )
            return

        try:
            self.config = add_watched_folder(path, self.config)

            from monitoring.file_monitor import start_folder
            start_folder(path)

            self._refresh_folders_list()
            self._refresh_dashboard()
            self.statusBar().showMessage(
                f"Added watched folder: {path}", 5000
            )

        except Exception as error:
            QMessageBox.critical(
                self,
                "Folder Error",
                f"Could not add folder:\\n{error}"
            )

    def _remove_folder(self, path: Path):
        try:
            self.config = remove_watched_folder(path, self.config)

            from monitoring.file_monitor import stop_folder
            stop_folder(path)

            self._refresh_folders_list()
            self._refresh_dashboard()
            self.statusBar().showMessage(
                f"Removed watched folder: {path}", 5000
            )

        except Exception as error:
            QMessageBox.critical(
                self,
                "Folder Error",
                f"Could not remove folder:\\n{error}"
            )

    def _refresh_dashboard(self):
        if not hasattr(self, "metric_folders"):
            return

        self.metric_folders.setText(
            str(len(self.config.watched_folders))
        )

        events = get_recent_events(100)
        statistics = get_event_statistics()
        self.event_chart.update_events(statistics)
        self.metric_created.setText(
            str(statistics.get("CREATED", 0))
        )
        self.metric_modified.setText(
            str(statistics.get("MODIFIED", 0))
        )
        self.metric_deleted.setText(
            str(statistics.get("DELETED", 0))
        )
        self.metric_moved.setText(
            str(statistics.get("MOVED", 0))
        )

        self.metric_events.setText(
            str(sum(statistics.values()))
        )

        self.metric_alerts.setText(
            str(statistics.get("DELETED", 0))
        )

        self.monitoring_label.setText(
            f"Configured watched folders: "
            f"{len(self.config.watched_folders)}"
        )

        table = self.file_events_table
        table.setRowCount(0)

        for event in events:
            row = table.rowCount()
            table.insertRow(row)

            values = [
                str(event[1]),
                str(event[2]),
                str(event[3]),
                str(event[4] or ""),
                "Yes" if event[5] else "No",
            ]

            for column, value in enumerate(values):
                if column < table.columnCount():
                    table.setItem(
                        row, column,
                        QTableWidgetItem(value)

                    
                    )
                            # Populate dashboard Recent File Activity
        recent = self.recent_activity
        recent.setRowCount(0)

        for event in events[:10]:
            row = recent.rowCount()
            recent.insertRow(row)

            recent_values = [
                str(event[1]),  # Timestamp
                str(event[2]),  # Event type
                str(event[3]),  # File path
            ]

            for column, value in enumerate(recent_values):
                recent.setItem(
                    row,
                    column,
                    QTableWidgetItem(value)
                )

    def _refresh_monitors(self):
        """Refresh status; process/network collection is not implemented yet."""
        self._refresh_dashboard()

        self.statusBar().showMessage(
            f"Last refreshed: {datetime.now().strftime('%H:%M:%S')}"
        )

        # ---------------------------------------------------------
        # STATUS / SHUTDOWN
        # ---------------------------------------------------------

    def _setup_status_bar(self):
        self.statusBar().showMessage("E-SAG Ready")

    def closeEvent(self, event):
        self.refresh_timer.stop()
        event.accept()
