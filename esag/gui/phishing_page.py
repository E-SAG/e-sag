"""PySide6 Phishing ML page for displaying evaluation results and running offline checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..ml.predictor import FEATURE_NAMES, check_phishing, load_results
from ..ml.train_eval import MODEL_PATH
from ..types import AppConfig

FEATURE_CHOICES: tuple[tuple[str, int], ...] = (
    ("-1 (Phishing Signal)", -1),
    ("0 (Neutral / Suspicious)", 0),
    ("1 (Legitimate Signal)", 1),
)

RESULT_COLORS: dict[str, str] = {
    "-1": "#F87171",
    "0": "#FBBF24",
    "1": "#34D399",
}


class PhishingMLPage(QWidget):
    """Dashboard page showing offline UCI phishing benchmarks and interactive checks."""

    def __init__(self, config: AppConfig, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.config = config
        self.results: dict[str, Any] = {}
        self.feature_combos: dict[str, QComboBox] = {}
        self._build_ui()
        self.load_ml_data()

    def _resolve_model_path(self) -> Path:
        raw_path = str(getattr(self.config, "ml_model_path", MODEL_PATH)).replace("\\", "/")
        candidate = Path(raw_path)
        return candidate if candidate.exists() else MODEL_PATH

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(16)

        title = QLabel("Phishing ML Classifier")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Offline UCI Website Phishing benchmark (724 unique rows) & interactive indicator check."
        )
        subtitle.setObjectName("Subtitle")
        layout.addWidget(title)
        layout.addWidget(subtitle)

        # Summary cards
        cards = QHBoxLayout()
        cards.setSpacing(15)
        self.card_best_model = self._add_metric_card(cards, "Best Model", "-")
        self.card_accuracy = self._add_metric_card(cards, "Test Accuracy", "-")
        self.card_split = self._add_metric_card(cards, "Train / Test Rows", "-")
        layout.addLayout(cards)

        # Model comparison table
        models_panel = self._create_panel("Model Evaluation Comparison (Held-Out Test Set)")
        self.models_table = QTableWidget(0, 5)
        self.models_table.setHorizontalHeaderLabels(
            ["Model", "Accuracy", "Precision", "Recall", "F1-Score"]
        )
        self._style_table(self.models_table)
        self.models_table.setMinimumHeight(185)
        models_panel.layout().addWidget(self.models_table)
        layout.addWidget(models_panel)

        # Confusion matrix + limitations side-by-side
        middle_row = QHBoxLayout()
        middle_row.setSpacing(15)

        cm_panel = self._create_panel("Best Model Confusion Matrix")
        self.confusion_table = QTableWidget(3, 3)
        self.confusion_table.setHorizontalHeaderLabels(
            ["Pred: Phishing (-1)", "Pred: Suspicious (0)", "Pred: Legitimate (1)"]
        )
        self.confusion_table.setVerticalHeaderLabels(
            ["Actual: Phishing (-1)", "Actual: Suspicious (0)", "Actual: Legitimate (1)"]
        )
        self._style_table(self.confusion_table, show_vertical_header=True)
        self.confusion_table.setMinimumHeight(165)
        cm_panel.layout().addWidget(self.confusion_table)
        middle_row.addWidget(cm_panel, 1)

        notes_panel = self._create_panel("Dataset & Scope Limitations")
        self.limitations_label = QLabel("")
        self.limitations_label.setWordWrap(True)
        self.limitations_label.setObjectName("Subtitle")
        self.limitations_label.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        notes_panel.layout().addWidget(self.limitations_label)
        notes_panel.layout().addStretch()
        middle_row.addWidget(notes_panel, 1)

        layout.addLayout(middle_row)

        # Interactive check panel
        check_panel = self._create_panel("Interactive Phishing Feature Check")
        check_layout = check_panel.layout()

        controls_row = QHBoxLayout()
        controls_row.setSpacing(12)

        self.sample_selector = QComboBox()
        self.sample_selector.currentIndexChanged.connect(self._on_sample_selected)
        controls_row.addWidget(QLabel("Demo Sample:"))
        controls_row.addWidget(self.sample_selector, 1)

        self.url_input = QLineEdit("offline-sample-1")
        self.url_input.setPlaceholderText("Label or reference URL for alert log")
        controls_row.addWidget(QLabel("Reference Label:"))
        controls_row.addWidget(self.url_input, 1)

        check_layout.addLayout(controls_row)

        grid = QGridLayout()
        grid.setSpacing(10)
        for idx, feature_name in enumerate(FEATURE_NAMES):
            row_idx = idx // 3
            col_idx = (idx % 3) * 2
            label = QLabel(feature_name)
            combo = QComboBox()
            for text, val in FEATURE_CHOICES:
                combo.addItem(text, val)
            combo.setCurrentIndex(1)  # default 0
            self.feature_combos[feature_name] = combo
            grid.addWidget(label, row_idx, col_idx)
            grid.addWidget(combo, row_idx, col_idx + 1)

        check_layout.addLayout(grid)

        action_row = QHBoxLayout()
        self.run_check_btn = QPushButton("Run Phishing Check")
        self.run_check_btn.clicked.connect(self.run_phishing_check)
        action_row.addWidget(self.run_check_btn)

        self.result_label = QLabel("Select a sample or feature values, then click Run Phishing Check.")
        self.result_label.setWordWrap(True)
        self.result_label.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        action_row.addWidget(self.result_label, 1)
        check_layout.addLayout(action_row)

        layout.addWidget(check_panel)
        layout.addStretch()

        scroll.setWidget(content)
        outer.addWidget(scroll)

    def _create_panel(self, title: str) -> QFrame:
        panel = QFrame()
        panel.setObjectName("Panel")
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(18, 18, 18, 18)
        panel_layout.setSpacing(10)

        heading = QLabel(title)
        heading.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        panel_layout.addWidget(heading)
        return panel

    def _add_metric_card(self, parent_layout: QHBoxLayout, title: str, value: str) -> QLabel:
        card = QFrame()
        card.setObjectName("MetricCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 14, 18, 14)
        card_layout.setSpacing(6)

        title_label = QLabel(title)
        title_label.setObjectName("MetricTitle")
        title_label.setStyleSheet("background: transparent;")

        value_label = QLabel(value)
        value_label.setObjectName("MetricValue")
        value_label.setStyleSheet("background: transparent;")

        card_layout.addWidget(title_label)
        card_layout.addWidget(value_label)
        parent_layout.addWidget(card, 1)
        return value_label

    def _style_table(self, table: QTableWidget, show_vertical_header: bool = False) -> None:
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        table.setAlternatingRowColors(True)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.verticalHeader().setVisible(show_vertical_header)

    def load_ml_data(self) -> None:
        """Populate metrics, confusion matrix, limitations, and demo samples from ml_results.json."""
        try:
            self.results = load_results()
        except FileNotFoundError as exc:
            self.limitations_label.setText(str(exc))
            return

        best_name = self.results.get("best_model", "-")
        models = self.results.get("models", {})
        best_metrics = models.get(best_name, {})

        self.card_best_model.setText(str(best_name))
        acc = best_metrics.get("accuracy")
        self.card_accuracy.setText(f"{acc * 100:.2f}%" if isinstance(acc, (int, float)) else "-")
        self.card_split.setText(
            f"{self.results.get('train_rows', 0)} / {self.results.get('test_rows', 0)}"
        )

        self.models_table.setRowCount(0)
        for name, metrics in models.items():
            row = self.models_table.rowCount()
            self.models_table.insertRow(row)
            display_name = f"{name} (Best)" if name == best_name else name
            values = [
                display_name,
                f"{metrics['accuracy']:.4f}",
                f"{metrics['precision']:.4f}",
                f"{metrics['recall']:.4f}",
                f"{metrics['f1_score']:.4f}",
            ]
            for col, text in enumerate(values):
                self.models_table.setItem(row, col, QTableWidgetItem(text))

        cm = best_metrics.get("confusion_matrix", [])
        for r_idx, row_vals in enumerate(cm[:3]):
            for c_idx, cell_val in enumerate(row_vals[:3]):
                item = QTableWidgetItem(str(cell_val))
                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.confusion_table.setItem(r_idx, c_idx, item)

        limitations = self.results.get("limitations", [])
        self.limitations_label.setText("\n\n".join(f"• {note}" for note in limitations))

        self.sample_selector.blockSignals(True)
        self.sample_selector.clear()
        for sample in self.results.get("sample_examples", []):
            label = (
                f"Sample #{sample['sample_id']} — Actual: "
                f"{sample['actual_label_name']} ({sample['actual_label']})"
            )
            self.sample_selector.addItem(label, sample)
        self.sample_selector.blockSignals(False)

        if self.sample_selector.count() > 0:
            self.sample_selector.setCurrentIndex(0)
            self._on_sample_selected(0)

    def _on_sample_selected(self, index: int) -> None:
        sample = self.sample_selector.itemData(index)
        if not isinstance(sample, dict):
            return
        features = sample.get("features", {})
        for feature_name, combo in self.feature_combos.items():
            target_val = features.get(feature_name, 0)
            matched_idx = combo.findData(target_val)
            if matched_idx >= 0:
                combo.setCurrentIndex(matched_idx)
        self.url_input.setText(f"offline-sample-{sample.get('sample_id', 1)}")

    def current_features(self) -> dict[str, int]:
        """Collect the 9 integer feature values currently selected in the UI."""
        return {
            name: int(combo.currentData())
            for name, combo in self.feature_combos.items()
        }

    def run_phishing_check(self) -> dict[str, Any] | None:
        """Run offline phishing classification and emit PhishingCheckEvent on the EventBus."""
        features = self.current_features()
        ref_label = self.url_input.text().strip() or "offline-feature-sample"

        try:
            result = check_phishing(
                features,
                url=ref_label,
                model_path=self._resolve_model_path(),
                emit_event=True,
            )
        except Exception as exc:
            QMessageBox.critical(self, "Phishing ML Error", str(exc))
            return None

        code = result["predicted_label"]
        color = RESULT_COLORS.get(code, "#E5E7EB")
        probs = result.get("probabilities", {})
        prob_text = (
            f"Phishing: {probs.get('-1', 0.0):.1%} | "
            f"Suspicious: {probs.get('0', 0.0):.1%} | "
            f"Legitimate: {probs.get('1', 0.0):.1%}"
        )
        self.result_label.setStyleSheet(f"color: {color};")
        self.result_label.setText(
            f"Prediction: {result['predicted_label_name']} ({code})  •  "
            f"Confidence: {result['confidence']:.1%}  ({prob_text})"
        )
        return result
