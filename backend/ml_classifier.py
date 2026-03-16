"""Optional machine learning classifier for WiFi risk prediction."""

from typing import List, Dict, Optional

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split


class WiFiRiskClassifier:
    """A simple classifier to predict risk levels based on network features."""

    def __init__(self):
        self.model = RandomForestClassifier(n_estimators=50, random_state=42)
        self.is_trained = False

    @staticmethod
    def _encode_security(security: str) -> int:
        mapping = {"open": 0, "wpa": 1, "wpa2": 2, "wpa3": 3}
        return mapping.get((security or "").lower(), 0)

    def _build_features(self, data: List[Dict]) -> np.ndarray:
        rows = []
        for item in data:
            rows.append(
                [
                    item.get("signal", -100),
                    self._encode_security(item.get("security")),
                    item.get("duplicate_ssid_count", 0),
                    item.get("channel", 0),
                    item.get("frequency", 0),
                ]
            )
        return np.array(rows)

    def train(self, data: List[Dict], labels: List[str]) -> None:
        X = self._build_features(data)
        y = labels
        if len(set(y)) < 2 or X.shape[0] < 5:
            # Not enough data to train
            self.is_trained = False
            return

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42
        )
        self.model.fit(X_train, y_train)
        self.is_trained = True

    def predict(self, data: List[Dict]) -> Optional[List[str]]:
        if not self.is_trained:
            return None
        X = self._build_features(data)
        return self.model.predict(X).tolist()
