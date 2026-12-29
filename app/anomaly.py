"""Pure-NumPy Isolation Forest + Robust Z-Score (MAD) Anomaly Detector.

Implements the genuine Isolation Forest algorithm (Liu, Ting & Zhou, 2008):
- Builds an ensemble of random recursive partitioning trees over a baseline
  distribution of legitimate UPI payment screenshot feature vectors.
- Computes average path length E(h(x)) and anomaly score:
      s(x, n) = 2 ** (-E(h(x)) / c(n))
- Combines Isolation Forest score with per-feature robust Z-score (MAD)
  to identify WHICH specific features make a screenshot look anomalous.

Zero external ML dependencies (runs natively on NumPy + Python 3.14).
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional

import numpy as np


FEATURE_SPECS = [
    # (key, label, healthy_mean, healthy_std, min_clip, max_clip)
    ("log_amount", "Transaction Amount (log)", 7.2, 1.35, 0.0, 14.0),
    ("ela_hotspot_ratio", "ELA Hotspot Ratio", 0.008, 0.014, 0.0, 1.0),
    ("ela_p95", "ELA 95th Percentile", 7.5, 4.2, 0.0, 90.0),
    ("ela_std", "ELA Std Deviation", 3.8, 2.0, 0.0, 50.0),
    ("noise_cv", "Noise Floor CV", 0.65, 0.25, 0.0, 5.0),
    ("solid_patches", "Cover-up Patch Count", 0.25, 0.55, 0.0, 30.0),
    ("aspect_ratio", "Screenshot Aspect Ratio", 1.98, 0.22, 0.5, 4.0),
    ("has_editor_meta", "Editor Metadata Flag", 0.0, 0.05, 0.0, 1.0),
    ("utr_issue", "UTR Anomaly Flag", 0.0, 0.05, 0.0, 1.0),
    ("status_risk", "Status Risk Level", 0.02, 0.08, 0.0, 1.0),
    ("typo_count", "Receipt Typo Count", 0.0, 0.12, 0.0, 10.0),
    ("fields_missing_ratio", "Missing Key Fields Ratio", 0.12, 0.12, 0.0, 1.0),
]


def _c_factor(n: int) -> float:
    """Average path length of unsuccessful search in a BST of n samples."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + 0.5772156649) - (2.0 * (n - 1) / n)


class _IsolationNode:
    __slots__ = ("feature", "threshold", "left", "right", "size")

    def __init__(
        self,
        feature: int = -1,
        threshold: float = 0.0,
        left: Optional["_IsolationNode"] = None,
        right: Optional["_IsolationNode"] = None,
        size: int = 0,
    ):
        self.feature = feature
        self.threshold = threshold
        self.left = left
        self.right = right
        self.size = size


class IsolationForestDetector:
    """Lightweight pure-NumPy Isolation Forest tailored to UPI receipt features."""

    def __init__(
        self,
        n_trees: int = 120,
        subsample_size: int = 128,
        seed: int = 42,
    ):
        self.n_trees = n_trees
        self.subsample_size = subsample_size
        self.rng = np.random.default_rng(seed)
        self.max_depth = int(math.ceil(math.log2(max(subsample_size, 2))))
        self.trees: List[_IsolationNode] = []
        self.feature_medians: np.ndarray = np.zeros(len(FEATURE_SPECS))
        self.feature_scales: np.ndarray = np.ones(len(FEATURE_SPECS))
        self._fitted = False

    def _build_tree(self, X: np.ndarray, depth: int) -> _IsolationNode:
        n_samples, n_features = X.shape
        if depth >= self.max_depth or n_samples <= 1:
            return _IsolationNode(size=n_samples)

        # Pick a random feature that actually varies
        perm = self.rng.permutation(n_features)
        chosen = -1
        fmin = fmax = 0.0
        for fi in perm:
            col = X[:, fi]
            cmin = float(col.min())
            cmax = float(col.max())
            if cmax - cmin > 1e-9:
                chosen = int(fi)
                fmin, fmax = cmin, cmax
                break

        if chosen == -1:
            return _IsolationNode(size=n_samples)

        threshold = float(self.rng.uniform(fmin, fmax))
        mask = X[:, chosen] < threshold
        left = self._build_tree(X[mask], depth + 1)
        right = self._build_tree(X[~mask], depth + 1)
        return _IsolationNode(feature=chosen, threshold=threshold, left=left, right=right)

    def _path_length(self, node: _IsolationNode, x: np.ndarray, depth: int) -> float:
        if node.left is None or node.right is None:
            return depth + _c_factor(node.size)
        if x[node.feature] < node.threshold:
            return self._path_length(node.left, x, depth + 1)
        return self._path_length(node.right, x, depth + 1)

    def fit(self, X: np.ndarray) -> "IsolationForestDetector":
        n_samples = X.shape[0]
        self.feature_medians = np.median(X, axis=0)
        mad = np.median(np.abs(X - self.feature_medians), axis=0) * 1.4826
        std = X.std(axis=0)
        # Guard against zero-variance synthetic baseline features
        self.feature_scales = np.maximum.reduce([mad, std, np.full(X.shape[1], 0.08)])

        sub_n = min(self.subsample_size, n_samples)
        self.trees = []
        for _ in range(self.n_trees):
            idx = self.rng.choice(n_samples, size=sub_n, replace=False)
            self.trees.append(self._build_tree(X[idx], 0))
        self._fitted = True
        return self

    def score_sample(self, x: np.ndarray) -> tuple[float, float, List[dict]]:
        """Return (raw_iforest_score in [0,1], normalized_0_100_score, top_contributors)."""
        if not self._fitted:
            raise RuntimeError("IsolationForestDetector is not fitted.")

        avg_depth = sum(self._path_length(t, x, 0) for t in self.trees) / len(self.trees)
        c_n = _c_factor(self.subsample_size)
        raw_score = float(2.0 ** (-avg_depth / max(c_n, 1e-9)))

        # In standard iForest, normal samples score ~0.35–0.49; anomalies approach 0.65–0.90+
        # Map linearly & smoothly into [0, 100] risk scale
        scaled = (raw_score - 0.44) / (0.76 - 0.44) * 100.0
        norm_score = float(np.clip(scaled, 0.0, 100.0))

        # Per-feature robust Z-scores for explainability
        z = (x - self.feature_medians) / self.feature_scales
        contributors: List[dict] = []
        for i, (key, label, _hm, _hs, _lo, _hi) in enumerate(FEATURE_SPECS):
            zi = float(z[i])
            if abs(zi) >= 2.2:
                direction = "elevated" if zi > 0 else "unusually low"
                contributors.append({
                    "feature": key,
                    "label": label,
                    "value": round(float(x[i]), 3),
                    "baseline_median": round(float(self.feature_medians[i]), 3),
                    "z_score": round(zi, 2),
                    "direction": direction,
                })

        contributors.sort(key=lambda c: abs(c["z_score"]), reverse=True)
        return round(raw_score, 4), round(norm_score, 1), contributors[:5]


def _generate_baseline_data(n: int = 800, seed: int = 2026) -> np.ndarray:
    """Synthesize a realistic baseline cohort of genuine UPI payment screenshots."""
    rng = np.random.default_rng(seed)
    cols = []
    for key, _label, mean, std, lo, hi in FEATURE_SPECS:
        if key in ("has_editor_meta", "utr_issue", "typo_count"):
            # Mostly zeros in genuine screenshots, with tiny tail noise
            vals = np.zeros(n)
            rare_idx = rng.random(n) < 0.02
            vals[rare_idx] = 1.0 if key != "typo_count" else rng.integers(1, 2, size=rare_idx.sum())
        elif key == "solid_patches":
            vals = rng.poisson(lam=0.3, size=n).astype(float)
        elif key == "status_risk":
            vals = np.abs(rng.normal(0.0, 0.03, size=n))
            rare_idx = rng.random(n) < 0.03
            vals[rare_idx] = rng.uniform(0.3, 0.5, size=rare_idx.sum())
        elif key == "ela_hotspot_ratio":
            vals = rng.exponential(scale=0.008, size=n)
        else:
            vals = rng.normal(loc=mean, scale=std, size=n)
        cols.append(np.clip(vals, lo, hi))
    return np.column_stack(cols)


@dataclass
class AnomalyResult:
    anomaly_score: float  # 0 to 100
    raw_iforest_score: float  # typically 0.35 (normal) to 0.85+ (anomalous)
    is_anomaly: bool
    top_contributors: List[dict]
    vector: Dict[str, float]

    def to_dict(self) -> dict:
        return asdict(self)


# Fit singleton model once at import time (~10ms in NumPy)
_DETECTOR = IsolationForestDetector(n_trees=120, subsample_size=128, seed=42)
_DETECTOR.fit(_generate_baseline_data(800))


def detect_anomaly(
    forensics_features: Optional[dict],
    rule_features: dict,
    text_only: bool = False,
) -> AnomalyResult:
    """Compute multivariate anomaly score combining image forensics & payment metadata."""
    ff = forensics_features or {}
    amount = float(rule_features.get("amount", 0.0))
    log_amount = math.log1p(max(amount, 0.0))
    utr_issue = 1.0 if (
        rule_features.get("missing_utr", 0.0)
        or rule_features.get("invalid_utr", 0.0)
        or rule_features.get("duplicate_utr", 0.0)
    ) else 0.0
    fields_found = float(rule_features.get("fields_found", 0.0))
    fields_missing_ratio = float(np.clip(1.0 - (fields_found / 6.0), 0.0, 1.0))

    raw_map = {
        "log_amount": log_amount,
        "ela_hotspot_ratio": float(ff.get("ela_hotspot_ratio", 0.008)) if not text_only else 0.008,
        "ela_p95": float(ff.get("ela_p95", 7.5)) if not text_only else 7.5,
        "ela_std": float(ff.get("ela_std", 3.8)) if not text_only else 3.8,
        "noise_cv": float(ff.get("noise_cv", 0.65)) if not text_only else 0.65,
        "solid_patches": float(ff.get("solid_patches", 0.0)) if not text_only else 0.0,
        "aspect_ratio": float(ff.get("aspect_ratio", 1.98)) if not text_only else 1.98,
        "has_editor_meta": float(ff.get("has_editor_meta", 0.0)) if not text_only else 0.0,
        "utr_issue": utr_issue,
        "status_risk": float(rule_features.get("status_risk", 0.0)),
        "typo_count": float(rule_features.get("typo_count", 0.0)),
        "fields_missing_ratio": fields_missing_ratio,
    }

    vec = np.array(
        [np.clip(raw_map[key], lo, hi) for key, _l, _m, _s, lo, hi in FEATURE_SPECS],
        dtype=np.float64,
    )

    raw_if, norm_score, contributors = _DETECTOR.score_sample(vec)
    is_anomaly = raw_if >= 0.57 or norm_score >= 48.0

    # Blend subtle boost if 2+ independent feature domains simultaneously deviate severely
    severe_count = sum(1 for c in contributors if abs(c["z_score"]) >= 4.0)
    if severe_count >= 2:
        norm_score = round(min(100.0, norm_score + severe_count * 4.5), 1)
        is_anomaly = norm_score >= 48.0

    return AnomalyResult(
        anomaly_score=norm_score,
        raw_iforest_score=raw_if,
        is_anomaly=is_anomaly,
        top_contributors=contributors,
        vector={k: round(v, 4) for k, v in raw_map.items()},
    )
