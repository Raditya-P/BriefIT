"""Confidence scoring, Expected Calibration Error (ECE), and Temperature Scaling."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np
from scipy.optimize import minimize_scalar
from scipy.special import expit

from briefit.models import ScoreBreakdown
from briefit.retrieval.hybrid import RetrievedCandidate


def sigmoid(value: float) -> float:
    """Numerically stable scalar sigmoid."""
    return float(expit(value))


def compute_ece(
    probs: Sequence[float],
    labels: Sequence[int | float],
    n_bins: int = 10,
) -> float:
    """Compute standard Expected Calibration Error (ECE) over equal-width bins in [0, 1]."""
    if len(probs) != len(labels):
        raise ValueError("probs and labels must have equal length")
    n = len(probs)
    if n == 0:
        return 0.0
    if n_bins < 1:
        raise ValueError("n_bins must be >= 1")

    p_arr = np.clip(np.asarray(probs, dtype=np.float64), 0.0, 1.0)
    y_arr = np.asarray(labels, dtype=np.float64)
    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)

    ece = 0.0
    for idx in range(n_bins):
        low = bin_edges[idx]
        high = bin_edges[idx + 1]
        if idx == 0:
            mask = (p_arr >= low) & (p_arr <= high)
        else:
            mask = (p_arr > low) & (p_arr <= high)
        count = int(np.sum(mask))
        if count == 0:
            continue
        avg_conf = float(np.mean(p_arr[mask]))
        avg_acc = float(np.mean(y_arr[mask]))
        ece += (count / n) * abs(avg_acc - avg_conf)
    return float(ece)


def fit_temperature(
    logits: Sequence[float],
    labels: Sequence[int | float],
    min_temp: float = 0.1,
    max_temp: float = 15.0,
    l2_log_prior: float = 1e-3,
) -> float:
    """Fit scalar temperature ``T`` minimizing regularized binary cross-entropy NLL.

    Uses ``scipy.optimize.minimize_scalar`` on ``(min_temp, max_temp)`` with a tiny
    log-normal prior centered at ``T=1.0`` to avoid degenerate divergence on linearly
    separable small evaluation sets while preserving honest calibration.
    """
    if len(logits) != len(labels):
        raise ValueError("logits and labels must have equal length")
    if len(logits) == 0:
        return 1.0

    z_arr = np.asarray(logits, dtype=np.float64)
    y_arr = np.asarray(labels, dtype=np.float64)
    if np.all(y_arr == y_arr[0]):
        return 1.0

    def _nll(temp: float) -> float:
        scaled = z_arr / temp
        # Numerically stable BCE with logits: log(1 + exp(s)) - y * s
        loss = float(np.mean(np.logaddexp(0.0, scaled) - y_arr * scaled))
        reg = l2_log_prior * (math.log(temp) ** 2)
        return loss + reg

    result = minimize_scalar(
        _nll,
        bounds=(min_temp, max_temp),
        method="bounded",
    )
    if not result.success or not np.isfinite(result.x):
        return 1.0
    return float(np.clip(result.x, min_temp, max_temp))


def cross_validated_temperature_probabilities(
    logits: Sequence[float],
    labels: Sequence[int | float],
) -> tuple[list[float], list[float]]:
    """Compute honest leave-one-out out-of-fold calibrated probabilities (zero data leakage).

    Returns:
        ``(oof_probs, fold_temperatures)``
    """
    n = len(logits)
    if n != len(labels):
        raise ValueError("logits and labels must have equal length")
    if n < 3:
        return [sigmoid(z) for z in logits], [1.0] * n

    oof_probs: list[float] = []
    temps: list[float] = []
    for holdout_idx in range(n):
        train_z = [logits[j] for j in range(n) if j != holdout_idx]
        train_y = [labels[j] for j in range(n) if j != holdout_idx]
        t_fold = fit_temperature(train_z, train_y)
        temps.append(t_fold)
        oof_probs.append(sigmoid(logits[holdout_idx] / t_fold))
    return oof_probs, temps


@dataclass(frozen=True)
class ConfidenceCalibrator:
    """Combines normalized retrieval signals into calibrated confidence probabilities."""

    intercept: float = -2.40
    w_bm25: float = 1.65
    w_tfidf_word: float = 2.35
    w_tfidf_char: float = 1.10
    w_term_coverage: float = 1.45
    w_exact_phrase: float = 0.90
    w_margin: float = 0.45
    temperature: float = 1.0

    @staticmethod
    def _evidence_strength(candidate: RetrievedCandidate) -> float:
        return (
            0.35 * candidate.bm25_norm
            + 0.35 * candidate.tfidf_word
            + 0.15 * candidate.tfidf_char
            + 0.15 * candidate.term_coverage
        )

    def compute_margin(self, candidates: Sequence[RetrievedCandidate], index: int = 0) -> float:
        if not candidates or index >= len(candidates):
            return 0.0
        cur = self._evidence_strength(candidates[index])
        if index + 1 < len(candidates):
            nxt = self._evidence_strength(candidates[index + 1])
            return float(np.clip(cur - nxt, 0.0, 1.0))
        # Single retrieved candidate: margin reflects its own standalone strength
        return float(np.clip(cur * 0.5, 0.0, 1.0)) if index == 0 else 0.0

    def compute_logit(
        self,
        bm25_norm: float,
        tfidf_word: float,
        tfidf_char: float,
        term_coverage: float,
        exact_phrase_hit: float,
        raw_margin: float,
    ) -> float:
        return float(
            self.intercept
            + self.w_bm25 * bm25_norm
            + self.w_tfidf_word * tfidf_word
            + self.w_tfidf_char * tfidf_char
            + self.w_term_coverage * term_coverage
            + self.w_exact_phrase * exact_phrase_hit
            + self.w_margin * raw_margin
        )

    def raw_probability(self, logit: float) -> float:
        return sigmoid(logit)

    def calibrated_probability(self, logit: float, temperature: float | None = None) -> float:
        temp = self.temperature if temperature is None else temperature
        safe_temp = max(1e-3, float(temp))
        return sigmoid(logit / safe_temp)

    def score_candidates(
        self,
        candidates: Sequence[RetrievedCandidate],
    ) -> list[tuple[RetrievedCandidate, ScoreBreakdown, float]]:
        """Attach ``ScoreBreakdown`` and raw logit to every ranked retrieval candidate."""
        scored: list[tuple[RetrievedCandidate, ScoreBreakdown, float]] = []
        for idx, cand in enumerate(candidates):
            margin = self.compute_margin(candidates, index=idx)
            logit = self.compute_logit(
                bm25_norm=cand.bm25_norm,
                tfidf_word=cand.tfidf_word,
                tfidf_char=cand.tfidf_char,
                term_coverage=cand.term_coverage,
                exact_phrase_hit=cand.exact_phrase_hit,
                raw_margin=margin,
            )
            cal_prob = self.calibrated_probability(logit)
            breakdown = ScoreBreakdown(
                bm25_norm=round(cand.bm25_norm, 4),
                tfidf_word=round(cand.tfidf_word, 4),
                tfidf_char=round(cand.tfidf_char, 4),
                rrf_score=round(cand.rrf_score, 4),
                term_coverage=round(cand.term_coverage, 4),
                exact_phrase_hit=round(cand.exact_phrase_hit, 4),
                raw_margin=round(margin, 4),
                calibrated_confidence=round(cal_prob, 4),
                top_matching_terms=list(cand.top_matching_terms),
            )
            scored.append((cand, breakdown, logit))
        return scored
