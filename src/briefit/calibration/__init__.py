"""Confidence calibration, ECE, temperature scaling, and verified Q&A answering."""

from briefit.calibration.answerer import answer_query, validate_local_ollama_url
from briefit.calibration.calibrator import (
    ConfidenceCalibrator,
    compute_ece,
    cross_validated_temperature_probabilities,
    fit_temperature,
    sigmoid,
)

__all__ = [
    "ConfidenceCalibrator",
    "answer_query",
    "compute_ece",
    "cross_validated_temperature_probabilities",
    "fit_temperature",
    "sigmoid",
    "validate_local_ollama_url",
]
