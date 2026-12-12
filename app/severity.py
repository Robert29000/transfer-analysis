
"""Calculate severity scores for suspicious incidents."""

from collections import Counter


DEFAULT_WEIGHTS = {
    "size": 0.30,
    "frequency": 0.25,
    "duration": 0.20,
    "repetition": 0.25,
}


def _component_score(value, reference):
    """Convert a value into a score from 0 to 100."""
    value = max(0, float(value))
    return min(value / reference, 1.0) * 100


def assign_severity(incidents, weights=None):
    """
    Return incident copies with severity scores and repetition counts.

    Repetition means the number of separate incidents for the same
    directional source/destination pair in this analysis.
    """

    weights = DEFAULT_WEIGHTS.copy() if weights is None else weights.copy()

    if set(weights) != set(DEFAULT_WEIGHTS):
        raise ValueError("Weights must contain size, frequency, duration and repetition")

    if any(value < 0 for value in weights.values()):
        raise ValueError("Weights must be nonnegative")

    if sum(weights.values()) == 0:
        raise ValueError("At least one weight must be greater than zero")

    total_weight = sum(weights.values())
    weights = {
        key: value / total_weight
        for key, value in weights.items()
    }

    pair_counts = Counter(
        (incident["source"], incident["destination"])
        for incident in incidents
    )

    results = []

    for incident in incidents:
        size = float(incident["total_bytes"])
        frequency = int(incident["transfer_count"])
        duration = max(
            0,
            int(incident["end_time"]) - int(incident["start_time"])
        )

        repetition = pair_counts[
            (incident["source"], incident["destination"])
        ]

        size_score = _component_score(size, 1_000_000_000)
        frequency_score = _component_score(frequency, 10)
        duration_score = _component_score(duration, 3600)
        repetition_score = _component_score(repetition, 5)

        score = round(
            size_score * weights["size"]
            + frequency_score * weights["frequency"]
            + duration_score * weights["duration"]
            + repetition_score * weights["repetition"]
        )

        if score < 34:
            level = "LOW"
        elif score < 67:
            level = "MEDIUM"
        else:
            level = "HIGH"

        enriched = incident.copy()
        enriched["repetition_count"] = repetition
        enriched["severity_score"] = score
        enriched["severity_level"] = level

        results.append(enriched)

    return results
