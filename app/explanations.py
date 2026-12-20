
"""Generate evidence-based explanations for detected incidents."""

from collections import defaultdict

from grouping.window import create_windows
from rules.lists import BLOCKLISTED, matching_entries


def _get_incident_ids(incident):
    return {
        str(value)
        for value in incident["transfer_ids"].split(",")
        if value
    }


def _window_evidence(records, incident_ids, window_seconds, reason,
                     config):
    """Return qualifying windows containing transfers from this incident."""
    records_by_id = {str(record["id"]): record for record in records}
    windows = defaultdict(list)

    for window_id, transfer_id in create_windows(records, window_seconds):
        record = records_by_id[str(transfer_id)]
        windows[window_id].append(record)

    evidence = []

    for window_id, members in windows.items():
        if reason == "REPEATED_TRANSFER":
            qualifying = [
                record for record in members
                if record["size_bytes"] > config.repeated_bytes
            ]
            qualifies = len(qualifying) >= config.min_count

        else:
            qualifying = [
                record for record in members
                if 0 < record["size_bytes"] < config.split_part_bytes
            ]
            total_bytes = sum(r["size_bytes"] for r in qualifying)
            qualifies = (
                len(qualifying) >= config.split_min_count
                and total_bytes > config.split_total_bytes
            )

        # Only show windows that contributed evidence to this incident.
        if not qualifies or not any(
            str(record["id"]) in incident_ids for record in qualifying
        ):
            continue

        evidence.append({
            "window_id": window_id,
            "window_start": min(r["timestamp"] for r in members),
            "window_end": max(r["timestamp"] for r in members),
            "observed_count": len(qualifying),
            "qualifying_transfers": [
                {
                    "transfer_id": record["id"],
                    "size_bytes": record["size_bytes"],
                }
                for record in qualifying
            ],
            **(
                {"observed_total_bytes": sum(
                    r["size_bytes"] for r in qualifying
                )}
                if reason == "SPLIT_TRANSFER" else {}
            ),
        })

    return evidence


def explain_incident(incident, records, config, baseline_rows=None, lists=None):
    """Explain each rule match with observed values and configured thresholds."""
    incident_ids = _get_incident_ids(incident)
    transfers = [
        record for record in records
        if str(record["id"]) in incident_ids
    ]

    explanations = []

    for reason in incident["reasons"].split(";"):
        if reason == "LARGE_TRANSFER":
            matching = [
                record for record in transfers
                if record["size_bytes"] >= config.large_bytes
            ]

            explanations.append({
                "reason": reason,
                "rule": "Individual transfer size >= configured threshold",
                "threshold_bytes": config.large_bytes,
                "observed_transfers": [
                    {
                        "transfer_id": record["id"],
                        "size_bytes": record["size_bytes"],
                    }
                    for record in matching
                ],
            })

        elif reason == "REPEATED_TRANSFER":
            explanations.append({
                "reason": reason,
                "rule": "At least the configured number of transfers "
                        "larger than the size threshold in one time window",
                "threshold_bytes": config.repeated_bytes,
                "threshold_count": config.min_count,
                "window_seconds": config.window_seconds,
                "qualifying_windows": _window_evidence(
                    records, incident_ids, config.window_seconds,
                    reason, config
                ),
            })

        elif reason == "SPLIT_TRANSFER":
            explanations.append({
                "reason": reason,
                "rule": "Enough smaller transfers in one time window "
                        "with a combined size above the configured threshold",
                "part_size_limit_bytes": config.split_part_bytes,
                "threshold_count": config.split_min_count,
                "threshold_total_bytes": config.split_total_bytes,
                "window_seconds": config.split_window_seconds,
                "qualifying_windows": _window_evidence(
                    records, incident_ids, config.split_window_seconds,
                    reason, config
                ),
            })

        elif reason == BLOCKLISTED:
            explanation = {
                "reason": reason,
                "rule": "Source, destination or exact direction is on the "
                        "blocklist; flagged at any size",
                "observed_transfers": [
                    {
                        "transfer_id": record["id"],
                        "size_bytes": record["size_bytes"],
                    }
                    for record in transfers
                ],
            }
            if lists is not None:
                explanation["blocklist_matches"] = matching_entries(
                    lists["blocklist"], incident["source"],
                    incident["destination"]
                )
            explanations.append(explanation)

    result = {
        "explanations": explanations,
        "baseline_comparison": {
            "note": "Baseline is contextual information only; "
                    "the current detector does not use it to trigger alerts."
        },
    }

    if baseline_rows is not None:
        pair = next(
            (
                row for row in baseline_rows
                if row.get("scope") == "PAIR"
                and row.get("source") == incident["source"]
                and row.get("destination") == incident["destination"]
            ),
            None,
        )
        if pair is not None:
            result["baseline_comparison"]["pair_baseline"] = pair

    return result
