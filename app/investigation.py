"""Interactive investigation of detected incidents."""


def investigate_incidents(incidents, records, input_fn=input, output_fn=print):
    """Let the user select incidents and inspect their transfer details."""

    if not incidents:
        output_fn("No incidents available for investigation.")
        return

    while True:
        output_fn("\n=== INCIDENT INVESTIGATION ===")

        for index, incident in enumerate(incidents, start=1):
            output_fn(
                f"{index}. {incident.get('source', '?')} -> "
                f"{incident.get('destination', '?')} | "
                f"{incident.get('start_time', '?')} - "
                f"{incident.get('end_time', '?')} | "
                f"Reasons: {incident.get('reasons', 'Unknown')}"
            )

        output_fn("Enter an incident number to investigate, or 'q' to quit.")
        choice = input_fn("Selection: ").strip().lower()

        if choice == "q":
            output_fn("Leaving investigation mode.")
            return

        if not choice.isdigit() or not 1 <= int(choice) <= len(incidents):
            output_fn("Invalid selection. Please enter a listed number or 'q'.")
            continue

        incident = incidents[int(choice) - 1]

        transfer_ids = {
            value.strip()
            for value in incident.get("transfer_ids", "").split(",")
            if value.strip()
        }

        selected_transfers = [
            record for record in records
            if str(record["id"]) in transfer_ids
        ]

        selected_transfers.sort(
            key=lambda record: (record["timestamp"], str(record["id"]))
        )

        output_fn("\n--- INCIDENT DETAILS ---")
        output_fn(f"Incident ID: {incident.get('incident_id', 'Unknown')}")
        output_fn(
            f"Endpoints: {incident.get('source', '?')} -> "
            f"{incident.get('destination', '?')}"
        )
        output_fn(f"Start time: {incident.get('start_time', '?')}")
        output_fn(f"End time: {incident.get('end_time', '?')}")

        try:
            duration = (
                float(incident["end_time"]) - float(incident["start_time"])
            )
            output_fn(f"Duration: {duration:g} seconds")
        except (KeyError, TypeError, ValueError):
            output_fn("Duration: unavailable")

        output_fn(f"Transfer count: {incident.get('transfer_count', '?')}")
        output_fn(f"Total bytes: {incident.get('total_bytes', '?')}")
        output_fn(f"Reasons: {incident.get('reasons', 'Unknown')}")

        if "severity_level" in incident:
            output_fn(f"Severity: {incident['severity_level']}")

        if "severity_score" in incident:
            output_fn(f"Severity score: {incident['severity_score']}")

        output_fn("\n--- INDIVIDUAL TRANSFERS ---")

        if not selected_transfers:
            output_fn("No matching transfer records found.")
        else:
            for record in selected_transfers:
                output_fn(
                    f"Transfer {record['id']}: "
                    f"time={record['timestamp']}, "
                    f"size={record['size_bytes']} bytes, "
                    f"{record['source']} -> {record['destination']}"
                )

        output_fn("--------------------------")
