"""Read CSV/TSV transfer logs and export canonical TSV."""
import csv
import re
from collections import Counter
from dataclasses import dataclass, field
from .validator import validate_record, UNITS, MAX_EXACT

FIELDS = ("id", "timestamp", "source", "destination", "size_bytes")
ALIASES = {
    "timestamp": {"timestamp", "time", "datetime", "date_time", "transfer_time", "event_time"},
    "source": {"source", "src", "source_ip", "src_ip", "source_host", "sender", "src_addr"},
    "destination": {"destination", "dest", "dst", "destination_ip", "dst_ip", "dest_ip", "destination_host", "receiver", "dst_addr"},
    "size": {"size", "size_bytes", "bytes", "file_size", "transfer_size", "file_size_bytes", "transfer_size_bytes", "bytes_transferred", "size_mb", "size_gb", "size_kb", "size_mib", "size_gib", "file_size_mb", "transfer_size_mb"},
}


@dataclass
class ValidationStats:
    total: int = 0
    valid: int = 0
    invalid: int = 0
    reasons: Counter = field(default_factory=Counter)


def normalize_header(name):
    return re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")


def parse_transfers(path, delimiter=None, size_unit=None):
    records, stats = [], ValidationStats()
    with open(path, encoding="utf-8-sig", newline="") as stream:
        first = stream.readline()
        if not first:
            return records, stats
        delimiter = delimiter or ("\t" if "\t" in first else ",")
        # Input files have one physical row per record.
        # Parsing line by line prevents a broken quote from swallowing later rows.
        header = next(csv.reader([first], delimiter=delimiter, strict=True))
        names = [normalize_header(h) for h in header]
        columns = {"header": header}
        for field_name, aliases in ALIASES.items():
            matches = [i for i, name in enumerate(names) if name in aliases]
            if len(matches) != 1:
                raise ValueError(f"Expected exactly one {field_name} column; found {len(matches)}")
            columns[field_name] = matches[0]
        size_header = names[columns["size"]]
        inferred = size_header.rsplit("_", 1)[-1].upper()
        default_unit = (size_unit or (inferred if inferred in UNITS else "B")).upper()
        total_bytes = 0
        for line in stream:
            stats.total += 1
            try:
                row = next(csv.reader([line], delimiter=delimiter, strict=True))
                record = validate_record(row, columns, stats.total, default_unit)
            except (csv.Error, ValueError) as exc:
                stats.invalid += 1
                stats.reasons[str(exc)] += 1
                continue
            total_bytes += record["size_bytes"]
            if total_bytes > MAX_EXACT:
                raise ValueError("Total bytes exceed exact integer range of the Bash/awk engine")
            records.append(record)
            stats.valid += 1
    return records, stats


def write_transfers(records, path):
    with open(path, "w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS, delimiter="\t", lineterminator="\n", quoting=csv.QUOTE_NONE, quotechar=None)
        writer.writeheader()
        writer.writerows(records)
