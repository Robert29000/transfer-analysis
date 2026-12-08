"""Validate and normalize one raw transfer record."""
import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation

# Decimal SI units and explicitly labeled binary units.
UNITS = {"B": 1, "BYTE": 1, "BYTES": 1, "KB": 1000, "MB": 10**6,
         "GB": 10**9, "TB": 10**12, "KIB": 1024, "MIB": 1024**2,
         "GIB": 1024**3, "TIB": 1024**4}
MAX_EXACT = 2**53 - 1  # awk uses double precision


def parse_timestamp(value):
    value = value.strip()
    if re.fullmatch(r"[+-]?\d+", value):
        seconds = int(value)
        datetime.fromtimestamp(seconds, timezone.utc)
        return seconds
    # ISO 8601, including space-separated date/time; naive dates treated as UTC.
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    seconds = dt.timestamp()
    if not seconds.is_integer():
        raise ValueError("fractional timestamps are unsupported")
    return int(seconds)


def parse_size(value, default_unit="B"):
    value = value.strip()
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([A-Za-z]+)?", value)
    if not match:
        raise ValueError("invalid or negative size")
    number, unit = match.groups()
    unit = (unit or default_unit).upper()
    if unit not in UNITS:
        raise ValueError("unknown size unit")
    try:
        size = Decimal(number) * UNITS[unit]
        if size != size.to_integral_value() or not 0 <= size <= MAX_EXACT:
            raise ValueError("size must be an exact nonnegative byte count")
        return int(size)
    except InvalidOperation as exc:
        raise ValueError("invalid size") from exc


def validate_record(row, columns, record_id, default_unit="B"):
    """Return canonical record; raise ValueError for a broken row."""
    if len(row) != len(columns["header"]):
        raise ValueError("wrong column count")
    def get(name):
        return row[columns[name]].strip()
    src, dst = get("source"), get("destination")
    if not src or not dst or any(ord(c) < 32 or ord(c) == 127 for c in src + dst):
        raise ValueError("empty or invalid source/destination")
    try:
        timestamp = parse_timestamp(get("timestamp"))
        size = parse_size(get("size"), default_unit)
    except (ValueError, OverflowError, OSError) as exc:
        raise ValueError(str(exc)) from exc
    return {"id": record_id, "timestamp": timestamp, "source": src,
            "destination": dst, "size_bytes": size}
