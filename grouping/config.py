"""Configuration shared by the Python and Bash modules."""
from dataclasses import dataclass
import time

INCIDENT_TYPES = ("single_large", "sustained", "split", "blocklisted")


@dataclass(frozen=True)
class Config:
    large_bytes: int = 1_000_000_000
    repeated_bytes: int = 30_000_000
    min_count: int = 3
    window_seconds: int = 600
    merge_gap_seconds: int = 600
    start_time: int = 0
    end_time: int = 0
    timeline_seconds: int = 600
    incident_types: tuple[str, ...] = INCIDENT_TYPES
    split_part_bytes: int = 30_000_000
    split_total_bytes: int = 50_000_000
    split_min_count: int = 10
    split_window_seconds: int = 300

    def __post_init__(self):
        numeric_fields = ("large_bytes", "repeated_bytes", "min_count", "window_seconds", "merge_gap_seconds",
                          "timeline_seconds", "split_part_bytes", "split_total_bytes", "split_min_count",
                          "split_window_seconds")
        for name in numeric_fields:
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise ValueError(f"{name} must be a nonnegative integer")
        if self.min_count < 1 or self.window_seconds < 1 or self.timeline_seconds < 1:
            raise ValueError("min_count, window_seconds and timeline_seconds must be positive")
        if min(self.split_part_bytes, self.split_min_count, self.split_window_seconds) < 1:
            raise ValueError("split_part_bytes, split_min_count and split_window_seconds must be positive")
        if max(getattr(self, name) for name in numeric_fields) > 2**53 - 1:
            raise ValueError("Configuration exceeds exact integer range of awk")
        if not self.incident_types or any(kind not in INCIDENT_TYPES for kind in self.incident_types):
            raise ValueError(f"incident_types must contain one or more of: {', '.join(INCIDENT_TYPES)}")

        if self.start_time !=0 or self.end_time != 0:
            if self.end_time != 0 and self.start_time >= self.end_time:
                raise ValueError("start_time must be less than end_time")
            if self.start_time < 0 or self.end_time < 0:
                raise ValueError("start_time and end_time must be non-negative")
            if self.end_time > int(time.time()):
                raise ValueError("end_time must be in the past")
            if self.start_time > int(time.time()):
                raise ValueError("start_time must be in the past")
