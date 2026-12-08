"""Configuration shared by the Python and Bash modules."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    large_bytes: int = 1_000_000_000
    repeated_bytes: int = 30_000_000
    min_count: int = 3
    window_seconds: int = 600
    merge_gap_seconds: int = 600

    def __post_init__(self):
        for name in ("large_bytes", "repeated_bytes", "min_count", "window_seconds", "merge_gap_seconds"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise ValueError(f"{name} must be a nonnegative integer")
        if self.min_count < 1 or self.window_seconds < 1:
            raise ValueError("min_count and window_seconds must be positive")
        if max(self.large_bytes, self.repeated_bytes, self.merge_gap_seconds, self.window_seconds) > 2**53 - 1:
            raise ValueError("Configuration exceeds exact integer range of awk")
