"""개요 응답의 조립."""
from datetime import datetime, timezone

import pytest

from swinventory.server.overview import Overview, OverviewSection

NOW = datetime(2026, 11, 5, tzinfo=timezone.utc)


class _Section(OverviewSection):
    def __init__(self, **values):
        self.values = values

    def build(self, now):
        return {**self.values, **({"seen": now} if "a" in self.values else {})}


def test_sections_are_merged_with_one_clock_reading():
    assert Overview([_Section(a=1), _Section(b=2)], lambda: NOW).build() == {"a": 1, "b": 2, "seen": NOW}


def test_two_sections_with_the_same_key_are_a_mistake():
    with pytest.raises(RuntimeError, match="a"):
        Overview([_Section(a=1), _Section(a=2)], lambda: NOW).build()
