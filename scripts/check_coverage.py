#!/usr/bin/env python3
"""커버리지 기준을 확인한다. 전체 비율만 보면 시험이 한 번도 부르지 않은 기능이 묻히므로 파일과 함수 단위로도 본다.

    python -m pytest --cov --cov-report=json
    python scripts/check_coverage.py coverage.json
"""
from __future__ import annotations

import json
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Mapping

# 시험 환경에서 실행할 수 없는 코드만 적는다. "파일" 또는 "파일:함수(클래스)" → 이유
EXEMPT: Mapping[str, str] = {
    "src/swinventory/agent/runtime/registry.py": "Windows 레지스트리",
    "src/swinventory/server/repo/migrations/m0001_initial_upgrades.py:WidenFeedCursor.apply": "PostgreSQL 에서만 할 일이 있다. PostgreSQL 시험이 확인한다",
}


@dataclass(frozen=True)
class Region:
    """파일이나 함수 하나의 실행 결과."""
    name: str
    statements: int
    covered: int

    @property
    def percent(self) -> float:
        return 100.0 * self.covered / self.statements if self.statements else 100.0


@dataclass(frozen=True)
class Report:
    files: tuple[Region, ...]
    functions: tuple[Region, ...]

    @classmethod
    def load(cls, data: Mapping) -> "Report":
        files, functions = [], []
        for path, entry in data["files"].items():
            if path not in EXEMPT:
                files.append(cls._region(path, entry["summary"]))
                functions += [cls._region(f"{path}:{name}", part["summary"]) for name, part in entry["functions"].items() if name]
        return cls(tuple(files), tuple(f for f in functions if not any(f.name == e or f.name.startswith(e + ".") for e in EXEMPT)))

    @staticmethod
    def _region(name: str, summary: Mapping) -> Region:
        return Region(name, summary["num_statements"], summary["covered_lines"])


class CoverageRule(ABC):
    """기준 하나. 새 기준은 이 클래스를 구현해 RULES 에 더한다."""

    def __init__(self, minimum: float):
        self.minimum = minimum

    @abstractmethod
    def regions(self, report: Report) -> Iterator[Region]:
        """이 기준으로 재는 단위."""

    def violations(self, report: Report) -> Iterator[str]:
        for region in self.regions(report):
            if region.percent < self.minimum:
                yield f"{region.name}: {region.percent:.0f}% (기준 {self.minimum:.0f}%, {region.statements}줄 중 {region.covered}줄 실행)"


class TotalRule(CoverageRule):
    def regions(self, report: Report) -> Iterator[Region]:
        yield Region("전체", sum(f.statements for f in report.files), sum(f.covered for f in report.files))


class FileRule(CoverageRule):
    def regions(self, report: Report) -> Iterator[Region]:
        yield from report.files


class FunctionRule(CoverageRule):
    """짧은 함수는 한 줄 차이로 비율이 크게 흔들리므로 일정 크기 이상만 본다."""

    def __init__(self, minimum: float, *, statements: int):
        super().__init__(minimum)
        self.statements = statements

    def regions(self, report: Report) -> Iterator[Region]:
        yield from (f for f in report.functions if f.statements >= self.statements)


RULES: tuple[CoverageRule, ...] = (TotalRule(90), FileRule(80), FunctionRule(60, statements=5))


def check(data: Mapping, rules: tuple[CoverageRule, ...] = RULES) -> list[str]:
    report = Report.load(data)
    return [message for rule in rules for message in rule.violations(report)]


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("사용법: python scripts/check_coverage.py <coverage.json>", file=sys.stderr)
        return 2
    problems = check(json.loads(Path(argv[0]).read_text(encoding="utf-8")))
    for problem in problems:
        print(problem)
    print(f"커버리지 기준 미달 {len(problems)}건" if problems else "커버리지 기준 통과")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
