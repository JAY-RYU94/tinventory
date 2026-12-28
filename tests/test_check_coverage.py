"""CI 의 커버리지 기준 — 시험이 부르지 않는 함수가 큰 파일 속에 묻혀 지나가지 않는지."""
import json

import pytest

from scripts.check_coverage import FileRule, FunctionRule, TotalRule, check, main


def _entry(statements, covered, functions=()):
    def summary(total, done):
        return {"summary": {"num_statements": total, "covered_lines": done}}
    return {**summary(statements, covered), "functions": {"": summary(1, 1), **{name: summary(*size) for name, *size in functions}}}


def _report(**files):
    return {"files": {f"src/{name}.py": entry for name, entry in files.items()}}


def test_a_function_that_never_runs_is_reported_even_in_a_well_covered_file():
    report = _report(vulnerabilities=_entry(1000, 950, [("match_products", 40, 0), ("sync", 100, 100)]))
    assert check(report, (TotalRule(90), FileRule(80), FunctionRule(60, statements=5))) == ["src/vulnerabilities.py:match_products: 0% (기준 60%, 40줄 중 0줄 실행)"]


def test_a_new_file_without_tests_is_reported():
    report = _report(old=_entry(1000, 1000), new=_entry(30, 3))
    assert [message.split(":")[0] for message in check(report, (TotalRule(90), FileRule(80)))] == ["src/new.py"]


def test_total_is_weighted_by_size():
    assert check(_report(small=_entry(10, 10), large=_entry(90, 50)), (TotalRule(61),)) == ["전체: 60% (기준 61%, 100줄 중 60줄 실행)"]
    assert check(_report(small=_entry(10, 10), large=_entry(90, 50)), (TotalRule(60),)) == []


def test_short_functions_and_empty_files_are_not_judged():
    assert check(_report(module=_entry(0, 0, [("tiny", 4, 0)]))) == []


def test_only_named_exemptions_are_skipped(monkeypatch):
    monkeypatch.setattr("scripts.check_coverage.EXEMPT", {"src/a.py:Windows": "이유", "src/b.py": "이유"})
    report = _report(a=_entry(100, 100, [("Windows.read", 10, 0), ("WindowsLike.read", 10, 0)]), b=_entry(10, 0, [("f", 10, 0)]))
    assert [message.split(" ")[0] for message in check(report)] == ["src/a.py:WindowsLike.read:"]


@pytest.mark.parametrize("covered, code", [(100, 0), (10, 1)])
def test_exit_code_tells_ci_the_result(tmp_path, capsys, covered, code):
    path = tmp_path / "coverage.json"
    path.write_text(json.dumps(_report(a=_entry(100, covered))), encoding="utf-8")
    assert main([str(path)]) == code
    assert ("통과" in capsys.readouterr().out) == (code == 0)


def test_usage_error_has_its_own_code():
    assert main([]) == 2
