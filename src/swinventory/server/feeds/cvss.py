"""CVSS 3 벡터의 기본 점수. OSV 공지는 벡터만 싣고 점수는 싣지 않는다."""
from __future__ import annotations

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44}, "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62}, "S": {"U": 0.0, "C": 1.0}, **{key: {"H": 0.56, "L": 0.22, "N": 0.0} for key in ("C", "I", "A")},
}
_PRIVILEGES_BEYOND_SCOPE = {"N": 0.85, "L": 0.68, "H": 0.5}
_SEVERITIES = ((9.0, "CRITICAL"), (7.0, "HIGH"), (4.0, "MEDIUM"), (0.1, "LOW"))


def base_score(vector: str) -> float | None:
    """CVSS 3.1 명세 7.1절의 식. CVSS 3.0 과 3.1 의 기본 점수가 아니거나 항목이 빠졌으면 None."""
    prefix, _, rest = vector.partition("/")
    given = dict(item.split(":", 1) for item in rest.split("/") if ":" in item)
    if prefix not in ("CVSS:3.0", "CVSS:3.1") or any(given.get(key) not in weights for key, weights in _WEIGHTS.items()):
        return None
    weight = {key: weights[given[key]] for key, weights in _WEIGHTS.items()}
    beyond_scope = given["S"] == "C"
    exposed = 1 - (1 - weight["C"]) * (1 - weight["I"]) * (1 - weight["A"])
    impact = 7.52 * (exposed - 0.029) - 3.25 * (exposed - 0.02) ** 15 if beyond_scope else 6.42 * exposed
    if impact <= 0:
        return 0.0
    privileges = _PRIVILEGES_BEYOND_SCOPE[given["PR"]] if beyond_scope else weight["PR"]
    exploitability = 8.22 * weight["AV"] * weight["AC"] * privileges * weight["UI"]
    return _round_up(min((impact + exploitability) * (1.08 if beyond_scope else 1), 10))


def severity(score: float) -> str:
    return next((name for floor, name in _SEVERITIES if score >= floor), "NONE")


def _round_up(value: float) -> float:
    """소수 첫째 자리로 올린다. 4.000000001 이 4.1 이 되지 않게 명세가 정한 방식이다."""
    scaled = round(value * 100_000)
    return (scaled if scaled % 10_000 == 0 else (scaled // 10_000 + 1) * 10_000) / 100_000
