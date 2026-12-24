"""커널 하한선: OS 별 최소 허용 커널. 실행 중인 커널과 비교하며 서버 설정(DB)에 저장한다."""
from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any, NamedTuple

from swinventory.common.versioning import parse_kernel

# 계열은 에이전트가 판정한 값이고, 배포판은 OS 이름의 첫 단어다.
FAMILIES = ("debian", "rhel", "windows")
DISTRIBUTIONS = ("ubuntu", "centos", "rocky", "almalinux", "oracle", "fedora", "amazon")
_TARGET = re.compile(rf"\*|(?:{'|'.join(FAMILIES + DISTRIBUTIONS)})(?::\d+(?:[.r]\d+)*)?", re.ASCII)
_KERNEL = re.compile(r"\d[0-9A-Za-z._+~-]*", re.ASCII)
# 기본 커널과 한 소스에서 나와 번호가 같은 빌드. 나머지 종류(aws, uek, rt …)는 번호를 따로 매긴다고 본다.
_SAME_NUMBERING = frozenset(("generic", "lowlatency", "cloud", "debug", "16k", "64k"))
SETTING_KEY = "kernel_policy"

Scope = tuple[str, tuple[tuple[int, int], ...], tuple[str, ...]]  # (계열이나 배포판, 버전, 번호를 따로 매기는 커널의 종류)


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class KernelRule:
    os: str          # '*', 'rhel', 'rhel:8', 'ubuntu:22.04', 'windows:2022', 'windows:2012r2'
    min_kernel: str  # `uname -r` 형식. '5.15.0-1050-aws' 처럼 종류가 적혀 있으면 그 종류의 커널에만 쓴다

    @property
    def scope(self) -> Scope:
        name, _, version = self.os.partition(":")
        return name, _version(version), _variant(self.min_kernel)


class Verdict(NamedTuple):
    rule: str | None = None         # 적용한 규칙의 os. 맞는 규칙이 없으면 None
    min_kernel: str | None = None
    compliant: bool | None = None   # None 은 판정하지 않음


class KernelPolicy:
    def __init__(self, rules: Iterable[KernelRule] = ()):
        self.rules: tuple[KernelRule, ...] = tuple(rules)
        self._by_scope = {rule.scope: rule for rule in self.rules}

    @property
    def active(self) -> bool:
        return bool(self.rules)

    @classmethod
    def from_dicts(cls, items: Sequence[Mapping[str, str]]) -> KernelPolicy:
        places: dict[Scope, int] = {}
        rules = [KernelRule(item["os"].strip().lower(), item["min_kernel"].strip()) for item in items]
        for place, rule in enumerate(rules, 1):
            if not _TARGET.fullmatch(rule.os):
                raise PolicyError(f"{place}번째 규칙의 OS {rule.os!r} 를 알 수 없습니다. 계열({', '.join(FAMILIES)})이나 배포판({', '.join(DISTRIBUTIONS)}) "
                                  "이름을 적고, 버전을 나누려면 뒤에 붙이세요(예: rhel:8, ubuntu:22.04, windows:2012r2). 나머지 모든 OS 의 기준은 * 로 적습니다.")
            if not _KERNEL.fullmatch(rule.min_kernel):
                raise PolicyError(f"{place}번째 규칙의 최소 커널 {rule.min_kernel!r} 을 읽을 수 없습니다. 서버에서 uname -r 로 보이는 것처럼 숫자로 시작하게 "
                                  "적으세요(예: 5.15.0-100). 클라우드·실시간 커널의 기준에는 그 이름도 붙입니다(예: 5.15.0-1050-aws).")
            first = places.setdefault(rule.scope, place)
            if first != place:
                variant = "-".join(rule.scope[2])
                raise PolicyError(f"{place}번째 규칙은 {first}번째 규칙과 대상이 같습니다({rule.os}{f', {variant} 커널' if variant else ''}). 하나만 남기세요.")
        return cls(rules)

    @classmethod
    def from_json(cls, text: str | None) -> KernelPolicy:
        """저장값이 없거나 손상됐으면 정책 없음(= 아무 호스트도 미달로 표시하지 않음)으로 본다."""
        try:
            return cls.from_dicts(json.loads(text)["rules"]) if text else cls()
        except (ValueError, KeyError, TypeError, AttributeError):
            return cls()

    def to_dicts(self) -> list[dict[str, str]]:
        return [asdict(rule) for rule in self.rules]

    def to_json(self) -> str:
        return json.dumps({"rules": self.to_dicts()})

    def evaluate(self, host: Mapping[str, Any]) -> Verdict:
        """host 는 os_family, os_name, os_version, running 을 담은 행이다."""
        family, running = host["os_family"], host["running"] or ""
        rule = next((self._by_scope[scope] for scope in _scopes(host, _variant(running)) if scope in self._by_scope), None)
        if rule is None:
            return Verdict()
        now, minimum = parse_kernel(running).numbers, parse_kernel(rule.min_kernel).numbers
        # Windows 는 마지막 숫자(UBR)가 없으면 어디까지 패치했는지 모른다.
        unknown = not now or family == "windows" and len(now) < len(minimum) and minimum[:len(now)] == now
        return Verdict(rule.os, rule.min_kernel, None if unknown else now >= minimum)


def _version(text: str) -> tuple[tuple[int, int], ...]:
    """'22.04' 는 ((22, 0), (4, 0)). 2012 R2 는 2012 의 하위 버전이 아니라 빌드 번호가 따로인 OS 라서 ((2012, 2),) 로 읽는다."""
    return tuple((int(number), int(r or 0)) for number, r in re.findall(r"(\d+)(?: ?r(\d+))?", text, re.ASCII))


def _variant(release: str) -> tuple[str, ...]:
    return tuple(word for word in parse_kernel(release).flavor if word not in _SAME_NUMBERING)


def _scopes(host: Mapping[str, Any], variant: tuple[str, ...]) -> Iterator[Scope]:
    """이 호스트에 맞는 규칙의 대상을 자세한 것부터. 버전이 긴 것이 먼저고, 버전이 같으면 배포판이 계열보다 먼저다."""
    family, name = host["os_family"] or "", (host["os_name"] or "").lower()
    # Windows 가 보내는 버전(21H2)은 세대를 나누지 못한다. 이름의 숫자(2022, 2012 R2)로 나눈다.
    version = _version(name if family == "windows" else host["os_version"] or "")
    for length in range(len(version), -1, -1):
        for each in (name.partition(" ")[0], family):
            yield each, version[:length], variant
    yield "*", (), variant


class KernelPolicyStore:
    """정책을 서버 설정(DB)에 저장·조회한다. 요청마다 읽으므로 변경이 즉시 반영된다."""

    def __init__(self, repo, clock):  # noqa: ANN001 - InventoryRepository (순환 import 회피)
        self._repo, self._clock = repo, clock

    def load(self) -> KernelPolicy:
        return KernelPolicy.from_json(self._repo.get_setting(SETTING_KEY))

    def save(self, policy: KernelPolicy) -> None:
        from swinventory.server.timeutil import normalize_ts  # noqa: PLC0415

        self._repo.set_setting(SETTING_KEY, policy.to_json(), normalize_ts(self._clock()))
