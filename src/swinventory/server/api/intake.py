"""수집 항목을 관대하게 받는 공통 규칙.

항목 하나가 틀렸다고 스냅샷을 거절하면 그 서버는 고칠 때까지 갱신되지 않는다. 그래서 항목마다 그대로 받거나, 고쳐 받거나, 버리고
그 수를 수집기별로 세어 화면에 알린다.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from enum import Enum, auto
from typing import Annotated, Any, Callable, Iterable, Self

from annotated_types import MaxLen
from pydantic import BaseModel, Field, StringConstraints, ValidationError

# NUL 과 짝 없는 대체 문자는 DB 에 저장할 수 없고, 다른 제어문자는 화면·CSV·AI 프롬프트에서 위험하다. 탭·개행·CR 은 오류 문구에 쓰인다.
_CONTROLS = r"\x00-\x08\x0b\x0c\x0e-\x1f\x7f"
_UNSTORABLE = re.compile(rf"[{_CONTROLS}\ud800-\udfff]")


def has_control(text: str) -> bool:
    return bool(_UNSTORABLE.search(text))


def strip_controls(value: Any) -> Any:
    if isinstance(value, str):
        return _UNSTORABLE.sub("", value)
    if isinstance(value, list):
        return [strip_controls(v) for v in value]
    if isinstance(value, dict):
        return {strip_controls(k): strip_controls(v) for k, v in value.items()}
    return value


def clean_text(value: Any) -> str:
    """저장할 수 있는 글자만 남긴 값. 문자열이 아니면 빈 문자열."""
    return strip_controls(value) if isinstance(value, str) else ""


_STORABLE = rf"^[^{_CONTROLS}]*$"  # 짝 없는 대체 문자는 pydantic 이 이 검사 전에 거른다
Text = Annotated[str, Field(pattern=_STORABLE)]
Trimmed = Annotated[str, StringConstraints(strip_whitespace=True, pattern=_STORABLE)]


class Mend(Enum):
    """규칙에 맞지 않는 값을 고치는 방법. 표시가 없는 필드는 항목을 식별하므로, 틀리면 항목을 버린다."""

    CUT = auto()      # 설명: 앞부분만 남긴다
    BLANK = auto()    # 잘리면 다른 것을 가리키는 값: 비운다
    DEFAULT = auto()  # 서버가 모르는 종류: 기본값으로 본다. 에이전트가 새 값을 먼저 보낼 수 있어 세지 않는다


@dataclass
class Tally:
    """수집기 하나에서 버리거나 고친 수."""

    dropped: int = 0
    overflow: int = 0
    mended: int = 0
    nested: int = 0  # 항목에 딸린 목록에서 지금까지 받은 수

    @property
    def lost(self) -> int:
        return self.dropped + self.overflow

    def notice(self) -> str:
        parts = ((self.dropped, "길이나 형식이 맞지 않는 항목 {:,}건을 버렸습니다."), (self.overflow, "한 번에 받는 상한을 넘은 {:,}건을 버렸습니다."),
                 (self.mended, "길이나 형식이 맞지 않는 값 {:,}건을 줄이거나 비웠습니다."))
        return " ".join(text.format(count) for count, text in parts if count)


class Item(BaseModel):
    """수집 항목 하나. 필드의 제약이 받는 규칙이고, 붙은 Mend 가 규칙에 맞지 않을 때의 처리다."""

    @classmethod
    def normalized(cls, raw: dict[str, Any], tally: Tally) -> dict[str, Any]:
        """검증하기 전에 표기를 통일하고 딸린 목록을 정리한다."""
        return raw

    @classmethod
    def accept(cls, raw: Any, tally: Tally) -> Self | None:
        """받을 수 없으면 None. 버리거나 고친 것은 tally 에 센다."""
        item = cls._read(raw, tally) if isinstance(raw, dict) else None
        tally.dropped += item is None
        return item

    @classmethod
    def accept_all(cls, entries: Iterable[Any], tally_of: Callable[[Any], Tally]) -> list[Self]:
        accepted = (cls.accept(entry, tally_of(entry)) for entry in entries)
        return [item for item in accepted if item is not None]

    @classmethod
    def _read(cls, raw: dict[str, Any], tally: Tally) -> Self | None:
        given = {name: clean_text(value) if isinstance(value, str) else value
                 for name in cls.model_fields if (value := raw.get(name)) is not None}
        values = cls.normalized(given, tally)
        try:
            return cls.model_validate(values)
        except ValidationError as exc:
            errors = exc.errors(include_url=False, include_context=False, include_input=False)
        wrong = {error["loc"][0] for error in errors if error["loc"]}
        try:
            item = cls.model_validate({**values, **{name: cls._mended(name, values.get(name)) for name in wrong}})
        except ValidationError:
            return None
        tally.mended += sum(Mend.DEFAULT not in cls.model_fields[name].metadata for name in wrong)
        return item

    @classmethod
    def _mended(cls, name: str, value: Any) -> Any:
        """고친 값. 고칠 수 없으면 받은 그대로 돌려주어 다시 검증에 걸리게 한다."""
        field = cls.model_fields[name]
        if Mend.CUT in field.metadata and isinstance(value, str):
            return value[:next(rule.max_length for rule in field.metadata if isinstance(rule, MaxLen))]
        if field.is_required() or not any(isinstance(rule, Mend) for rule in field.metadata):
            return value
        return field.default


def usable(raw: Any, read: Callable[[str], str | None], limit: int, tally: Tally) -> list[str]:
    """항목에 딸린 문자열 목록에서 쓸 수 있는 값만 남긴다. read 는 못 쓰는 값에 None 을 돌려준다.

    limit 은 항목 하나가 아니라 수집기 전체의 상한이다. 항목을 여러 개로 나눠 상한을 넘기지 못하게 한다.
    """
    values = raw if isinstance(raw, list) else [] if raw is None else [None]
    found = [read(clean_text(value)) if isinstance(value, str) else None for value in values]
    fit = [value for value in found if value is not None]
    kept = fit[:max(0, limit - tally.nested)]
    tally.dropped += len(found) - len(fit)
    tally.overflow += len(fit) - len(kept)
    tally.nested += len(kept)
    return kept


class Intake:
    """스냅샷 한 건을 받는 동안 수집기별로 받은 것과 잃은 것을 기억한다."""

    def __init__(self) -> None:
        self.tallies: defaultdict[str, Tally] = defaultdict(Tally)
        self.stored: set[str] = set()  # 항목을 하나라도 받은 수집기

    def one(self, item: type[Item], raw: Any, collector: str) -> Any:
        """null 은 보내지 않은 것이다."""
        return next(iter(self.many(item, [raw], 1, lambda _: collector)), None) if raw is not None else None

    def many(self, item: type[Item], raw: Any, limit: int, collector_of: Callable[[Any], str]) -> list[Any]:
        """목록이 아닌 값은 못 쓰는 항목 하나로 본다. 그래야 '비어 있음'이 아니라 실패가 된다."""
        entries = raw if isinstance(raw, list) else [raw]
        accepted = item.accept_all(entries[:limit], lambda entry: self.tallies[collector_of(entry)])
        for entry in entries[limit:]:
            self.tallies[collector_of(entry)].overflow += 1
        self.stored.update(map(collector_of, accepted))
        return accepted

    def truncated(self) -> frozenset[str]:
        return frozenset(name for name, tally in self.tallies.items() if tally.overflow)


# 수집기마다 신선도 행이 하나 생기고 사유는 호스트 목록에 실린다. 토큰 하나로 목록 전체를 무겁게 만들 수 없게 묶는다.
MAX_COLLECTORS = 64
MAX_COLLECTOR_NAME = 64
MAX_REASON = 500


def collector_names(raw: Any) -> list[str]:
    names = dict.fromkeys(map(clean_text, raw)) if isinstance(raw, list) else {}
    return [name for name in names if 0 < len(name) <= MAX_COLLECTOR_NAME][:MAX_COLLECTORS]


def collector_reasons(raw: Any) -> dict[str, str]:
    reasons = {clean_text(name): clean_text(reason)[:MAX_REASON] for name, reason in raw.items()} if isinstance(raw, dict) else {}
    return {name: reasons[name] for name in collector_names(list(reasons))}
