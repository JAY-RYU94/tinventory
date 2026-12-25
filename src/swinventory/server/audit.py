"""관리 변경의 감사 기록: 누가, 언제, 어디서, 무엇을 어떻게 바꿨는가.

변경과 같은 트랜잭션에서 쓴다. 변경이 취소되면 기록도 남지 않고, 기록에 실패하면 변경도 취소된다.
값은 호출하는 쪽이 고른 것만 남긴다. 비밀번호·토큰·API 키는 바뀌었다는 사실만 적는다.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Iterable, Mapping, NamedTuple

from swinventory.server.repo.audit import AuditRepository
from swinventory.server.timeutil import normalize_ts

_MAX_TEXT = 500    # 값 하나
_MAX_ITEMS = 200   # 목록·사전의 항목 수


@dataclass(frozen=True)
class Actor:
    kind: str       # session(사람) | api(발급한 토큰) | static(환경변수 토큰) | system(명령줄·예약 작업)
    id: str | None
    name: str
    address: str = ""


SYSTEM = Actor("system", None, "서버 명령")


class AuditedChange(NamedTuple):
    """before·after 가 모두 있으면 달라진 항목만 남긴다. 달라진 것이 없으면 기록하지 않는다."""

    action: str
    target_type: str
    target_id: object
    before: Mapping[str, Any] | None = None
    after: Mapping[str, Any] | None = None


def _bounded(value: Any) -> Any:
    """기록 하나가 무한히 커지지 않게 자른다. 자른 사실은 값에 남긴다."""
    if isinstance(value, str):
        text = "".join(ch for ch in value if ch == "\n" or (ch >= " " and ch != "\x7f"))
        return text if len(text) <= _MAX_TEXT else f"{text[:_MAX_TEXT]}…({len(text)}자)"
    if isinstance(value, Mapping):
        kept = {str(k): _bounded(v) for k, v in list(value.items())[:_MAX_ITEMS]}
        return kept if len(value) <= _MAX_ITEMS else {**kept, "…": f"외 {len(value) - _MAX_ITEMS}개"}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = sorted(value) if isinstance(value, (set, frozenset)) else list(value)
        kept_items = [_bounded(v) for v in items[:_MAX_ITEMS]]
        return kept_items if len(items) <= _MAX_ITEMS else [*kept_items, f"외 {len(items) - _MAX_ITEMS}개"]
    return value


def _changed_items(old: Any, new: Any) -> tuple[Any, Any]:
    """긴 목록끼리는 달라진 것만 남긴다. 저마다 앞에서부터 자르면 정작 바뀐 것이 잘려 나간다."""
    if not (isinstance(old, list) and isinstance(new, list)) or max(len(old), len(new)) <= _MAX_ITEMS:
        return old, new
    before, after = ({repr(item): item for item in items} for items in (old, new))
    kept = len(before.keys() & after.keys())
    same = [f"그대로 {kept}개"] if kept else []
    return [*same, *(before[key] for key in before if key not in after)], [*same, *(after[key] for key in after if key not in before)]


class AuditTrail:
    def __init__(self, repo: AuditRepository, clock: Callable[[], datetime]):
        self._repo = repo
        self._clock = clock

    def write(self, actor: Actor, *changes: AuditedChange) -> None:
        if entries := [entry for change in changes if (entry := self._entry(actor, change))]:
            self._repo.add_audit(entries)

    def _entry(self, actor: Actor, change: AuditedChange) -> dict[str, Any] | None:
        before, after = change.before, change.after
        if before is not None and after is not None:
            changed = {k for k in {*before, *after} if before.get(k) != after.get(k)}
            if not changed:
                return None
            pairs = {k: _changed_items(before.get(k), after.get(k)) for k in changed}
            before = {k: pairs[k][0] for k in before if k in changed}
            after = {k: pairs[k][1] for k in after if k in changed}
        detail = {name: _bounded(values) for name, values in (("before", before), ("after", after)) if values is not None}
        return {
            "occurred_at": normalize_ts(self._clock()), "actor_kind": actor.kind, "actor_id": actor.id,
            "actor_name": actor.name[:200], "address": actor.address[:64], "action": change.action, "target_type": change.target_type,
            "target_id": str(change.target_id)[:512], "detail": json.dumps(detail, ensure_ascii=False, sort_keys=True, default=str)}


@dataclass(frozen=True)
class Recorder:
    """행위자가 정해진 감사 기록기. 변경한 트랜잭션 안에서 부른다."""

    trail: AuditTrail
    actor: Actor

    def __call__(self, action: str, target_type: str, target_id: object, *,
                 before: Mapping[str, Any] | None = None, after: Mapping[str, Any] | None = None) -> None:
        self.trail.write(self.actor, AuditedChange(action, target_type, target_id, before, after))

    def many(self, changes: Iterable[AuditedChange]) -> None:
        """여러 대상을 함께 바꿨을 때. 한 번에 저장해 트랜잭션을 짧게 유지한다."""
        self.trail.write(self.actor, *changes)
