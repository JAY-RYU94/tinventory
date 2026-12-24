"""관리 변경의 감사 기록: 누가, 언제, 어디서, 무엇을 어떻게 바꿨는가.

변경과 같은 트랜잭션에서 쓴다. 변경이 취소되면 기록도 남지 않고, 기록에 실패하면 변경도 취소된다.
값은 호출하는 쪽이 고른 것만 남긴다. 비밀번호·토큰·API 키는 바뀌었다는 사실만 적는다.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Mapping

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


class AuditTrail:
    def __init__(self, repo: AuditRepository, clock: Callable[[], datetime]):
        self._repo = repo
        self._clock = clock

    def write(self, actor: Actor, action: str, target_type: str, target_id: object,
              before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> None:
        """before·after 가 모두 있으면 달라진 항목만 남긴다. 달라진 것이 없으면 기록하지 않는다."""
        if before is not None and after is not None:
            changed = {k for k in {*before, *after} if before.get(k) != after.get(k)}
            if not changed:
                return
            before = {k: v for k, v in before.items() if k in changed}
            after = {k: v for k, v in after.items() if k in changed}
        detail = {name: _bounded(values) for name, values in (("before", before), ("after", after)) if values is not None}
        self._repo.add_audit({
            "occurred_at": normalize_ts(self._clock()), "actor_kind": actor.kind, "actor_id": actor.id,
            "actor_name": actor.name[:200], "address": actor.address[:64], "action": action, "target_type": target_type,
            "target_id": str(target_id)[:512], "detail": json.dumps(detail, ensure_ascii=False, sort_keys=True, default=str)})


@dataclass(frozen=True)
class Recorder:
    """행위자가 정해진 감사 기록기. 변경한 트랜잭션 안에서 부른다."""

    trail: AuditTrail
    actor: Actor

    def __call__(self, action: str, target_type: str, target_id: object, *,
                 before: Mapping[str, Any] | None = None, after: Mapping[str, Any] | None = None) -> None:
        self.trail.write(self.actor, action, target_type, target_id, before, after)
