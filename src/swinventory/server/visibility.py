"""요청별 인벤토리 범위. None은 전체, 빈 집합은 미할당이다."""
from contextvars import ContextVar

HostScope = frozenset[str] | None
host_scope: ContextVar[HostScope] = ContextVar("host_scope", default=None)
