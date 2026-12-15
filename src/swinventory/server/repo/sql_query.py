"""목록과 집계에서 공유하는 필터."""
from swinventory.server.visibility import host_scope


def visible_host(column):
    scope = host_scope.get()
    return True if scope is None else column.in_(scope)


def escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
