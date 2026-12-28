"""README 의 API 표와 실제 라우트가 어긋나지 않는지 본다. 라우트를 더하거나 없애면 표도 고쳐야 통과한다."""
import re
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from swinventory.server.app import ApiSettings, create_app
from tests.server.access import api_routes

README = Path(__file__).resolve().parents[2] / "README.md"
ROW = re.compile(r"^\| ((?:GET|POST|PUT|PATCH|DELETE)(?:, (?:GET|POST|PUT|PATCH|DELETE))*) \| (.+?) \| ", re.M)


def _shape(path: str) -> str:
    return re.sub(r"\{[^}]*\}", "{}", path)


def _documented() -> list[tuple[set[str], set[str]]]:
    """표의 줄마다 (메서드, 경로). 한 줄에 여러 경로를 적으면 메서드는 그 줄의 것 가운데 하나면 된다."""
    return [(set(methods.split(", ")), {_shape(path) for path in re.findall(r"`(/v1/[^`?]*)", cell)})
            for methods, cell in ROW.findall(README.read_text(encoding="utf-8")) if "/v1/" in cell]


def test_the_readme_lists_every_api_route_and_nothing_else(repo):
    app = create_app(repo, ApiSettings(read_tokens=("r" * 16,)))
    routes = {(method, _shape(path)) for method, path in api_routes(app) if path.startswith("/v1/")}
    rows = _documented()
    missing = sorted(f"{method} {path}" for method, path in routes if not any(method in methods and path in paths for methods, paths in rows))
    paths = {path for _, path in routes}
    stale = sorted(f"{', '.join(sorted(methods))} {path}" for methods, listed in rows for path in listed
                   if path not in paths or not any((method, path) in routes for method in methods))
    unused = sorted(f"{method} {sorted(listed)}" for methods, listed in rows for method in methods if not any((method, path) in routes for path in listed))
    assert not (missing or stale or unused), f"README 에 없음: {missing}\n없는 라우트: {stale}\n그 줄의 어느 경로에도 없는 메서드: {unused}"
