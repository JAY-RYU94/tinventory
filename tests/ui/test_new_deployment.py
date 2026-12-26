"""화면을 열어 본 브라우저도 새로 배포한 화면을 다음 접속에서 바로 쓴다."""
import os
import shutil
from datetime import datetime, timedelta, timezone

import pytest

from tests.ui.browser import settle  # 먼저 가져와야 playwright 가 없는 환경에서 모듈이 건너뛰어진다
from playwright.sync_api import expect
from swinventory.server import app as server_app
from swinventory.server.repo.sql import SqlInventoryRepository
from tests.ui.site import RD, serving

LOADED_SHEETS_JS = """() => {
  const sheets = [];
  (function walk(list) {
    for (const sheet of list) {
      sheets.push(new URL(sheet.href).pathname);
      walk([...sheet.cssRules].map((rule) => rule.styleSheet).filter(Boolean));
    }
  })(document.styleSheets);
  return sheets;
}"""


def marker(path: str) -> str:
    return "--deployed" + path.replace("/", "-").replace(".", "-")


@pytest.fixture
def deployed(tmp_path, monkeypatch):
    """화면 파일의 사본으로 띄운 서버. 고친 지 오래된 파일이라야 캐시 규칙이 없을 때 브라우저가 묻지 않고 다시 쓴다."""
    web = tmp_path / "web"
    shutil.copytree(server_app.WEB_DIR, web)
    long_ago = (datetime.now(timezone.utc) - timedelta(days=30)).timestamp()
    for file in web.rglob("*"):
        os.utime(file, (long_ago, long_ago))
    monkeypatch.setattr(server_app, "WEB_DIR", web)
    repo = SqlInventoryRepository.from_url(f"sqlite:///{tmp_path / 'deploy.db'}")
    with serving(server_app.create_app(repo, server_app.ApiSettings(read_tokens=(RD,)), env={"SWINV_JWT_SECRET": "k" * 40})) as base:
        yield web, base


def deploy_new_files(web, sheets: list[str]) -> None:
    page = (web / "index.html").read_text(encoding="utf-8")
    (web / "index.html").write_text(page.replace("<html ", '<html data-deployed="new" '), encoding="utf-8")
    script = (web / "frontend.js").read_text(encoding="utf-8")
    (web / "frontend.js").write_text(f'{script}\nglobalThis.deployedScript = "new";\n', encoding="utf-8")
    for sheet in sheets:
        file = web / sheet.lstrip("/")
        file.write_text(f"{file.read_text(encoding='utf-8')}\n:root {{ {marker(sheet)}: new; }}\n", encoding="utf-8")


@pytest.mark.parametrize("visit", ["reload", "new_tab"])
def test_the_next_visit_uses_every_newly_deployed_file(deployed, make_page, visit):
    web, base = deployed
    page = make_page(RD)
    page.goto(f"{base}/#/overview")
    settle(page)
    sheets = page.evaluate(LOADED_SHEETS_JS)
    assert {"/style.css", "/tokens.css", "/components.css", "/table.css"} <= set(sheets)

    deploy_new_files(web, sheets)
    if visit == "reload":
        page.reload()
    else:
        page = page.context.new_page()
        page.goto(f"{base}/#/overview")
    settle(page)
    expect(page.locator("html")).to_have_attribute("data-deployed", "new")
    assert page.evaluate("() => globalThis.deployedScript") == "new"
    fresh = page.evaluate("(names) => names.filter((name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim() === 'new')",
                          [marker(sheet) for sheet in sheets])
    assert fresh == [marker(sheet) for sheet in sheets]
