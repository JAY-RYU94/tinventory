"""계정 화면 시험이 쓰는 빈 서버. 다중 인증이 필수인 서버는 데모 서버와 따로 띄워야 한다."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from cryptography.fernet import Fernet

from swinventory.server.app import ApiSettings, create_app
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.secrets import SecretBox
from tests.server.access import PASSWORD, TEMPORARY, Phone
from tests.ui.browser import expect
from tests.ui.site import ADM, ING, RD, call, serving
from tests.ui.test_ui_ux import CONTRAST_JS, NAME_CHECK_JS


def now() -> datetime:
    return datetime.now(timezone.utc)


def phone(secret: str) -> Phone:
    """화면에 보인 키를 넣은 인증 앱."""
    return Phone(secret.replace(" ", ""), now)


def heading(page, name: str):
    return page.get_by_role("heading", name=name, exact=True)


def register_app(page, password: str = PASSWORD) -> str:
    """비밀번호를 확인하고 받은, 인증 앱에 직접 입력할 키."""
    page.get_by_label("현재 비밀번호").last.fill(password)
    page.get_by_role("button", name="인증 앱 등록").click()
    return page.locator("dt:text-is('직접 입력할 키') + dd > .mono").inner_text()


def turn_on_mfa(page, password: str = PASSWORD) -> tuple[str, list[str]]:
    """화면을 따라 다중 인증을 켜고 (인증 앱에 넣은 키, 복구 코드)를 준다."""
    secret = register_app(page, password)
    page.get_by_label("인증 코드").fill(phone(secret).code())
    page.get_by_role("button", name="다중 인증 켜기").click()
    codes = page.get_by_role("list", name="복구 코드").get_by_role("listitem")
    expect(codes).to_have_count(10)
    return secret, codes.all_inner_texts()


def keep_recovery_codes(page) -> None:
    page.get_by_label("복구 코드를 안전한 곳에 적어 두었습니다").check()
    page.get_by_role("button", name="계속").click()


def assert_usable(page) -> None:
    """지금 보이는 화면이 가로로 넘치지 않고, 모든 칸과 단추에 이름이 있고, 글자가 읽힌다."""
    widths = page.evaluate("() => [document.documentElement.scrollWidth, document.body.scrollWidth, innerWidth]")
    assert max(widths[:2]) <= widths[2], widths
    names = page.evaluate(NAME_CHECK_JS)
    assert names["bad"] == [] and names["skips"] == [], names
    assert page.evaluate(CONTRAST_JS)["bad"] == []


@dataclass
class AccountSite:
    base: str
    root: Path
    box: SecretBox

    def invite(self, username: str, role: str = "read") -> str:
        """관리자가 TEMPORARY 로 만든, 아직 로그인하지 않은 사용자의 번호."""
        return call(self.base, "/v1/users", method="POST", body={"username": username, "password": TEMPORARY, "role": role})["id"]

    @contextmanager
    def restarted(self, **settings) -> Iterator[str]:
        """같은 DB 와 키로 설정만 바꿔 다시 띄운 서버의 주소."""
        with serving(_app(self.root, self.box, **settings)) as base:
            yield base


def _app(root: Path, box: SecretBox, **settings):
    agents = root / "agents"
    agents.mkdir(exist_ok=True)
    return create_app(SqlInventoryRepository.from_url(f"sqlite:///{root / 'accounts.db'}"),
                      ApiSettings(ingest_tokens=(ING,), read_tokens=(RD,), admin_tokens=(ADM,), **settings),
                      env={"SWINV_JWT_SECRET": "ui-account-secret-" + "x" * 48}, secret_box=box, agent_dir=agents)


@contextmanager
def running_accounts(root: Path, **settings) -> Iterator[AccountSite]:
    box = SecretBox(Fernet.generate_key())
    with serving(_app(root, box, **settings)) as base:
        yield AccountSite(base, root, box)
