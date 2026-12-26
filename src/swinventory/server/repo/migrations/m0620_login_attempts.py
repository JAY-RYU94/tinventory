"""로그인 실패의 기록."""
from __future__ import annotations

from sqlalchemy import Connection, text

from swinventory.server.repo.migrations.base import Migration


class ForgetUnkeyedLoginFailures(Migration):
    """예전에는 접속 주소와 ID 를 키 없는 해시로 적어, DB 만 얻은 사람이 후보를 넣어 보며 되찾을 수 있었다.
    이제 키를 섞으므로 옛 행은 횟수로 세지 않는다. 두면 다음에 누가 로그인에 실패할 때까지 남는다."""

    version, name = 620, "키 없이 적은 로그인 실패를 지움"

    def apply(self, conn: Connection) -> None:
        conn.execute(text("DELETE FROM login_attempts"))
