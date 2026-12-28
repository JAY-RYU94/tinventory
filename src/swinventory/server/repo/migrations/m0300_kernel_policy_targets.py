"""커널 하한선의 규칙을 OS 버전까지 적는 새 형식으로 옮긴다."""
from __future__ import annotations

import json
import re

from sqlalchemy import Connection, column, select, table, update

from swinventory.server.repo.migrations.base import Migration


class KernelPolicyTargets(Migration):
    """숫자 앞에 글자가 붙은 하한선(v5.15)도 저장되던 때가 있다. 그대로 두면 새 검사에 걸려 정책 전체가 없는 것이 된다."""

    version = 300
    name = "커널 하한선의 대상을 OS 와 버전으로 변경"

    def apply(self, conn: Connection) -> None:
        settings = table("app_settings", column("key"), column("value"))
        policy = settings.c.key == "kernel_policy"
        saved = conn.execute(select(settings.c.value).where(policy)).scalar()
        try:
            rules = [{"os": rule["os_family"], "min_kernel": re.search(r"\d[0-9A-Za-z._+~-]*$", rule["min_kernel"])[0]} for rule in json.loads(saved)["rules"]]
        except (ValueError, KeyError, TypeError):  # 저장한 적이 없거나, 이미 옮겼거나, 손상된 값
            return
        conn.execute(update(settings).where(policy).values(value=json.dumps({"rules": rules})))
