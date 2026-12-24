"""swinventory-server CLI. 명령은 commands/ 패키지가 정의한다.

    python -m swinventory.server serve [--host 0.0.0.0 --port 8000 --ssl-certfile C --ssl-keyfile K]
    python -m swinventory.server prune --snapshot-days 90 --event-days 365 [--host-days 180]
    python -m swinventory.server sync-feeds [--only kev,nvd,osv]

종료 코드: 0 성공 · 1 실행 실패 · 2 설정/인자 오류
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from datetime import datetime, timezone
from typing import Callable, Mapping, Sequence

from swinventory.server.commands import COMMANDS, CommandContext, CommandError
from swinventory.server.commands.base import USAGE
from swinventory.server.config import ConfigError
from swinventory.server.repo.base import InventoryRepository


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="swinventory-server")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in COMMANDS:
        one = sub.add_parser(command.name, help=command.help)
        command.configure(one)
        one.set_defaults(handler=command)
    return parser


def _uvicorn_run(app, **kwargs) -> None:  # noqa: ANN001
    import uvicorn  # noqa: PLC0415 - 서버 extras 에만 있다

    uvicorn.run(app, **kwargs)


def main(
    argv: Sequence[str] | None = None, *, repo: InventoryRepository | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    run: Callable[..., None] = _uvicorn_run, env: Mapping[str, str] | None = None,
) -> int:
    args = _parser().parse_args(list(sys.argv[1:] if argv is None else argv))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)
    logging.getLogger("httpx").setLevel(logging.WARNING)  # 요청마다 한 줄씩 남겨, 공지 수천 건을 받으면 다른 기록이 묻힌다
    context = CommandContext(env=os.environ if env is None else env, now=now, run_server=run, repo=repo)
    try:
        return args.handler.run(args, context)
    except (CommandError, ConfigError) as exc:
        print(exc, file=sys.stderr)
        return USAGE


if __name__ == "__main__":
    raise SystemExit(main())
