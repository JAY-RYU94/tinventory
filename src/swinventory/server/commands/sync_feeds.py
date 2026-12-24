"""취약점 자료를 받고 판정한다. cron 에서 하루에 한 번 실행한다."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Callable

from swinventory.server.audit import SYSTEM
from swinventory.server.commands.base import FAILED, OK, BaseCommand, CommandContext, CommandError
from swinventory.server.config import ServerConfig
from swinventory.server.feeds.fetcher import HttpxJsonFetcher, JsonFetcher, Timer
from swinventory.server.feeds.sync import CHOICES, FeedSyncJob
from swinventory.server.jobs import JobRunner


class SyncFeedsCommand(BaseCommand):
    name = "sync-feeds"
    help = "취약점 자료(CISA KEV·NVD·OSV)를 받고 설치된 소프트웨어를 판정"

    def __init__(self, connect: Callable[[], JsonFetcher] = HttpxJsonFetcher, timer: Timer = Timer()):
        self._connect, self._timer = connect, timer

    def configure(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--only", help=f"쉼표로 구분해 일부만 받는다({','.join(CHOICES)}). 기본은 전부")

    def run(self, args: argparse.Namespace, context: CommandContext) -> int:
        only = [name.strip() for name in args.only.split(",")] if args.only else CHOICES
        if unknown := sorted(set(only) - set(CHOICES)):
            raise CommandError(f"--only 에 쓸 수 없는 이름입니다: {', '.join(unknown)}. 쓸 수 있는 이름은 {', '.join(CHOICES)} 입니다")
        settings = ServerConfig.from_env(context.env).api_settings()
        repo = context.open_repo()
        job = FeedSyncJob(repo, context.now, settings, connect=self._connect, timer=self._timer, only=only)
        result = JobRunner(repo, context.now).run(job, SYSTEM.name)
        if result is None:
            print("취약점 동기화가 이미 실행 중입니다. 새로 시작하지 않았습니다.", file=sys.stderr)
            return OK
        print(json.dumps({"state": result.state, "error": result.error, **result.detail}, ensure_ascii=False))
        return OK if result.state == "ok" else FAILED
