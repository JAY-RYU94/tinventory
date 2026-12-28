"""보존 기간을 넘긴 이력 정리. 서버의 예약 실행(SWINV_PRUNE_*)을 쓰지 않으면 cron 에서 주기적으로 실행한다."""
from __future__ import annotations

import argparse
import json
import sys

from swinventory.server.audit import SYSTEM
from swinventory.server.commands.base import FAILED, OK, BaseCommand, CommandContext, CommandError
from swinventory.server.jobs import JobRunner
from swinventory.server.retention import PruneJob, Retention


class PruneCommand(BaseCommand):
    name = "prune"
    help = "보존 기간을 넘긴 이력 정리(삭제). 지정한 항목만 지운다"

    def configure(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--snapshot-days", type=float, help="이 일수보다 오래된 스냅샷 기록 삭제")
        parser.add_argument("--event-days", type=float, help="이 일수보다 오래된 변경 이벤트 삭제")
        parser.add_argument("--host-days", type=float, help="이 일수 동안 수집이 없는 호스트와 그 이력 전체 삭제")
        parser.add_argument("--token-days", type=float, help="만료되거나 회수된 지 이 일수가 지난 API 토큰의 행 삭제(감사 기록은 남는다)")

    def run(self, args: argparse.Namespace, context: CommandContext) -> int:
        try:
            keep = Retention(args.snapshot_days, args.event_days, args.host_days, args.token_days)
        except ValueError as exc:
            raise CommandError(str(exc)) from None
        if not keep:
            raise CommandError("--snapshot-days, --event-days, --host-days, --token-days 중 하나 이상을 지정해야 한다(기본값으로 지우지 않는다)")
        repo = context.open_repo()
        result = JobRunner(repo, context.now).run(PruneJob(repo, context.now, keep), SYSTEM.name)
        if result is None:
            print("보존 기간 정리가 이미 실행 중입니다. 새로 시작하지 않았습니다.", file=sys.stderr)
            return OK
        if result.state != "ok":
            print(f"보존 기간 정리에 실패했습니다. {result.error}", file=sys.stderr)
            return FAILED
        print(json.dumps(result.detail))
        return OK
