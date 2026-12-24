"""보존 기간을 넘긴 이력 정리. cron 에서 주기적으로 실행한다."""
from __future__ import annotations

import argparse
import json
from datetime import timedelta

from swinventory.server.commands.base import OK, BaseCommand, CommandContext, CommandError
from swinventory.server.timeutil import normalize_ts


class PruneCommand(BaseCommand):
    name = "prune"
    help = "보존 기간을 넘긴 이력 정리(삭제). 지정한 항목만 지운다"

    def configure(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--snapshot-days", type=float, help="이 일수보다 오래된 스냅샷 기록 삭제")
        parser.add_argument("--event-days", type=float, help="이 일수보다 오래된 변경 이벤트 삭제")
        parser.add_argument("--host-days", type=float, help="이 일수 동안 수집이 없는 호스트와 그 이력 전체 삭제")

    def run(self, args: argparse.Namespace, context: CommandContext) -> int:
        days = {"snapshots_before": args.snapshot_days, "events_before": args.event_days, "hosts_before": args.host_days}
        if all(v is None for v in days.values()):
            raise CommandError("--snapshot-days, --event-days, --host-days 중 하나 이상을 지정해야 한다(기본값으로 지우지 않는다)")
        if any(v is not None and v < 0 for v in days.values()):
            raise CommandError("일수는 0 이상이어야 한다")
        repo, current = context.open_repo(), context.now()
        cutoffs = {k: (normalize_ts(current - timedelta(days=v)) if v is not None else None) for k, v in days.items()}
        print(json.dumps(repo.prune(normalize_ts(current), **cutoffs)))
        return OK
