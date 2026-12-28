"""uvicorn 진입점: uvicorn swinventory.server.main:create_app_from_env --factory --http h11 --no-proxy-headers --no-access-log

환경변수의 이름·기본값·허용 범위는 config.py 의 ServerConfig 가 정의한다.
httptools 는 머리글의 길이를 제한하지 않아 쓰지 않는다. 프록시 뒤의 접속 주소는 앱이 SWINV_TRUSTED_PROXIES 로 정하므로 uvicorn 의 해석은 끈다.
uvicorn 의 접근 로그는 주소의 쿼리까지 적으므로 끈다. 로그의 형식과 접근 로그(logs.py)는 serve 명령이 켠다.
"""
from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from functools import partial
from typing import Callable, Mapping

from fastapi import FastAPI

from swinventory.server.accounts import FirstAdminError
from swinventory.server.accounts.keys import SigningKeys
from swinventory.server.accounts.tokens import TokenRegistry, TokenStatus
from swinventory.server.app import create_app
from swinventory.server.config import ServerConfig
from swinventory.server.feeds.schedule import DailySync
from swinventory.server.feeds.sync import FeedSyncJob
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.repo.sql import SqlInventoryRepository
from swinventory.server.retention import PruneJob
from swinventory.server.scheduler import Planned, Schedule
from swinventory.server.secrets import SecretBox, SecretError, has_key, key_file, unlisted_key_file

log = logging.getLogger("swinventory.server")


def repo_from_env(env: Mapping[str, str] = os.environ, *, statement_timeout_ms: int | None = None, serving: bool = False) -> SqlInventoryRepository:
    """서버를 띄울 때(serving)만 키를 새로 만들고 DB 를 암호화한다. 다른 곳에서 도는 명령이 임시 키로 암호화하면 서버가 그 DB 를 다시는 열지 못한다."""
    config = ServerConfig.from_env(env)
    limit = config.statement_timeout_ms if statement_timeout_ms is None else statement_timeout_ms
    open_with = partial(SqlInventoryRepository.from_url, config.database_url(), statement_timeout_ms=limit, convert=serving)
    if serving and not has_key(env):
        try:
            open_with(box=None).close()  # 이미 암호화된 DB 면 여기서 거절한다. 키를 만든 뒤에 거절하면 그 파일이 진짜 키로 보인다
        except SecretError:
            if not has_key(env):  # 함께 처음 뜬 다른 서버가 그 사이에 키를 만들고 암호화했으면 그 키로 연다
                raise
    return open_with(box=SecretBox.from_env(env, create=serving))


def schedules(config: ServerConfig, repo: InventoryRepository, clock: Callable[[], datetime], feed_sync: FeedSyncJob) -> list[Planned]:
    """지우는 일은 운영자가 기간을 적어야만 한다. 취약점 자료는 화면에서 정한 시각에 받고, 환경변수에 간격을 적으면 그 간격으로 받는다."""
    planned: list[Planned] = []
    if keep := config.retention():
        planned.append(Schedule(PruneJob(repo, clock, keep, unattended=True), timedelta(days=1)))
    if config.feed_sync_hours is None:
        planned.append(DailySync(repo, clock, feed_sync))
    elif config.feed_sync_hours:
        planned.append(Schedule(feed_sync, timedelta(hours=config.feed_sync_hours)))
    return planned


def _now() -> datetime:
    return datetime.now(timezone.utc)


def create_app_from_env(env: Mapping[str, str] = os.environ) -> FastAPI:
    config = ServerConfig.from_env(env)
    new_key = not has_key(env)
    try:
        repo = repo_from_env(env, serving=True)
    except SecretError as exc:
        other = unlisted_key_file(env)
        raise SystemExit(f"{exc}. 키 파일 {other} 에 다른 키가 있습니다. 그 키를 써 왔다면 파일의 내용을 적으세요." if other else str(exc)) from None
    if new_key:
        log.warning("암호화 키를 새로 만들었습니다: %s. 이 파일을 잃으면 DB 의 자산대장·이력·리포트를 읽을 수 없습니다. DB 백업과 다른 곳에 보관하세요.", key_file(env))
    if not (config.ingest_tokens or config.read_tokens or config.admin_tokens or config.admin_username
            or any(u["active"] and u["role"] == "admin" for u in repo.list_users())):
        raise SystemExit("토큰 또는 관리자 계정이 필요합니다(SWINV_*_TOKENS 또는 SWINV_ADMIN_USERNAME/PASSWORD). 인증 없이 기동하지 않는다.")
    try:
        settings = config.api_settings()
        feed_sync = FeedSyncJob(repo, _now, settings)
        app = create_app(repo, settings, _now, env=env, api_docs_enabled=config.api_docs_enabled, feed_sync=feed_sync,
                         schedules=schedules(config, repo, _now, feed_sync))
        _check_keys(env, repo)
    except (FirstAdminError, SecretError) as exc:
        raise SystemExit(str(exc)) from None
    return app


def _check_keys(env: Mapping[str, str], repo: SqlInventoryRepository) -> None:
    """키가 없거나 바뀐 것은 첫 로그인 때가 아니라 기동할 때 알린다. 쓸 수 없는 키면 SecretError."""
    if path := unlisted_key_file(env):
        lost = "저장된 AI 키와 다중 인증을 읽을 수 없습니다" if env.get("SWINV_JWT_SECRET") else \
            "이미 나간 로그인과 토큰이 모두 무효가 되고, 저장된 AI 키와 다중 인증을 읽을 수 없습니다"
        log.warning("키 파일 %s 에 SWINV_SECRET_KEY 와 다른 키가 있습니다. 그 파일의 키를 써 왔다면 %s. 파일의 내용을 SWINV_SECRET_KEY_PREVIOUS 에 적고 "
                    "다시 시작한 뒤 rotate-secrets 명령을 실행하세요. 더 쓰지 않는 파일이면 지우세요.", path, lost)
    tokens = repo.list_tokens()
    keys = SigningKeys(env, lambda: SecretBox.from_env(env))
    log.info("토큰 서명 키 %s, 함께 받는 이전 키 %d개. 서버를 여러 대 띄우면 이 값이 모두 같아야 합니다.", keys.current_id, len(keys.accepted) - 1)
    registry = TokenRegistry(repo, _now, keys)
    if dead := sum(registry.status_of(token) is TokenStatus.KEY_CHANGED for token in tokens):
        log.warning("키가 바뀌어 무효가 된 토큰이 %d개 있습니다. 이전 키를 SWINV_SECRET_KEY_PREVIOUS 나 SWINV_JWT_SECRET_PREVIOUS 에 적고 다시 시작하면 "
                    "그대로 쓸 수 있습니다. 일부러 버린 키라면 그 토큰을 쓰던 서버를 다시 등록하세요.", dead)
