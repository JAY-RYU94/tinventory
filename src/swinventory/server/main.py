"""uvicorn 진입점: uvicorn swinventory.server.main:create_app_from_env --factory --no-proxy-headers

환경변수의 이름·기본값·허용 범위는 config.py 의 ServerConfig 가 정의한다.
프록시 뒤의 접속 주소는 앱이 SWINV_TRUSTED_PROXIES 로 정하므로 uvicorn 의 해석은 끈다.
"""
from __future__ import annotations

import os
from typing import Mapping

from fastapi import FastAPI

from swinventory.server.accounts import FirstAdminError
from swinventory.server.app import create_app
from swinventory.server.config import ServerConfig
from swinventory.server.repo.sql import SqlInventoryRepository


def repo_from_env(env: Mapping[str, str] = os.environ, *, statement_timeout_ms: int | None = None) -> SqlInventoryRepository:
    config = ServerConfig.from_env(env)
    limit = config.statement_timeout_ms if statement_timeout_ms is None else statement_timeout_ms
    return SqlInventoryRepository.from_url(config.database_url(), statement_timeout_ms=limit)


def create_app_from_env(env: Mapping[str, str] = os.environ) -> FastAPI:
    config = ServerConfig.from_env(env)
    repo = repo_from_env(env)
    if not (config.ingest_tokens or config.read_tokens or config.admin_tokens or config.admin_username
            or any(u["active"] and u["role"] == "admin" for u in repo.list_users())):
        raise SystemExit("토큰 또는 관리자 계정이 필요합니다(SWINV_*_TOKENS 또는 SWINV_ADMIN_USERNAME/PASSWORD). 인증 없이 기동하지 않는다.")
    try:
        return create_app(repo, config.api_settings(), env=env, api_docs_enabled=config.api_docs_enabled)
    except FirstAdminError as exc:
        raise SystemExit(str(exc)) from None
