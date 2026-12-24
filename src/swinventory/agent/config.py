"""에이전트 설정. 우선순위: 설정 파일(JSON) < 환경변수(SWINV_*) < CLI 옵션."""
from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

_EITHER = (("server_url", "json_dir"), ("token", "token_file"))  # 둘 중 하나만 정하는 설정


class ConfigError(ValueError):
    pass


def _default_spool_path(env: Mapping[str, str]) -> str:
    state = env.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return str(Path(state) / "swinventory" / "spool.db")  # root 가 아니어도 쓸 수 있는 위치


def _as_bool(value: Any) -> bool:
    return value if isinstance(value, bool) else str(value).strip().lower() in {"1", "true", "yes", "on"}


def _is_plain(text: str) -> bool:
    return text.isascii() and text.isprintable() and " " not in text


def parse_token(text: str | bytes, source: str) -> str:
    """토큰 한 줄. BOM 과 앞뒤 공백·줄바꿈은 없앤다. 오류에는 값을 싣지 않고 어디(source)를 고칠지만 적는다."""
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError:
            raise ConfigError(f"{source}이 UTF-8 텍스트가 아닙니다. 토큰 한 줄을 UTF-8 로 다시 저장하세요.") from None
    token = text.strip().lstrip("\ufeff").strip()
    if not token:
        raise ConfigError(f"{source}에 토큰이 없습니다. 토큰 한 줄을 넣으세요.")
    if len(token.splitlines()) > 1:
        raise ConfigError(f"{source}에 여러 줄이 있습니다. 새 토큰 한 줄만 남기세요.")
    if not _is_plain(token):
        raise ConfigError(f"{source}의 토큰에 공백이나 쓸 수 없는 문자가 있습니다. 토큰을 다시 복사해 넣으세요.")
    return token


@dataclass
class AgentConfig:
    server_url: str | None = None
    token: str | None = None
    token_file: str | None = None
    ca_file: str | None = None
    client_cert: str | None = None
    client_key: str | None = None
    json_dir: str | None = None
    spool_path: str = ""
    spool_max_items: int = 200
    timeout: float = 30.0
    allow_insecure_http: bool = False
    project_scan_roots: list[str] | None = None

    @classmethod
    def load(cls, path: str | None, env: Mapping[str, str], overrides: Mapping[str, Any]) -> "AgentConfig":
        names = {f.name for f in fields(cls)}
        data: dict[str, Any] = {}
        for source, layer in (
            ("설정 파일", cls._read_file(path) if path else {}),
            ("환경변수", {name: env[key] for name in names if (key := f"SWINV_{name.upper()}") in env}),
            ("명령줄", {name: value for name, value in overrides.items() if value is not None}),
        ):
            if unknown := set(layer) - names:
                raise ConfigError(f"{source}에 알 수 없는 설정이 있습니다: {', '.join(sorted(unknown))}")
            cls._put(data, layer, source)
        for f in fields(cls):
            if f.type in ("str", "str | None") and not isinstance(data.get(f.name), (str, type(None))):
                raise ConfigError(f"{f.name} 은 문자열이어야 합니다.")

        roots = data.get("project_scan_roots")
        if isinstance(roots, str):
            try:
                decoded = json.loads(roots) if roots.lstrip().startswith("[") else None
            except ValueError as exc:
                raise ConfigError("SWINV_PROJECT_SCAN_ROOTS 의 JSON 형식이 올바르지 않습니다.") from exc
            roots = decoded if decoded is not None else roots.split(os.pathsep)
        if roots is not None and (not isinstance(roots, list) or any(not isinstance(root, str) for root in roots)):
            raise ConfigError("project_scan_roots 는 경로 문자열의 배열이어야 합니다.")
        data["project_scan_roots"] = [root for root in roots if root.strip()] if roots is not None else None

        cfg = cls(**data)
        try:
            cfg.spool_max_items = int(cfg.spool_max_items)
            cfg.timeout = float(cfg.timeout)
        except (ValueError, TypeError, OverflowError) as exc:
            raise ConfigError("spool_max_items 와 timeout 은 숫자여야 합니다.") from exc
        if cfg.spool_max_items < 1 or not math.isfinite(cfg.timeout) or cfg.timeout <= 0:
            raise ConfigError("spool_max_items 는 1 이상, timeout 은 0보다 큰 유한한 수여야 합니다.")
        cfg.allow_insecure_http = _as_bool(cfg.allow_insecure_http)
        cfg.spool_path = cfg.spool_path or _default_spool_path(env)
        return cfg

    @staticmethod
    def _read_file(path: str) -> dict[str, Any]:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise ConfigError(f"설정 파일을 읽지 못했습니다({path}): {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigError(f"설정 파일은 JSON 객체여야 합니다({path}).")
        return data

    @staticmethod
    def _put(data: dict[str, Any], layer: Mapping[str, Any], source: str) -> None:
        """layer 가 이긴다. 둘 중 하나만 쓰는 설정은 앞에서 정한 다른 쪽까지 물린다."""
        for pair in _EITHER:
            chosen = [name for name in pair if layer.get(name)]
            if len(chosen) > 1:
                raise ConfigError(f"{source}에서 {pair[0]} 과 {pair[1]} 를 함께 정할 수 없습니다. 하나만 남기세요.")
            if chosen:
                for name in pair:
                    data.pop(name, None)
        data.update(layer)

    def validate(self, need_server: bool = False) -> None:
        if need_server and not self.server_url:
            raise ConfigError("server_url 이 필요합니다. 설정 파일이나 --server-url 로 서버 주소를 정하세요.")
        if not self.server_url and not self.json_dir:
            raise ConfigError("보낼 곳이 없습니다. server_url(서버 주소)이나 json_dir(파일로 쓸 폴더)를 정하세요.")
        if self.server_url:
            self._check_server_url(self.server_url)

    def _check_server_url(self, text: str) -> None:
        """요청조차 할 수 없는 주소는 연결 실패가 아니라 설정 오류다. 보관만 하면서 성공으로 끝나지 않게 먼저 거른다."""
        try:
            url = urlsplit(text)
            name = (url.hostname or "").encode("idna")  # 빈 마디나 64자를 넘는 마디가 있으면 UnicodeError
            usable = name and url.port != 0 and _is_plain(text) and not set("?#@") & set(text)
        except ValueError:
            usable = False
        if not usable:
            raise ConfigError("server_url 이 올바르지 않습니다. https://서버이름[:포트][/경로] 형식으로 적으세요. "
                              "영문, 숫자, 기호만 쓸 수 있고 공백, 계정 정보(@), ? 와 # 은 넣을 수 없습니다.")
        if url.scheme != "https" and not (url.scheme == "http" and self.allow_insecure_http):
            raise ConfigError("server_url 은 https 로 시작해야 합니다(개발할 때만 allow_insecure_http 로 http 를 허용합니다).")

    def read_token(self) -> str:
        """수집 토큰. 서버로 보낼 때만 읽는다."""
        if self.token:
            return parse_token(self.token, "token 설정")
        if not self.token_file:
            raise ConfigError("토큰이 없습니다. token_file 에 토큰 파일의 경로를 정하세요.")
        try:
            text = Path(self.token_file).read_bytes()
        except OSError as exc:
            raise ConfigError(f"토큰 파일을 읽지 못했습니다: {exc}") from exc
        return parse_token(text, f"토큰 파일({self.token_file})")
