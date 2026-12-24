"""서버 등록: 여러 서버가 함께 쓰는 등록 토큰을 이 서버에만 쓸 수 있는 수집 토큰으로 바꾼다."""
from __future__ import annotations

from contextlib import suppress

from swinventory.agent.config import ConfigError, parse_token
from swinventory.agent.transport import PermanentTransportError, ServerApi, TokenRejectedError, TransportError, parse_object

IDENTITY_PATH = "/v1/ingest/identity"
ENROLL_PATH = "/v1/enroll"


def belongs_to(host_id: str, api: ServerApi) -> bool:
    """api 의 토큰이 이 호스트에 고정돼 있고 지금도 쓸 수 있는가."""
    try:
        return parse_object(api.call("GET", IDENTITY_PATH).body).get("host_id") == host_id
    except TokenRejectedError:
        return False


def exchange(token: str, host_id: str, hostname: str, api: ServerApi) -> str:
    """이 호스트가 쓸 토큰. token 이 이미 이 호스트용이면 그대로 돌려준다.

    새 토큰이 되는지 여기서 확인하지 않는다. 서버는 한 번도 쓰지 않은 토큰만 다시 내주므로, 확인한 뒤 저장하지 못하면 재설치가 막힌다.
    """
    try:
        answer = parse_object(api.call("POST", ENROLL_PATH, {"host_id": host_id, "hostname": hostname}).body)
    except TransportError as exc:
        if exc.status == 409:  # 이미 등록됨. 관리자가 토큰을 회수할 때까지 답이 같다
            raise PermanentTransportError(str(exc), exc.status) from exc
        raise
    issued = answer.get("token") if answer.get("created") else token
    if answer.get("host_id") == host_id and "created" in answer and isinstance(issued, str):
        with suppress(ConfigError):
            return parse_token(issued, "서버 응답")
    raise TransportError("swinventory 서버의 응답이 아닙니다. server_url 을 확인하세요")
