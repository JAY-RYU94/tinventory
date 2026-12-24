"""타임스탬프 정규화. DB 에는 고정 폭 UTC 문자열로 저장해 사전순 비교가 곧 시간순 비교가 되게 한다."""
from __future__ import annotations

from datetime import datetime, timezone


def normalize_ts(value: str | datetime) -> str:
    """ISO-8601 문자열/datetime → 'YYYY-MM-DDTHH:MM:SS.ffffffZ'(UTC). 형식이 틀리거나 표현할 수 없는 시각이면 ValueError."""
    if isinstance(value, str):
        text = value.strip()
        if text.endswith(("Z", "z")):  # 3.10 의 fromisoformat 은 'Z' 를 모른다
            text = text[:-1] + "+00:00"
        value = datetime.fromisoformat(text)
    if value.tzinfo is None:  # tz 없는 값은 UTC 로 간주
        value = value.replace(tzinfo=timezone.utc)
    try:
        utc = value.astimezone(timezone.utc)
    except OverflowError as exc:  # 0001년·9999년 끝의 시각은 UTC 로 옮기면 범위를 벗어난다
        raise ValueError("표현할 수 있는 범위를 벗어난 시각입니다") from exc
    return utc.replace(tzinfo=None).isoformat(timespec="microseconds") + "Z"
