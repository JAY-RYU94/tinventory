"""관리자가 붙인 쿠버네티스 클러스터 이름."""
from __future__ import annotations

import json

from swinventory.server.setting_store import SettingStore


class ClusterNames(SettingStore[dict[str, str]]):
    """클러스터 키 → 이름. 관리자가 지운 이름은 빈 글자다."""

    key, title = "k8s_cluster_names", "클러스터 이름"

    def _parse(self, raw: str | None) -> dict[str, str]:
        try:
            data = json.loads(raw) if raw else {}
        except ValueError:
            return {}
        return {key: name for key, name in data.items() if isinstance(name, str)} if isinstance(data, dict) else {}

    def _dump(self, value: dict[str, str]) -> str:
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
