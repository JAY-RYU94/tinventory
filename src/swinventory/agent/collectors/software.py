from __future__ import annotations

from typing import ClassVar

from swinventory.agent.collectors.base import BaseCollector
from swinventory.common.models import PackageRecord


class SoftwareCollector(BaseCollector[list[PackageRecord]]):
    """설치 소프트웨어 수집기 베이스. 이름 규칙: "software.<source>"."""

    source: ClassVar[str] = ""

    @classmethod
    def collector_name(cls) -> str:
        """인스턴스 없이도 이름을 알 수 있다(꺼진 수집기를 보고할 때 쓴다)."""
        if not cls.source:
            raise NotImplementedError(f"{cls.__name__}.source 를 지정해야 한다")
        return f"software.{cls.source}"

    @property
    def name(self) -> str:
        return self.collector_name()
