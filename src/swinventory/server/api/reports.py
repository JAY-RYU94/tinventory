from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from swinventory.server.ai.config import AiNotConfigured
from swinventory.server.ai.llm import LlmError
from swinventory.server.ai.service import ReportBusy, ReportService
from swinventory.server.api.params import DbInt
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access
from swinventory.server.errors import CodedError
from swinventory.server.repo.base import InventoryRepository

_AI_SETTINGS = "ai_settings"  # 설정을 고쳐야 풀리는 실패. 화면이 설정으로 가는 길을 함께 보인다
_NOT_FOUND = "리포트를 찾을 수 없습니다. 이미 삭제됐을 수 있으니 목록을 새로 불러오세요."


def build_router(repo: InventoryRepository, access: Access, service: ReportService) -> APIRouter:
    router = APIRouter(prefix="/v1/reports")
    read, admin = [Depends(access.read)], [Depends(access.admin)]

    @router.get("/facts", dependencies=read)
    def facts() -> dict:
        """리포트의 근거 집계. AI 에는 이 가운데 조치할 항목만 보낸다. AI 설정 없이도 볼 수 있다."""
        return service.facts()

    @router.post("", dependencies=admin)
    def generate(record: Recorder = Depends(access.audited)) -> dict:
        """조치할 항목을 AI 에 보내 리포트를 만들고 저장한다. 판정하지 못한 부분은 서버가 리포트 끝에 적는다. 동기 호출(수십 초 걸릴 수 있음)."""
        try:
            return service.generate(record)
        except AiNotConfigured as exc:
            raise CodedError(409, _AI_SETTINGS, str(exc)) from None
        except ReportBusy as exc:
            raise HTTPException(429, str(exc)) from None
        except LlmError as exc:
            raise CodedError(502, _AI_SETTINGS, f"리포트를 만들지 못했습니다. {exc}") from None

    @router.get("", dependencies=read)
    def list_reports() -> list[dict]:
        return repo.list_reports()

    @router.get("/{report_id}", dependencies=read)
    def get_report(report_id: DbInt) -> dict:
        report = repo.get_report(report_id)
        if report is None:
            raise HTTPException(404, _NOT_FOUND)
        return report

    @router.delete("/{report_id}", dependencies=admin)
    def delete_report(report_id: DbInt, record: Recorder = Depends(access.audited)) -> dict:
        with repo.transaction():
            report = repo.get_report(report_id)
            if report is None or not repo.delete_report(report_id):
                raise HTTPException(404, _NOT_FOUND)
            record("report.delete", "report", report_id, before={k: report[k] for k in ("created_at", "model")})
        return {"deleted": report_id}

    return router
