from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from swinventory.server.ai.config import AiNotConfigured
from swinventory.server.ai.llm import LlmError
from swinventory.server.ai.service import ReportBusy, ReportService
from swinventory.server.api.params import DbInt
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access
from swinventory.server.repo.base import InventoryRepository

_NOT_FOUND = "리포트를 찾을 수 없습니다. 이미 삭제됐을 수 있으니 목록을 새로 불러오세요."


def build_router(repo: InventoryRepository, access: Access, service: ReportService) -> APIRouter:
    router = APIRouter(prefix="/v1/reports")
    read, admin = [Depends(access.read)], [Depends(access.admin)]

    @router.get("/facts", dependencies=read)
    def facts() -> dict:
        """AI 에 넘기는 집계 그대로. AI 설정 없이도 볼 수 있다(리포트 근거 확인용)."""
        return service.facts()

    @router.post("", dependencies=admin)
    def generate(record: Recorder = Depends(access.audited)) -> dict:
        """집계(facts)를 LLM 에 보내 종합 분석 리포트를 만들고 저장한다. 동기 호출(수십 초 걸릴 수 있음)."""
        try:
            return service.generate(record)
        except AiNotConfigured as exc:
            raise HTTPException(409, str(exc)) from None
        except ReportBusy as exc:
            raise HTTPException(429, str(exc)) from None
        except LlmError as exc:
            raise HTTPException(502, f"리포트를 만들지 못했습니다. {exc}") from None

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
