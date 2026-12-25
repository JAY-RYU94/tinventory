"""컨테이너·이미지·쿠버네티스 클러스터 조회 API. 노드는 기존 호스트이므로 자산 열(자산번호·구분)이 그대로 붙는다."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Callable

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from swinventory.common.hardware import clean_text
from swinventory.server import containerview as V
from swinventory.server.api.csvutil import csv_response
from swinventory.server.api.models import strip_controls
from swinventory.server.api.params import FORMAT
from swinventory.server.assets import AssetService
from swinventory.server.audit import Recorder
from swinventory.server.auth import Access
from swinventory.server.repo.base import InventoryRepository
from swinventory.server.timeutil import normalize_ts

NAMES_KEY = "k8s_cluster_names"
_NO_CLUSTER = "클러스터를 찾을 수 없습니다. 목록에서 다시 고르세요."
_STATE = Query(None, pattern="^(running|exited|created|paused|unknown)$")
_ACTIVE = Query(True, description="false 면 종료된 컨테이너까지 센다")
_CLUSTER = Query(None, max_length=64, description="이 클러스터 노드의 컨테이너만. 클러스터를 알아내지 못한 노드는 unknown")


class ClusterNameIn(BaseModel):
    name: str = Field(max_length=64, description="비우면 기본 이름(CA 해시 앞 8자 + API 주소)으로 돌아간다")

    @field_validator("name", mode="before")
    @classmethod
    def _clean(cls, v: Any) -> Any:
        return clean_text(strip_controls(v)) if isinstance(v, str) else v


def build_router(repo: InventoryRepository, assets: AssetService, access: Access, clock: Callable[[], datetime]) -> APIRouter:
    router = APIRouter(prefix="/v1")
    read = [Depends(access.read)]

    def names(raw: str | None) -> dict[str, str]:
        try:
            data = json.loads(raw) if raw else {}
        except ValueError:
            return {}
        return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}

    def cluster_key(value: str | None) -> str | None:
        return "" if value == "unknown" else value

    def everything(nodes: list[dict]) -> list[dict]:
        return V.attach_clusters(repo.list_containers(), nodes)

    @router.get("/containers", dependencies=read, response_model=None)
    def list_containers(q: str = Query("", max_length=200, description="컨테이너·이미지·파드·네임스페이스·호스트명 부분 일치(대소문자 무시)"),
                        state: str | None = _STATE,
                        active: bool = Query(False, description="true 면 종료된 컨테이너를 뺀다. false 는 필터가 아니다"),
                        namespace: str | None = Query(None, max_length=255), cluster: str | None = _CLUSTER,
                        host: str | None = Query(None, max_length=128),
                        image: str | None = Query(None, max_length=512, description="이미지 하나: 저장소(nginx), 저장소와 태그(nginx:1.25, repo@sha256:…) 또는 목록에 적힌 그대로"),
                        runtime: str | None = Query(None, max_length=32), fmt: str = FORMAT) -> Response | list[dict]:
        rows = V.select(everything(repo.list_k8s_nodes()), active=active, state=state, cluster=cluster_key(cluster), namespace=namespace, host=host,
                        runtime=runtime, image=image, q=q)
        assets.annotate(rows)
        if fmt == "csv":
            return csv_response(rows, ["hostname", "host_id", "asset_no", "kind", "cluster_id", "runtime", "namespace", "pod", "name",
                                       "image", "image_digest", "state", "created_at"], "containers.csv")
        return JSONResponse(rows)

    @router.get("/images", dependencies=read)
    def images(active: bool = _ACTIVE, q: str = Query("", max_length=200, description="저장소 이름 부분 일치(대소문자 무시)")) -> list[dict]:
        needle = q.strip().lower()
        return [i for i in V.image_distribution(V.select(repo.list_containers(), active=active)) if needle in i["repo"].lower()]

    @router.get("/images/{repo_name:path}", dependencies=read)
    def image_detail(repo_name: str, active: bool = _ACTIVE, cluster: str | None = _CLUSTER) -> dict:
        mine = V.select(everything(repo.list_k8s_nodes()), active=active, image=repo_name, cluster=cluster_key(cluster))
        if not mine:
            raise HTTPException(404, "이 이미지로 도는 컨테이너를 찾을 수 없습니다. 목록에서 다시 고르세요.")
        return {**V.image_distribution(mine)[0], "containers": assets.annotate(mine)}

    @router.get("/k8s/clusters", dependencies=read)
    def list_clusters() -> list[dict]:
        nodes, book = repo.list_k8s_nodes(), assets.book()
        out = V.clusters(nodes, everything(nodes), names(repo.get_setting(NAMES_KEY)))
        for c in out:
            assets.annotate(c["nodes"], book)
        return out

    @router.get("/k8s/clusters/{cluster_id}", dependencies=read)
    def cluster_detail(cluster_id: str) -> dict:
        cid, book = cluster_key(cluster_id), assets.book()
        nodes = [n for n in repo.list_k8s_nodes() if n["cluster_id"] == cid]
        if not nodes:
            raise HTTPException(404, _NO_CLUSTER)
        mine = V.select(everything(nodes), active=True, cluster=cid)
        (found,) = V.clusters(nodes, mine, names(repo.get_setting(NAMES_KEY)))
        assets.annotate(found["nodes"], book)
        return {**found, "namespaces": V.namespaces(mine), "images": V.image_distribution(mine), "containers": assets.annotate(mine, book)}

    @router.put("/k8s/clusters/{cluster_id}/name", dependencies=[Depends(access.admin)])
    def set_cluster_name(cluster_id: str, body: ClusterNameIn, record: Recorder = Depends(access.audited)) -> dict:
        """이름을 정하고 앞으로 보일 이름을 답한다."""
        cid = cluster_key(cluster_id)
        members = [n for n in repo.list_k8s_nodes() if n["cluster_id"] == cid]
        if not members:
            raise HTTPException(404, _NO_CLUSTER)
        with repo.transaction():
            current = names(saved := repo.get_setting(NAMES_KEY))
            previous = current.pop(cid, "")
            if body.name:
                current[cid] = body.name
            if not repo.replace_setting(NAMES_KEY, saved, json.dumps(current, ensure_ascii=False, sort_keys=True), normalize_ts(clock())):
                raise HTTPException(409, "다른 관리자가 방금 클러스터 이름을 바꿨습니다. 다시 저장하세요.")
            record("cluster.rename", "cluster", cid, before={"name": previous}, after={"name": body.name})
        return {"cluster_id": cid, "name": body.name or V.default_name(cid, members)}

    return router
