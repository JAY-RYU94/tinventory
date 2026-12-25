"""컨테이너·클러스터의 목록 조건과 집계(순수 로직, DB·HTTP 비의존).

노드는 '쿠버네티스 노드로 식별된 호스트'다 — 클러스터는 노드의 CA 인증서 해시(cluster_id)로 묶는다. 에이전트가 없는 노드의 파드는 보이지 않는다.
**종료되지 않은 컨테이너만 센다** — 종료된 컨테이너가 이미지 사용 현황을 부풀리지 않게.
화면은 숫자를 눌러 목록을 연다. 숫자도 목록도 select 로 고른 행에서 나와야 둘이 어긋나지 않는다.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Iterable
from urllib.parse import urlsplit

from swinventory.common.containers import split_image

UNKNOWN_CLUSTER = "(클러스터 미확인)"
_HOST = re.compile(r"[\w.:-]+")  # 호스트명, IPv4, IPv6


def api_host(server: str) -> str:
    """API 서버 주소의 호스트. http(s)://호스트[:포트][/경로] 가 아니면 빈 문자열(사용자 정보와 쿼리에는 비밀이 섞일 수 있어 받지 않는다)."""
    try:
        url = urlsplit(server)
        host, _ = url.hostname or "", url.port  # 포트는 읽을 때에야 검사된다
    except ValueError:
        return ""
    plain = url.scheme in ("http", "https") and not ("@" in url.netloc or url.query or url.fragment)
    return host if plain and _HOST.fullmatch(host) else ""


def image_key(row: dict[str, Any]) -> tuple[str, str]:
    repo, tag, digest = split_image(row["image"])
    return repo or row["image"], tag or digest[:19]


def attach_clusters(containers: Iterable[dict[str, Any]], nodes: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """컨테이너 행에 cluster_id 를 붙인다(쿠버네티스 노드가 아닌 호스트는 None)."""
    by_host = {n["host_id"]: n["cluster_id"] for n in nodes}
    return [{**c, "cluster_id": by_host.get(c["host_id"])} for c in containers]


def _names(row: dict[str, Any]) -> tuple[str, str, str]:
    """이 컨테이너의 이미지를 가리키는 이름: 저장소, 저장소와 태그(없으면 다이제스트의 앞부분), 수집된 그대로."""
    repo, tag = image_key(row)
    return repo, f"{repo}{'@' if tag.startswith('sha256:') else ':'}{tag}", row["image"]


def select(rows: Iterable[dict[str, Any]], *, active: bool = False, state: str | None = None, cluster: str | None = None, namespace: str | None = None,
           host: str | None = None, runtime: str | None = None, image: str | None = None, q: str = "") -> list[dict[str, Any]]:
    """조건에 맞는 컨테이너. active 는 종료된 것을 빼고, image 는 이미지 하나를 가리키는 이름이며, q 만 이름의 일부로 찾는다."""
    needle = q.strip().lower()
    return [r for r in rows
            if not (active and r["state"] == "exited") and (state is None or r["state"] == state)
            and (cluster is None or r["cluster_id"] == cluster) and (namespace is None or r["namespace"] == namespace)
            and (host is None or r["host_id"] == host) and (runtime is None or r["runtime"] == runtime)
            and (image is None or image in _names(r))
            and (not needle or needle in f"{r['name']} {r['image']} {r['pod']} {r['namespace']} {r['hostname']}".lower())]


def _group(rows: Iterable[dict[str, Any]], key: str) -> dict[Any, list[dict[str, Any]]]:
    groups: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        groups[row[key]].append(row)
    return groups


def _size(rows: list[dict[str, Any]]) -> dict[str, int]:
    return {"container_count": len(rows), "pod_count": len({(r["namespace"], r["pod"]) for r in rows if r["pod"]})}


def by_host(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """서버마다의 컨테이너 수와 이미지 이름의 수. image 는 그 서버의 목록에서 맨 앞에 있는 이름이다."""
    return [{"host_id": host, "hostname": mine[0]["hostname"], "container_count": len(mine),
             "image": mine[0]["image"], "image_count": len({r["image"] for r in mine})} for host, mine in _group(rows, "host_id").items()]


def image_distribution(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    repos: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for r in rows:
        repo, tag = image_key(r)
        repos[repo][tag].append(r)
    out = []
    for repo, tags in repos.items():
        entries = [{"tag": tag, "host_count": len({r["host_id"] for r in rs}), "container_count": len(rs)} for tag, rs in tags.items()]
        entries.sort(key=lambda t: (-t["host_count"], t["tag"]))
        every = [r for rs in tags.values() for r in rs]
        out.append({"repo": repo, "host_count": len({r["host_id"] for r in every}), "container_count": len(every),
                    "tag_count": len(tags), "tags": entries})
    return sorted(out, key=lambda i: (-i["host_count"], i["repo"]))


def api_servers(members: Iterable[dict[str, Any]]) -> list[str]:
    return sorted({n["api_server"] for n in members if n["api_server"]})


def default_name(cluster_id: str, members: Iterable[dict[str, Any]]) -> str:
    if not cluster_id:
        return UNKNOWN_CLUSTER
    host = next(filter(None, map(api_host, api_servers(members))), "")
    return f"{cluster_id[:8]} ({host})" if host else cluster_id[:8]


def clusters(nodes: list[dict[str, Any]], rows: list[dict[str, Any]], names: dict[str, str]) -> list[dict[str, Any]]:
    active = select(rows, active=True)
    of_cluster, of_host = _group(active, "cluster_id"), _group(active, "host_id")
    out = []
    for cid, members in _group(nodes, "cluster_id").items():
        mine = of_cluster[cid]
        out.append({
            "cluster_id": cid, "name": names.get(cid) or default_name(cid, members),
            "api_servers": api_servers(members), "versions": sorted({n["version"] for n in members if n["version"]}),
            "node_count": len(members), **_size(mine), "namespace_count": len(namespaces(mine)), "image_count": len(image_distribution(mine)),
            "nodes": [{**n, **_size(of_host[n["host_id"]])} for n in sorted(members, key=lambda n: n["hostname"])],
        })
    return sorted(out, key=lambda c: (c["cluster_id"] == "", c["name"]))


def namespaces(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """네임스페이스별 크기. 노드에서 도커로 따로 띄운 컨테이너에는 네임스페이스가 없다."""
    return [{"namespace": namespace, **_size(mine)} for namespace, mine in sorted(_group(rows, "namespace").items()) if namespace]


def summary(nodes: list[dict[str, Any]], rows: list[dict[str, Any]]) -> dict[str, int]:
    return {"cluster_count": len({n["cluster_id"] for n in nodes}), "node_count": len(nodes),
            "running_container_count": len(select(rows, state="running")), "image_count": len(image_distribution(select(rows, active=True)))}
