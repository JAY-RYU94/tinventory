"""컨테이너·쿠버네티스 노드 수집. **비특권(root 아님)** 에이전트가 root 헬퍼(deploy/agent/containers-helper.sh)가 남긴 원본 파일을 읽어 해석한다.

root 로 도는 코드는 고정 조회 명령만 실행하는 헬퍼뿐이고 JSON 해석은 전부 여기(비특권)에서 한다. 라벨·환경변수는 화이트리스트한 필드만 꺼낸다.
"""
from __future__ import annotations

import json
import re
from abc import ABC
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, NamedTuple

from swinventory.agent.collectors.base import BaseCollector, Partial
from swinventory.agent.runtime.fs import FileReader
from swinventory.common.containers import normalize_image_ref
from swinventory.common.hardware import clean_text
from swinventory.common.models import ContainerRecord, K8sNodeInfo

HELPER_DIR = "/var/lib/swinventory-helper"
MAX_CONTAINERS = 5000            # 노드 하나가 보고할 수 있는 상한(서버 수신 상한과 같다)
MAX_AGE = timedelta(hours=3)     # 헬퍼 타이머(15분)가 이보다 오래 멈추면 마지막 값을 현재 상태로 믿지 않는다

_RUNTIME_FILES = {"crictl": ("crictl_ps.json", "crictl_images.json", "crictl_version.txt"),
                  "docker": ("docker_ps.jsonl", "docker_images.jsonl")}
_K8S_FILES = ("k8s_ca_sha256.txt", "k8s_server.txt", "k8s_version.txt")
_RUNTIME_STATE = re.compile(r"\b(crictl|docker)=(ok|failed)\b")
_POD_SANDBOX = "k8s_POD_"       # cri-dockerd 가 파드마다 하나씩 만드는 자리 잡기용 컨테이너. crictl 은 컨테이너로 보여 주지 않는다
_CHECK_HELPER = "이 서버에서 journalctl -u swinventory-containers 로 이유를 확인하세요."

_CRI_STATE = {"CONTAINER_RUNNING": "running", "CONTAINER_EXITED": "exited", "CONTAINER_CREATED": "created"}
_DOCKER_STATE = {"running": "running", "restarting": "running", "exited": "exited", "dead": "exited", "removing": "exited",
                 "created": "created", "paused": "paused"}
_SHA = re.compile(r"^(sha256:)?[0-9a-f]{64}$")
_VERSION = re.compile(r"v\d+\.\d+\.\d+[^\s]*")
_RFC3339 = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(?:Z|([+-]\d\d:\d\d))")


class ContainerCollector(BaseCollector[Any], ABC):
    """optional: 헬퍼나 런타임이 없는 호스트에서는 '적용 대상 아님'(값 None)이며 collected 에도 errors 에도 넣지 않는다."""

    optional = True

    @property
    def name(self) -> str:
        return "containers"


def _iso_from_ns(ns: Any) -> str:
    try:
        return datetime.fromtimestamp(int(ns) // 10**9, timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def _iso_from_docker(text: str) -> str:
    """나노초까지 적힌 RFC 3339 시각을 초 단위 UTC 로 바꾼다(Python 3.9 의 fromisoformat 은 나노초와 Z 를 읽지 못한다)."""
    m = _RFC3339.fullmatch(text)
    if not m:
        return ""
    try:
        return datetime.fromisoformat(m[1] + (m[2] or "+00:00")).astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        return ""


def _short(container_id: str) -> str:
    return clean_text(container_id).replace("sha256:", "")[:12]


def _image_name(ref: str) -> str:
    return ref if _SHA.match(ref) else normalize_image_ref(ref)


def _json_lines(text: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def cri_runtime(version_text: str) -> str:
    return next((clean_text(line.split(":", 1)[1]) for line in version_text.splitlines() if line.strip().startswith("RuntimeName:")), "")


def parse_crictl(ps_text: str, images_text: str, runtime: str) -> list[ContainerRecord]:
    images: dict[str, dict[str, Any]] = {}
    for im in json.loads(images_text).get("images") or []:
        images.update(dict.fromkeys([im.get("id", ""), *(im.get("repoDigests") or [])], im))
    out = []
    for c in json.loads(ps_text).get("containers") or []:
        labels = c.get("labels") or {}
        image = c.get("image") or {}
        used = clean_text(c.get("imageRef") or image.get("image") or "")     # containerd 는 이미지 ID, CRI-O 는 '저장소@다이제스트'로도 적는다
        known = images.get(used, {})
        tags, digests = known.get("repoTags") or [], known.get("repoDigests") or []
        # 최신 containerd 는 image.image 에 sha 를, 읽을 수 있는 참조는 userSpecifiedImage 에 둔다(옛 버전은 반대)
        ref = clean_text(image.get("userSpecifiedImage") or image.get("image") or "")
        if not ref or _SHA.match(ref):
            ref = clean_text(min(tags or digests, default="")) or ref or used
        out.append(ContainerRecord(
            runtime=runtime or "containerd", container_id=_short(c.get("id", "")),
            name=clean_text(labels.get("io.kubernetes.container.name") or (c.get("metadata") or {}).get("name") or ""),
            image=_image_name(ref), image_id=clean_text(known.get("id") or ("" if "@" in used else used)),
            image_digest=clean_text(used.partition("@")[2] or min((d.partition("@")[2] for d in digests), default="")),
            state=_CRI_STATE.get(c.get("state", ""), "unknown"), created_at=_iso_from_ns(c.get("createdAt")),
            pod=clean_text(labels.get("io.kubernetes.pod.name") or ""), namespace=clean_text(labels.get("io.kubernetes.pod.namespace") or "")))
    return out


def parse_docker(ps_text: str, images_text: str) -> list[ContainerRecord]:
    """이름은 컨테이너를 만들 때 쓴 것이고 ID 는 실제로 쓰는 이미지다. 태그가 다른 이미지로 옮겨 가도 둘 다 그대로다."""
    names: dict[str, str] = {}
    digests: dict[str, str] = {}
    # docker images 는 부를 때마다 순서가 다르다. 정렬해 같은 이미지에 늘 같은 이름을 고른다
    for im in sorted(_json_lines(images_text), key=lambda im: (im["repository"], im["tag"])):
        if im["tag"] != "<none>":
            names.setdefault(im["id"], f"{im['repository']}:{im['tag']}")
        if im["digest"] != "<none>":                          # 이름이 여럿인 이미지는 다이제스트가 한 줄에만 적히기도 한다
            digests.setdefault(im["id"], im["digest"])
    out = []
    for c in _json_lines(ps_text):
        image_id = clean_text(c.get("image_id", ""))
        ref = clean_text(c.get("image", ""))
        if len(ref) >= 12 and image_id.removeprefix("sha256:").startswith(ref.removeprefix("sha256:")):    # 이름이 아니라 ID 로 띄웠다
            ref = clean_text(names.get(image_id, image_id))
        out.append(ContainerRecord(
            runtime="docker", container_id=_short(c.get("id", "")), name=clean_text(c.get("name", "")).lstrip("/"),
            image=_image_name(ref), image_id=image_id, image_digest=clean_text(digests.get(image_id, "")),
            state=_DOCKER_STATE.get(clean_text(c.get("state", "")).lower(), "unknown"), created_at=_iso_from_docker(c.get("created", ""))))
    return out


def parse_k8s(ca: str, server: str, version: str, runtime: str, has_pods: bool) -> K8sNodeInfo | None:
    cluster_id = clean_text(ca).lower() if re.fullmatch(r"[0-9a-fA-F]{64}", clean_text(ca)) else ""
    api = clean_text(server)
    if "@" in api:                       # 자격증명이 섞인 주소는 버린다(표시용 값일 뿐이다)
        api = ""
    m = _VERSION.search(version)
    ver = m.group(0) if m else ""
    if not (cluster_id or api or ver or has_pods):
        return None
    return K8sNodeInfo(cluster_id=cluster_id, api_server=api, version=ver, runtime=runtime)


class _Round(NamedTuple):
    """헬퍼가 마지막으로 게시한 회차. 조회에 실패한 런타임의 파일은 그 전에 성공한 결과다."""

    states: dict[str, str]        # 런타임 명령 → ok·failed
    files: dict[str, str]


class HelperContainers(ContainerCollector):
    def __init__(self, fs: FileReader, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc), helper_dir: str = HELPER_DIR):
        self._fs = fs
        self._clock = clock
        self._dir = helper_dir

    def _read(self, name: str) -> str | None:
        try:
            return self._fs.read_text(f"{self._dir}/{name}")
        except FileNotFoundError:
            return None

    def _check_age(self) -> None:
        stamp = (self._read("collected_at.txt") or "").strip()
        try:
            age = self._clock() - datetime.fromtimestamp(int(stamp), timezone.utc)
        except (ValueError, OverflowError, OSError):
            raise ValueError(f"컨테이너 헬퍼의 수집 시각을 읽지 못했습니다: {stamp[:40]!r}") from None
        if age > MAX_AGE:
            raise RuntimeError(f"컨테이너 헬퍼가 {int(age.total_seconds() // 3600)}시간 넘게 돌지 않았습니다. 이 서버에서 swinventory-containers.timer 를 확인하세요.")

    def _run(self) -> _Round | None:
        if not self._fs.exists(self._dir):
            return None                                              # 헬퍼 미설치 — 적용 대상 아님
        status = self._read("collection_status.txt") or ""
        states = dict(_RUNTIME_STATE.findall(status))
        if not states and status.split()[1:] != ["none"]:
            raise RuntimeError(f"컨테이너 헬퍼가 아직 조회를 마치지 못했습니다. {_CHECK_HELPER}")
        self._check_age()
        if not states:
            return None                                              # 런타임을 모두 제거한 서버 — 적용 대상 아님
        names = [*_RUNTIME_FILES["crictl"], *_RUNTIME_FILES["docker"], *_K8S_FILES]
        files = {name: text for name in names if (text := self._read(name)) is not None}
        if self._read("collection_status.txt") != status:
            raise RuntimeError("컨테이너 헬퍼가 결과를 갱신하고 있습니다.")
        missing = [name for cli, state in states.items() if state == "ok" for name in _RUNTIME_FILES[cli] if name not in files]
        if missing:
            raise RuntimeError(f"컨테이너 헬퍼 결과에 {', '.join(missing)} 파일이 없습니다. {_CHECK_HELPER}")
        return _Round(states, files)

    def _parse(self, raw: _Round | None) -> Any:
        if raw is None:
            return None
        states, files = raw
        failed = "·".join(cli for cli, state in states.items() if state == "failed")
        if "ok" not in states.values():
            raise RuntimeError(f"{failed} 로 컨테이너를 조회하지 못했습니다. {_CHECK_HELPER}")
        containers: list[ContainerRecord] = []
        runtime = ""
        if files.keys() >= {*_RUNTIME_FILES["crictl"]}:
            runtime = cri_runtime(files["crictl_version.txt"])
            containers += parse_crictl(files["crictl_ps.json"], files["crictl_images.json"], runtime)
        if files.keys() >= {*_RUNTIME_FILES["docker"]}:
            in_pods = {c.container_id for c in containers}
            containers += [c for c in parse_docker(files["docker_ps.jsonl"], files["docker_images.jsonl"])
                           if c.container_id not in in_pods and not (runtime == "docker" and c.name.startswith(_POD_SANDBOX))]
        containers.sort(key=lambda c: (c.namespace, c.pod, c.name, c.container_id))
        k8s = parse_k8s(*(files.get(name, "") for name in _K8S_FILES), runtime, any(c.pod for c in containers))
        reasons = []
        if failed:
            reasons.append(f"{failed} 로 컨테이너를 조회하지 못해 최근 변화가 빠져 있습니다. {_CHECK_HELPER}")
        if len(containers) > MAX_CONTAINERS:
            reasons.append(f"컨테이너 {len(containers)}개 가운데 {MAX_CONTAINERS}개만 보냈습니다.")
            containers.sort(key=lambda c: c.state == "exited")  # 실행 중인 것이 빠지면 서버는 그 이미지를 그만 쓰는 것으로 본다
        value = containers[:MAX_CONTAINERS], k8s
        return Partial(value, " ".join(reasons)) if reasons else value
