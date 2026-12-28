"""root 헬퍼(deploy/agent/containers-helper.sh)를 실제로 돌리고 그 결과를 에이전트가 읽는다. 런타임 명령은 대역이고 소켓은 진짜 유닉스 소켓이다."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path

import pytest

from swinventory.agent.collectors.containers import HelperContainers
from swinventory.agent.runtime.fs import LocalFileReader
from swinventory.common.models import K8sNodeInfo

SCRIPT = Path(__file__).resolve().parents[2] / "deploy" / "agent" / "containers-helper.sh"
TOOLS = ("sh", "basename", "cat", "chmod", "cut", "date", "flock", "grep", "ls", "mkdir", "mktemp", "mv", "rm", "sed", "sha256sum", "sleep", "timeout", "xargs")
pytestmark = pytest.mark.skipif(not (shutil.which("flock") and Path("/proc/net/unix").exists()), reason="Linux 전용")

# 하위 명령에 맞는 응답을 내보낸다. 응답 파일이 없으면 런타임이 답하지 않는 것이다.
STUB = """#!/bin/sh
echo "$*" >> "$0.calls"
[ ! -f "$0.d/hang" ] || exec sleep 60
[ ! -f "$0.d/lingering" ] || sleep 3 &
case " $* " in *" inspect "*) f=inspect ;; *" images "*) f=images ;; *" ps "*) f=ps ;; *) f=version ;; esac
for refused in $(cat "$0.d/refused" 2>/dev/null); do case "$*" in *"$refused"*) f=refused-socket ;; esac; done
[ -f "$0.d/$f" ] || { echo "stub: $f 에 답하지 않는다" >&2; exit 1; }
cat "$0.d/$f"
[ ! -f "$0.d/$f.exit" ] || exit "$(cat "$0.d/$f.exit")"
"""


class Host:
    """헬퍼가 도는 서버 한 대."""

    def __init__(self, root: Path):
        self.root, self.bin, self.out = root, root / "bin", root / "out"
        self.bin.mkdir()
        # 상속한 PATH 를 순서대로 따르되 필요한 도구만 보이게 한다. 이 컴퓨터에 깔린 docker 등이 시험에 끼어들지 않는다
        path = [str(self.bin)]
        for i, folder in enumerate(os.get_exec_path()):
            mirror = root / f"path{i}"
            mirror.mkdir()
            path.append(str(mirror))
            for tool in TOOLS:
                if Path(folder, tool).exists():
                    (mirror / tool).symlink_to(Path(folder, tool))
        self.env = {"PATH": os.pathsep.join(path)}
        self._sockets: dict[str, socket.socket] = {}
        self._script = root / "helper.sh"
        self._script.write_text(re.sub(r"/(run|etc/kubernetes|var/lib/rancher)/", rf"{root}/\1/", SCRIPT.read_text(encoding="utf-8")), encoding="utf-8")

    def install(self, cli: str, **answers: str) -> None:
        (self.bin / cli).write_text(STUB, encoding="utf-8")
        (self.bin / cli).chmod(0o755)
        self.answer(cli, **answers)

    def answer(self, cli: str, **answers: str) -> None:
        folder = self.bin / f"{cli}.d"
        folder.mkdir(exist_ok=True)
        for old in folder.iterdir():
            old.unlink()
        for name, body in answers.items():
            (folder / name.replace("_", ".")).write_text(body, encoding="utf-8")

    def uninstall(self, cli: str) -> None:
        (self.bin / cli).unlink()

    def listen(self, name: str, *, prefix: str = "") -> None:
        path = self.root / "run" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        self._sockets[name] = socket.socket(socket.AF_UNIX)
        self._sockets[name].bind(f"{prefix}{path}")
        self._sockets[name].listen()

    def stop(self, name: str, *, leave_file: bool = False) -> None:
        """systemd 가 연 소켓은 데몬이 사라져도 파일이 재부팅할 때까지 남는다."""
        self._sockets.pop(name).close()
        if not leave_file:
            (self.root / "run" / name).unlink()

    def run(self) -> subprocess.CompletedProcess:
        return subprocess.run(["sh", str(self._script), str(self.out)], env=self.env, capture_output=True, text=True, timeout=60)

    def collect(self):
        return HelperContainers(LocalFileReader(), helper_dir=str(self.out)).collect()

    def close(self) -> None:
        for sock in self._sockets.values():
            sock.close()


@pytest.fixture
def host():
    with tempfile.TemporaryDirectory() as root:      # tmp_path 는 유닉스 소켓 경로 한도(108자)를 넘길 수 있다
        host = Host(Path(root))
        yield host
        host.close()


CONTAINERD, CRI_DOCKERD, DOCKERD = "containerd/containerd.sock", "cri-dockerd.sock", "docker.sock"


def container_id(name: str) -> str:
    """에이전트는 앞 12자로 컨테이너를 구별하므로 앞부분부터 달라야 한다."""
    return f"{name.encode().hex():0<64}"


def docker_answers(*names: str, image: str = "nginx:1.25") -> dict[str, str]:
    rows = [{"id": container_id(n), "name": f"/{n}", "image": image, "image_id": "sha256:" + "a" * 64, "state": "running",
             "created": "2026-12-01T00:00:00.123456789Z"} for n in names]
    return {"ps": "".join(f"{r['id']}\n" for r in rows), "inspect": "".join(json.dumps(r) + "\n" for r in rows),
            "images": json.dumps({"repository": "nginx", "tag": "1.25", "digest": "<none>", "id": "sha256:" + "a" * 64}) + "\n"}


def crictl_answers(*names: str) -> dict[str, str]:
    rows = [{"id": container_id(n), "metadata": {"name": n}, "image": {"userSpecifiedImage": "registry.k8s.io/pause:3.10"}, "imageRef": "sha256:" + "b" * 64,
             "state": "CONTAINER_RUNNING", "createdAt": "1700000000000000000"} for n in names]
    return {"ps": json.dumps({"containers": rows}), "images": '{"images":[]}', "version": "RuntimeName:  containerd\n"}


def names(result) -> list[str]:
    assert result.ok, result.error
    return sorted(c.name for c in result.value[0])


@pytest.fixture
def docker_host(host):
    """Docker 를 쓰던 서버. 한 번 조회를 마쳤다."""
    host.install("docker", **docker_answers("web"))
    host.listen(DOCKERD)
    assert host.run().returncode == 0 and names(host.collect()) == ["web"]
    return host


@pytest.mark.parametrize("leave_file", [False, True], ids=["소켓 없음", "죽은 소켓 파일"])
def test_moving_from_docker_to_containerd_reports_only_the_new_runtime(docker_host, leave_file):
    docker_host.uninstall("docker")
    docker_host.stop(DOCKERD, leave_file=leave_file)
    docker_host.install("crictl", **crictl_answers("coredns"))
    docker_host.listen(CONTAINERD)
    run = docker_host.run()
    assert (run.returncode, run.stderr) == (0, "")
    result = docker_host.collect()
    assert names(result) == ["coredns"] and result.warning is None
    assert not list(docker_host.out.glob("docker_*"))


def test_removing_one_of_two_runtimes_keeps_the_other(docker_host):
    docker_host.install("crictl", **crictl_answers("coredns"))
    docker_host.listen(CONTAINERD)
    assert docker_host.run().returncode == 0 and names(docker_host.collect()) == ["coredns", "web"]
    docker_host.uninstall("crictl")
    docker_host.stop(CONTAINERD)
    assert docker_host.run().returncode == 0
    result = docker_host.collect()
    assert names(result) == ["web"] and result.warning is None


def test_a_socket_of_the_same_name_elsewhere_does_not_keep_a_removed_runtime(docker_host):
    """어느 사용자든 자기 폴더에 run/docker.sock 이라는 소켓을 열 수 있다."""
    docker_host.uninstall("docker")
    docker_host.stop(DOCKERD)
    docker_host.listen(f"alice{docker_host.root}/run/{DOCKERD}")
    assert docker_host.run().returncode == 0
    result = docker_host.collect()
    assert result.ok and result.value is None


def test_removing_the_only_runtime_means_not_applicable(docker_host):
    docker_host.uninstall("docker")
    docker_host.stop(DOCKERD)
    assert docker_host.run().returncode == 0
    result = docker_host.collect()
    assert result.ok and result.value is None        # 서버가 옛 컨테이너를 비운다
    assert not list(docker_host.out.glob("docker_*"))


def _daemon_stopped(host):
    host.stop(DOCKERD)


def _daemon_not_answering(host):
    host.answer("docker")


def _daemon_hanging(host):
    host.answer("docker", hang="")
    host.env["SWINV_HELPER_TIMEOUT"] = "1"


def _only_the_command_is_gone(host):
    host.uninstall("docker")
    host.stop(DOCKERD)
    host.listen(DOCKERD, prefix="/.")                # 데몬은 같은 소켓을 /var/run/docker.sock 처럼 다른 접두사로 열기도 한다


def _inspect_failed(host):
    host.answer("docker", ps="a" * 64 + "\n", inspect="\n", inspect_exit="1", images="")      # 실제 docker 도 이때 빈 줄을 낸다


@pytest.mark.parametrize("breakage", [_daemon_stopped, _daemon_not_answering, _daemon_hanging, _only_the_command_is_gone, _inspect_failed])
def test_a_failing_runtime_keeps_its_last_result_without_blocking_the_other(docker_host, breakage):
    docker_host.install("crictl", **crictl_answers("coredns"))
    docker_host.listen(CONTAINERD)
    breakage(docker_host)
    for _ in range(2):                               # 다음 회차에도 지난 결과가 남아 있어야 한다
        run = docker_host.run()
        assert run.returncode == 1 and "docker" in run.stderr
        result = docker_host.collect()
        assert names(result) == ["coredns", "web"]
        assert "docker" in result.warning and "crictl" not in result.warning


def test_the_journal_says_how_to_drop_a_runtime_that_is_no_longer_used(docker_host):
    """데몬만 지우고 명령은 남긴 서버. 잠시 멈춘 것과 구별할 수 없어 사람이 정한다."""
    docker_host.install("crictl", **crictl_answers("coredns"))
    docker_host.listen(CONTAINERD)
    _daemon_stopped(docker_host)
    journal = docker_host.run().stderr
    assert "docker 로 컨테이너를 조회하지 못했습니다." in journal and f"{docker_host.out}/docker_* " in journal
    for old in docker_host.out.glob("docker_*"):
        old.unlink()
    assert docker_host.run().returncode == 0
    result = docker_host.collect()
    assert names(result) == ["coredns"] and result.warning is None


def test_a_hanging_runtime_is_asked_only_once(docker_host):
    """명령마다 시간 제한을 다 쓰면 서비스의 시간 제한을 넘겨 다른 런타임의 결과까지 버려진다."""
    _daemon_hanging(docker_host)
    calls = docker_host.bin / "docker.calls"
    calls.write_text("", encoding="utf-8")
    assert docker_host.run().returncode == 1
    assert len(calls.read_text(encoding="utf-8").splitlines()) == 1


def test_a_process_left_behind_does_not_hold_the_lock(docker_host):
    """busybox 의 timeout 은 명령이 끝난 뒤에도 제한 시간까지 남는다. 잠금을 물려받으면 그동안 다음 회차가 돌지 못한다."""
    docker_host.answer("docker", **docker_answers("web"), lingering="")
    assert docker_host.run().returncode == 0
    assert docker_host.run().returncode == 0


def test_leftovers_of_a_killed_round_are_removed(docker_host):
    """서비스의 시간 제한을 넘기면 헬퍼가 스스로 치울 새 없이 죽는다. 그대로 두면 회차마다 쌓인다."""
    leftover = docker_host.out / ".tmp.killed"
    leftover.mkdir()
    (leftover / "docker_ps.jsonl").write_text("{}", encoding="utf-8")
    assert docker_host.run().returncode == 0
    assert not leftover.exists()


def test_two_rounds_do_not_overlap(docker_host):
    docker_host.answer("docker", **docker_answers("web", "db"))
    with open(docker_host.out / ".lock", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        run = docker_host.run()
    assert run.returncode != 0 and "끝나지 않" in run.stderr
    assert names(docker_host.collect()) == ["web"]


def test_a_failing_only_runtime_is_an_error(docker_host):
    docker_host.answer("docker")
    run = docker_host.run()
    assert run.returncode == 1 and "stub: ps 에 답하지 않는다" in run.stderr      # 이유가 저널에 남는다
    result = docker_host.collect()
    assert not result.ok and "docker" in result.error
    docker_host.answer("docker", **docker_answers("web", "db"))
    assert docker_host.run().returncode == 0 and names(docker_host.collect()) == ["db", "web"]


def test_a_runtime_that_never_answered_is_reported_too(host):
    host.install("docker")
    host.install("crictl", **crictl_answers("coredns"))
    host.listen(DOCKERD)
    host.listen(CONTAINERD)
    assert host.run().returncode == 1
    result = host.collect()
    assert names(result) == ["coredns"] and "docker" in result.warning


@pytest.mark.parametrize("unused", ["docker 명령만 있음", "crictl 없이 Docker 의 containerd 만 있음"])
def test_a_runtime_that_was_never_used_is_not_a_failure(host, unused):
    if unused == "docker 명령만 있음":
        host.install("docker")
        host.install("crictl", **crictl_answers("app"))
        host.listen(CONTAINERD)
    else:
        host.install("docker", **docker_answers("app"))
        host.listen(DOCKERD)
        host.listen(CONTAINERD)
    assert host.run().returncode == 0
    result = host.collect()
    assert names(result) == ["app"] and result.warning is None


def test_a_cri_socket_that_does_not_answer_is_skipped(host):
    """docker-ce 의 containerd 는 CRI 를 끈 채 돈다. 같은 서버의 쿠버네티스는 cri-dockerd 를 쓴다."""
    host.install("crictl", **crictl_answers("coredns"), refused=CONTAINERD)
    host.listen(CONTAINERD)
    host.listen(CRI_DOCKERD)
    assert host.run().returncode == 0
    assert names(host.collect()) == ["coredns"]


def test_a_container_that_vanishes_between_the_queries_is_left_out(docker_host):
    both = docker_answers("web", "job")
    docker_host.answer("docker", ps=both["ps"], images=both["images"], inspect=docker_answers("web")["inspect"], inspect_exit="1")
    assert docker_host.run().returncode == 0
    assert names(docker_host.collect()) == ["web"]


def test_no_containers_is_an_empty_list(docker_host):
    docker_host.answer("docker", ps="", images="")
    assert docker_host.run().returncode == 0
    result = docker_host.collect()
    assert result.ok and result.value == ([], None)


@pytest.mark.parametrize("ca, kubeconfig, command", [
    ("etc/kubernetes/pki/ca.crt", "etc/kubernetes/kubelet.conf", "kubelet"),
    ("var/lib/rancher/rke2/agent/server-ca.crt", "var/lib/rancher/rke2/agent/kubelet.kubeconfig", "rke2"),
    ("var/lib/rancher/k3s/agent/server-ca.crt", "var/lib/rancher/k3s/agent/kubelet.kubeconfig", "k3s"),
], ids=["kubeadm", "rke2", "k3s"])
def test_a_kubernetes_node_publishes_its_identity_but_not_its_credentials(host, ca, kubeconfig, command):
    """kubeconfig 의 키와 토큰으로 이 노드 행세를 할 수 있다. 에이전트 계정이 읽는 폴더에는 서버 주소만 나와야 한다."""
    config = """apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: c2VrcmV0
    server: https://10.0.0.1:6443
  name: prod
users:
- name: node
  user: {client-key-data: c2VrcmV0, token: c2VrcmV0}
"""
    for path, body in {ca: "certificate", kubeconfig: config}.items():
        (host.root / path).parent.mkdir(parents=True, exist_ok=True)
        (host.root / path).write_text(body, encoding="utf-8")
    host.install(command, version=f"{command} v1.34.1 (abc)\n")
    host.install("crictl", **crictl_answers("coredns"))
    host.listen(CONTAINERD)
    assert host.run().returncode == 0
    assert host.collect().value[1] == K8sNodeInfo(hashlib.sha256(b"certificate").hexdigest(), "https://10.0.0.1:6443", "v1.34.1", "containerd")
    assert not [p.name for p in host.out.iterdir() if p.is_file() and "c2VrcmV0" in p.read_text(encoding="utf-8")]


def test_docker_is_asked_only_for_fields_that_hold_no_secrets(docker_host):
    """환경변수·라벨·마운트·명령줄에는 비밀번호가 들어 있기도 하다."""
    calls = (docker_host.bin / "docker.calls").read_text(encoding="utf-8")
    assert set(re.findall(r"{{(?:json )?(.*?)}}", calls)) == {
        ".ID", ".Name", ".Config.Image", ".Image", ".State.Status", ".Created", ".Repository", ".Tag", ".Digest"}


def test_an_interrupted_publication_is_not_read(docker_host):
    docker_host.answer("docker", **docker_answers("web", "db"))
    (docker_host.bin / "chmod").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    (docker_host.bin / "chmod").chmod(0o755)
    assert docker_host.run().returncode != 0
    assert not docker_host.collect().ok              # 새 결과와 옛 결과가 섞여 있을 수 있다
    (docker_host.bin / "chmod").unlink()
    assert docker_host.run().returncode == 0 and names(docker_host.collect()) == ["db", "web"]


def test_results_are_readable_by_the_agents_group_only(docker_host):
    published = [p for p in docker_host.out.iterdir() if not p.name.startswith(".")]
    assert {p.name for p in published} >= {"collection_status.txt", "collected_at.txt", "docker_ps.jsonl", "docker_images.jsonl"}
    assert {p.stat().st_mode & 0o777 for p in published} == {0o640}
    assert not list(docker_host.out.glob(".tmp.*"))
    # 읽기로 열기만 해도 잠글 수 있다. 에이전트 계정이 잠금을 쥐고 root 의 조회를 막지 못하게 한다
    assert (docker_host.out / ".lock").stat().st_mode & 0o777 == 0o600
