"""컨테이너 헬퍼가 남긴 파일(진짜 k3s·Docker 에서 헬퍼를 돌려 얻은 출력)을 비특권 에이전트가 해석한다."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from swinventory.agent.collectors.containers import HELPER_DIR, HelperContainers
from swinventory.common.models import K8sNodeInfo
from tests.fakes import FakeFileReader

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "containers"
K3S, DOCKER = FIX / "k3s", FIX / "docker"


def load(directory: Path) -> dict[str, str]:
    return {f"{HELPER_DIR}/{p.name}": p.read_text(encoding="utf-8") for p in directory.iterdir() if p.is_file()}


def at(files: dict[str, str], *, age=timedelta(minutes=5)):
    """helper 의 collected_at 으로부터 age 뒤를 '지금'으로 하는 시계."""
    ts = int(files[f"{HELPER_DIR}/collected_at.txt"].strip())
    return lambda: datetime.fromtimestamp(ts, timezone.utc) + age


def collect(files, **kw):
    return HelperContainers(FakeFileReader(files), at(files, **kw)).collect()


def published(states: str, **files: str) -> dict[str, str]:
    """헬퍼가 한 회차를 게시한 폴더. 파일 이름의 점은 밑줄 두 개로 쓴다."""
    named = {name.replace("__", "."): text for name, text in files.items()}
    return {f"{HELPER_DIR}/{name}": text for name, text in
            {"collection_status.txt": f".tmp.Ab12Cd {states}\n", "collected_at.txt": "1700000100\n", **named}.items()}


NO_IMAGES = '{"images": []}'
CRI_VERSION = "Version:  0.1.0\nRuntimeName:  containerd\n"


def crictl(ps: str, images: str = NO_IMAGES, version: str = CRI_VERSION, **files: str):
    return collect(published("crictl=ok", crictl_ps__json=ps, crictl_images__json=images, crictl_version__txt=version, **files))


# --- 진짜 k3s(containerd + crictl) ---
def test_real_k3s_helper_output_is_parsed_into_containers_and_node_identity():
    files = load(K3S)
    res = collect(files)
    assert res.ok and res.name == "containers"
    containers, k8s = res.value
    by_name = {c.name: c for c in containers}
    assert set(by_name) == {"local-path-provisioner", "coredns"}
    lpp = by_name["local-path-provisioner"]
    assert (lpp.runtime, lpp.state, lpp.pod.startswith("local-path-provisioner-"), lpp.namespace) == ("containerd", "running", True, "kube-system")
    assert lpp.image == "rancher/local-path-provisioner:v0.0.32"            # userSpecifiedImage 를 정규화(docker.io/ 제거)
    assert lpp.image_id == "sha256:0594e75cdd5df85c117280c0671da048b04e853ac30c7e078fe5ad981dfa92cd"
    assert lpp.image_digest == "sha256:9289da488b07912cb4128eb96928a331a5f3e60c28c5cfc5790f354a4ad0cc68"
    assert len(lpp.container_id) == 12 and lpp.created_at.startswith("2026-")
    assert k8s == K8sNodeInfo(cluster_id="91c99b828fa997d253056b4d6f74b5d9f748f9c183c7a963d6f377adfdb66d68",
                              api_server="https://127.0.0.1:6443", version="v1.34.1+k3s1", runtime="containerd")


def test_labels_annotations_and_env_are_never_kept():
    """라벨·어노테이션에는 비밀이 들어 있을 수 있다 — 화이트리스트한 필드(파드 이름·네임스페이스)만 꺼낸다."""
    containers, _ = collect(load(K3S)).value
    blob = json.dumps([c.to_dict() for c in containers])
    for leak in ("io.kubernetes.container.hash", "terminationMessagePath", "annotations", "labels"):
        assert leak not in blob
    assert not any(hasattr(c, "labels") or hasattr(c, "env") for c in containers)


# --- 진짜 Docker ---
ALPINE = "sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
BUSYBOX = "sha256:8a45424ddf949bbe9bb3231b05f9032a45da5cd036eb4867b511b00734756d6f"


def test_real_docker_helper_output():
    containers, k8s = collect(load(DOCKER)).value
    by_name = {c.name: c for c in containers}
    assert set(by_name) == {"swinv-f1-a", "swinv-f1-b", "swinv-f1-moved", "swinv-f1-replaced", "swinv-f1-byid"}
    a = by_name["swinv-f1-a"]
    assert (a.runtime, a.container_id, a.state, a.image, a.pod, a.namespace) == ("docker", "2000594bb357", "running", "alpine:3.20", "", "")
    assert (a.image_id, a.image_digest) == (ALPINE, ALPINE)          # 목록의 alpine 줄에는 다이제스트가 비어 있고 같은 ID 의 다른 줄에 있다
    assert by_name["swinv-f1-b"].state == "exited"
    assert a.created_at == "2026-12-24T09:24:17+00:00"
    assert k8s is None                                       # 쿠버네티스 흔적이 없는 일반 서버


def test_a_moved_tag_does_not_change_a_running_docker_container():
    """이 출력에서 swinv-f1-app:1.0 과 swinv-f1-own:1 은 컨테이너를 띄운 뒤 다른 이미지로 옮겨졌다."""
    by_name = {c.name: c for c in collect(load(DOCKER)).value[0]}
    moved, replaced = by_name["swinv-f1-moved"], by_name["swinv-f1-replaced"]
    assert (moved.image, moved.image_id) == ("swinv-f1-app:1.0", ALPINE)
    assert (replaced.image, replaced.image_id) == ("swinv-f1-own:1", "sha256:73cd7a0538148abf30f1117fbc8f8e00b5feb11a5e563cac0e9024512a936e46")
    assert replaced.image_digest == ""                       # 옛 이미지는 목록에 없다 — 지금 그 태그가 가리키는 이미지의 값을 쓰지 않는다


@pytest.mark.parametrize("given", ["8a45424ddf94", BUSYBOX, BUSYBOX.removeprefix("sha256:")])
def test_a_container_started_by_image_id_gets_a_readable_name(given):
    files = load(DOCKER)
    files[f"{HELPER_DIR}/docker_ps.jsonl"] = files[f"{HELPER_DIR}/docker_ps.jsonl"].replace('"8a45424ddf94"', json.dumps(given))
    (c,) = [c for c in collect(files).value[0] if c.name == "swinv-f1-byid"]
    assert (c.image, c.image_id) == ("rancher/mirrored-library-busybox:1.36.1", BUSYBOX)
    untagged = [json.dumps({"repository": repo, "tag": "<none>", "digest": "<none>", "id": BUSYBOX}) for repo in ("<none>", "busybox")]
    files[f"{HELPER_DIR}/docker_images.jsonl"] = "\n".join(untagged)
    (c,) = [c for c in collect(files).value[0] if c.name == "swinv-f1-byid"]
    assert (c.image, c.image_id, c.image_digest) == (BUSYBOX, BUSYBOX, "")


def test_the_order_of_the_image_list_does_not_change_the_result():
    """docker images 는 부를 때마다 순서가 다르다. 이름이 여럿인 이미지를 ID 로 띄운 컨테이너가 회차마다 다른 이름이 되면 안 된다."""
    files = load(DOCKER)
    path = f"{HELPER_DIR}/docker_images.jsonl"
    extra = json.dumps({"repository": "swinv-f1-second", "tag": "1", "digest": "sha256:" + "f" * 64, "id": BUSYBOX})
    lines = [*files[path].splitlines(), extra]
    results = [collect({**files, path: "\n".join(order)}).value for order in (lines, lines[::-1])]
    assert results[0] == results[1]
    (c,) = [c for c in results[0][0] if c.name == "swinv-f1-byid"]
    assert (c.image, c.image_digest) == ("rancher/mirrored-library-busybox:1.36.1", BUSYBOX)


def test_docker_secrets_in_labels_and_env_are_not_in_helper_output_or_result():
    """swinv-f1-a 는 환경변수 DB_PASSWORD=hunter2 와 라벨 token=sekrit 로 띄웠다."""
    files = load(DOCKER)
    for text in [*files.values(), json.dumps([c.to_dict() for c in collect(files).value[0]])]:
        assert "hunter2" not in text and "sekrit" not in text


def test_a_short_repository_name_is_not_mistaken_for_an_image_id():
    row = json.dumps({"id": "a" * 64, "name": "/web", "image": "d9e8", "image_id": ALPINE, "state": "running", "created": ""})
    images = json.dumps({"repository": "alpine", "tag": "3.20", "digest": "<none>", "id": ALPINE})
    (c,), _ = collect(published("docker=ok", docker_ps__jsonl=row, docker_images__jsonl=images)).value
    assert c.image == "d9e8:latest"


@pytest.mark.parametrize("created, expected", [
    ("2026-12-24T09:24:17.096705024Z", "2026-12-24T09:24:17+00:00"),
    ("2026-12-24T18:24:17+09:00", "2026-12-24T09:24:17+00:00"),
    ("0001-01-01T00:00:00+09:00", ""), ("", ""), ("어제", ""),
])
def test_docker_creation_time(created, expected):
    row = json.dumps({"id": "a" * 64, "name": "/web", "image": "nginx:1.25", "image_id": ALPINE, "state": "running", "created": created})
    (c,), _ = collect(published("docker=ok", docker_ps__jsonl=row, docker_images__jsonl="")).value
    assert (c.name, c.image, c.created_at) == ("web", "nginx:1.25", expected)


@pytest.mark.parametrize("state, expected", [("restarting", "running"), ("paused", "paused"), ("removing", "exited"), ("dead", "exited"), ("stopping", "unknown")])
def test_docker_states(state, expected):
    """재시작을 되풀이하는 컨테이너가 실행 중이 아닌 것으로 오가면 이미지가 설치·제거된 것으로 기록된다."""
    row = json.dumps({"id": "a" * 64, "name": "/web", "image": "nginx:1.25", "image_id": ALPINE, "state": state, "created": ""})
    (c,), _ = collect(published("docker=ok", docker_ps__jsonl=row, docker_images__jsonl="")).value
    assert c.state == expected


# --- 적용 대상 아님 / 오래됨 / 부분 ---
def test_helper_not_installed_means_not_applicable_not_an_error():
    res = HelperContainers(FakeFileReader({})).collect()
    assert res.ok and res.value is None                      # 오케스트레이터는 이것을 collected 에 넣지 않는다


def test_a_host_whose_runtimes_were_all_removed_is_not_applicable():
    res = collect(published("none"))
    assert res.ok and res.value is None
    stale = collect(published("none"), age=timedelta(hours=4))
    assert not stale.ok                                      # 헬퍼가 멈췄으면 지금도 없는지 알 수 없다


def test_an_installed_helper_that_has_no_result_yet_is_an_error():
    """설치되지 않은 것과 다르다: '적용 대상 아님'으로 보내면 서버가 현재 상태를 비운다."""
    res = collect({f"{HELPER_DIR}/collected_at.txt": "1700000100\n"})
    assert not res.ok and "마치지 못했습니다" in res.error


def test_unreadable_helper_folder_is_an_error_not_uninstalled():
    class Denied(FakeFileReader):
        def read_text(self, path):
            raise PermissionError(13, "Permission denied", path)

    files = load(DOCKER)
    res = HelperContainers(Denied(files), at(files)).collect()
    assert not res.ok and "PermissionError" in res.error


def test_stale_helper_result_is_an_error_not_current_truth():
    """타이머가 멈췄다면 마지막 값을 '현재 상태'로 서버에 보내 가짜 변경 없음을 만들면 안 된다."""
    res = collect(load(K3S), age=timedelta(hours=4))
    assert not res.ok and "4시간" in res.error and "swinventory-containers.timer" in res.error
    assert collect(load(K3S), age=timedelta(hours=2, minutes=59)).ok


def test_result_changing_while_it_is_read_is_an_error():
    class Moving(FakeFileReader):
        def read_text(self, path):
            text = super().read_text(path)
            self.files[f"{HELPER_DIR}/collection_status.txt"] = ".tmp.next00 updating\n"
            return text

    files = load(DOCKER)
    res = HelperContainers(Moving(files), at(files)).collect()
    assert not res.ok and "갱신" in res.error


@pytest.mark.parametrize("states", ["updating", "", "crictl=ok docker=ok"])
def test_an_unfinished_or_incomplete_round_is_an_error(states):
    files = {**load(DOCKER), f"{HELPER_DIR}/collection_status.txt": f".tmp.Ab12Cd {states}\n"}
    res = collect(files)
    assert not res.ok and res.value is None
    assert ("crictl_ps.json" in res.error) == ("crictl" in states)     # 성공했다는데 파일이 없으면 0개로 읽지 않는다


def test_one_failing_runtime_does_not_hide_the_other():
    """실패한 런타임의 파일은 헬퍼가 남겨 둔 지난 결과다. 빼고 보내면 서버가 그 컨테이너들을 제거된 것으로 본다."""
    files = {**load(DOCKER), **load(K3S), f"{HELPER_DIR}/collection_status.txt": ".tmp.Ab12Cd crictl=ok docker=failed\n"}
    res = collect(files)
    assert res.ok and {c.runtime for c in res.value[0]} == {"docker", "containerd"}
    assert "docker" in res.warning and "crictl" not in res.warning


def test_a_node_that_runs_pods_through_docker_reports_each_container_once():
    """cri-dockerd 노드에서는 kubelet 이 만든 컨테이너가 crictl 과 docker 에 모두 나온다. 파드마다 하나씩 있는 자리 잡기용(pause)은 docker 에만 나온다."""
    ids = {name: f"{n:064x}" for n, name in enumerate(["app", "pause", "tool"], start=0xABCDEF012345)}
    ids = {name: value[::-1] for name, value in ids.items()}                 # 앞 12자가 서로 다르게
    ps = json.dumps({"containers": [{"id": ids["app"], "image": {"image": "nginx:1.27"}, "state": "CONTAINER_RUNNING", "createdAt": "1700000000000000000",
                                     "metadata": {"name": "app"}, "labels": {"io.kubernetes.pod.name": "web-0", "io.kubernetes.pod.namespace": "shop"}}]})
    docker = "\n".join(json.dumps({"id": ids[key], "name": name, "image": image, "image_id": "", "state": "running", "created": ""}) for key, name, image in (
        ("app", "/k8s_app_web-0_shop_0d1e_0", "nginx:1.27"), ("pause", "/k8s_POD_web-0_shop_0d1e_0", "registry.k8s.io/pause:3.10"), ("tool", "/backup", "restic:0.17")))

    def names(version: str, crictl_state: str = "ok"):
        res = collect(published(f"crictl={crictl_state} docker=ok", crictl_ps__json=ps, crictl_images__json=NO_IMAGES, crictl_version__txt=version,
                                docker_ps__jsonl=docker, docker_images__jsonl=""))
        assert res.ok
        return sorted((c.name, c.pod) for c in res.value[0])

    assert names("RuntimeName:  docker\n") == [("app", "web-0"), ("backup", "")]
    assert ("k8s_POD_web-0_shop_0d1e_0", "") in names(CRI_VERSION), "쿠버네티스가 쓰지 않는 docker 의 컨테이너는 이름이 어떻든 보낸다"


@pytest.mark.parametrize("lost", ["docker_ps.jsonl", "docker_images.jsonl", "crictl_version.txt"])
def test_an_incomplete_last_result_of_a_failing_runtime_is_ignored(lost):
    """게시하다 끊긴 다음 회차에 그 런타임이 실패하면 지난 결과의 일부만 남아 있다."""
    failing, working = ("crictl", DOCKER) if lost.startswith("crictl") else ("docker", K3S)
    files = {**load(DOCKER), **load(K3S), f"{HELPER_DIR}/collection_status.txt": ".tmp.Ab12Cd crictl=ok docker=ok\n".replace(f"{failing}=ok", f"{failing}=failed")}
    del files[f"{HELPER_DIR}/{lost}"]
    res = collect(files)
    assert res.ok and res.value[0] == collect(load(working)).value[0]
    assert failing in res.warning


def test_every_runtime_failing_is_an_error():
    files = {**load(DOCKER), f"{HELPER_DIR}/collection_status.txt": ".tmp.Ab12Cd crictl=failed docker=failed\n"}
    res = collect(files)
    assert not res.ok and "crictl·docker" in res.error


def test_successful_empty_runtime_list_is_still_valid():
    files = load(DOCKER)
    files[f"{HELPER_DIR}/docker_ps.jsonl"] = ""
    res = collect(files)
    assert res.value == ([], None) and res.warning is None


def test_corrupt_helper_file_fails_the_collector_without_partial_data():
    files = load(K3S); files[f"{HELPER_DIR}/crictl_ps.json"] = "{not json"
    res = collect(files)
    assert not res.ok and res.value is None


def test_garbled_collected_at_is_an_error():
    files = load(K3S); files[f"{HELPER_DIR}/collected_at.txt"] = "yesterday\n"
    res = HelperContainers(FakeFileReader(files), lambda: datetime.now(timezone.utc)).collect()
    assert not res.ok and "수집 시각" in res.error and "yesterday" in res.error


# --- 형식 변형(옛 containerd·cri-o) ---
def _cri(image, **extra):
    return json.dumps({"containers": [{"id": "a" * 64, "metadata": {"name": "app"}, "image": image, "imageRef": "sha256:" + "c" * 64, "state": "CONTAINER_EXITED",
                                       "createdAt": "1700000000000000000", "labels": {"io.kubernetes.pod.name": "p", "io.kubernetes.pod.namespace": "ns"}, **extra}]})


def test_old_containerd_puts_the_readable_ref_in_image_image():
    (c,), _ = crictl(_cri({"image": "docker.io/library/nginx:1.25"}), version="RuntimeName:  cri-o\nRuntimeVersion:  1.29.1\n").value
    assert (c.image, c.runtime, c.state, c.pod, c.namespace, c.created_at) == ("nginx:1.25", "cri-o", "exited", "p", "ns", "2023-11-14T22:13:20+00:00")


SHA, DIGEST = "sha256:" + "c" * 64, "sha256:" + "d" * 64


def test_sha_only_image_is_resolved_through_the_image_list():
    imgs = json.dumps({"images": [{"id": SHA, "repoTags": ["docker.io/team/app:2.0"], "repoDigests": [f"docker.io/team/app@{DIGEST}"]}]})
    (c,), _ = crictl(_cri({"image": SHA}), imgs).value
    assert (c.image, c.image_id, c.image_digest) == ("team/app:2.0", SHA, DIGEST)


def test_the_order_of_tags_and_digests_does_not_change_the_result():
    names = ["docker.io/team/app:2.0", "docker.io/team/app:stable"], [f"docker.io/team/app@{DIGEST}", f"registry.local/app@sha256:{'e' * 64}"]
    results = [crictl(_cri({"image": SHA}), json.dumps({"images": [{"id": SHA, "repoTags": tags, "repoDigests": digests}]})).value
               for tags, digests in (names, [n[::-1] for n in names])]
    assert results[0] == results[1]
    assert (results[0][0][0].image, results[0][0][0].image_digest) == ("team/app:2.0", DIGEST)


def test_sha_only_image_whose_tag_moved_keeps_its_repository():
    """옛 kubelet 은 이미지를 ID 로만 넘긴다. 태그가 옮겨 가면 목록에는 다이제스트만 남는다."""
    imgs = json.dumps({"images": [{"id": SHA, "repoTags": [], "repoDigests": [f"docker.io/team/app@{DIGEST}"]}]})
    (c,), _ = crictl(_cri({"image": SHA}), imgs).value
    assert (c.image, c.image_id, c.image_digest) == (f"team/app@{DIGEST}", SHA, DIGEST)


def test_unresolvable_sha_image_is_kept_as_the_id_not_dropped():
    (c,), _ = crictl(_cri({"image": SHA})).value
    assert (c.image, c.image_id, c.image_digest, c.state) == (SHA, SHA, "", "exited")


@pytest.mark.parametrize("listed", [True, False])
def test_a_reference_by_digest_is_not_reported_as_an_image_id(listed):
    """CRI-O 는 imageRef 에 '저장소@다이제스트'를 적는다. 그대로 ID 로 보내면 길이 한도를 넘는다."""
    ref = f"quay.io/openshift-release-dev/ocp-v4.0-art-dev@{DIGEST}"
    other = f"mirror.local/ocp@sha256:{'a' * 64}"            # 같은 이미지를 다른 저장소에서도 받았다
    imgs = json.dumps({"images": [{"id": "c" * 64, "repoTags": [], "repoDigests": [other, ref]}]}) if listed else NO_IMAGES
    (c,), _ = crictl(_cri({"image": ref}, imageRef=ref), imgs).value
    assert (c.image, c.image_id, c.image_digest) == (ref, "c" * 64 if listed else "", DIGEST)


def test_node_with_version_and_a_successful_empty_runtime_is_still_a_k8s_node():
    _, k8s = crictl('{"containers":[]}', k8s_version__txt="Kubernetes v1.29.3\n").value
    assert k8s == K8sNodeInfo(cluster_id="", api_server="", version="v1.29.3", runtime="containerd")


def test_api_server_with_credentials_is_dropped():
    files = load(K3S); files[f"{HELPER_DIR}/k8s_server.txt"] = "https://admin:pw@10.0.0.1:6443\n"
    _, k8s = collect(files).value
    assert k8s.api_server == ""


def test_huge_container_list_is_capped_and_says_so():
    items = [{"id": f"{i:064x}", "metadata": {"name": f"c{i}"}, "image": {"image": "x:1"}, "state": "CONTAINER_RUNNING", "createdAt": "1700000000000000000"} for i in range(5001)]
    res = crictl(json.dumps({"containers": items}))
    assert len(res.value[0]) == 5000 and "5001개 가운데 5000개" in res.warning
    res = crictl(json.dumps({"containers": items[:5000]}))
    assert len(res.value[0]) == 5000 and res.warning is None


def test_exited_containers_are_the_first_to_be_left_out():
    """끝난 작업을 지우지 않는 CI 서버에는 종료된 컨테이너가 수천 개 있다. 실행 중인 것이 빠지면 서버는 그 이미지를 그만 쓰는 것으로 본다."""
    items = [{"id": f"{i:064x}", "metadata": {"name": f"job{i:04}"}, "image": {"image": "ci/job:1"}, "state": "CONTAINER_EXITED"} for i in range(5000)]
    items += [{"id": "f" * 64, "metadata": {"name": "web"}, "image": {"image": "shop/web:2"}, "state": "CONTAINER_RUNNING"}]
    sent, _ = crictl(json.dumps({"containers": items})).value
    assert len(sent) == 5000 and [c.name for c in sent if c.state == "running"] == ["web"]


def test_readable_image_comes_from_user_specified_image_even_when_the_image_list_lacks_it():
    files = load(K3S)
    files[f"{HELPER_DIR}/crictl_images.json"] = NO_IMAGES
    containers, _ = collect(files).value
    assert {c.image for c in containers} == {"rancher/local-path-provisioner:v0.0.32", "rancher/mirrored-coredns-coredns:1.12.3"}
    assert all(c.image_digest == "" for c in containers)                      # 목록에 없으면 다이제스트는 모른다 — 지어내지 않는다
