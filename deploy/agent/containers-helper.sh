#!/bin/sh
# swinventory 컨테이너 헬퍼 — root 로 실행되는 **읽기 전용** 조회 스크립트(systemd timer).
#
# 컨테이너 런타임 소켓(containerd·docker)은 root 만 쓸 수 있고, 에이전트는 root 없이 돈다. 그래서 이 스크립트가 고정된 조회 명령만
# 실행해 원본 출력을 $OUT 에 쓰고, **해석은 비특권 에이전트가 한다**(root 로 도는 코드를 이 수십 줄로 한정한다).
#   - 실행하는 명령: crictl ps|images|version, docker ps|images|container inspect, kubelet|k3s|rke2 --version, sha256sum(CA 인증서), grep(server: 줄, 열린 소켓)
#   - 쓰는 곳: $OUT 한 곳(root:swinventory 2750, 파일 0640). 다른 곳은 건드리지 않는다.
#   - 복사하지 않는 것: kubeconfig 의 인증서·토큰·키(server: 줄만 뽑는다), 컨테이너 환경변수·마운트. docker 는 고른 필드만 받는다.
#     crictl 은 필드를 고를 수 없어 kubelet 이 붙인 라벨·주석(preStop 명령줄 포함)이 원본에 섞인다. 에이전트가 파드 이름만 꺼내고 나머지는 서버로 보내지 않는다.
set -eu
OUT=${1:-/var/lib/swinventory-helper}
T=${SWINV_HELPER_TIMEOUT:-30}
umask 077                      # 잠금 파일을 에이전트 계정이 열 수 있으면 그 계정이 잠금을 쥐고 이 조회를 막을 수 있다
mkdir -p "$OUT" || exit 1
exec 9>"$OUT/.lock"
flock -n 9 || { echo "이전 조회가 아직 끝나지 않아 이번 회차를 건너뜁니다." >&2; exit 1; }
umask 027
rm -rf "$OUT"/.tmp.*           # 강제로 끝난 회차가 남긴 것
TMP=$(mktemp -d "$OUT/.tmp.XXXXXX") || exit 1
trap 'rm -rf "$TMP"' EXIT

have() { command -v "$1" >/dev/null 2>&1; }
run()  { # 결과파일 명령... — 시간 제한. 실패하면 이유를 저널에 남긴다. 잠금(9)은 물려주지 않는다: 남은 자식이 다음 회차를 막는다
  out=$TMP/$1; shift
  if have timeout; then set -- timeout "$T" "$@"; fi
  "$@" >"$out" 2>"$TMP/.err" 9>&- || { cat "$TMP/.err" >&2; return 1; }
}
listening() { # 소켓... — 연 프로세스가 있는가. 데몬이 사라져도 소켓 파일은 재부팅할 때까지 남을 수 있다
  for sock in "$@"; do [ -S "$sock" ] && grep -q "$sock\$" /proc/net/unix && return; done  # 데몬에 따라 앞에 /var 가 붙는다
  return 1
}
publish_status() {
  printf '%s %s\n' "${TMP##*/}" "$1" > "$TMP/.status"
  mv -f "$TMP/.status" "$OUT/collection_status.txt"
}

query_crictl() { # 소켓
  set -- crictl --runtime-endpoint "unix://$1" --image-endpoint "unix://$1"
  run crictl_ps.json "$@" ps -a -o json && run crictl_images.json "$@" images -o json && run crictl_version.txt "$@" version
}
query_docker() { # 소켓. docker ps 는 태그가 다른 이미지로 옮겨 가면 이름 대신 ID 를 보여, 만들 때 쓴 이름을 inspect 에서 얻는다
  set -- docker --host "unix://$1"
  run .docker_ids "$@" ps -aq --no-trunc || return
  # 그사이 사라진 컨테이너가 있으면 나머지를 내보내고도 실패로 끝난다. 하나도 얻지 못하면 빈 줄만 나온다
  run docker_ps.jsonl xargs -r "$@" container inspect --format '{"id":{{json .ID}},"name":{{json .Name}},"image":{{json .Config.Image}},"image_id":{{json .Image}},"state":{{json .State.Status}},"created":{{json .Created}}}' <"$TMP/.docker_ids" ||
    grep -q . "$TMP/docker_ps.jsonl" || return
  run docker_images.jsonl "$@" images --digests --no-trunc --format '{"repository":{{json .Repository}},"tag":{{json .Tag}},"digest":{{json .Digest}},"id":{{json .ID}}}'
}
STATUS=""
collect() { # 명령 소켓... — 런타임 하나를 조회하고 상태(ok·failed)를 적는다. 쓰지 않는 런타임은 적지 않는다
  cli=$1 state=""; shift
  if have "$cli"; then
    for sock in "$@"; do
      [ -S "$sock" ] || continue
      if "query_$cli" "$sock"; then state=ok; break; fi
      state=failed
    done
  fi
  if [ "$state" != ok ]; then
    rm -f "$TMP/${cli}_"*
    # 쓰던 런타임(지난 결과가 있다)을 조회할 수 없게 됐으면 실패다. 명령도 데몬도 없으면 제거된 것이다
    if have "$cli" || listening "$@"; then ls "$OUT/${cli}_"* >/dev/null 2>&1 && state=failed; fi
  fi
  [ "$state" != failed ] || echo "$cli 로 컨테이너를 조회하지 못했습니다. 더는 쓰지 않는 런타임이면 $cli 명령을 제거하거나 $OUT/${cli}_* 파일을 지우세요." >&2
  [ -z "$state" ] || STATUS="${STATUS:+$STATUS }$cli=$state"
}

# CRI(containerd·CRI-O·cri-dockerd)는 답하는 소켓을 쓴다. containerd 는 Docker 의 것일 수 있어 마지막에 묻는다
collect crictl /run/k3s/containerd/containerd.sock /run/crio/crio.sock /run/cri-dockerd.sock /run/containerd/containerd.sock
collect docker /run/docker.sock

# --- 쿠버네티스 노드 식별: 클러스터 CA 인증서 해시(공개 정보·모든 노드가 같음) + API 서버 주소(표시용) + 버전 ---
# 주소는 k3s 처럼 루프백(127.0.0.1)일 수 있어 클러스터를 구분하는 키로 쓰지 못한다 — 구분은 CA 해시로 한다.
for ca in /etc/kubernetes/pki/ca.crt /var/lib/rancher/rke2/agent/server-ca.crt /var/lib/rancher/k3s/agent/server-ca.crt; do
  if [ -r "$ca" ]; then sha256sum "$ca" | cut -d' ' -f1 > "$TMP/k8s_ca_sha256.txt"; break; fi
done
for kc in /etc/kubernetes/kubelet.conf /var/lib/rancher/rke2/agent/kubelet.kubeconfig /var/lib/rancher/k3s/agent/kubelet.kubeconfig; do
  if [ -r "$kc" ]; then grep -m1 '^ *server:' "$kc" | sed 's/^ *server: *//' > "$TMP/k8s_server.txt"; break; fi
done
for cli in kubelet rke2 k3s; do
  if have "$cli"; then run k8s_version.txt "$cli" --version || :; break; fi
done

# 수집 시각(에이전트가 오래된 결과를 현재 상태로 믿지 않게 한다)
date +%s > "$TMP/collected_at.txt"
publish_status updating

# 원자적 교체: 파일 단위로 mv. 이번에 만들어지지 않은 파일(제거된 런타임 등)은 이전 값을 남기지 않는다.
for f in "$OUT"/*; do
  [ -f "$f" ] || continue
  name=${f##*/}
  [ "$name" != "collection_status.txt" ] || continue
  case " $STATUS" in *" ${name%%_*}=failed"*) continue ;; esac  # 조회하지 못한 런타임은 지난 결과를 남긴다
  [ -e "$TMP/$name" ] || rm -f "$f"
done
for f in "$TMP"/*; do
  [ -f "$f" ] || continue
  chmod 0640 "$f"; mv -f "$f" "$OUT/$(basename "$f")"
done
publish_status "${STATUS:-none}"
case "$STATUS" in *failed*) exit 1 ;; esac
