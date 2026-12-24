#!/bin/bash
# 쿠버네티스 노드 종단 검증: 서버+PostgreSQL ← 진짜 k3s 가 도는 Debian 노드(특권 컨테이너)에 서버가 만든 명령으로 설치한 에이전트와 root 헬퍼
#   crictl(실제 containerd) → root 헬퍼 → 비특권 에이전트 → 서버: 클러스터 식별(CA 해시)·파드·이미지·권한 분리를 확인한다.
# k3s 는 공식 rancher/k3s 이미지(버전 고정)에서 실행 파일만 꺼내 노드에 넣는다. 원격 설치 스크립트를 내려받아 실행하지 않는다.
# 사용: scripts/e2e_k8s.sh   (docker 와 인터넷이 필요하다. 파드 이미지를 내려받느라 몇 분 걸리고, 끝나면 만든 것을 모두 지운다)
# shellcheck disable=SC2016  # 작은따옴표 안의 $ 는 노드의 셸이 푼다
# shellcheck source=scripts/e2e_lib.sh
. "$(dirname "$0")/e2e_lib.sh"

K3S_IMAGE=${K3S_IMAGE:-rancher/k3s:v1.34.1-k3s1}

within() {   # 초 명령…   성공할 때까지 3초마다 다시 해 본다
  local deadline=$((SECONDS + $1))
  shift
  until "$@"; do
    [ "$SECONDS" -lt "$deadline" ] || return 1
    sleep 3
  done
}
explain_pods() { on node sh -c 'kubectl get pods -A; kubectl get events -A --field-selector type=Warning | tail -5' 2>&1 | sed 's/^/    /'; }
node() { field "$1" <"$TMP/node.json"; }   # 서버가 아는 노드 상세에서 꺼낸다

echo "서버 이미지를 만들고 서버를 띄웁니다. 처음에는 몇 분 걸립니다."
up --build

echo "--- k3s 노드 준비"
# 컨테이너의 루트(overlay) 위에서는 containerd 가 overlayfs 를 쓸 수 없다. 공식 이미지가 VOLUME 으로 선언한 경로들을 익명 볼륨으로 둔다
host node --privileged --tmpfs /run -v /var/lib/rancher/k3s -v /var/lib/kubelet -v /var/lib/cni -v /var/log debian:12 sleep infinity
quiet on node sh -c 'apt-get update && apt-get install -y python3 iproute2 ca-certificates'
# 이미지의 /bin 은 정적 실행 파일 모음(k3s·containerd·runc·CNI 플러그인, aux/ 에 iptables 계열)이라 그대로 복사해 쓸 수 있다
quiet docker create --name "$RUN-k3s" "$K3S_IMAGE"
quiet docker cp "$RUN-k3s:/bin" "$TMP/k3s"
quiet docker cp "$TMP/k3s" "$RUN-node:/opt/k3s"
quiet on node sh -c 'for name in k3s crictl kubectl; do ln -sf /opt/k3s/k3s "/usr/local/bin/$name"; done'
# cgroup v2: 루트 그룹에 프로세스가 있으면 kubelet 이 하위 그룹을 만들지 못한다. 공식 이미지의 진입점처럼 옮기고 컨트롤러를 켠다
quiet on node sh -c '[ ! -f /sys/fs/cgroup/cgroup.controllers ] || {
  mkdir -p /sys/fs/cgroup/init
  xargs -rn1 </sys/fs/cgroup/cgroup.procs >/sys/fs/cgroup/init/cgroup.procs 2>/dev/null || :
  sed -e "s/ / +/g" -e "s/^/+/" </sys/fs/cgroup/cgroup.controllers >/sys/fs/cgroup/cgroup.subtree_control
}'
docker exec -d "$RUN-node" sh -c 'PATH=$PATH:/opt/k3s:/opt/k3s/aux exec k3s server --disable traefik --disable metrics-server --disable servicelb \
  "--kubelet-arg=eviction-hard=imagefs.available<1%,nodefs.available<1%" "--kubelet-arg=eviction-minimum-reclaim=imagefs.available=1%,nodefs.available=1%" >/root/k3s.log 2>&1'
echo "k3s 가 뜨기를 기다립니다. 파드 이미지를 내려받느라 몇 분 걸릴 수 있습니다."
if ! within 270 on node sh -c 'kubectl get nodes 2>/dev/null | grep -q " Ready"'; then
  on node tail -20 /root/k3s.log
  exit 1
fi
pass "k3s 노드가 준비됐다"
if within 180 on node sh -c '[ "$(kubectl get pods -A --no-headers 2>/dev/null | grep -c " Running")" -ge 2 ]'; then
  pass "기본 파드 2개가 돈다"
else
  bad "기본 파드 2개가 돈다"
  explain_pods
fi

echo "--- 설치와 첫 수집"
give_enrollment_files node
check "서버가 만든 명령으로 설치하고 첫 수집을 보낸다" on node sh -c "$(get '/v1/enrollment?ca=true' | field "d['commands']['linux']")"
says "crictl 을 보고 컨테이너 헬퍼를 함께 돌린다" "컨테이너 헬퍼를 실행합니다"
detail node >"$TMP/node.json"
same "모든 수집기가 성공한다" "{}" "$(node "d['host']['last_errors']")"
same "클러스터는 CA 인증서의 해시로 구분한다" "$(on node sha256sum /var/lib/rancher/k3s/agent/server-ca.crt | cut -d' ' -f1)" "$(node "d['k8s']['cluster_id']")"
same "쿠버네티스 버전을 수집한다" "$(on node k3s --version | sed -n 's/^k3s version \([^ ]*\).*/\1/p')" "$(node "d['k8s']['version']")"
same "API 주소와 런타임을 수집한다" True "$(node "'127.0.0.1:6443' in d['k8s']['api_server'] and 'containerd' in d['k8s']['runtime']")"
# 쿠버네티스가 답하는 값과 비교한다. 이미지는 해시가 아니라 읽을 수 있는 이름이어야 한다
same "실제 파드의 컨테이너를 이미지·파드 이름과 함께 수집한다" \
  "$(on node kubectl get pods -n kube-system --field-selector status.phase=Running -o json | field "sorted((c['name'], c['image'], p['metadata']['name']) for p in d['items'] for c in p['spec']['containers'])")" \
  "$(node "sorted((c['name'], c['image'], c['pod']) for c in d['containers'] if c['state'] == 'running' and c['namespace'] == 'kube-system')")"
same "클러스터 1개·노드 1개·파드 2개 이상으로 센다" "(1, 1, True)" "$(get /v1/k8s/clusters | field "(len(d), d[0]['node_count'], d[0]['pod_count'] >= 2)")"

echo "--- 권한 분리"
check "에이전트 계정은 containerd 를 직접 쓰거나 헬퍼 결과를 바꿀 수 없다" on node runuser -u swinventory -- sh -c 'cd /var/lib/swinventory-helper && ! touch forged && ! crictl ps'
exits 1 "헬퍼 결과에 kubeconfig 의 키와 토큰이 없다" on node grep -rE 'PRIVATE KEY|client-key-data|token:' /var/lib/swinventory-helper

echo "--- 실제 변경과 이벤트"
quiet on node kubectl run swinv-probe --image=rancher/mirrored-library-busybox:1.36.1 --restart=Never -- sleep 600
within 120 on node sh -c 'crictl ps -o json 2>/dev/null | grep -q "\"swinv-probe\""' || explain_pods
check "다시 수집한다" collect node
same "새 이미지를 쓰는 파드가 이벤트로 남는다" "['1.36.1']" \
  "$(get '/v1/events?type=container_image_added' | field "[e['new_value'] for e in d if e['subject_key'].endswith('mirrored-library-busybox')]")"

completed=1
