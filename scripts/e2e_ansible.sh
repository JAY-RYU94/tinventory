#!/bin/bash
# Ansible 역할 종단 검증: 서버+PostgreSQL ← ansible 컨테이너가 SSH 로 실제 Linux 컨테이너 2종(systemd 가 도는 ubuntu, rocky)에 배포
#   문법·린트 → 입력 확인 → --check 무변경 → 설치 → 멱등 → 설정 변경 → 서명된 릴리스 → 변조 거부 → 재등록 → 토큰 비노출 → 제거
# 사용: scripts/e2e_ansible.sh   (docker 와 인터넷이 필요하다. 끝나면 만든 것을 모두 지운다)
# shellcheck source=scripts/e2e_lib.sh
. "$(dirname "$0")/e2e_lib.sh"

TARGETS="ubuntu rocky"

play() {   # ansible-playbook 인자…
  docker exec -w /repo/deploy/ansible -e ANSIBLE_HOST_KEY_CHECKING=False "$RUN-control" ansible-playbook -i /root/inventory.ini site.yml "$@" 2>&1 |
    tee -a "$TMP/ansible.log"
}
deploy() { play -e "swinv_server_url=$URL" -e swinv_ca_file=/root/ca.pem -e @/root/secrets.yml "$@"; }
changes() { sed -n 's/^\([a-z]*\) .* changed=\([0-9]*\) .*/\1=\2/p' "$OUT" | sort | paste -sd ' ' -; }   # 바로 앞 실행의 서버별 변경 수
unchanged() { same "$1" "rocky=0 ubuntu=0" "$(changes)"; }
changed() { if grep -qE '^rocky=[1-9][0-9]* ubuntu=[1-9][0-9]*$' <<<"$(changes)"; then pass "$1"; else bad "$1 ($(changes))"; fi; }
installed() { on "$1" sha256sum "$AGENT" /etc/swinventory/agent.json /etc/swinventory/token; }

echo "서버 이미지를 만들고 서버를 띄웁니다. 처음에는 몇 분 걸립니다."
up --build

echo "--- 컨트롤 노드와 대상 서버 준비"
quiet docker build -t "$RUN-control:1" - <<'DOCKERFILE'
FROM python:3.14.11-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client openssl && pip install ansible-core==2.22.1 ansible-lint==26.11.1
DOCKERFILE
quiet docker run -d --name "$RUN-control" --network "$NET" -v "$PWD/deploy:/repo/deploy:ro" "$RUN-control:1" sleep infinity
quiet on control ssh-keygen -q -t ed25519 -N '' -f /root/id
put control /root/ca.pem <"$TMP/ca.pem"
put control /root/secrets.yml <<<"swinv_ingest_token: $ENROLL_TOKEN"
put control /root/inventory.ini <<INVENTORY
[swinventory_targets]
ubuntu ansible_host=$RUN-ubuntu
rocky ansible_host=$RUN-rocky
[swinventory_targets:vars]
ansible_user=deploy
ansible_ssh_private_key_file=/root/id
ansible_python_interpreter=/usr/bin/python3
INVENTORY
systemd_host ubuntu "sudo openssh-server"
host rocky --init rockylinux:9 sleep infinity
quiet on rocky sh -c 'dnf install -y python3 iproute shadow-utils util-linux sudo openssh-server && ssh-keygen -A && /usr/sbin/sshd'
for n in $TARGETS; do
  sudo_account "$n" deploy
  on control cat /root/id.pub | put "$n" /home/deploy/.ssh/authorized_keys
  quiet on "$n" chown -R deploy: /home/deploy/.ssh
  # 대상에서 실행되는 명령의 인자를 계속 적어 둔다(토큰이 프로세스 목록에 보이는지 나중에 본다)
  docker exec -d "$RUN-$n" sh -c 'while :; do cat /proc/[0-9]*/cmdline 2>/dev/null | tr "\0" " " >>/root/argv; sleep 0.05; done'
done

echo "--- 문법과 입력"
check "문법 검사를 통과한다" play --syntax-check
check "ansible-lint 를 통과한다" docker exec -w /repo/deploy/ansible "$RUN-control" ansible-lint --offline -q site.yml roles
exits 2 "https 가 아닌 서버 주소는 거절한다" deploy -e "swinv_server_url=http://inventory.example.com"
says "  이유를 알린다" "swinv_server_url 에 https:// 로 시작하는 서버 주소를 지정하세요"
exits 2 "/ 로 끝나는 서버 주소는 거절한다" deploy -e "swinv_server_url=$URL/"
says "  이유를 알린다" "끝에 / 는 붙이지 않습니다"
exits 2 "처음 설치하는 서버에 등록 토큰이 없으면 멈춘다" deploy -e swinv_ingest_token=
says "  할 일을 알린다" "swinv_ingest_token 에 서버 등록 화면에서 받은 등록 토큰을 지정하세요"
quiet docker run -d --name "$RUN-empty" --network "$NET" -e SWINV_AGENT_DIR=/nowhere -e SWINV_READ_TOKENS="$READ_TOKEN" "$RUN-server"
quiet within 300 on empty python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
exits 2 "서버에 에이전트 파일이 없으면 멈춘다" deploy -e "swinv_server_url=http://$RUN-empty:8000" -e swinv_allow_insecure_http=true
says "  할 일을 알린다" "서버에 Linux 에이전트(swinventory-agent.pyz)가 없습니다"

echo "--- 설치"
check "--check 가 끝까지 돈다" deploy --check
changed "  설치가 필요하다고 알린다"
for n in $TARGETS; do check "  [$n] 아무것도 바꾸지 않는다" on "$n" sh -c '[ ! -e /usr/local/lib/swinventory ] && [ ! -e /etc/swinventory ]'; done
check "설치하고 첫 수집까지 확인한다" deploy
same "서버 2대가 등록된다" "rocky ubuntu" "$(get /v1/hosts | field "' '.join(sorted(h['hostname'] for h in d))")"
for n in $TARGETS; do
  check "[$n] 등록 토큰과 임시 폴더를 남기지 않는다" no_enrollment_leftovers "$n"
done
check "두 번째 배포가 성공한다" deploy
unchanged "  아무것도 바꾸지 않는다"
check "토큰 없이 다시 배포할 수 있다" deploy -e swinv_ingest_token=
unchanged "  아무것도 바꾸지 않는다"
check "수집 주기만 바꿔도 적용한다" deploy -e swinv_interval=daily
changed "  두 서버 모두 바뀐다"
check "  [ubuntu] 타이머가 바뀐다" on ubuntu grep -x 'OnCalendar=daily' /etc/systemd/system/swinventory.timer

echo "--- 서명된 릴리스와 변조"
api /download/SHA256SUMS -f >"$TMP/SHA256SUMS"
quiet openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$TMP/release.key"
quiet openssl pkey -in "$TMP/release.key" -pubout -out "$TMP/release.pub"
quiet openssl dgst -sha256 -sign "$TMP/release.key" -out "$TMP/SHA256SUMS.sig" "$TMP/SHA256SUMS"
for file in SHA256SUMS SHA256SUMS.sig release.pub; do put control "/root/$file" <"$TMP/$file"; done
signed=(-e swinv_release_manifest=/root/SHA256SUMS -e swinv_release_signature=/root/SHA256SUMS.sig -e swinv_release_public_key=/root/release.pub)
check "서명된 목록으로 배포한다" deploy "${signed[@]}"
put control /root/SHA256SUMS <<<"$(cat "$TMP/SHA256SUMS")"$'\n'"승인하지 않은 줄"
exits 2 "서명 뒤에 바뀐 목록은 거절한다" deploy "${signed[@]}"
says "  이유를 알린다" "Verification failure"
before=$(for n in $TARGETS; do installed "$n"; done)
exits 2 "에이전트의 해시가 다르면 배포하지 않는다" deploy -e "swinv_agent_sha256_linux=$(printf '%064d' 0)"
says "  이유를 알린다" "에이전트의 SHA-256 이 다릅니다"
same "  설치된 에이전트·설정·토큰은 그대로다" "$before" "$(for n in $TARGETS; do installed "$n"; done)"

echo "--- 재등록"
token_id=$(admin "/v1/tokens?host_id=$(host_id ubuntu)" | field "d['items'][0]['id']")
quiet admin "/v1/tokens/$token_id" -X DELETE
exits 6 "[ubuntu] 회수한 토큰으로는 수집하지 못한다" agent ubuntu collect
check "[ubuntu] swinv_force 로 다시 등록한다" deploy -e swinv_force=true --limit ubuntu -vvv
check "[ubuntu] 다시 수집한다" agent ubuntu collect --require-delivery

echo "--- 토큰 비노출"
says "-vvv 로그를 남겼다" "SSH: EXEC" "$TMP/ansible.log"
for n in $TARGETS; do
  on "$n" cat /root/argv >"$TMP/argv-$n"
  says "[$n] 설치 명령의 인자를 기록했다" "--token-file" "$TMP/argv-$n"
done
not_exposed() { exits 1 "$1 토큰이 Ansible 로그와 대상의 프로세스 인자에 없다" grep -cF "$2" "$TMP/ansible.log" "$TMP"/argv-*; }
not_exposed 등록 "$ENROLL_TOKEN"
for n in $TARGETS; do not_exposed "[$n] 수집" "$(on "$n" cat /etc/swinventory/token)"; done

echo "--- 제거"
check "제거할 때도 --check 로 미리 본다" play -e swinv_state=absent --check
changed "  제거가 필요하다고 알린다"
for n in $TARGETS; do check "  [$n] 아무것도 지우지 않는다" on "$n" test -s "$AGENT"; done
check "서버 주소와 토큰 없이 제거한다" play -e swinv_state=absent
for n in $TARGETS; do check "  [$n] 프로그램은 지우고 설정은 남긴다" on "$n" sh -c '[ ! -e /usr/local/lib/swinventory ] && [ -s /etc/swinventory/token ]'; done
check "설정까지 제거한다" play -e swinv_state=absent -e swinv_purge=true
for n in $TARGETS; do check "  [$n] 설정·상태·계정이 남지 않는다" on "$n" sh -c '[ ! -e /etc/swinventory ] && [ ! -e /var/lib/swinventory ] && ! id swinventory'; done
check "이미 제거한 서버에 다시 돌린다" play -e swinv_state=absent -e swinv_purge=true
unchanged "  아무것도 바꾸지 않는다"

completed=1
