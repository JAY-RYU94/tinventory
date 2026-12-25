# swinventory

사내 서버의 **설치 소프트웨어 목록**과 **커널(OS 빌드) 버전**을 수집·관리한다.
각 서버의 에이전트가 주기적으로 수집해 중앙 서버로 올리고, 서버는 현재 상태와 변경 이력
(설치/삭제/버전 변경/커널 변경/OS 변경)을 관리하며 웹 화면과 API 로 보여준다.

```
 [Linux 에이전트(Python 3.9+, 표준 라이브러리만)] ─┐
                                                   ├─ HTTPS + Bearer ─▶ [서버: Python 3.14 + FastAPI + 웹 화면] ─▶ PostgreSQL / SQLite
 [Windows 에이전트(C#, 단일 exe)]  ───────────────┘      계약: contracts/snapshot.v1.schema.json
```

| 구성 | 확인한 범위 |
|---|---|
| Linux 에이전트(Python 3.9 이상) | 실제 Ubuntu 22.04·Debian 12·Rocky 9 컨테이너, k3s 노드 |
| Windows 에이전트(C#) | 실제 Windows Server 2022·2025. 2016·2019 는 확인하지 못했다 |
| 서버와 화면 | SQLite 와 PostgreSQL 16, Chromium |
| 배포 | Docker Compose, `install.sh`, `install.ps1`, Ansible(Linux 대상) |
| 취약점 자료 | CISA KEV·NVD·OSV. 시험은 저장해 둔 응답으로 한다 |

컨테이너는 어떤 이미지가 어느 서버에서 도는지까지 모은다. 이미지 안에 든 패키지는 보지 않는다.

## 빠른 시작

서버는 Python 3.14(`.python-version`), Linux 에이전트는 대상 서버의 Python 3.9 이상에서 돈다. 화면을 고칠 때만 Node.js(`.nvmrc`)가 필요하다.

### 화면부터 보기 (가상 데이터)

```bash
python3.14 -m venv .venv && . .venv/bin/activate && pip install -e '.[server,postgres,dev]'
make demo        # http://127.0.0.1:8000, 다른 포트는 make demo DEMO_PORT=8001
```

`make demo`는 실행할 때마다 새 임시 DB에 가상 호스트 30대와 승인 테스트 계정을 만들고, 이번 실행에서만 쓸 비밀번호와 조회 토큰을 터미널에 보여 줍니다. 끝내면 DB도 지워집니다.

1. `demo-request`로 로그인하고 **SW 사용 승인 → 호스트에서 신청**에서 `design-ws-01.demo`를 선택합니다. **DBeaver Community**와 **draw.io Desktop**을 묶거나 따로 신청할 수 있습니다.
2. `demo-policy`로 로그인하고 **검토 대기**에서 시드에 들어 있는 **Notepad++** 요청 또는 방금 접수한 요청을 배정하고 승인합니다.
3. **업무용 앱 → 중앙 허용 목록**에서 **7-Zip**을 확인합니다. 같은 버전이 설치된 두 Windows 호스트에서 자동 허용됩니다.

데이터만 만들려면 `python scripts/seed_demo.py --db sqlite:///approval-demo.db --approval-demo`로 빈 SQLite DB를 지정합니다.

### 서버 배포 (Docker + PostgreSQL)

```bash
cp .env.example .env       # POSTGRES_PASSWORD, SWINV_INGEST_TOKENS, 최초 관리자 ID/PW 설정
docker compose up -d --build        # 기본은 127.0.0.1:8000 에만 바인딩
```

쓸 수 있는 설정과 기본값은 모두 [`.env.example`](.env.example) 에 있다. 기동할 때 전부 검사하고, 쓸 수 없는 값이나 이름의 오타가 있으면 이유를 알리고 멈춘다. 토큰과 관리자 계정이 모두 없어도 기동하지 않는다.

사내망에 열 때는 **반드시 TLS 를 끝내는 리버스 프록시 뒤에** 둔다. nginx 설정 예시는 [`deploy/nginx/swinventory.conf`](deploy/nginx/swinventory.conf) 이고, 다른 프록시를 쓰면 아래를 맞춘다.

| 맞출 것 | 빠뜨리면 |
|---|---|
| 요청 본문 32MB 이상(`SWINV_MAX_BODY_BYTES` 와 같게) | nginx 기본값은 1MB 라 패키지가 많은 서버의 수집이 413 으로 버려진다 |
| 접속한 쪽의 주소를 `X-Forwarded-For` 로, 접속 방식을 `X-Forwarded-Proto` 로 전달 + 서버에 `SWINV_TRUSTED_PROXIES=<프록시 IP 나 대역>` | 모두 한 곳에서 접속한 것으로 보여 로그인 횟수 제한을 전 직원이 나눠 쓰고, 감사 기록에도 프록시 주소만 남는다 |
| `SWINV_PUBLIC_URL=https://<접속 주소>` | 서버 등록 화면이 만드는 설치 명령에 잘못된 주소가 들어간다 |
| 응답 대기 시간 180초 이상(AI 설정의 제한 시간보다 길게) | AI 리포트를 만드는 동안 504 가 난다 |
| 요청 머리글을 받는 시간 제한(nginx `client_header_timeout`) | 머리글을 아주 천천히 보내는 연결이 쌓여도 서버가 끊지 못한다 |

서버가 보는 프록시 주소는 배포 방식에 따라 다르다. 프록시가 같은 컴퓨터에서 Docker 의 게시 포트로 접속하면 보통 브리지의 게이트웨이(예: `172.18.0.1`)다. 감사 기록의 접속 주소로 확인할 수 있다. 모든 주소(`0.0.0.0/0`)는 지정할 수 없다.

프록시 없이 직접 HTTPS 로 열려면 `python -m swinventory.server serve --ssl-certfile … --ssl-keyfile …` 를 쓴다.

### 서버 등록 — Linux·Windows 를 한 줄로

서버 화면의 **서버 등록**(`#/enroll`)이 대상 서버에서 실행할 설치 명령을 만들어 준다. 에이전트와 설치 스크립트는 서버가 내려주므로 파일을 옮길 필요가 없다.

1. 화면에서 대상 서버가 접속할 HTTPS 주소를 확인한다. 프록시 뒤라면 `SWINV_PUBLIC_URL` 을 정해 둔다.
2. 등록 토큰(`SWINV_INGEST_TOKENS`)을 대상 서버의 보호된 파일에 넣는다. 한 줄만 적는다.
3. 화면의 명령을 관리자 권한으로 실행한다. 첫 수집이 도착하면 "방금 등록한 서버"에 나타난다. 끝나면 등록 토큰 파일을 지운다.

**등록 토큰은 대상에 남지 않는다.** 설치 스크립트가 이 토큰을 그 서버의 수집에만 쓸 수 있는 토큰으로 바꿔 저장한다(만료 없음). 한 서버에서 토큰이 새도 다른 서버의 상태는 바꿀 수 없다. 이미 수집을 보낸 적이 있는 서버는 다시 등록할 수 없고, 관리자가 **API 토큰** 화면에서 그 서버의 토큰을 회수한 뒤에 할 수 있다.
같은 명령을 다시 실행하는 것은 괜찮다. 저장된 토큰이 유효하면 그대로 쓴다.

- **복제한 서버**: 서버는 Linux `/etc/machine-id`, Windows `MachineGuid` 로 구분한다. 템플릿을 복제한 뒤 이 값을 새로 만들고 나서 설치한다. 에이전트까지 든 템플릿은 만들지 않는다.
- **무결성**: 명령은 설치 스크립트와 에이전트의 SHA-256 을 각각 확인한다. 서버의 배포 파일이 바뀌면 명령을 새로 만든다. 해시도 같은 서버가 알려 주는 값이므로, 배포 서버를 따로 검증해야 하면 아래 Ansible 의 서명된 목록이나 Windows 의 `-SignerThumbprint`(Authenticode 서명자 지문)를 쓴다.
- **내려받기는 무인증**이다. 정해진 파일만 내보내고 비밀은 들어 있지 않다. 나머지 정보는 모두 토큰이 필요하다.
- **대상 서버**: Linux 는 Python 3.9 이상과 root 권한(설치할 때만), 권장 iproute2. curl·wget 이 없어도 된다. Windows 는 관리자 PowerShell 5.1 이상(.NET 설치 불필요).
- **서버에 담긴 파일**: Docker 이미지가 `swinventory-agent.pyz`·`install.sh`·`install.ps1` 과 Windows exe 를 담는다(`SWINV_AGENT_DIR`, 기본 `/opt/swinventory/agents`). exe 빌드에는 몇 분이 걸리며 `WITH_WINDOWS=0 docker compose up -d --build` 로 건너뛸 수 있다. 개발에서는 `make agents` 가 `dist/agents` 를 만든다.

#### Linux 설치 스크립트

```bash
sudo sh install.sh --server-url https://inventory.example.com --token-file ./enroll-token --pyz ./swinventory-agent.pyz   # 처음 설치
sudo sh install.sh --pyz ./swinventory-agent.pyz        # 에이전트만 바꾸기. 주지 않은 설정은 그대로 둔다
sudo sh install.sh --uninstall                          # 제거(--purge 를 붙이면 설정·토큰·보관한 스냅샷·계정도 지운다)
sh install.sh --help                                    # 모든 옵션
```

- **순서**: 받은 파일 확인 → 토큰 교환 → 파일 교체 → 타이머 등록 → 첫 수집 확인. 토큰 교환까지 실패하면 이미 설치된 에이전트와 설정은 바뀌지 않는다.
- **권한**: 수집은 로그인할 수 없는 전용 계정(`swinventory`, `--user` 로 변경)이 한다. 토큰과 설정은 `0640 root:swinventory`, 스풀은 `0600` 이다. systemd 는 capability 를 비우고 쓰기를 `/var/lib/swinventory` 로 제한한다. 이미 있는 계정은 홈·셸·기본 그룹이 전용 계정의 조건과 같을 때만 쓴다.
- **주기**: 기본은 1시간마다(`hourly`)이고 `--interval` 로 바꾼다. systemd 의 `OnCalendar` 표기다(예: `*:0/30`, `*-*-* 02:00:00`).
- **컨테이너 수집**은 `crictl` 이나 `docker` 가 있으면 켜지고 root 로 도는 조회 헬퍼가 함께 설치된다. 끄려면 `--no-containers` 를 준다. 다시 설치해도 꺼진 채로 있고 `--containers` 로 다시 켠다.
- systemd 가 없으면 정기 수집을 등록하지 않고 cron 에 넣을 명령을 알려 준다.

| 종료 코드 | 뜻 |
|---|---|
| 0 | 설치했고 첫 수집이 서버에 닿았다 |
| 1 | 설치하지 못했거나(해시 불일치 포함) 첫 수집이 실패했다 |
| 2 | 인자나 설정이 틀렸다 |
| 3 | 서버에 연결하지 못해 등록이나 첫 전송을 못 했다(주소·방화벽·CA 를 확인한다) |
| 4 | 서버가 거절했다. 이미 등록된 서버이면 토큰을 회수하고 다시 실행한다 |
| 6 | 서버가 토큰을 받지 않았다(잘못됐거나 만료·회수된 등록 토큰) |

### 대량 배포 — Ansible

서버가 많으면 `deploy/ansible/` 의 역할(`swinventory_agent`)로 한 번에 배포한다. 설치 스크립트는 컨트롤 노드의 저장소에서 복사하고, 에이전트는 서버에서 내려받아 해시를 확인한다. 등록 토큰은 보호된 임시 파일로 넘기고 끝나면 지운다.

```bash
cd deploy/ansible
cp inventory.example.ini inventory.ini                      # 대상 서버를 swinventory_targets 에 넣는다
echo 'swinv_ingest_token: <등록 토큰>' > swinv-secrets.yml && ansible-vault encrypt swinv-secrets.yml
ansible-playbook -i inventory.ini site.yml --ask-vault-pass -e swinv_server_url=https://inventory.example.com -e @swinv-secrets.yml
#   사전 점검:  … --check          제거:  ansible-playbook -i inventory.ini site.yml -e swinv_state=absent [-e swinv_purge=true]
```

- **멱등**: 에이전트와 설정이 같으면 아무것도 바꾸지 않는다. 서버 주소·CA·주기·설치 스크립트가 바뀌면 다시 설치한다. 등록 토큰만 바꾼 것은 다시 설치할 이유가 아니다(대상에는 교환한 토큰만 있다).
- **다시 등록**: 관리자가 토큰을 회수한 서버는 `-e swinv_force=true` 로 새 등록 토큰을 교환한다.
- **사설 CA**: `-e swinv_ca_file=/path/ca.pem`(컨트롤 노드의 경로). 비우면 대상의 설정을 그대로 둔다. 평문 http 는 `swinv_allow_insecure_http=true` 일 때만 쓴다(실험실 전용).
- **서명된 릴리스**: 컨트롤 노드에 `swinv_release_manifest`·`swinv_release_signature`·`swinv_release_public_key` 를 지정하면 서명을 확인한 `SHA256SUMS` 와 일치하는 파일만 설치한다. 서명은 별도 배포 키로 `openssl dgst -sha256 -sign` 을 쓰고, 공개키는 배포 서버와 다른 길로 나눠 준다.
- Linux 는 SSH + sudo, Windows 는 WinRM(`ansible-galaxy collection install ansible.windows`)을 쓴다.
- `make ansible-e2e` 가 컨테이너의 Ansible 로 Ubuntu·Rocky 에 점검·설치·재실행·주기 변경·서명 확인·변조 거부·재등록·제거를 해 본다. **Windows(`windows.yml`)는 WinRM 대상이 없어 실행하지 못했고 `ansible-lint` 검사까지만 했다.**

## 로그인·계정·토큰

사람은 ID·비밀번호로 로그인하고, 프로그램은 토큰을 쓴다. 공개 가입은 없고 관리자가 **사용자 관리**에서 계정을 만든다.

| 권한 | 할 수 있는 일 |
|---|---|
| 조회 | 전체 조회와 CSV |
| 요청자 | 관리자가 지정한 서버만 조회하고, 그 서버에 설치된 소프트웨어의 사용 승인을 신청 |
| 관리자 | 전체 조회, 승인 결정, 자산·설정·계정·토큰 관리 |

**최초 관리자**는 `.env` 에 아래 두 값을 함께 적고 서버를 시작하면 만들어진다. 기본 ID·비밀번호는 없다.

```dotenv
SWINV_ADMIN_USERNAME=admin
SWINV_ADMIN_PASSWORD=직접_정한_12자_이상의_값
```

사용자가 하나도 없을 때만 만들고, 첫 로그인 때 새 비밀번호로 바꾸게 한다. 만든 뒤에는 두 값을 지워도 된다. 다시 시작해도 비밀번호를 덮어쓰지 않는다.

### 계정

- **비밀번호**: 12~128자. 사용자 ID·제품 이름·흔한 말·이어지는 글자를 빼고 나면 남는 것이 거의 없는 값은 거절한다. 대문자나 기호를 섞으라고 하지는 않는다. 지금 것과 바로 전 것은 다시 쓸 수 없다. PBKDF2-HMAC-SHA256 600,000회와 사용자별 salt 로 저장한다.
- **관리자가 정한 비밀번호**(새 계정, 초기화)로 로그인하면 본인이 새 비밀번호로 바꾸기 전까지 다른 기능을 쓸 수 없다.
- **다중 인증**: **내 계정**에서 인증 앱(RFC 6238, 6자리·30초)을 등록하고 복구 코드 10개를 받는다. `SWINV_REQUIRE_MFA=admin`(또는 `all`)이면 등록하지 않은 사람은 등록 화면만 쓸 수 있다.
  필수로 바꾸기 전에 관리자부터 등록한다. 아직 등록하지 않은 계정에는 비밀번호를 아는 누구나 먼저 등록할 수 있다.
- **로그인한 곳**: 내 계정에서 어디서 로그인돼 있는지 보고 끝낼 수 있다. 관리자는 다른 사용자의 로그인을 모두 끝낼 수 있다. 로그인은 8시간 뒤 끝난다.
- 비밀번호·권한·활성 상태를 바꾸면 그 사용자의 로그인과 API 토큰이 다음 요청부터 모두 무효가 된다. 요청자를 다른 권한으로 바꾸면 지정해 둔 서버 범위도 비워진다. 마지막 활성 관리자는 낮추거나 끌 수 없다.
- **틀린 로그인**: 한 주소에서 같은 ID 로 5번, 또는 여러 ID 로 모두 30번 틀리면 그 주소만 15분 막는다. 다른 곳에서 누가 틀려도 본인은 자기 자리에서 로그인할 수 있다. 대신 그 ID 의 실패가 쌓이면 응답이 최대 8초까지 늦어진다. 인증 코드는 15분에 10번까지 틀릴 수 있다. 관리자가 비밀번호를 초기화하면 모두 바로 풀린다.

**인증 앱과 복구 코드를 모두 잃었으면** 다른 관리자가 사용자 관리에서 다중 인증을 초기화한다. 관리자가 한 명뿐이면 `SWINV_ADMIN_TOKENS` 에 토큰을 넣어 서버를 다시 띄우고, `GET /v1/users` 로 찾은 ID 로 `DELETE /v1/users/{id}/mfa` 를 부른 뒤 그 토큰을 지운다.

### 토큰

- **수집 토큰**은 서버마다 하나이고 그 서버의 수집에만 쓸 수 있으며 만료가 없다. 에이전트를 설치할 때 등록 토큰을 주면 저절로 바뀌어 저장된다([서버 등록](#서버-등록--linuxwindows-를-한-줄로)).
- **조회·관리자 토큰**은 **API 토큰** 화면에서 사용자를 골라 발급한다(1~720시간). 그 사용자의 권한을 넘지 못한다. 발급은 ID·비밀번호로 로그인했거나 환경변수의 관리자 토큰을 쓸 때만 된다. 새 사용자의 토큰은 그 사람이 첫 로그인에서 비밀번호를 바꾼 뒤에 발급한다. 요청자에게는 발급하지 않는다.
- 원문은 발급할 때 한 번만 보여 주고 DB 에는 해시만 남긴다. 회수하면 다음 요청부터 401 이다.
- **환경변수 토큰**(`SWINV_INGEST_TOKENS`·`SWINV_READ_TOKENS`·`SWINV_ADMIN_TOKENS`)은 계정과 별개인 배포 자격증명이다. 바꾸거나 없앨 때는 환경변수를 고치고 다시 띄운다. 한 주소에서 15분에 100번 틀린 토큰을 보내면 그 주소에서는 환경변수 토큰을 받지 않는다. 발급한 토큰은 계속 받는다.
- 토큰은 HS256 으로 서명하고 서명·발급자·대상·만료와 DB 의 회수 상태를 모두 확인한다. 서명 키는 `SWINV_JWT_SECRET`(32바이트 이상)이고, 없으면 암호화 키에서 따로 만들어 쓴다. 서버를 여러 개 띄우면 같은 DB 와 키를 쓴다.

브라우저는 로그인 토큰을 탭이 닫힐 때까지만 `sessionStorage` 에 둔다.

| 메서드 | 경로 | 권한·동작 |
|---|---|---|
| POST | `/v1/auth/login` | `{username,password,code?}` → `{id,access_token,token_type,expires_in,expires_at,role,pending}`. `code` 는 인증 앱이나 복구 코드. `pending` 은 먼저 끝내야 하는 일(`password_change_required`·`mfa_setup_required`) |
| GET, POST | `/v1/auth/me` , `/v1/auth/logout` | 내 정보와 다중 인증 상태 / 지금 로그인 끝내기 |
| POST | `/v1/auth/password` | `{current_password,new_password}` → 이어서 쓸 새 로그인. 이전 로그인과 토큰은 무효 |
| GET, DELETE | `/v1/auth/sessions` , `/v1/auth/sessions/{id}` | 로그인한 곳 목록 / 지금 것을 뺀 모두·하나 끝내기 |
| POST | `/v1/auth/mfa/setup` , `/v1/auth/mfa/enable` , `/v1/auth/mfa/disable` | 다중 인증 준비(비밀번호 확인) / 켜기(복구 코드는 이때 한 번만) / 끄기 |
| GET, POST, PATCH | `/v1/users` , `/v1/users/{id}` | 목록 / `{username,password,role}` 생성 / `{role?,active?,password?}` 변경 (admin) |
| DELETE | `/v1/users/{id}/sessions` , `/v1/users/{id}/mfa` | 그 사용자의 로그인 모두 끝내기 / 다중 인증 초기화 (admin) |
| GET, POST, DELETE | `/v1/tokens?q=&role=&status=&alert=&host_id=&enrolled_with=&sort=&direction=&page=` , `/v1/tokens/{id}` | 목록(`{items,total,page,page_size}`, `alert` 는 `expiring`·`expired`·`key_changed`) / `{name,role,user_id?,host_id?,expires_hours?}` 발급 / 회수 (admin) |
| POST | `/v1/tokens/revoke` | 여러 개 회수. `{ids:[…]}` 또는 `{enrolled_with}`(그 등록 토큰으로 등록한 서버의 토큰까지) (admin) |

거절에 `code` 가 있으면(`mfa_required`, `password_change_required` 등) 문구 대신 그것으로 구분한다.

## Windows 에이전트 (C#)

`windows-agent/` — .NET 10, **표준 라이브러리(BCL)만 사용**(NuGet 의존성 0), self-contained 단일 `swinventory-agent.exe`(≈12MB, 트리밍). 대상 서버에 .NET 설치가 필요 없다.
Linux 에이전트(Python)와 **같은 구조·같은 의미**다: 수집기 격리, 첫 스냅샷 기준선용 `collected`/`errors`, 스풀(오래된 순 재전송), 같은 설정 키와 종료 코드. 서버와는 `contracts/` 스키마로만 만난다.

| 수집 | 방법 |
|---|---|
| 소프트웨어 | HKLM Uninstall 64/32비트(SystemComponent·ParentKeyName·업데이트 항목 제외) + `Get-HotFix`(PowerShell). `Win32_Product`(WMI)는 쓰지 않는다 |
| 커널·재부팅 | `10.0.<CurrentBuildNumber>.<UBR>`(2012 는 `6.2`, 2012 R2 는 `6.3`), `RebootPending`/`RebootRequired` 키 존재 여부. UBR 이 없으면 세 칸으로 보내고 패치 수준을 모르는 서버로 본다 |
| IP·MAC·열린 포트 | **PowerShell 이 아니라 관리형 API**(`NetworkInterface`, `IPGlobalProperties`) — 관리자 권한이 필요 없고 Linux 에서도 동작해 컨테이너에서 실제로 검증했다. 루프백·링크 로컬·IPv6 임시 주소·식별 정보 없는 터널 장치와 UDP 동적 포트(49152+)는 제외 |
| host_id | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` |

```powershell
# 빌드(맥·Linux 에서 Docker 로): windows-agent/build.sh publish  →  windows-agent/artifacts/win-x64/swinventory-agent.exe
# 처음 설치(관리자 PowerShell). enroll-token 은 등록 토큰 한 줄만 든 파일이다
.\install.ps1 -ServerUrl https://inventory.example.com -TokenFile .\enroll-token -CaFile .\ca.pem -ExePath .\swinventory-agent.exe
# 에이전트만 바꾸기. 주지 않은 설정·토큰·인증서·수집 주기는 그대로 둔다
.\install.ps1 -ExePath .\swinventory-agent.exe
# 진단과 제거(-Purge 를 붙이면 설정·토큰·보관한 스냅샷·로그도 지운다)
& "$env:ProgramFiles\swinventory\swinventory-agent.exe" doctor --config "$env:ProgramData\swinventory\agent.json"
.\install.ps1 -Uninstall
```

- **설치 순서**: 폴더 확인 → 에이전트 확인(해시·서명) → 토큰 교환 → 파일 교체 → 예약 작업 등록 → 첫 수집 확인. 토큰 교환까지 실패하면 설치돼 있던 에이전트와 설정은 바뀌지 않는다. 등록 토큰은 저장하지 않으므로 설치가 끝나면 그 파일을 지운다.
- **권한**: 수집은 `LOCAL SERVICE` 의 제한된 권한으로 도는 **예약 작업**(기본 60분, 무작위 지연)이 한다. 이 계정은 실행 파일·토큰·설정을 읽기만 하고 `spool`·`logs` 폴더에만 쓴다. 다른 사용자가 먼저 만든 폴더나 다른 곳을 가리키는 링크이면 아무것도 바꾸지 않고 멈추며 고치는 방법을 알려 준다. `-NoTask` 는 예약 작업을 건드리지 않는다.
- **스위치도 주지 않으면 그대로 둔다.** 끄려면 `-CheckCertificateRevocation:$false` 처럼 값을 적는다.
- **`doctor`** 는 레지스트리·PowerShell·네트워크 API·설정·인증서 파일·서버 연결과 토큰을 항목마다 PASS/WARN/FAIL/SKIP 으로 알려 준다. 토큰이 이 서버용이 아니면 FAIL, 7일 안에 만료되면 WARN 이다. 서버에는 아무것도 저장하지 않고 토큰도 출력하지 않는다.
- **인증서**: `ca_file` 을 주면 그 CA 만 믿는다(Linux 와 같다). 다만 화면이 만드는 명령의 첫 줄은 `Invoke-WebRequest` 로 내려받으므로 Windows 인증서 저장소가 서버 인증서를 믿어야 한다. 서버 인증서가 폐기됐는지까지 보려면 `-CheckCertificateRevocation` 을 준다(사내 PKI 의 폐기 정보에 접근할 수 있어야 한다).
- 명령·설정 키·종료 코드는 아래 "에이전트"와 같다. 이름이 15자를 넘는 서버도 잘리지 않은 DNS 이름으로 보낸다.

**보내지 못할 때**는 `C:\ProgramData\swinventory\logs\agent.log` 와 `doctor` 를 먼저 본다. 작업 스케줄러의 "마지막 실행 결과"는 에이전트의 종료 코드인데 Windows 가 자기 오류 문구로 바꿔 보여 준다.

| 작업 스케줄러의 결과 | 뜻 | 할 일 |
|---|---|---|
| `0x0` | 수집해서 서버에 전달했다 | |
| `0x1`(잘못된 함수) | 수집하지 못했거나, 보내지도 보관하지도 못했다 | 로그의 오류를 본다 |
| `0x2`(파일을 찾을 수 없음) | 설정 오류 | 로그가 알려 주는 설정을 고친다 |
| `0x4`(파일을 열 수 없음) | 서버가 스냅샷을 거절했다 | 로그의 이유를 본다 |
| `0x5`(액세스가 거부됨) | 서버에 전달하지 못하고 보관했다 | 서버 주소·방화벽·인증서를 확인한다. 연결되면 밀린 것부터 보낸다 |
| `0x6`(핸들이 잘못됨) | 서버가 토큰을 거부했다 | 관리자가 이 서버의 수집 토큰을 회수한 뒤 새 등록 토큰으로 설치 명령을 다시 실행한다. 그동안의 스냅샷도 함께 전송된다 |

예전 버전을 mTLS 로 썼다면 클라이언트 인증서의 개인키 사본이 `LOCAL SERVICE` 의 `Microsoft\Crypto` 폴더에 남아 있을 수 있다. 다른 프로그램의 키와 구별할 수 없어 제거해도 지우지 않는다. 걱정되면 인증서를 다시 발급한다.

**검증**: 푸시할 때마다 GitHub Actions 의 Windows Server 2022·2025 에서 실제로 설치해 본다(`scripts/e2e_windows_install.ps1`): 설치와 폴더·계정 권한, `LOCAL SERVICE` 수집, `powershell.exe`·`pwsh` 로 업그레이드, 사설 CA 와 mTLS, 전송 실패와 복구, 제거, 화면이 만든 설치 명령.
Windows Server 2016·2019, 도메인에 가입한 서버, FIPS 정책을 켠 서버, 한국어 판에서는 확인하지 못했다. 이런 서버는 한 대에 먼저 설치하고 `doctor` 로 확인한다.

## 화면

ID·비밀번호 또는 기존 토큰으로 `/`에서 접속한다. 인증 토큰은 탭의 세션 저장소에 둔다.

화면 소스는 `frontend/src/` 의 React 코드다.

| 파일 | 맡는 일 |
|---|---|
| `app.jsx` · `navigation.js` | 주소와 화면을 잇는다 |
| `session.js` | 로그인, 권한 판단, API 호출 |
| `<이름>-routes.jsx` | 메뉴 하나의 화면. 주소의 조건을 읽고 API 를 불러 그린다 |
| `ui-table.jsx` · `collection-grid.jsx` · `form-controls.jsx` | 공통 표, 목록의 틀(쪽·검색·필터·CSV), 입력 칸과 창 |
| `labels.jsx` · `time.jsx` | 상태의 이름과 색, 시각 표시 |

소스를 바꾸면 `make web` 으로 번들(`server/web/frontend.js`)을 다시 만들어 함께 커밋한다. Node.js 버전은 `.nvmrc`, 라이브러리 버전은 `frontend/package-lock.json` 에 고정돼 있다. 이 명령과 CI 의 `npm --prefix frontend run check` 는 정의하지 않은 이름이나 쓰지 않는 변수가 있으면 멈춘다. 그 검사만 하려면 `make web-lint` 를 쓴다.

서버를 실행하는 데는 Node.js 가 필요 없고, 화면은 외부에서 아무것도 내려받지 않는다. AdminLTE CSS 는 자체 호스팅하며 라이선스와 출처는 `src/swinventory/server/web/vendor/` 의 `LICENSE`·`SOURCES.md` 에 있다.

| 화면 | 내용 |
|---|---|
| 개요 | 호스트 수, 수집 정상률, 재부팅 필요, 수집 오류, 수집 끊김, **커널 하한선 미달**, **IP 충돌**, **주의 포트 노출**, 수집 범위 차트, 실행 중 커널 분포 차트, 최근 변경 |
| 커널 | 버전별 분포(클릭 = 필터), 호스트별 실행 중/설치된 최신 커널, 하한선·준수/미달, 재부팅 필요, 태그 필터, CSV |
| 소프트웨어 | 패키지 검색 → 버전 분포 + 설치 호스트 목록, CSV |
| 호스트 | IP 열·IP 검색, 상태(정상/수집 오류/수집 끊김) 필터, 상세(커널·**인터페이스·열린 포트**·SW 목록·변경 이력), 태그 편집, 폐기 호스트 삭제 |
| 네트워크 | IP·MAC 인벤토리(검색·충돌 표시·CSV), 열린 포트 요약(프로토콜·노출 범위·주의 포트 필터)과 포트별 호스트 목록(CSV) |
| 변경 이력 | 유형·호스트·기간 필터, CSV |
| AI 리포트 | 조치 중심 문서형 보고서 생성·조회·마크다운 저장·인쇄/PDF 저장·삭제, 근거 집계(facts) 확인 |
| 업무용 앱·승인 | source/name/arch 기준 분류, 실제 설치 대상·버전 기준 승인 상태와 요청 흐름 |
| SW 사용 승인 | 호스트에서 설치된 업무용 앱을 골라 묶음 또는 SW별로 신청. 관리자가 중앙 사전 허용한 출처·패키지명·아키텍처·버전은 일치하는 모든 호스트의 허용 목록에 자동 반영 |
| 취약점 | CISA KEV·NVD 자료, exact 제품·버전 필터, 호스트별 설치·자산 담당자 근거와 영향 판정 |
| 설정 | 커널 하한선 편집, 취약점 피드 상태와 수동 동기화, AI 연결(엔드포인트·모델·키·추가 헤더·신뢰 영역·TLS) 설정과 연결 테스트 |

호스트명·패키지명처럼 수집된 값은 React가 텍스트로 렌더링한다. 서버는 CSP 헤더를 제공한다.
CSV 는 엑셀 수식 주입(`=`, `+`, `-`, `@` 로 시작하는 셀)을 막는다. 소유팀·환경은 수집이 아니라 **태그**(`team=infra`)로 서버에서 관리한다.

## 커널 하한선

설정 화면(또는 `PUT /v1/settings/kernel-policy`, 관리자)에서 OS 마다 쓸 수 있는 가장 낮은 커널을 정한다. **실행 중인 커널**이 이보다 낮으면 "미달"이다. 저장하면 다음 수집을 기다리지 않고 바로 반영되고, 규칙을 모두 지우면 판정하지 않는다.

| 대상 | 예 | 적용되는 곳 |
|---|---|---|
| 계열 | `debian`, `rhel`, `windows` | 그 계열 전체. `debian` 은 Ubuntu 를, `rhel` 은 Rocky·Alma·Oracle·Amazon·Fedora 를 포함한다 |
| 배포판 | `ubuntu`, `centos`, `rocky`, `almalinux`, `oracle`, `fedora`, `amazon` | 그 배포판만 |
| 버전까지 | `rhel:8`, `rhel:9`, `ubuntu:22.04`, `windows:2022`, `windows:2012r2` | 그 버전만. `rhel:8` 은 8.10 도 포함한다. `windows:2012` 는 2012 R2 를 포함하지 않는다 |
| 나머지 | `*` | 위 규칙에 걸리지 않는 모든 서버 |

- 여러 규칙이 맞으면 더 자세한 것을 쓴다(버전 → 배포판 → 계열 → `*`). RHEL 8 과 9 를 함께 쓰면 `rhel:8` 에 `4.18.0-553`, `rhel:9` 에 `5.14.0-427` 처럼 나눠 적는다.
- 최소 커널은 `uname -r` 처럼 숫자로 시작하게 적는다. 숫자 단위로 비교한다(`5.15.0-91` < `5.15.0-100`).
- **번호를 따로 매기는 커널**(`-aws`·`-azure`·`-gcp`, Oracle 의 `uek`, 실시간 `rt` 등)은 이름까지 적은 규칙으로만 판정한다. 예를 들어 `5.15.0-1050-aws` 는 AWS 커널에만 쓰인다.
- 맞는 규칙이 없거나 커널 정보가 없는 서버는 미달로 세지 않고 "판정 안 함"으로 따로 센다. 커널 화면에서 골라 볼 수 있다.

## 취약점 영향 조회

설치된 소프트웨어를 공개 취약점 자료와 견줘 어느 서버의 어느 버전이 영향을 받는지 보여 준다.

| 자료 | 쓰는 곳 | 접속하는 곳(443) |
|---|---|---|
| CISA KEV | 실제로 악용된 취약점 표시와 조치 기한 | `www.cisa.gov` |
| NVD | CVE 의 설명·심각도·링크, Windows 영향 판정 | `services.nvd.nist.gov` |
| OSV | Linux 배포판 패키지와 프로젝트 의존성의 영향 판정 | `api.osv.dev` |

**자료 받기**: **설정 → 취약점 피드 → 피드 동기화**(개인 관리자 계정)나 아래 명령으로 시작한다. 화면에서 시작하면 뒤에서 돌고 진행 상황이 보인다. 이미 돌고 있으면 새로 시작하지 않는다.

```bash
docker compose exec -T server python -m swinventory.server sync-feeds      # 하나만 받으려면 --only kev | nvd | osv
```

- `SWINV_FEED_SYNC_HOURS=24` 를 두면 서버가 그 간격으로 스스로 받는다. 기본은 꺼져 있다([예약 실행](#예약-실행)).
- 첫 실행은 NVD 전체(약 45만 건)를 받아 25분 넘게 걸리고 DB 가 1GB 안팎 늘어난다. 그 뒤에는 바뀐 것만 받는다. `SWINV_NVD_API_KEY` 를 두면 첫 실행이 빨라진다(없어도 된다).
- 도중에 끊기거나 서버가 꺼져도 다시 실행하면 받은 곳부터 이어진다. 한 자료가 실패해도 나머지는 계속하고, 실패한 자료는 마지막으로 받은 것을 쓴다.
- 명령은 모두 끝나면 0, 하나라도 실패하거나 다 받지 못하면 1, 설정이나 인자가 틀리면 2 로 끝난다.
- 프록시는 표준 환경변수 `HTTPS_PROXY`·`NO_PROXY`, 사설 CA 는 `SSL_CERT_FILE` 을 서버 컨테이너에 준다.

**밖으로 나가는 정보**: OSV 에는 설치된 패키지와 프로젝트 의존성의 **이름·버전과 배포판 이름**을 보낸다. 서버 이름, IP, 사용자, 설치 대수는 보내지 않는다. CISA 와 NVD 에는 아무 자료도 보내지 않는다.

- `SWINV_OSV_EXCLUDE=@corp/*,corp-*`: 이름이 걸리는 패키지는 보내지 않고 판정하지 않는다. 사내 저장소에 올려 쓰는 패키지가 있으면 여기에 적는다.
- `SWINV_OSV_ENABLED=false`: OSV 에 접속하지 않는다. Linux 패키지와 프로젝트 의존성의 자동 판정은 지워지고 "평가하지 않음"이 된다.

### 자동으로 판정하는 대상

| 대상 | 근거 |
|---|---|
| Debian·Ubuntu·Rocky Linux·AlmaLinux 의 OS 패키지 | 그 배포판의 보안 공지(OSV). 번호는 낮아도 배포판이 패치를 넣은 버전은 고쳐진 것으로 본다 |
| 프로젝트 의존성(npm·PyPI·crates.io·Maven·Packagist·NuGet·RubyGems) | OSV |
| Windows 7 이상과 Windows Server 의 OS | NVD 에 적힌 빌드 범위 |

**RHEL·CentOS·Oracle Linux·Amazon Linux·SUSE·Fedora 의 패키지와 Windows 에 설치한 프로그램은 자동으로 판정하지 않는다.** 이런 서버는 개요에 "평가하지 못한 서버"로 센다.

배포판마다 공지를 읽는 법이 다르다.

- **Rocky Linux·AlmaLinux 의 모듈**(`nodejs:20`, `postgresql:15` 등): 설치한 스트림의 공지로만 확정한다. 다른 스트림에서만 고친 취약점은 이 스트림에 해당하지 않는지, 지원이 끝나 고치지 않았는지 공지로는 알 수 없어 "확인 필요"로 남긴다.
- **Ubuntu 장기 지원판**: Ubuntu Pro(ESM)의 공지까지 본다. 표준 지원이 끝난 18.04·20.04 의 취약점과 ESM 으로 고친 버전이 거기에 있다.
- **지원이 끝난 Debian(11 이하)과 Ubuntu 중간판**: 공지가 더 나오지 않으므로, 걸린 취약점이 없는 패키지는 "확정 일치 없음"이 아니라 "평가하지 않음"이다.
- **Debian 백포트**(`~bpo`): 버전을 옮겨 온 다음 릴리스의 공지로 판정한다.

### 판정

| 판정 | 뜻 |
|---|---|
| 영향 확인 | 설치된 버전이 영향받는다 |
| 확인 필요 | 정보가 모자라 사람이 확인해야 한다 |
| 재판정 대기 | 아직 답을 받지 못한 버전이다. 다음 동기화에서 정해지거나 관리자가 정한다 |
| 확정 일치 없음 | 조회했고 걸린 취약점이 없다. **안전하다는 뜻이 아니다** |
| 영향 없음 | 관리자가 영향이 없다고 정했다 |
| 평가하지 않음 | 위의 대상이 아니거나, 조회를 껐거나, 아직 동기화하지 않았다 |

- 한 서버에 여러 판정이 걸리면 위에 있는 것 하나로 한 번만 센다. 목록은 할 일이 남은 위의 셋을 먼저 보여 준다.
- **관리자의 판정은 동기화가 덮어쓰지 않는다.** 되돌리기를 해야 다시 자동으로 바뀐다. 판정에 적지 않은 버전은 자동 판정을 따른다.
- Rocky Linux 의 공지에는 같은 버전의 AlmaLinux 보다 CVE 가 적게 적혀 있다(실시간 커널 `kernel-rt` 는 425건과 1,576건). 두 배포판의 수를 견주지 않는다.
- Ubuntu 는 CVE 마다의 기록으로 판정한다. 여러 CVE 를 묶어 적는 보안 공지(USN)와는 1~2% 가 다르다. 공지는 다른 릴리스의 CVE 까지 함께 적기 때문이다.
- Windows 는 CPU 구조를 수집하지 않으므로, 모든 구조가 영향받는 취약점만 "영향 확인"이 된다.
- 예전 버전의 DB 를 이어 쓰면 옛 자동 판정은 지워지고 다음 동기화 뒤에 다시 생긴다. 관리자의 판정은 남는다.

## 업무용 소프트웨어 승인과 CVE 영향

설치된 소프트웨어 가운데 업무용 앱만 사용 승인을 받는다. 무엇이 업무용 앱인지는 자동 분류와 관리자의 분류로 정하고, 관리자의 분류가 이긴다. 분류는 출처(`source`)·이름·아키텍처마다 하나다.

| 분류 | 자동으로 들어가는 것 | 사용 승인 |
|---|---|---|
| 업무용 앱 `business_app` | 없음. 관리자가 지정한다 | 필요 |
| 확인 필요 `needs_review` | Windows 프로그램 목록의 제품 등 근거가 없는 것 | 신청할 수 있고, 승인하려면 먼저 업무용 앱으로 지정한다 |
| OS 패키지 `os_package` | dpkg·rpm 패키지, Windows 핫픽스 | 대상 아님 |
| 개발 의존성 `development_dependency` | 아래의 프로젝트 의존성 | 대상 아님 |

**프로젝트 의존성**은 잠금 파일에서 읽는다.

| 항목 | 내용 |
|---|---|
| 읽는 파일 | npm `package-lock.json`·`npm-shrinkwrap.json`, Python `Pipfile.lock`·`poetry.lock`·`requirements*.txt`, `Cargo.lock`, `composer.lock`, NuGet `packages.lock.json`, `Gemfile.lock`, `gradle.lockfile`. yarn·pnpm·uv 의 잠금 파일은 읽지 않는다 |
| 찾는 곳 | Linux `/home` `/srv` `/opt` `/var/www` `/workspace` `/workspaces` `/app`, Windows 사용자 프로필·`C:\src`·`C:\workspace`·`C:\workspaces`·`C:\inetpub\wwwroot` |
| 찾는 곳 바꾸기 | 에이전트 설정 `{"project_scan_roots": ["/srv/apps"]}` 또는 환경변수 `SWINV_PROJECT_SCAN_ROOTS`(경로 구분자 목록이나 JSON 배열). 빈 배열이면 끄고, 서버에 있던 그 서버의 의존성 목록도 비운다 |
| 한도 | 깊이 20, 폴더 50,000개, 잠금 파일 2,000개, 의존성 50,000개, 파일 하나 8 MiB, 60초. 넘으면 거기까지 보내고 **일부만 수집**으로 알린다. 에이전트의 메모리는 1 GiB 까지이고, 모자라면 이 수집만 실패한다 |
| 건너뛰는 폴더 | 심볼릭 링크와 Windows 정션(그 안도 보려면 실제 경로를 찾는 곳에 적는다), 점으로 시작하는 폴더, `node_modules`, 가상환경, `site-packages`·`dist-packages`, `bin`·`obj`·`target`·`dist`·`build` |
| 보내는 것 | 이름·버전·범위(실행/개발/알 수 없음). 프로젝트 경로와 파일 내용은 보내지 않는다 |

- 버전이 고정된 항목만 보낸다. `requirements.txt` 에서 `; python_version …` 같은 조건이 붙은 줄은 실제로 설치되는지 알 수 없어 범위를 `unknown` 으로 둔다.
- 저장소 안에서 서로 가져다 쓰는 패키지(npm 워크스페이스·`file:`, poetry·Cargo·Composer·NuGet·Gemfile 의 경로 의존성)는 보내지 않는다. 사내 프로젝트 이름이 취약점 조회로 밖에 나가지 않게 하기 위해서다.
- 읽지 못한 폴더나 깨진 파일은 건너뛰고 나머지를 보내며, 건너뛴 수를 **일부만 수집** 사유로 알린다. 하나도 읽지 못했을 때만 수집 실패다(이때는 기존 목록을 지우지 않는다).

**신청과 승인**

1. 승인 요청 화면에서 **호스트에서 신청**을 누르고 호스트와 설치된 업무용 SW를 고른다. 요청 권한 계정은 관리자가 지정한 호스트에서만, 관리자는 모든 호스트에서 신청할 수 있다. 여러 SW를 한 신청서로 묶거나 SW별로 나눌 수 있고, 사유는 한 번만 적는다.
2. 신청은 호스트 한 대·제품 버전 하나마다 따로 기록된다. 하나라도 신청할 수 없으면 모두 접수하지 않고 어느 것 때문인지 알려 준다.
3. 관리자는 항목별로 또는 한꺼번에 담당 지정·보완 요청·승인·반려한다. 한꺼번에 처리할 때 하나라도 안 되면 모두 취소된다. 승인은 개인 관리자 계정으로만 할 수 있다.
4. 신청한 뒤 설치 버전이나 분류가 바뀌었으면 승인할 수 없다. 보완 요청을 받은 신청자는 내용을 고쳐 재제출한다.

- **갱신**: 만료 30일 전부터 신청할 수 있다. 승인하면 지금 승인이 끝나는 시각에 이어서 시작하므로 비는 기간도 겹치는 기간도 없다. 지금 승인을 취소하면 이어질 갱신도 함께 취소된다.
- **본인 승인**: 기본은 허용이고 이력과 감사 기록에 "본인 승인"으로 남는다. `SWINV_ALLOW_SELF_APPROVAL=false` 로 두면 신청한 관리자는 스스로 승인할 수 없다. 이때는 관리자 개인 계정이 둘 이상 있어야 한다.
- **빠진 것 찾기**: `GET /v1/software-approvals/unapproved` 는 승인도 사전 허용도 없이 설치된 업무용 앱과 분류하지 않은 제품을 모든 서버에서 모아 보여 주고, `GET /v1/software-approvals/expiring` 은 30일 안에 끝나는 승인을 보여 준다. 개요에도 개수가 나온다.
- 이름이 같아도 수집 출처가 다르면 다른 소프트웨어다(예: OS 패키지 `redis` 와 npm 라이브러리 `redis`). 버전 비교도 한 출처 안에서만 한다.

승인은 그 서버의 **정확한 버전**에만 붙는다. 버전을 올리면 다시 신청한다. 서버 상세의 소프트웨어 탭에 보이는 승인 상태는 다음과 같고, 신청의 진행 상태와는 따로 표시한다(보완 요청 중이어도 지금 승인은 그대로다).

| 승인 상태 | 뜻 |
|---|---|
| 승인됨 `active` | 지금 유효한 승인이 있거나 관리자가 사전에 허용한 버전이다 |
| 승인 없음 `not_active` | 업무용 앱인데 유효한 승인이 없다(신청한 적 없음, 만료, 취소) |
| 분류 필요 `classification_required` | 업무용 앱인지 아직 정하지 않았다 |
| 대상 아님 `not_required` | OS 패키지나 개발 의존성이다 |

- **누가 무엇을 보나**: 조회 역할은 승인 상태만, 요청자는 지정된 서버와 본인의 신청만, 관리자는 전체를 본다.
- **신청 큐의 순서**: 처리할 것이 남은 신청이 먼저, 그 안에서 기한이 빠른 것부터다. 진행 상태와 CVE 영향을 함께 고르면 한 항목이 두 조건을 모두 만족하는 신청서만 나온다.

## 자산 관리: VM/물리·시리얼·도메인·IP

웹 **자산** 탭에서 자산번호·구분(물리/VM)·시리얼·호스트명·도메인·관리 IP·상위 물리 호스트(VM 이 올라간 장비)·정/부 담당자·비고를 입력한다(쓰기는 관리자 토큰). 담당자는 계정에 연결하지 않는 문자열(각 128자 이하)이며, 사용자 계정이 없는 외부 담당자도 기록할 수 있다. 에이전트 재수집은 이 값을 변경하지 않는다.
**자산 대장이 없어도 에이전트가 수집한 값은 모든 목록에 그대로 보인다** — 자산이 없으면 자산번호만 "미등록"이고 구분·도메인은 감지 값이다.

- **연결**: 대장과 수집 호스트는 읽을 때마다 자동 계산해 잇는다(저장하지 않아 어긋난 연결이 남지 않는다). 우선순위 **명시 지정 > 시리얼 > 호스트명 > IP**. **모호하면 연결하지 않는다**(클론된 VM 의 같은 시리얼, 같은 짧은 이름 등) — 잘못 묶는 것보다 '미수집'으로 남는 편이 안전하다. IP 는 다른 서버가 이어받을 수 있어서, 시리얼이나 호스트명이 양쪽에 있는데 서로 다르거나 여러 서버가 함께 쓰는 IP 이면 근거로 쓰지 않는다. 그런 서버는 연결하지 않고 화면에 이름만 알려 준다. 자동 연결이 안 되는 장비는 편집 화면에서 호스트를 직접 지정한다. 지정한 호스트를 지워도 자산과 지정은 남고, 다시 수집되면 이어진다.
- **상태**: 연결됨 / **미수집**(대장에만 있음 — 에이전트가 없는 사각지대) / **자산 미등록**(수집됐지만 대장에 없음). 대장 값과 수집 값이 다르면 구분·시리얼·호스트명·IP **불일치** 배지.
- **연계**: 호스트·커널·소프트웨어 상세·변경 이력·IP·포트 상세·개요 목록에 자산번호·구분 열이 붙고(CSV 포함), 호스트 상세에는 "장비·자산" 패널, 미등록 호스트에는 수집값으로 미리 채워 주는 "자산으로 등록" 버튼이 있다.
- **담당자**: 정/부 각각 비워 둘 수 있고 한쪽만 지정해도 된다. 자산의 PUT 은 전체 교체이므로 필드를 생략하면 빈 값이 저장된다. 자산 목록 검색(`q`)과 CSV 에 두 담당자가 포함되고, 연결 호스트 상세 자산 정보에서도 표시된다.
- **CSV 로 한꺼번에 고치기**: 자산 목록에서 내려받은 CSV 를 고쳐 그대로 올린다. 저장하기 전에 행마다 무엇이 어떻게 바뀌는지 먼저 보여 준다. **달라진 칸만** 저장하고, 한 행이라도 문제가 있으면 전부 취소한다.
  - 파일에는 `asset_no` 와 바꿀 열만 있으면 된다. 있는 열의 빈 칸은 값을 비운다. `collected_` 로 시작하는 열과 `status`·`match_by`·`flags` 는 참고용이라 읽지 않는다.
  - `revision` 열을 남겨 두면, 내려받은 뒤에 다른 사람이 고친 자산을 덮어쓰지 않고 알려 준다.
  - 화면에서는 한 번에 5,000행, 파일 5 MiB 까지다. 넘으면 나눠 올린다.
  - 엑셀에서는 **CSV UTF-8(쉼표로 분리)** 로 저장한다. 0 으로 시작하거나 12자리가 넘는 숫자 자산번호는 엑셀이 바꿔 버려 가져오기가 거절된다. **데이터 → 텍스트/CSV** 로 열면서 그 열을 텍스트로 지정한다. 날짜처럼 보이는 값(`1/2`)은 엑셀이 바꿔도 알아낼 수 없다.
- **수집되는 장비 정보**(수집기 `hardware`): 구분(물리/VM/컨테이너/알 수 없음)·하이퍼바이저·제조사·모델·시리얼·FQDN·도메인. Linux 는 DMI(`/sys/class/dmi/id`)·`systemd-detect-virt`(없으면 DMI 문자열·CPU 플래그·컨테이너 표식 파일), Windows 는 `Win32_ComputerSystem`·`Win32_BIOS`. **근거가 없으면 `unknown`** — 물리로 단정하지 않는다.
- **시리얼(Linux)**: 커널이 `product_serial` 을 root 만 읽게 하므로 설치 스크립트(root)가 설치 때 한 번 읽어 `/etc/swinventory/dmi_serial`(`root:swinventory 0640`)에 저장하고, 비특권 에이전트는 그 파일을 읽는다. 읽을 파일은 `--dmi-serial-file` 로 지정할 수 있다. `To Be Filled By O.E.M.`·`0000…` 같은 자리표시자 값은 시리얼로 쓰지 않는다.
- API: `GET/POST /v1/assets`(`status`=linked·uncollected·unregistered·**mismatch**, `q` 검색에 담당자 포함), `GET/PUT/DELETE /v1/assets/{id}`, `GET /v1/assets/summary`, CSV `?format=csv`(담당자 정/부 열 포함).

## 컨테이너·쿠버네티스

웹 **컨테이너** 탭: **클러스터**(노드·파드·네임스페이스·이미지, 버전 혼재 표시, 이름 지정) · **이미지**(저장소별 태그 분포 — 같은 이미지의 태그가 갈라지면 "버전 혼재") · **컨테이너**(전체 목록·필터·CSV).

컨테이너 목록·네트워크(IP·MAC)·열린 포트·소프트웨어는 **서버별 소유 목록**으로 표시하고 기본으로 접습니다. 요약의 서버 이름·ID·항목 수를 확인한 뒤 펼쳐 상세를 봅니다. 서버 필터는 이름이 아닌 `host_id`로 구분하며 검색·다른 필터와 함께 URL에 남고 CSV에도 적용됩니다. 호스트 상세의 네 범주도 기본으로 접습니다. 소프트웨어는 서버별 건수만 먼저 조회하고 펼친 서버의 패키지를 가져옵니다. 패키지·포트 상세 링크도 해당 서버 범위를 유지합니다. IP 충돌은 서버 필터와 관계없이 전체 서버 기준으로 판정합니다.

화면 탐색은 데스크톱의 좌측 메뉴(현황·인벤토리·운영·관리), 모바일의 메뉴 버튼으로 제공합니다. 개요는 핵심 지표 4개와 우선 확인할 항목·최근 변경을 먼저 보여줍니다. 서버 요약 행은 이름·건수를 표시하며, 같은 화면에서 검색·필터를 바꿔도 펼친 서버를 유지합니다(새로고침·다른 화면 이동 시 기본 접기).

사용자·API 토큰은 목록에서 추가/변경 버튼을 눌러 작업합니다. 변경 없는 계정 편집은 저장할 수 없고 취소할 수 있습니다. 저장·회수는 해당 목록만 갱신하며 현재 검색 조건을 유지합니다. API 토큰 회수는 대상 이름·영향을 확인한 후 실행됩니다. 작성 중 ID·권한·토큰 이름 등은 현재 탭의 메모리에서 화면 이동 사이에 유지하지만 비밀번호와 발급 JWT는 보관하지 않습니다. JWT는 발급 직후 대화상자에서 복사할 수 있으며, 닫으면 다시 표시하지 않습니다.


노드는 기존 호스트라서 호스트 상세의 "컨테이너" 섹션과 모든 목록의 자산번호·구분 열이 그대로 이어진다. 서버 위 도커 컨테이너도 같은 목록에 보인다.

- **쿠버네티스 API 를 쓰지 않는다**(접근 권한이 없어도 된다). 대신 **노드에 설치한 에이전트**가 노드의 컨테이너 런타임(containerd·CRI-O·docker)에서 읽는다 → **에이전트가 설치된 노드의 파드만 보이고, Deployment 같은 워크로드 단위는 알 수 없다**(파드 이름·네임스페이스는 컨테이너 라벨에서 얻는다).
- **root 권한 분리**: 런타임 소켓은 root 만 쓸 수 있고 에이전트는 root 가 아니다. `install.sh` 가 `crictl`·`docker` 가 있으면 **읽기 전용 root 헬퍼**(`containers-helper.sh`, systemd timer 15분)를 함께 설치한다. 헬퍼는 고정된 조회 명령만 런타임마다 따로 실행해 **원본 출력**을 `/var/lib/swinventory-helper`(`root:swinventory 2750`, 파일 640)에 쓰고, **해석은 비특권 에이전트**가 한다. 에이전트 계정은 런타임 소켓을 직접 못 쓰고 결과 파일도 못 쓴다(e2e 가 확인). `--no-containers` 로 끄고 `--containers` 로 강제한다.
- 헬퍼는 해시로 고정된 에이전트 `.pyz` 안에 들어 있어 **별도로 내려받지 않는다**. 컨테이너 환경변수·마운트·명령줄·라벨(파드 이름·네임스페이스 제외)은 가져오지 않고, kubeconfig 에서는 `server:` 줄만 뽑는다(인증서·토큰·키는 복사하지 않음).
- **클러스터 구분은 CA 인증서 해시**(공개 정보, 모든 노드가 같음)로 한다. API 주소는 표시용이다 — k3s 는 모두 `127.0.0.1` 이라 키로 못 쓴다. CA 를 읽지 못한 노드는 "클러스터 미확인"으로 묶인다.
- **변경 이력은 이미지 단위**(`container_image_added/removed/changed`, 저장소별 태그 집합 비교). 파드 이름·컨테이너 ID 는 재시작마다 바뀌어 비교하지 않는다. 종료된 컨테이너는 실행 중인 이미지로 세지 않고, 이미지에 붙은 태그를 옮긴 것만으로는 변경이 아니다.
- 런타임이 둘 이상이고 하나만 조회에 실패하면 그 런타임은 마지막으로 성공한 목록을 보내고 **일부만 수집**으로 알린다. 모두 실패하거나 헬퍼 결과가 3시간 넘게 오래되면(타이머 정지) `containers` 수집 오류다.
- 헬퍼가 없거나 런타임을 모두 제거한 호스트는 오류가 아니라 '적용 대상 아님'이고, 서버에 남아 있던 목록도 비운다. 데몬만 지우고 `docker` 명령을 남기면 잠시 멈춘 것과 구별할 수 없어 실패로 남는다. 그 명령을 지우거나 `/var/lib/swinventory-helper/docker_*` 를 지우면 목록에서 빠진다.
- API: `GET /v1/containers`, `GET /v1/images[/{repo}?cluster=]`, `GET /v1/k8s/clusters[/{id}]`, `PUT /v1/k8s/clusters/{id}/name`(관리자). 검증: `scripts/e2e_k8s.sh`(진짜 k3s 노드) · `scripts/e2e_docker.sh`(도커).

## 네트워크: IP·MAC·열린 포트

에이전트가 서버마다 **인터페이스(이름·MAC·상태·전역 IP)** 와 **리슨 중인 포트(프로토콜·포트·바인딩 주소)** 를 수집하고, 서버는 현재 상태와 변경 이력을 관리한다.

| 수집 | 방법(Linux) | 비고 |
|---|---|---|
| 인터페이스 | `ip -j addr show`(iproute2) | 루프백·링크 로컬(fe80::, 169.254.x.x)·저절로 바뀌는 IPv6 임시 주소·MAC도 주소도 없는 가상 장치(`gre0`, `ip6tnl0` 등)는 제외. 컨테이너와 가상 머신이 뜰 때마다 생기는 호스트 쪽 장치(`veth*`·`cali*`·`lxc*`·`eni*`·`tap*`·`vnet*`, Proxmox·OpenStack·Xen 의 장치)도 제외하고, `docker0`·`br-*`·`virbr0`·`cni0` 같은 브리지는 수집한다. MAC 형식이 아닌 값(터널 끝점)은 MAC 으로 받지 않는다 |
| 열린 포트 | `/proc/net/{tcp,tcp6,udp,udp6}` 직접 읽기 | `ss` 같은 도구도 root 도 필요 없다. TCP 는 LISTEN 만, UDP 는 연결 안 된 소켓 중 **시스템 임시 포트 범위(`ip_local_port_range`)를 제외**(DHCP·NTP 클라이언트 소켓이 가짜 변경을 만든다). IPv4 매핑 주소(`::ffff:a.b.c.d`)는 IPv4 로 정규화 |

- **프로세스 이름은 수집하지 않는다.** root 가 아니면 다른 사용자의 프로세스를 볼 수 없고, 보이는 것만 보이면 값이 들쭉날쭉해 가짜 변경이 생긴다(에이전트는 root 없이 동작해야 한다는 원칙).
- **노출 판정은 바인딩 주소 기준**이다: `any`(0.0.0.0·`::`), `specific`(특정 주소), `loopback`(이 호스트에서만). **방화벽 규칙은 알 수 없으므로** `any`/`specific` 은 "외부에서 접근 가능한 후보"일 뿐 실제 도달 가능성이 아니다.
- **주의 포트**(`common/ports.py`): 평문·관리·데이터 서비스(telnet, ftp, rdp, smb, snmp, redis, memcached, mongodb, mysql, postgresql, mssql, docker api 등)가 **루프백이 아닌 주소**에 바인딩된 경우. 루프백 전용(예: `127.0.0.1:5432`)은 주의 포트가 아니다.
- **IP 충돌**: 같은 IP 를 **서로 다른 호스트**가 쓰는 경우. 한 호스트의 여러 인터페이스가 같은 IP 를 갖는 것(가상 IP·본딩)은 충돌이 아니다.
- **변경 이력**: `ip_added` / `ip_removed` / `mac_changed` / `port_opened` / `port_closed`. 접두사 길이만 바뀐 것(`/24`→`/16`)이나 IP 가 인터페이스 사이를 옮겨간 것은 이벤트가 아니다. MAC 은 양쪽에 값이 있을 때만 비교한다. 루프백→전체 바인딩 같은 노출 변화는 `port_closed`+`port_opened`(detail.exposure)로 남는다.
- **기준선**: 인터페이스와 포트는 각각 처음 수집된 회차가 기준선이다. 이미 등록된 호스트의 에이전트를 올려 네트워크 데이터가 처음 도착해도 이벤트가 쏟아지지 않는다. 수집기가 실패한 회차는 이전 상태를 그대로 둔다.
- **Windows** 는 .NET 의 관리형 API 로 같은 값을 모은다. UDP 동적 포트(49152 이상)는 뺀다. Hyper-V·WSL·VPN 의 가상 어댑터는 이 서버가 실제로 쓰는 주소를 가지므로 그대로 둔다. 64자를 넘는 어댑터 이름은 앞 55자와 해시로 줄여 보낸다.
- **필요 조건**: 인터페이스 수집에는 iproute2(`ip`)가 필요하다(없으면 `network.interfaces` 만 실패하고 나머지는 계속 수집). 서버는 구버전 에이전트(네트워크 수집 없음)도 계속 받는다.
- AI 리포트에도 반영된다: IP 충돌, 노출된 주의 포트, 네트워크 정보를 보고하지 않는 호스트.

## AI 종합 분석 리포트

서버가 인벤토리를 집계해 조치할 항목을 고르면, AI 가 그 항목을 요약과 조치 권고의 한국어 문서로 쓴다. **숫자와 목록은 서버가 계산**하고 AI 는 받은 항목을 서술만 한다.

- **조치할 항목**: 영향이 확인된 취약점과 다시 볼 판정, 커널 기준 미달, 재부팅 필요, 수집 오류와 끊김, 거절당한 에이전트, 겹친 식별자, 맞지 않는 시계, IP 충돌, 주의 포트, 승인 없이 쓰는 업무용 소프트웨어, 곧 끝나는 승인, 살펴볼 토큰, 서버 작업의 문제.
- **판정하지 못한 부분**: 평가하지 않은 소프트웨어, 제때 받지 못한 취약점 자료, 재부팅이나 하한선을 판정할 수 없는 서버, 일부만 수집했거나 오래된 값이 섞인 서버는 AI 에 맡기지 않고 서버가 리포트 끝에 직접 적는다.
- 조치할 항목이 하나도 없으면 AI 를 부르지 않는다. 판정하지 못한 부분까지 없을 때만 "조치 필요 항목 없음"이라고 적는다.

리포트는 관리자가 한 번에 하나씩 만들고(수십 초~수 분), 조회 권한이 있으면 볼 수 있다. 마크다운이나 PDF 로 저장한다. 집계한 전체 자료와 AI 에 보낸 항목이 리포트에 함께 남아 내용을 대조할 수 있다.

> ⚠️ **리포트를 만들면 조치할 서버의 호스트명, 태그, 커널·패키지 정보가 설정한 AI 서버로 간다.** 신뢰 영역이 external 이면 사내 정보가 회사 밖으로 나간다.
> 호스트명과 오류 문구는 에이전트가 보낸 값이라 누군가 AI 에 내리는 지시를 섞을 수 있다. 서버가 걸러 내고 AI 에도 따르지 말라고 하지만, 조치하기 전에 근거와 대조한다.

### 연결 설정

설정 화면의 AI 연결에서 관리자가 정한다.

| 항목 | 설명 |
|---|---|
| 엔드포인트 | OpenAI 호환 API 주소에서 `/chat/completions` 앞까지. 예: `https://llm.corp.example/v1`, `http://127.0.0.1:11434/v1`. `api.openai.com` 이 아니면 호스트 이름을 `SWINV_AI_ENDPOINT_ALLOWLIST` 에 적어야 한다(쉼표로 여러 개, 한글 도메인은 `xn--…` 형식). 링크 로컬과 클라우드 메타데이터 주소, 인증 정보가 든 주소는 받지 않는다 |
| 모델 | AI 서버가 쓰는 모델 이름 |
| 신뢰 영역 | `internal`(사내) 또는 `external`(외부). external 은 HTTPS, 인증서 검증, API 키나 사용자 인증 헤더가 모두 필요하다. `api.openai.com` 은 항상 external 이다 |
| API 키 | `Authorization: Bearer` 로 보낸다. 암호화해 저장하고 다시 보여 주지 않는다. 비워 두고 저장하면 있던 키를 그대로 쓴다. 저장된 키가 없으면 환경변수 `OPENAI_API_KEY` 를 쓰되 **`api.openai.com` 에만 보낸다**. 키가 필요 없는 사내 서버면 비워 둔다 |
| 추가 HTTP 헤더 | 게이트웨이가 요구하는 `api-key` 같은 헤더. 최대 32개, 모두 합해 16KB. 값은 암호화해 저장하고 이름만 보여 준다. 값 칸을 비우고 저장하면 있던 값을 그대로 쓰고, 행을 삭제하면 지워진다. 이름을 바꾸면 값도 새로 넣어야 한다 |
| 사용자 인증 헤더 | 추가 헤더 가운데 인증에 쓰는 것. 고르면 external 에서 API 키를 대신한다. 이름이 `Authorization` 인 헤더는 API 키와 함께 쓸 수 없다 |
| TLS 검증 | 사설 인증서를 쓰는 서버는 CA 파일(`ca_file`)을 지정한다. 검증 끄기는 internal 에서만 된다 |
| 최대 출력 토큰 | 256~128,000. 추론하는 모델은 생각한 양도 여기에 들어가므로 넉넉히 잡는다 |
| 제한 시간 | 답을 다 받을 때까지의 시간. 기본 120초, 최대 600초. 앞의 프록시는 이보다 오래 기다려야 한다 |

- 엔드포인트의 호스트나 포트, http/https 를 바꾸면 **저장된 API 키와 추가 헤더 값을 새 서버로 보내지 않는다.** 새로 넣거나 지워야 저장된다. 경로만 바꾸면 그대로 쓴다.
- **연결 시험**은 가짜 서버로 만든 예시로 리포트를 한 번 써 본다. 실제 인벤토리는 보내지 않고, 리포트만큼 오래 걸린다. 짧은 인사로는 드러나지 않는 출력 한도와 제한 시간까지 확인한다.
- AI 가 답을 끝까지 쓰지 못하면(출력 한도, 제한 시간, 안전 필터, 거절, 끊김) 저장하지 않고 이유와 할 일을 알린다. 답이 끝났는지(`finish_reason`) 알려 주지 않는 서버의 리포트는 저장하되 맨 앞에 확인하라고 적는다.
- 서버가 프록시를 거쳐 나가면 `HTTPS_PROXY`·`NO_PROXY` 를 설정한다. SOCKS 프록시는 쓸 수 없다.
- 설정 API 로 저장할 때 추가 헤더의 값이 `null` 이거나 없으면 저장된 값을 유지하고, `""` 는 빈 값이 된다. 목록에서 뺀 헤더는 지운다.

## 에이전트

| 명령 | 하는 일 |
|---|---|
| `collect`(기본) | 한 번 수집해 보낸다. 서버에 닿지 못하면 보관하고 다음에 보낸다. `--require-delivery` 를 주면 보관만 했을 때 5 로 끝난다 |
| `print` · `collect --json-dir <폴더>` | 서버로 보내지 않고 화면이나 파일로 낸다(토큰이 없어도 된다) |
| `flush` | 보관한 것을 모두 보낸다 |
| `run --interval 3600` | 계속 돌며 주기적으로 수집한다(1초~7일). 운영에서는 설치 스크립트가 등록하는 systemd timer 를 권장한다 |
| `enroll --token-stdin` | 표준 입력으로 받은 등록 토큰을 이 서버에만 쓰는 토큰으로 바꿔 표준 출력에 낸다(설치 스크립트가 쓴다) |

설정은 `agent.json` < 환경변수 `SWINV_<KEY>` < 명령 옵션 순으로 뒤의 것이 이긴다.

```json
{ "server_url": "https://inventory.example.com", "token_file": "/etc/swinventory/token",
  "ca_file": "/etc/swinventory/ca.pem", "client_cert": "…/client.pem", "client_key": "…/client.key",
  "spool_path": "/var/lib/swinventory/spool.db", "spool_max_items": 200, "timeout": 30 }
```

- `server_url` 과 `json_dir`, `token` 과 `token_file` 은 하나만 쓴다. 같은 곳에 둘 다 적으면 설정 오류이고, 명령 옵션이나 환경변수로 하나를 정하면 설정 파일의 다른 쪽은 무시한다.
- 토큰 파일에는 토큰 한 줄만 둔다.
- `server_url` 은 https 만 허용한다(실험실 전용 `allow_insecure_http`). 사설 CA(`ca_file`)와 mTLS 를 지원하고, 호스트명 검증은 항상 켜져 있다. `ca_file` 에는 루트 CA 까지 넣는다. 중간 CA 나 서버 인증서만 넣으면 Windows 와 Python 3.12 이하에서 거부한다.
  ⚠️ Python 3.13 부터는 인증서를 엄격하게 검사해서 **basicConstraints·keyUsage 가 없는 사설 CA 를 거부**한다(3.9~3.12 는 통과). 올바른 확장을 넣어 CA 를 만든다.
- `host_id` 는 `/etc/machine-id`(비었거나 없으면 `/var/lib/dbus/machine-id`)다. 둘 다 없으면 `systemd-machine-id-setup` 안내와 함께 실패한다(복제한 이미지나 컨테이너에서 생긴다).
- **수집기 하나가 실패해도 나머지는 계속한다.** 실패는 `snapshot.errors[이름]` 에, 일부만 수집한 사유는 `snapshot.warnings[이름]` 에 적는다.

**보내지 못한 스냅샷**은 스풀(`spool.db`, 0600)에 보관했다가 오래된 순서로 다시 보낸다.

- 대기와 격리는 각각 기본 200건·128 MiB 까지다. 격리한 것은 14일 뒤에 지운다.
- 서버가 내용을 거절하면(400·413·422) 다시 보내지 않고 격리한다. 413 이면 보낸 크기와 확인할 설정(`SWINV_MAX_BODY_BYTES`, 프록시의 본문 크기 제한)을 로그에 남긴다.
- 서버가 5xx 를 내는 스냅샷 하나가 뒤의 것을 막지 않는다. 세 번째 실행부터 뒤의 것도 보내 보고, 뒤의 것이 성공했을 때만 앞의 것을 격리한다. 서버 전체가 멈춘 동안에는 아무것도 버리지 않는다.
- 한 번에 다시 보내는 시간은 2분까지다. 남은 것은 다음 실행에서 보낸다.
- 스풀 파일이 손상되면 `spool.db.corrupt-<시각>` 으로 옮기고(마지막 하나만 남긴다) 새로 만든다. 디스크가 가득 차 스풀을 쓸 수 없으면 현재 스냅샷을 바로 보낸다.

| 종료 코드 | 뜻 |
|---|---|
| 0 | 성공. 서버에 닿지 못해 보관한 것도 성공이다 |
| 1 | 수집하지 못했거나, 보내지도 보관하지도 못했다 |
| 2 | 설정 오류(주소, 토큰의 모양, 읽을 수 없는 파일) |
| 3 | 지원하지 않는 플랫폼. `enroll` 에서는 서버에 연결하지 못한 것도 |
| 4 | 서버가 내용을 거절했다. `enroll` 에서는 이미 등록된 서버도 |
| 5 | 보내지 못한 스냅샷이 남았다(`flush`, `collect --require-delivery`) |
| 6 | 서버가 토큰을 거부했다. 스냅샷은 보관하므로 다시 등록하면 전송된다 |

## 수집 방법

| 플랫폼 | 소프트웨어 | 실행 중 커널과 재부팅 필요 판정 |
|---|---|---|
| Debian/Ubuntu | `dpkg-query` → `software.dpkg`. 설정이 끝나지 않은 패키지(풀림, 설정 실패, 트리거 대기)도 설치된 것으로 본다 | `uname -r` 을 `linux-image-<버전>` 패키지와 견준다. Debian 은 이름이 그대로인 갱신도 `uname -v` 에 적힌 패키지 버전으로 알아낸다 |
| RHEL 계열 | `rpm -qa` → `software.rpm`. 0 이 아닌 epoch 과 소스 패키지의 이름·버전을 함께 보낸다(`gpg-pubkey` 제외) | `uname -r` 을 `kernel-core`(없으면 `kernel`)와 견준다. UEK, 실시간(`rt`), `64k`, `kvm`, 통합 이미지(`kernel-uki-virt`), Amazon Linux 의 `kernel6.12`, ELRepo 의 `lt`·`ml` 도 본다 |
| Windows | 레지스트리의 Uninstall 목록(64·32비트)과 `Get-HotFix` → `software.win_registry`, `software.win_hotfix` | 버전은 `10.0.26100.34034` 처럼 `<앞자리>.<빌드>.<UBR>` 이다(2012 는 `6.2`, 2012 R2 는 `6.3`). `RebootPending`·`RebootRequired` 키가 있으면 재부팅이 필요하다 |

- Linux 는 같은 계열의 커널끼리만 견준다. 실행 중인 것보다 새 커널이 설치돼 있으면 재부팅이 필요하다.
- 실행 중인 커널이 설치 목록에 없으면(컨테이너, 직접 빌드한 커널) **판정 불가**다. "필요 없음"과 구분해 보여 준다.
- "이 버전 미만" 검색은 버전을 숫자와 문자 토막으로 나눠 견주는 **근사치**다(dpkg·rpm 의 규칙을 그대로 구현한 것이 아니다). 한쪽에만 epoch(`2:`)이 있으면 빼고 견준다.

프로젝트 의존성·컨테이너·네트워크를 수집하는 방법은 각각의 절에 있다.

## 서버 동작 규칙

**받는 것**

- 거절하는 것은 신원(`host_id`·`hostname`·`collected_at`)이 틀린 스냅샷뿐이다. 나머지는 틀린 항목만 버리거나 줄이고 받으며, 그 수를 서버 상세의 "일부만 수집" 사유로 보여 준다.
- 한 번에 받는 상한은 패키지 100,000개, 포트 20,000개, 주소 10,000개, 컨테이너 5,000개, 인터페이스 2,048개, 설치된 커널 256개, 수집기 64개다. 상한을 넘은 회차는 저장하되 변경 이력을 만들지 않고, 다음 온전한 회차를 새 기준선으로 삼는다.
- 한 서버가 관리 서버를 멈추거나 DB 를 채우지 못하게 토큰마다 몫을 둔다. 정상 서버는 걸리지 않는다.

  | 토큰 하나의 몫 | 넘으면 |
  |---|---|
  | 동시에 3건, 한 시간에 300건 | 429. 에이전트는 보관했다가 다시 보낸다 |
  | 한 번에 값 200만 개 | 413 |
  | 하루에 변경 이력 100,000건 | 현재 상태만 바꾸고, 빠진 건수를 "이력 생략" 하나로 남긴다 |
- 스냅샷마다 보낸 주소와 토큰을 남기고 관리자가 서버 상세에서 볼 수 있다.

**변경 이력**

- 호스트의 첫 스냅샷은 기준선이라 이벤트를 만들지 않는다. 수집기마다도 처음 성공한 회차가 기준선이다.
- 실패한 수집기는 그 회차에 비교하지 않고 이전 값을 유지한다. 일시 오류로 "전부 제거됨"이 쏟아지지 않는다. 보낸 항목을 하나도 저장하지 못한 수집기도 실패로 본다.
- 꺼진 수집기(스캔을 껐거나 그 서버에 해당하지 않음)는 현재 값을 비우고 "수집 꺼짐" 이벤트 하나를 남긴다. 다시 켜면 첫 수집이 기준선이다.
- 같은 이름이 여러 버전으로 함께 설치돼 있으면(rpm 의 `kernel-core`) 버전의 집합을 견준다. 양쪽이 하나씩이고 다를 때만 "버전 변경"이고, 나머지는 설치와 제거다.
- 같은 `collected_at` 을 다시 보내면 `duplicate`, 지금 상태보다 오래된 스냅샷은 `stale`(보관만)이다.

**시각**

- 순서, 수집 끊김, 이벤트 시각은 모두 관리 서버의 시계로 정한다. 보낸 서버의 시계가 틀려도 거절하지 않고, 5분 넘게 어긋나면 화면에 표시한다.

**식별자가 겹친 서버**

- 이미지를 복제한 서버들이 같은 식별자(`/etc/machine-id`, Windows 는 `MachineGuid`)를 쓰면 한 서버로 합쳐진다. 48시간 안에 이름이 바뀌었다가 되돌아오면 "식별자 중복 의심"으로 표시한다. **호스트명까지 같은 복제본은 알아내지 못한다.**
- 고칠 때는 **복제본에서만** 식별자를 새로 만들고, 서버 등록의 설치 명령을 다시 실행한다.

  ```bash
  # Linux. 두 파일을 모두 지워야 한다(하나만 지우면 다른 쪽에서 옛 값이 되살아난다)
  sudo rm -f /etc/machine-id /var/lib/dbus/machine-id
  sudo systemd-machine-id-setup
  sudo reboot
  ```

  Windows 는 이미지를 `sysprep /generalize` 로 만든다. 이미 복제했다면 `HKLM\SOFTWARE\Microsoft\Cryptography` 의 `MachineGuid` 를 새 GUID 로 바꾸고 다시 설치한다. 이 값을 라이선스에 쓰는 프로그램이 있으니 먼저 확인한다(실제 Windows 에서 시험하지 않은 방법이다).
- 이미지를 만들 때는 `/etc/machine-id` 를 빈 파일로 두고 `/var/lib/dbus/machine-id` 를 지운다. 첫 부팅 때 새로 만들어진다.

## API

`Authorization: Bearer <토큰>` 으로 부른다. 로그인, `/healthz`, 설치 파일만 토큰 없이 쓴다. 입력과 응답의 자세한 모양은 `/openapi.json` 에 있다([OpenAPI·MCP 연동](#openapimcp-연동)).

- **권한**: 표에 따로 적지 않은 것은 조회 역할이면 쓸 수 있다. **관리자**는 관리자만, **요청자 가능**은 요청자도 쓰되 지정된 서버의 것만 보인다.
- **목록**: `page`·`page_size` 가 있는 목록은 `{items, total, page, page_size}` 를 주고, `sort`·`direction` 은 전체를 정렬한다. `format=csv` 는 같은 조건의 전부를 내보낸다. 태그는 `tag=team:ops` 처럼 적고 여러 번 줄 수 있다.
- **거절**: `{"detail": "이유"}`. 다음에 할 일이 정해진 거절에는 `code` 가 붙는다.
- **본문 상한**: 수집 `SWINV_MAX_BODY_BYTES`(기본 32MiB), 자산 CSV 8MiB, `/mcp` 256KiB, 로그인 64KiB, 나머지 1MiB. 넘으면 413 이다.

### 수집·등록

| 메서드 | 경로 | 설명 |
|---|---|---|
| GET | `/healthz` | DB 까지 확인한다. 토큰 없이 쓰고, 실패하면 503 |
| POST | `/v1/ingest` | 스냅샷 적재 → `{status, event_count}`. 수집 토큰만. `X-Swinventory-Sent-At` 에 보내는 순간의 시각을 적는다 |
| GET | `/v1/ingest/identity` | 이 수집 토큰이 어느 서버용인지, 등록 토큰인지. 수집 토큰만 |
| POST | `/v1/enroll` | 등록 토큰을 그 서버 전용 토큰으로 교환. 수집 토큰만 |
| GET | `/v1/ingest/refused` | 최근에 거절한 에이전트와 이유. 관리자 |
| GET | `/v1/enrollment?base_url=&ca=&include_token=` , `/v1/enrollment/hosts?after=` | 설치 명령과 배포 파일(등록 토큰은 관리자만) / 새로 등록된 서버 |

### 서버

| 메서드 | 경로 | 설명 |
|---|---|---|
| GET | `/v1/whoami` | 이 토큰의 역할. 요청자 가능 |
| GET | `/v1/overview` | 서버 수, 수집 상태, 재부팅 필요·하한선 미달 수, 커널 분포, 승인 현황, 최근 변경 |
| GET | `/v1/hosts?tag=&ip=&q=&status=&has=&format=csv` , `/v1/hosts/{id}` | 목록(`status`: ok·error·stale, `has`: warnings·clock_skew_seconds·identity_conflict 가 있는 서버만, `q`: 이름·ID·OS·자산번호·도메인·IP) / 상세. 요청자 가능 |
| GET | `/v1/hosts/{id}/snapshots?limit=` | 이 서버의 수집을 언제 어느 토큰·주소로 받았는지. 관리자 |
| PUT, DELETE | `/v1/hosts/{id}/tags` , `/v1/hosts/{id}` | 태그 전체 교체 / 폐기한 서버 삭제(신청·승인 이력은 남는다). 관리자 |
| GET | `/v1/kernels` , `/v1/kernels/hosts?reboot_required=&running=&compliant=&platform=&distribution=&tag=&q=&format=csv` | 커널 분포 / 서버별 커널과 하한선 판정 |
| GET | `/v1/events?host=&type=&since=&until=&sort=&direction=&page=&page_size=&format=csv` | 변경 이력(`until` 은 그 시각 전까지). 요청자 가능 |

### 소프트웨어

이름이 같아도 출처(`source`: dpkg·rpm·win_registry·npm 등)가 다르면 다른 소프트웨어다.

| 메서드 | 경로 | 설명 |
|---|---|---|
| GET | `/v1/software-catalog?q=&source=&host=&sort=&direction=&page=` | 소프트웨어 목록과 서버·버전 수, 고를 수 있는 출처 |
| GET | `/v1/software-versions?name=&source=&host=` , `/v1/software-installations?name=&version=&source=&host=&q=&sort=&direction=&page=` | 한 소프트웨어의 버전 / 설치한 서버 |
| GET | `/v1/software?q=&source=&host=&limit=` , `/v1/software/{name}?source=&host=&version=&below=&format=csv` | 이름별 집계 / 설치한 서버(`version` 은 정확히, `below` 는 그 버전 미만. 출처가 하나로 정해져야 한다) |
| GET | `/v1/software-hosts?q=&source=&host=` | 서버별 설치 항목 수 |
| GET | `/v1/hosts/{id}/software-summary` | 한 서버의 버전별 분류·승인·CVE 영향. 요청자 가능 |

### 사용 승인

| 메서드 | 경로 | 설명 |
|---|---|---|
| GET | `/v1/software-products?q=&category=&page=` | 제품과 분류의 목록 |
| GET, PUT | `/v1/software-products/classification?source=&name=&arch=` | 관리자가 저장한 분류(없으면 `null`) / 분류 저장(관리자) |
| GET | `/v1/software-classification-history?source=&name=&arch=` | 분류를 바꾼 이력 |
| GET, POST | `/v1/software-request-batches?scope=&status=&host=&q=&security_impact=&assigned_to_me=&sort=&direction=&page=` | 서버별 신청 큐(`q` 는 `SW-` 번호도 찾는다) / `{host_id, items:[{source,name,arch,version}], purpose}` 로 신청. `mode: "individual"` 이면 항목마다 신청서를 따로 만든다. 요청자·관리자 |
| GET, POST | `/v1/software-request-batches/{id}` , `/v1/software-request-batches/{id}/actions` | 상세 / 고른 항목의 배정·보완·승인·반려·철회·승인 취소. 요청자·관리자, 승인 결정은 로그인한 관리자만 |
| GET, POST | `/v1/software-requests?status=&scope=&pending=&assigned_to_me=&overdue=&sort=&direction=&page=` | 항목별 신청 목록 / 여러 서버에 한 번에 신청(서버마다 하나씩 생긴다). 요청자·관리자 |
| GET, POST | `/v1/software-requests/{id}` , `/v1/software-requests/{id}/actions` | 상세 / 처리. 요청자·관리자 |
| GET, POST, DELETE | `/v1/software-preapprovals` , `/v1/software-preapprovals/{id}` | 중앙 사전 허용 목록(요청자 가능) / 정확한 버전 등록·해제(로그인한 관리자) |
| GET | `/v1/software-approvals/unapproved?category=&source=&host=&q=&sort=&direction=&page=&format=csv` , `/v1/software-approvals/unapproved/hosts` | 승인 없이 쓰는 소프트웨어 / 그 서버 |
| GET | `/v1/software-approvals/expiring?days=&host=&q=&sort=&direction=&page=&format=csv` | 곧 끝나는 승인. 요청자 가능 |
| GET, PUT | `/v1/software-request-scopes/{user_id}` | 요청자에게 지정한 서버. 관리자 |
| GET | `/v1/software-request-scopes/me` , `/v1/software-request-scopes/{user_id}/history` | 내가 신청할 수 있는 서버(요청자 가능) / 지정 이력(관리자) |

### 취약점

| 메서드 | 경로 | 설명 |
|---|---|---|
| GET | `/v1/vulnerabilities?host=&product_source=&product_name=&product_arch=&product_version=&q=&kev=&impact=&sort=&direction=&page=` , `/v1/vulnerabilities/{id}` | 목록(기본은 조치할 것만, `impact=all` 이면 전체) / 상세와 설치된 서버. 요청자는 지정된 서버를 `host` 로 골라야 한다 |
| GET | `/v1/vulnerability-products?q=&limit=` | 판정할 제품 찾기 |
| PUT, POST | `/v1/vulnerabilities/matches` , `/v1/vulnerabilities/matches/revert` | 제품의 영향 판정과 근거 저장 / 사람이 고친 판정을 지우고 자동 판정으로 되돌리기. 로그인한 관리자 |
| GET, POST | `/v1/vulnerability-feeds` , `/v1/vulnerabilities/sync` | 자료의 상태, 진행 중인 작업, 자동 동기화 간격 / 동기화를 백그라운드로 시작(202, 로그인한 관리자) |

### 네트워크·컨테이너

| 메서드 | 경로 | 설명 |
|---|---|---|
| GET | `/v1/network/ips?host=&q=&tag=&conflicts=&format=csv` , `/v1/network/ip-conflicts` | IP·MAC 목록 / 서로 다른 서버가 쓰는 같은 IP |
| GET | `/v1/network/ports?host=&proto=&exposure=&tag=` , `/v1/network/port-hosts?host=&proto=&exposure=&notable=&tag=&q=` , `/v1/network/listening?host=&proto=&port=&exposure=&notable=&tag=&q=&format=csv` | 포트별 요약 / 서버마다 열린 포트의 수 / 서버별 열린 포트. `exposure`: any·specific·loopback·exposed(루프백 제외) |
| GET, PUT | `/v1/network/ip-ranges` | 지역별 IP 대역 / 저장(관리자) |
| GET | `/v1/containers?host=&cluster=&namespace=&image=&runtime=&state=&active=&q=&format=csv` | 컨테이너 목록 |
| GET | `/v1/images?q=&active=` , `/v1/images/{repo}?cluster=&active=` | 이미지 목록 / 태그 분포와 쓰는 컨테이너 |
| GET, PUT | `/v1/k8s/clusters` , `/v1/k8s/clusters/{id}` , `/v1/k8s/clusters/{id}/name` | 클러스터 목록 / 상세 / 이름 저장(관리자) |

### 자산

| 메서드 | 경로 | 설명 |
|---|---|---|
| GET | `/v1/assets?kind=&status=&q=&format=csv` , `/v1/assets/summary` , `/v1/assets/{id}` | 목록과 연결된 서버 / 수 / 하나 |
| POST, PUT, DELETE | `/v1/assets` , `/v1/assets/{id}` | 등록 / 전체 교체 / 삭제. 관리자 |
| POST | `/v1/assets/import` | CSV 행을 자산번호 기준으로 추가·수정. `{mode: "upsert"\|"insert"\|"update", rows:[…], dry_run}`, 5,000행까지. 모든 행이 맞을 때만 반영하고, `dry_run: true` 이면 저장하지 않고 무엇이 바뀌는지만 알려 준다. 관리자 |

### 설정·리포트·기록

| 메서드 | 경로 | 설명 |
|---|---|---|
| GET, PUT | `/v1/settings/kernel-policy` | 커널 하한선 / 저장(관리자) |
| GET, PUT, POST | `/v1/settings/ai` , `/v1/settings/ai/test` | AI 연결 설정 / 저장 / 연결 시험. 관리자 |
| GET, POST, DELETE | `/v1/reports` , `/v1/reports/{id}` | 리포트 목록과 내용 / 생성(관리자. 502 AI 실패, 409 설정 없음, 429 생성 중) / 삭제(관리자) |
| GET | `/v1/reports/facts` | AI 에 보내는 집계 |
| GET | `/metrics` | 감시용 지표(Prometheus 형식) |
| GET | `/v1/audit?actor=&action=&target_type=&target_id=&since=&until=&page=&format=csv` | 감사 기록. 관리자 |

로그인·계정·토큰의 API 는 [위](#로그인계정토큰)에 있다.

## 운영

- **보존 정리**: `python -m swinventory.server prune --snapshot-days 90 --event-days 365 --host-days 180`. 지정한 것만 지우고 기본값은 없다. 관리 서버가 받은 시각으로 세며, 조금씩 지우므로 그동안에도 수집과 화면이 멈추지 않는다. 도중에 끊기면 다시 실행한다.
  - 스냅샷 기록은 누가 언제 보냈는지와 식별자가 겹쳤는지를 아는 근거다. 이틀보다 짧게 두지 않는다(90일을 권한다).
  - `--token-days 90` 은 만료되거나 회수된 지 그만큼 지난 토큰의 행을 지운다. 감사 기록은 지우지 않는다.
- **서버의 토큰 교체**: **API 토큰** 화면에서 그 서버의 수집 토큰을 회수하고, 대상 서버에서 설치 명령을 새 등록 토큰으로 다시 실행한다(Ansible 은 `-e swinv_force=true --limit 서버`). 회수한 동안의 스냅샷은 보관됐다가 다시 등록하면 전송된다.
- **폐기 서버**: 화면의 "호스트 삭제" 또는 `DELETE /v1/hosts/{id}`. 같은 `host_id` 가 다시 수집되면 새 호스트(기준선)로 등록된다.
- **업그레이드**: 서버를 먼저 올리고 에이전트는 그 뒤에 올린다. 서버가 시작할 때 DB 구조를 새 버전에 맞게 바꾼다(이력이 많으면 색인을 만드느라 첫 시작이 길어진다). 되돌리는 기능은 없으므로 먼저 아래대로 백업한다.

### 예약 실행

정리와 취약점 동기화는 서버가 떠 있는 동안 스스로 돌릴 수 있다. cron 을 따로 걸지 않는다. **기본은 둘 다 꺼져 있다.**

| 설정 | 하는 일 |
|---|---|
| `SWINV_PRUNE_SNAPSHOT_DAYS`(2 이상) · `SWINV_PRUNE_EVENT_DAYS` · `SWINV_PRUNE_HOST_DAYS` · `SWINV_PRUNE_TOKEN_DAYS` | 하루에 한 번 `prune` 과 같은 정리를 한다. 비운 항목은 지우지 않는다 |
| `SWINV_FEED_SYNC_HOURS`(1~720) | 그 간격으로 취약점 자료를 받는다 |

켜면 바로 한 번 돌고, 그 뒤로는 서버를 다시 띄워도 간격이 이어진다. 실패하면 10분부터 시간을 늘려 가며 다시 한다. 서버를 여러 대 띄워도 하나만 돈다. 실패하거나 밀린 작업은 개요에 보인다.

### 감시

- **개요**가 수집 끊김, 거절당하는 에이전트, 곧 끊길 토큰, 멈춘 예약 작업, 오래된 취약점 자료를 알린다.
- **지표**: `GET /metrics`(Prometheus 형식, 조회 토큰). 발급한 토큰은 30일 안에 만료되므로 `SWINV_READ_TOKENS` 의 값을 준다.

  ```yaml
  scrape_configs:
    - job_name: swinventory
      scheme: https
      authorization: {credentials_file: /etc/prometheus/swinventory.token}
      static_configs: [{targets: ["inventory.corp.example"]}]
  ```

  | 알림으로 걸 만한 것 | 뜻 |
  |---|---|
  | `swinventory_hosts_stale > 0` | 수집이 끊긴 서버 |
  | `swinventory_refused_agents > 0` | 토큰이 틀리거나 회수돼 거절당하는 에이전트 |
  | `swinventory_tokens_expiring + swinventory_tokens_expired > 0` | 7일 안에 만료되거나 이미 만료된 토큰 |
  | `swinventory_job_problem == 1` , `swinventory_feed_problem == 1` | 멈춘 예약 작업, 오래된 취약점 자료 |
  | `rate(swinventory_http_requests_total{status=~"5.."}[5m]) > 0` | 서버 오류 |

- **로그**는 표준 오류에 UTC 시각으로 한 줄씩 남는다. 요청마다 메서드·경로·상태·걸린 시간·접속 주소·사용자나 토큰의 이름이 남고 주소의 쿼리는 남기지 않는다. `--log-level warning` 이면 요청 기록을 끈다.
- **오류 번호**: 화면이나 응답에 오류 번호가 나오면 `docker compose logs server | grep -A40 <번호>` 에 원인이 있다.

### 암호화 키 바꾸기

1. 새 키를 `SWINV_SECRET_KEY` 에, 쓰던 키를 `SWINV_SECRET_KEY_PREVIOUS` 에 적는다. 키 파일을 썼다면 `/data/secret.key` 의 내용이 쓰던 키다. 쓰던 키를 적지 않으면 로그인과 모든 토큰이 무효가 된다.
2. 서버를 다시 시작하고 저장된 비밀(AI 키, 다중 인증)을 새 키로 옮긴다.

   ```bash
   docker compose exec -T server python -m swinventory.server rotate-secrets     # {"reencrypted": 3, "unreadable": 0, "previous_key_tokens": 120}
   ```
3. `previous_key_tokens` 는 쓰던 키를 지우면 끊기는 토큰의 수다. 로그인은 8시간, 발급한 조회·관리자 토큰은 길어야 30일이면 없어진다. **서버별 수집 토큰은 저절로 바뀌지 않는다.** 그 서버들을 다시 등록하거나 쓰던 키를 계속 둔다.
4. 0 이 되면 `SWINV_SECRET_KEY_PREVIOUS` 를 지운다. 예전 DB 백업을 되돌릴 때는 그때의 키가 필요하므로 백업을 두는 동안 함께 보관한다.

`SWINV_JWT_SECRET` 도 같은 방법으로 `SWINV_JWT_SECRET_PREVIOUS` 를 쓴다. 이 값을 처음 추가할 때는 지금까지 암호화 키로 서명했으므로 `SWINV_SECRET_KEY_PREVIOUS` 에 지금의 암호화 키를 적는다.

### 서버를 여러 대 띄우기

- 같은 PostgreSQL 과 같은 키(`SWINV_SECRET_KEY`)를 쓴다. 기동 로그의 `토큰 서명 키` 값이 모두 같아야 한다.
- 키를 바꿀 때는 새 키를 모든 서버의 `_PREVIOUS` 에 먼저 넣고, 한 대씩 두 값을 맞바꾼 뒤 `rotate-secrets` 를 한 번 실행한다.
- 거절당한 에이전트의 목록, 요청 지표, 한 주소에서 보낸 틀린 토큰의 횟수는 서버마다 따로 센다. 지표는 로드밸런서가 아니라 서버마다 읽는다.

### 백업과 복구

DB 와 암호화 키를 **둘 다** 백업하되 **서로 다른 곳에** 둔다. 이 키로 로그인·API·수집 토큰의 서명을 만들고, 저장된 AI 키와 다중 인증 비밀을 푼다.
키를 잃으면 모든 에이전트를 다시 등록하고, AI 키를 다시 입력하고, 다중 인증을 다시 등록해야 한다(복구 코드로는 로그인할 수 있다). DB 와 키를 함께 얻은 사람은 저장된 비밀을 풀고 새 토큰에 서명할 수 있다.

```bash
umask 077
docker compose exec -T db pg_dump -U swinv -Fc swinv > swinventory.dump      # DB
docker compose exec -T server cat /data/secret.key > secret.key              # 암호화 키 — .env 의 비밀값과 함께 비밀 저장소에
```

`.env` 에 `SWINV_SECRET_KEY` 나 `SWINV_JWT_SECRET` 을 적었다면 `secret.key` 대신 그 값을 보관한다.

복구할 서버에는 같은 버전의 소스와 `.env` 를 두고, 서버를 띄우기 **전에** 아래 순서로 넣는다.

```bash
docker compose up -d --wait db                                                                       # 1. 빈 DB
docker compose exec -T db pg_restore -U swinv -d swinv --exit-on-error < swinventory.dump            # 2. 자료
docker compose run --rm -T --no-deps server sh -c 'umask 077; cat > /data/secret.key' < secret.key   # 3. 키
docker compose up -d                                                                                 # 4. 서버
```

복구한 뒤 기존 계정으로 로그인하고, 호스트 화면에서 새 수집이 들어오는지 확인한다. 이미 쓰던 서버에 덮어쓸 때는 먼저 `docker compose down -v` 로 볼륨을 비운다(남은 자료도 지워진다).

## 에이전트↔서버 계약

`contracts/snapshot.v1.schema.json` 은 서버 수신 모델에서 **생성**한다(`PYTHONPATH=src python -m swinventory.server.contract --write`).
모델을 바꾸면 `tests/server/test_contract.py` 가 실패한다. `contracts/golden/` 예시는 서버 모델이 수용해야 한다.
**에이전트를 다른 언어로 구현해도 이 스키마만 맞추면 된다.** 서버는 미지의 필드를 무시한다.

## 테스트

```bash
make test                   # 전체(SQLite)
make test-pg SWINV_TEST_DB_URL=postgresql+psycopg://u:p@127.0.0.1:5432/swinv_test   # 서버 시험을 PostgreSQL 로
make web-lint               # 화면 소스 검사
```

- `SWINV_TEST_DB_URL` 의 DB 는 시험이 비운다. 이름에 `test` 가 없으면 거부한다.
- 화면 시험(`tests/ui`)에는 `pip install -e '.[ui-test]'` 와 `python -m playwright install chromium` 이 필요하다. PowerShell·C#·nginx 시험도 도구가 없으면 건너뛴다. `--no-skips` 를 주면 건너뛴 시험을 실패로 본다.

종단 시험은 Docker 가 필요하다.

| 명령 | 확인하는 것 |
|---|---|
| `scripts/e2e_docker.sh` | nginx(HTTPS)·서버·PostgreSQL 을 Compose 로 띄우고, 서버가 만든 명령으로 Ubuntu(systemd)·Debian·Rocky 에 설치한다. 변경 이벤트, 서버 중단과 재전송, AI 리포트(가짜 서버), 서버를 다시 만든 뒤의 키 보존 |
| `make ansible-e2e` | Ubuntu·Rocky 배포, 다시 실행하면 변경 0, 사전 점검, 해시 불일치, 제거 |
| `make k8s-e2e` | k3s 노드에 설치해 클러스터·파드 수집과 권한 분리 |
| `make windows-e2e` | Windows 에이전트를 Linux 용으로 빌드해 실제 서버와 등록·전송·진단 |

GitHub Actions(`.github/workflows/check.yml`)는 푸시와 PR 마다 이 시험들과 함께 선언한 최소 버전, 배포판에 기본으로 든 Python(3.9~3.13)마다의 Linux 에이전트, 실제 Windows Server 2022·2025 의 설치부터 제거까지를 돌린다.

### 외부 의존성 올리기

파이썬 패키지, 컨테이너 이미지, GitHub Actions 는 해시로 고정돼 있어 다시 빌드해도 같은 것이 들어간다. 저절로 올라가지 않으므로 주기적으로 직접 올린다.

- 파이썬 패키지: `make lock UPGRADE=1`([uv](https://docs.astral.sh/uv/) 필요)로 `requirements/*.txt` 를 다시 만든다. `pyproject.toml` 의 최소 버전을 바꿨을 때는 `make lock` 만 실행한다.
- 이미지: `docker buildx imagetools inspect <이미지:태그>` 의 다이제스트로 `Dockerfile`·`docker-compose.yml`·`windows-agent/build.sh` 등을 함께 바꾼다.
- 고정이 풀리거나 서로 어긋나면 `tests/test_supply_chain.py` 가 실패한다.

## 디렉터리

```
src/swinventory/
  common/       에이전트와 서버가 함께 쓰는 모델과 규칙(표준 라이브러리만)
  agent/        Linux 에이전트: collectors/(수집) profiles/(배포판별 조합) transport/(전송·보관) runtime/(명령·파일 접근)
  server/       api/(라우트) services/(업무 규칙) repo/(저장소·SQL·migrations/) accounts/(로그인·토큰)
                feeds/(취약점 자료) ai/(리포트) commands/(serve·prune·sync-feeds·rotate-secrets) web/(빌드한 화면)
frontend/       화면 소스(React)
windows-agent/  Windows 에이전트(C#)와 시험
contracts/      수집 계약(JSON Schema, 예시)과 두 에이전트가 함께 쓰는 시험 자료
deploy/         설치 스크립트(agent/, windows/), Ansible 역할, nginx 예시
scripts/        에이전트 빌드, 데모, 종단 시험
tests/          agent/ common/ server/ ui/ 와 층을 잇는 시험
```

## 한계

**실제 환경에서 확인한 범위**

| 대상 | 확인한 것 | 확인하지 못한 것 |
|---|---|---|
| Linux 에이전트 | Ubuntu·Debian·Rocky·Amazon Linux 2023 컨테이너, Ubuntu 22.04 의 systemd 유닛과 타이머 | RHEL 계열의 systemd, Oracle UEK 와 실시간 커널을 쓰는 서버 |
| Windows 에이전트 | Windows Server 2022·2025 의 설치·수집·업그레이드·제거 | 2016·2019, 도메인에 가입한 서버, FIPS 정책을 켠 서버, 한국어판, Ansible 의 WinRM 배포 |
| 장비 정보 | 가상 머신과 컨테이너 | 물리 서버의 제조사·모델·시리얼. 처음 배포할 때 대표 장비 몇 대에서 **구분**이 맞는지 본다 |
| 컨테이너 | Docker, containerd, k3s | CRI-O, RKE2, kubeadm, podman |
| 취약점 자료 | 공개된 실제 공지로 만든 시험 자료 | NVD·OSV·CISA 서버와의 실제 통신 |
| AI 리포트 | 호환 서버로 요청과 응답 처리 | 실제 모델이 쓴 글의 품질 |

**하지 않는 것**

- Windows 컨테이너는 수집하지 않는다. 쿠버네티스는 에이전트를 설치한 노드의 파드만 보인다(API 를 쓰지 않는다).
- 포트의 노출은 바인딩 주소만으로 본다. 방화벽·보안 그룹·NAT 은 반영되지 않는다. 포트를 연 프로세스는 root 가 있어야 알 수 있어 수집하지 않는다.
- RHEL 7·8 에 기본으로 든 Python 3.6 에서는 Linux 에이전트가 돌지 않는다. 3.9 이상을 따로 설치해야 한다.
- Ubuntu 에서 이름이 그대로인 커널 패키지만 갱신되면 재부팅이 필요한지 알 수 없다(Ubuntu 는 보통 갱신마다 이름의 번호를 올린다).
- 호스트명까지 같거나 48시간보다 드물게 보고하는 복제본은 식별자가 겹쳐도 알아내지 못한다.
- 상한을 늘 넘는 수집기는 비교할 온전한 회차가 없어 변경 이력이 남지 않는다.
- 등록 토큰으로도 수집을 받게 하면(`SWINV_REQUIRE_SCOPED_INGEST=false`) 시간당 횟수는 세지 않고, 접속 주소마다 동시 3건만 막는다.

**규모**

PostgreSQL 에 서버 3,000대(패키지 234만 행, CVE 45만 건, 승인·신청 9만 건)를 넣고 4코어 컴퓨터에서 조회 API 를 모두 재었다. 대부분 1초 안에, 개요·취약점·승인 CSV 는 3초 안에 답했다.
서버·IP·포트·컨테이너 목록은 나눠 보내지 않고 전체를 한 번에 보낸다. 서버가 수만 대가 되면 응답이 수십 MB 로 커지고 수 초가 걸린다.

## OpenAPI·MCP 연동

| 경로 | 용도 |
|---|---|
| `/mcp` | MCP Streamable HTTP. 조회 역할의 토큰이 필요하다 |
| `/docs` , `/redoc` | API 문서 화면. `/docs` 는 **Authorize** 에 토큰을 넣고 바로 불러 볼 수 있다 |
| `/openapi.json` | 라우트·입력·응답과 필요한 역할(`x-required-role`) |

문서 세 경로는 `SWINV_API_DOCS_ENABLED=true` 일 때만 열린다. 문서를 열어도 데이터 API 의 권한 검사는 그대로다.

**MCP 연결**: 클라이언트에 `https://<서버>/mcp` 를 등록하고 머리글 `Authorization: Bearer <조회 토큰>` 을 넣는다. 토큰은 **API 토큰** 화면에서 조회 역할로 발급한다. OAuth 로그인은 제공하지 않으므로 머리글을 직접 넣을 수 있는 클라이언트가 필요하다. 프록시 뒤에서는 `SWINV_PUBLIC_URL` 을 접속 주소로 정한다. 요청에 `Origin` 이 있으면 이 주소와 같아야 한다.

- **도구**: `inventory_overview`, `inventory_hosts`, `inventory_kernels`, `inventory_software`, `inventory_ips`, `inventory_ip_conflicts`, `inventory_ports`, `inventory_port_summary`, `inventory_containers`, `inventory_images`, `inventory_clusters`, `inventory_assets`, `inventory_events`. 모두 조회만 한다. 계정·토큰·설정은 내보내지 않는다.
- **입력**은 같은 이름의 REST 조건과 같다. `host` 는 서버 ID, `tag` 는 `["team:ops"]` 같은 배열이다.
- **결과**: 목록은 `{items, total, offset, next_offset}` 이다. `page_size` 는 기본 100, 최대 500 이다. 이벤트의 `total` 은 `limit` 안에서 센 수다. 결과가 2MiB 를 넘으면 조건을 줄이라는 오류를 준다.
- 토큰의 만료·회수와 권한 변경은 다음 요청부터 적용된다.
