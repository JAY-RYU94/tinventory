# swinventory

사내 서버의 **설치 소프트웨어 목록**과 **커널(OS 빌드) 버전**을 수집·관리한다.
각 서버의 에이전트가 주기적으로 수집해 중앙 서버로 올리고, 서버는 현재 상태와 변경 이력
(설치/삭제/버전 변경/커널 변경/OS 변경)을 관리하며 웹 화면과 API 로 보여준다.

```
 [Linux 에이전트(Python 3.9+, 표준 라이브러리만)] ─┐
                                                   ├─ HTTPS + Bearer ─▶ [서버: Python 3.14 + FastAPI + 웹 화면] ─▶ PostgreSQL / SQLite
 [Windows 에이전트(C#, 단일 exe)]  ───────────────┘      계약: contracts/snapshot.v1.schema.json
```

| 구성 | 상태 |
|---|---|
| Linux 에이전트 (Debian/Ubuntu, RHEL 계열) | 구현 · **실제 Ubuntu 22.04 / Debian 12 / Rocky 9 컨테이너에서 검증** |
| 서버(적재·diff·조회 API·웹 화면·보존 정리) | 구현 · **SQLite 와 PostgreSQL 16 에서 검증** |
| 배포 (Dockerfile, compose, 에이전트 `install.sh` + systemd timer) | 구현 · 컨테이너 종단 검증(`scripts/e2e_docker.sh`) |
| Windows 에이전트 (C#, `windows-agent/`) | 구현 · Linux 컨테이너에서 xUnit 88건·실제 TLS/mTLS·실제 네트워크 API·실제 서버 HTTP 업로드·트리밍 바이너리 `doctor` 검증. **레지스트리·PowerShell·예약 작업은 실제 Windows 에서 검증하지 못했다**(아래 "Windows 에이전트") |
| 커널 하한선, AI 종합 분석 리포트, 설정 화면 | 구현 · 브라우저(Chrome)와 컨테이너 종단 검증 |
| IP·MAC, 열린 포트(노출 판정·IP 충돌) | 구현 · 실제 Ubuntu/Debian/Rocky 컨테이너에서 검증 (Windows 는 Fake 만) |
| CVE/취약점 | 구현 · CISA KEV·NVD·OSV 연동, 커널·패키지·Windows 설치별 자동 판정 |
| 컨테이너 이미지 | 범위 밖(모델은 확장 가능하게 설계) |

## 빠른 시작

서버는 Python 3.14 계열을 사용합니다(`.python-version`, Docker 이미지 Python 3.14.11). 웹 프런트엔드 빌드에는 Node.js 26.15.0 LTS와 React 19.3.1을 사용합니다(`.nvmrc`, `frontend/package.json`). 에이전트 대상 호스트는 별도이며 Linux Python 에이전트는 Python 3.9 이상에서 실행됩니다.

### 화면부터 보기 (가상 데이터)

```bash
python3.14 -m venv .venv && . .venv/bin/activate && pip install -e '.[server,postgres,dev]'
make demo        # http://127.0.0.1:8000, 다른 포트는 make demo DEMO_PORT=8001
```

`make demo`는 매번 새 임시 SQLite DB에 가상 호스트 30대와 승인 테스트 계정을 만들고, 터미널에 이번 실행에서 사용할 비밀번호를 표시합니다. 조회만 하려면 로그인 토큰 `demo`를 쓸 수 있습니다.

**취약점 샘플**은 [데모 취약점 목록](http://127.0.0.1:8000/#/cves?q=CVE-0000-)에서 확인하거나 취약점 메뉴에서 `CVE-0000-`을 검색합니다. 외부 동기화 없이 표시되는 가상 판정이며, 번호와 점수는 예시입니다. CVE 번호 → 소프트웨어 → 설치 버전을 차례로 펼치면 영향 호스트가 표시됩니다.

- `CVE-0000-0001`은 DBeaver와 draw.io 설치 3건이 호스트 2대에 걸쳐 있습니다. 담당자 `demo-request`에게는 할당된 `design-ws-01.demo` 한 대만 표시됩니다.
- `CVE-0000-0003`은 kernel-core의 설치 버전과 실행 중인 커널을 비교합니다. `CVE-0000-0004`는 nginx의 영향 확인과 확인 필요를 배포판별로 구분합니다.
- 자산 `P-1005`의 HTML 모양 호스트명은 화면에 입력값이 글자로 표시되는지 검증하는 테스트 데이터입니다.

**SW 사용 신청과 승인**은 다음 순서로 확인합니다.

1. `demo-request`로 로그인하고 **SW 사용 신청 → 호스트에서 신청**에서 `design-ws-01.demo`를 선택합니다. **DBeaver Community**와 **draw.io Desktop**을 묶거나 따로 신청할 수 있습니다.
2. `demo-policy`로 로그인하고 **검토 대기**에서 시드에 들어 있는 **Notepad++** 요청 또는 방금 접수한 요청을 배정하고 승인합니다.
3. **소프트웨어 → 업무용 앱**에서 **7-Zip** 행의 **중앙 허용됨**을 누르면 중앙 허용 목록으로 이동합니다. 두 Windows 호스트에서 이 제품의 모든 버전이 자동 허용됩니다.

서버를 띄우기 전에 데이터만 만들려면 `python scripts/seed_demo.py --db sqlite:///approval-demo.db --approval-demo`로 빈 SQLite DB를 지정합니다.

### 서버 배포 (Docker + PostgreSQL)

```bash
cp .env.example .env       # POSTGRES_PASSWORD, SWINV_INGEST_TOKENS, 최초 관리자 ID/PW 설정
docker compose up -d --build        # 기본은 127.0.0.1:8000 에만 바인딩
```

### DB 유출에 대비한 데이터 암호화

서버는 선택된 민감 필드를 DB에 쓰기 전에 인증 암호화하고, 읽을 때 복호화한다. 기존 DB도 서버를 올릴 때 자동으로 한 번 변환한다. PostgreSQL의 해당 열은 암호문 크기에 맞게 `TEXT`로 넓힌다. 운영 DB를 업그레이드하기 전에 DB 백업과 키 백업을 준비하고, 저장 위치는 서로 분리한다.

암호화 키는 `SWINV_SECRET_KEY` 또는 `SWINV_SECRET_FILE`로 제공한다. Docker 기본 키 파일은 `/data/secret.key`이며 `appdata` 볼륨에 보존된다. DB만 유출된 경우 키가 별도로 보호돼 있으면 아래 데이터는 암호문이다. DB와 키 파일(또는 키가 든 환경 설정)이 함께 유출되면 복호화할 수 있으므로, 운영 환경에서는 키를 DB 백업과 분리해 보관하고 백업에 키 파일을 포함하지 않는다. 키를 분실하거나 바꾸면 복구 전까지 암호화된 데이터를 읽을 수 없으며, 서버는 잘못된 키로 기동하는 것을 거부한다.

암호화 대상은 자산번호·자산대장의 시리얼/호스트명/IP·메모·담당자, 수집된 IP/MAC/포트 바인드, 하드웨어 및 Kubernetes 식별 정보, 수집 오류·변경 상세, 보고서 본문·근거, 토큰 이름, 승인 사유·목적, 취약점 검토 근거다. 자산번호 유일성 확인에는 키가 있는 HMAC 인덱스를 사용한다. 호스트 ID, 호스트명·OS, 설치 패키지·커널, 태그, 사용자명과 승인 제품·상태·대상은 DB 검색·정렬에 직접 쓰이므로 이 단계에서는 평문이다. 이 암호화는 DB 덤프/파일만 노출된 상황을 줄이며, 실행 중인 서버나 앱 키까지 탈취된 경우를 막지는 않는다.

사내망에 열 때는 `SWINV_BIND=0.0.0.0` 으로 바꾸되 **반드시 TLS 를 종단하는 리버스 프록시 뒤에** 둔다
(또는 `python -m swinventory.server serve --ssl-certfile … --ssl-keyfile …`). 토큰과 관리자 계정이 모두 없으면 서버는 기동을 거부한다.

### 서버 등록 — Linux·Windows 를 한 줄로

서버 화면의 **"서버 등록"**(`#/enroll`)이 대상 서버에서 실행할 설치 명령을 만들어 준다. 서버가 에이전트와 설치 스크립트를 직접 내려주므로 파일을 옮길 필요가 없다.

1. 대상 서버에서 Linux `/etc/machine-id` 또는 Windows `HKLM\SOFTWARE\Microsoft\Cryptography`의 `MachineGuid`를 확인한다. 복제 이미지마다 고유한 값이 필요하다.
2. **API 토큰 → API 토큰 발급 → 수집**에서 호스트 ID를 입력한다. 발급한 토큰은 대상 서버의 보호된 파일에 저장한다.
3. **서버 등록**에서 대상 서버가 접속할 HTTPS 주소를 지정한다(TLS 프록시 뒤에서는 `SWINV_PUBLIC_URL`에 HTTPS 주소 설정). 설치 명령과 에이전트 수집은 평문 HTTP를 허용하지 않는다. 명령의 토큰 파일 경로를 바꿔 실행하면 첫 수집 후 화면에 등록된다.

- 등록 명령은 **설치 스크립트와 에이전트 각각의 SHA-256**을 확인한다. 명령은 토큰 파일 경로만 사용한다. 서버에서 배포 파일이 바뀌면 새로 생성한 명령을 사용한다.
- SHA-256 값은 배포 서버에서 제공한다. 독립적인 배포 신뢰가 필요하면 검토한 소스의 설치 스크립트를 Ansible로 배치하고, 별도 검증한 배포 파일 SHA-256을 고정한다. 서명된 Windows exe에는 설치 시 `-SignerThumbprint`로 신뢰된 Authenticode 서명자 지문을 고정할 수 있다.
- 기존 공용 토큰을 쓰던 환경은 대상 호스트를 새 토큰으로 바꾼 뒤 `SWINV_REQUIRE_SCOPED_INGEST=true`로 전환한다. 전환 후 공용 토큰은 수집에 사용할 수 없으며, 토큰이 지정된 호스트의 스냅샷만 적재된다.
- **에이전트·스크립트 다운로드는 무인증**이다(부트스트랩에 토큰이 필요하면 안 된다). 허용 목록(고정 파일명)만 내보내며 비밀이 들어 있지 않다. 인벤토리 데이터는 여전히 토큰이 필요하다.
- 대상 서버 요건 — Linux: python3 3.9+, sudo(설치만 root, 에이전트는 전용 비특권 계정), 권장 iproute2; curl·wget 이 없어도 python3 로 내려받는다. Windows: 관리자 PowerShell 5.1+(.NET 설치 불필요).
- 서버가 배포하는 파일: Docker 이미지가 `swinventory-agent.pyz`·`install.sh`·`install.ps1` 과 Windows exe 를 담는다(`SWINV_AGENT_DIR`, 기본 `/opt/swinventory/agents`). exe 빌드는 .NET SDK 스테이지에서 수 분 걸리며 `WITH_WINDOWS=0 docker compose up -d --build` 로 건너뛸 수 있다(그 경우 화면에 "서버에 없음"). 개발에서는 `make agents` 가 `dist/agents` 를 만든다.
- 수동 설치(오프라인·사전 배치): `deploy/agent/install.sh --pyz …`, `deploy/windows/install.ps1 -ExePath …`. 다운로드·해시 검증만 하려면 `--download-only`(Linux)·`-DownloadOnly`(Windows, 관리자 불필요).

Linux 설치 스크립트는 로그인 불가 전용 계정과 그룹(`swinventory`)을 만들고, 그 계정으로 첫 수집을 검증한다.
`--user 이름`을 지정하면 같은 조건의 전용 계정을 만든다. 기존 계정을 재사용하려면 홈이 `/var/lib/swinventory`이고, 셸이 `nologin` 또는 `false`이며, 같은 이름의 전용 기본 그룹만 사용해야 한다.
토큰·설정은 `0640 root:swinventory`, 스풀은 `0600`으로 유지한다. systemd는 수집 작업의 Linux capabilities를 비우고, 호스트 파일시스템 쓰기를 상태 디렉터리(`/var/lib/swinventory`)로 제한한다. 컨테이너 조회가 필요 없는 호스트에서는 `--no-containers`로 별도 root 헬퍼를 끈다.
다시 실행하면 설치를 갱신한다. `--uninstall [--purge]`로 제거한다.
종료 코드: 0 성공 · 1 설치/수집 실패(해시 불일치 포함) · 2 인자 오류 · 3 설치는 끝났으나 서버에 첫 전송을 못 함(스풀 보관 — 주소·토큰·방화벽·CA 확인).

### 대량 배포 — Ansible

서버가 수십~수백 대면 `deploy/ansible/` 의 역할(`swinventory_agent`)로 한 번에 배포한다. 서버 등록 한 줄 명령과 같은 안전 원칙이다 —
서버가 배포하는 에이전트를 내려받아 **sha256 을 확인**하고(기본은 컨트롤 노드가 `/download/SHA256SUMS` 조회, `swinv_agent_sha256_*` 로 직접 고정 가능),
설치·제거 스크립트는 컨트롤 노드의 저장소에서 복사한다. 토큰은 보호된 임시 파일로 넘기며 끝나면 지운다.

```bash
cd deploy/ansible
cp inventory.example.ini inventory.ini                      # 대상 서버를 swinventory_targets 에 넣는다
echo 'swinv_ingest_token: <수집 전용 토큰>' > swinv-secrets.yml && ansible-vault encrypt swinv-secrets.yml
ansible-playbook -i inventory.ini site.yml --ask-vault-pass -e swinv_server_url=https://inventory.example.com -e @swinv-secrets.yml
#   사전 점검:  … --check          제거:  … -e swinv_state=absent [-e swinv_purge=true]
```

- **멱등**: 실행 파일과 배포 설정이 모두 같으면 다시 설치하지 않는다. 토큰·서버 주소·CA·주기를 변경하면 동일한 에이전트 버전에도 새 설정이 적용된다. `swinv_force=true`로 재설치를 지시할 수 있다.
- 사설 CA: `-e swinv_ca_file=/path/ca.pem`(컨트롤 노드 경로 — 대상에 복사해 에이전트의 `ca_file` 로 설치). 평문 http 는 `swinv_allow_insecure_http=true` 일 때만(실험실 전용).
- **서명된 릴리스 검증**은 컨트롤 노드에 `swinv_release_manifest`, `swinv_release_signature`, `swinv_release_public_key`를 지정한다. 검토한 릴리스의 `SHA256SUMS`를 별도 배포 키로 `openssl dgst -sha256 -sign`으로 서명한다. 역할은 그 공개키로 목록을 검증한 뒤 설치 스크립트와 에이전트가 서명된 목록과 일치할 때만 적용한다. 신뢰 공개키는 배포 서버와 독립적으로 배포한다.
- Linux 는 SSH + sudo, Windows 는 WinRM(`ansible.windows` 컬렉션 필요: `ansible-galaxy collection install ansible.windows`).
- 검증: `make ansible-e2e` — ansible-core 컨테이너가 SSH 로 Ubuntu·Rocky 에 배포해 설치·멱등·`--check` 무변경·토큰 비노출(`-vvv`)·해시 불일치 거부·제거를 확인한다.
  **Windows 쪽(`windows.yml`)은 WinRM 대상이 없어 실행하지 못했고 `ansible-lint` 정적 검사까지만 했다.**


## ID·비밀번호 로그인과 관리자 권한

화면은 ID·비밀번호 로그인을 기본으로 제공합니다. 관리자는 **설정 → 사용자 관리**에서 계정을 만들고 전체 조회, 담당자 또는 관리자 권한을 지정합니다. 여기서 계정을 비활성화하거나 비밀번호를 초기화할 수도 있습니다. 공개 회원가입은 없습니다. 기존 조회·관리 토큰 로그인은 로그인 화면의 **JWT·기존 토큰으로 로그인**을 펼쳐 사용합니다. 수집 전용 토큰은 화면 로그인에 사용할 수 없습니다.

최초 관리자 계정은 `.env`에 아래 **두 값을 함께** 입력하고 서버를 시작하면 생성됩니다. 기본 ID·비밀번호는 없으며, 사용자 테이블이 비어 있을 때만 생성합니다.

```dotenv
SWINV_ADMIN_USERNAME=admin
SWINV_ADMIN_PASSWORD=직접_정한_12자_이상_비밀번호
```

관리자 생성 후 위 환경변수를 제거해도 계정은 DB에 유지됩니다. 재시작으로 비밀번호를 덮어쓰지 않습니다. 이후 계정과 권한은 **설정 → 사용자 관리**, API JWT는 **설정 → API 토큰**, 본인 비밀번호는 **내 계정**에서 관리합니다. 기존 DB는 시작할 때 사용자·토큰 테이블만 추가하며 인벤토리 데이터는 유지합니다. `.env`와 키 파일은 커밋하지 않습니다. 운영 환경은 TLS 종단 뒤에 두세요.

- 비밀번호: 12~128자, 임의 salt와 PBKDF2-HMAC-SHA256 600,000회로 단방향 저장([OWASP 기준](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)). 계정 로그인 5회 실패 시 15분 잠금, 연결 IP당 15분에 30회까지 시도할 수 있습니다.
- 로그인 JWT: HS256 서명, 8시간 만료. 서버는 서명·발급자·대상·발급/만료 시각과 DB 회수 상태를 함께 검증합니다. 브라우저는 JWT를 `sessionStorage`에 보관하며, 비밀번호는 저장하지 않습니다. 로그아웃은 사용한 JWT를 서버에서도 회수합니다.
- 계정 권한·활성 상태·비밀번호 변경: 해당 사용자의 기존 로그인 JWT와 API JWT가 다음 요청부터 무효화됩니다. 마지막 활성 관리자의 권한 하향·비활성화는 거부합니다.
- API JWT는 관리자가 **API 토큰** 화면에서 **조회 / 관리자 / 수집 전용** 권한과 1~720시간의 유효 기간을 지정해 발급·회수합니다. 조회·관리 토큰은 활성 사용자를 선택하고 그 사용자 권한 안에서 발급합니다. 수집 전용은 호스트 ID를 지정하며 `/v1/ingest`에서 그 호스트의 수집에만 사용합니다. JWT 원문은 발급 응답에서 한 번만 표시하고 DB에는 해시만 저장합니다. 회수해도 인벤토리는 유지됩니다.
- 서명 키: 선택 설정 `SWINV_JWT_SECRET`은 32바이트 이상의 난수입니다. 미설정 시 기존 `SWINV_SECRET_FILE`의 암호화 키에서 용도를 분리해 파생합니다. Docker는 `/data/secret.key`를 볼륨에 보존합니다. 키가 바뀌면 기존 JWT는 사용할 수 없고, DB 암호화 키가 바뀌면 서버가 기동을 거부합니다. 여러 서버 인스턴스는 같은 DB와 키를 사용하세요.
- 기존 `SWINV_INGEST_TOKENS`·`SWINV_READ_TOKENS`·`SWINV_ADMIN_TOKENS`도 유지합니다. 계정 관리와 별개인 배포 자격증명이므로 제거·회전은 환경변수에서 수행합니다. 수집 전용 JWT는 에이전트 `token` 설정에 넣을 수 있으며 만료 전 재발급해야 합니다.

| 메서드 | 경로 | 권한·동작 |
|---|---|---|
| POST | `/v1/auth/login` | `{username,password}` → `{access_token,token_type,expires_in,expires_at,role,id}` |
| GET | `/v1/auth/me` | 조회 이상. 현재 계정 ID와 로그인 종류 |
| POST | `/v1/auth/logout` | 조회 이상. 사용한 JWT 회수 |
| POST | `/v1/auth/password` | 계정 로그인. `{current_password,new_password}` → 모든 기존 JWT 무효화 |
| GET, POST | `/v1/users` | 관리자. 사용자 조회 / `{username,password,role}` 생성 |
| PATCH | `/v1/users/{id}` | 관리자. `{role?,active?,password?}` 변경 |
| GET, POST | `/v1/tokens` | 관리자. API JWT 목록 / `{name,role,user_id?,host_id?,expires_hours}` 발급 |
| DELETE | `/v1/tokens/{id}` | 관리자. JWT 회수 |


## Windows 에이전트 (C#)

`windows-agent/` — .NET 10, **표준 라이브러리(BCL)만 사용**(NuGet 의존성 0), self-contained 단일 `swinventory-agent.exe`(≈12MB, 트리밍). 대상 서버에 .NET 설치가 필요 없다.
Linux 에이전트(Python)와 **같은 구조·같은 의미**다: 수집기 격리, 첫 스냅샷 기준선용 `collected`/`errors`, 스풀(오래된 순 재전송), 같은 설정 키와 종료 코드. 서버와는 `contracts/` 스키마로만 만난다.

| 수집 | 방법 |
|---|---|
| 소프트웨어 | HKLM Uninstall 64/32비트(SystemComponent·ParentKeyName·업데이트 항목 제외) + `Get-HotFix`(PowerShell). `Win32_Product`(WMI)는 쓰지 않는다 |
| 커널·재부팅 | `10.0.<CurrentBuildNumber>.<UBR>`, `RebootPending`/`RebootRequired` 키 존재 여부 |
| IP·MAC·열린 포트 | **PowerShell 이 아니라 관리형 API**(`NetworkInterface`, `IPGlobalProperties`) — 관리자 권한이 필요 없고 Linux 에서도 동작해 컨테이너에서 실제로 검증했다. 루프백·링크 로컬·식별 정보 없는 터널 장치와 UDP 동적 포트(49152+)는 제외 |
| host_id | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` |

```powershell
# 빌드(맥/Linux 에서 Docker 로): windows-agent/build.sh publish  →  windows-agent/artifacts/win-x64/swinventory-agent.exe
# 서버(관리자 PowerShell):
.\deploy\windows\install.ps1 -ServerUrl https://inventory.example.com -TokenFile .\ingest-token -CaFile .\ca.pem -ExePath .\swinventory-agent.exe
swinventory-agent doctor --config "$env:ProgramData\swinventory\agent.json"      # 진단
.\deploy\windows\install.ps1 -Uninstall [-Purge]
```

- **권한**: 관리자 PowerShell은 파일과 ACL을 배치하고 예약 작업을 등록한다. 첫 수집과 정기 수집은 모두 `LOCAL SERVICE` 제한 권한의 **예약 작업**(기본 60분, 무작위 지연)으로 실행한다. 에이전트에 실행 파일·토큰·설정 읽기와 스풀 폴더 쓰기를 허용한다. `-NoTask`는 실행 파일과 설정, ACL만 준비한다.
- **`doctor`**: 레지스트리 읽기·PowerShell·네트워크 API·JSON·설정·TLS 파일·서버 연결/토큰을 항목별 PASS/FAIL/SKIP 으로 점검한다. 서버 점검은 빈 본문(`{}`)을 POST 해 **422 면 연결·TLS·토큰 정상**, 401 이면 토큰 거부, 403 이면 수집 권한 없음으로 판정하며 서버에 아무것도 저장하지 않는다. 토큰 값은 출력하지 않는다.
- Windows 사설 CA 검증은 TLS 서버 인증 용도를 확인한다. 서버 인증서 폐기 여부까지 검사하려면 설치 시 `-CheckCertificateRevocation`을 지정한다. 사내 PKI의 폐기 정보에 접근할 수 있어야 한다.
- 명령·옵션·종료 코드는 Python 에이전트와 같다(`collect`·`print`·`flush`·`run`·`doctor`, 0~5). `server_url` 은 https 만(개발용 `allow_insecure_http`), 사설 CA·mTLS 지원, 호스트명 검증은 사설 CA 를 써도 유지, 리다이렉트는 따르지 않는다.
- **검증 범위**: Linux 컨테이너에서 — xUnit 88건(레지스트리·PowerShell 은 Fake, 네트워크 API·프로세스 실행·HTTP·TLS/mTLS·스풀은 실제), 결함 주입 27종(`windows-agent/mutation.sh`), Python 서버가 C# 스냅샷을 받아 정확히 기대한 이벤트만 만드는지(`tests/test_csharp_contract.py`),
  실제 서버에 HTTP 업로드와 Linux 트리밍 바이너리의 `doctor`(`scripts/e2e_windows_agent.sh`), `install.ps1` 의 PowerShell 구문 검사, `win-x64` 퍼블리시와 PE 헤더 확인.
  **실제 Windows 에서 확인하지 못한 것**: `WindowsRegistryReader`(winreg 실제 호출), `Get-HotFix` 의 실제 출력과 LOCAL SERVICE 권한, `install.ps1` 의 실행(ACL·예약 작업), SChannel 에서의 PEM 클라이언트 인증서 로딩(mTLS), 트리밍된 **Windows** 바이너리의 실행. 첫 배포 때 한 대에서 `doctor` 와 `install.ps1` 을 먼저 돌려 본다.
  대상 OS 최소 버전은 .NET 10 의 지원 목록을 확인한다(오래된 Windows Server 는 `windows-agent/Directory.Build.props` 의 `TargetFramework` 한 줄로 낮출 수 있다).

## 화면

ID·비밀번호 또는 기존 토큰으로 `/`에서 접속한다. 인증 토큰은 탭의 세션 저장소에 둔다.

`frontend/src/`에 React 화면 소스가 있다. `workspace.jsx`는 로그인과 앱 셸을, `app.jsx`는 해시 라우팅과 세션·API 요청을 담당한다. 목록과 상세 화면의 표는 `ui-table.jsx`의 제목 영역, 검색·정렬 필터와 표 본문을 공유한다. 호스트별로 펼치는 목록에는 `host-groups.jsx`를 사용한다. 자산 편집, 사용자·토큰 관리, 소프트웨어 신청과 관리자 검토 폼도 React에서 렌더링한다.

`make web`으로 Node.js 26.15.0 LTS에서 고정된 React·esbuild 의존성을 설치하고 브라우저 번들을 다시 만든다. React 19.3.1과 esbuild 0.28.2를 사용하며, 변경한 소스와 함께 `src/swinventory/server/web/frontend.js` 및 라이선스 파일을 반영한다. `npm --prefix frontend run check`로 번들이 소스와 일치하는지 확인할 수 있다. FastAPI가 번들을 제공하며 서버 실행과 Python 패키지 설치에는 Node.js가 필요 없다. AdminLTE 4.10.2 CSS는 `/vendor/`에서 자체 호스팅하며 런타임 외부 네트워크 의존성은 없다. AdminLTE와 포함된 Bootstrap의 MIT 라이선스 및 출처·무결성 정보는 `src/swinventory/server/web/vendor/`의 `LICENSE`와 `SOURCES.md`에 보존한다.

**관리자**는 다음 8개 주 메뉴를 사용한다. 기존 주소와 즐겨찾기는 그대로 열 수 있다. 메뉴 검색(Ctrl+K 또는 ⌘+K)에서 하위 화면 이름으로도 이동할 수 있다.

| 주 메뉴 | 하위 화면 및 작업 |
|---|---|
| 개요 | 현황, 변경 이력, AI 리포트 |
| 호스트·자산 | 호스트, 자산대장, 커널. 호스트 목록과 개요에서 서버 등록 |
| 소프트웨어 | 설치 현황, 업무용 앱, 중앙 허용 목록 |
| 컨테이너 | 클러스터, 이미지, 컨테이너 |
| 네트워크 | IP·MAC, 열린 포트 |
| 취약점 | 영향 확인, 버전별 근거, 취약점 동기화 |
| SW 사용 승인 | 신청, 검토, 승인 이력 |
| 설정 | 일반, 취약점 동기화, AI 연결, 사용자 관리, API 토큰 |

**전체 조회**(`read`) 계정은 전체 서버를 조회한다. SW 사용 승인과 관리자 전용 설정은 메뉴에 표시하지 않는다.

**담당자**(`request`) 개인 계정에는 **내 현황, 내 서버, 취약점, SW 사용 신청**이 보인다. 개인 계정 관리는 상단 **내 계정**에서 연다.

- 개인 관리자가 **설정 → 사용자 관리 → 서버 할당**에서 담당자를 지정한다. 기존 SW 신청용 할당을 그대로 사용하며 자산대장의 정·부 담당자 이름으로 권한을 부여하지 않는다.
- 할당 서버가 없으면 목록은 비고 통계는 0이다. 내 서버 상세에서 기본 정보, 소프트웨어, 취약점, 네트워크, 커널, 컨테이너, 변경 이력을 조회할 수 있다.
- API는 요청마다 현재 할당을 확인한다. 검색·집계·CSV·MCP와 담당자 명의의 조회 토큰에도 같은 제한이 적용된다. 신청은 개인 세션에서만 가능하다. 할당 해제 시 해당 서버가 포함된 기존 신청은 담당자에게 보이지 않으며 관리자 이력에는 유지된다.
- 취약점 동기화와 자동 매핑은 전체 서버를 대상으로 계속 실행한다. 담당자는 할당 서버에 영향이 확인되거나 검토가 필요한 CVE와 해당 설치 버전만 조회한다.

| 화면 | 내용 |
|---|---|
| 개요 | 호스트 수, 수집 정상률, 재부팅 필요, 수집 오류, 수집 끊김, **커널 하한선 미달**, **IP 충돌**, **주의 포트 노출**, 수집 범위 차트, 실행 중 커널 분포 차트, 최근 변경 |
| 커널 | 버전별 분포(클릭 = 필터), 호스트별 실행 중/설치된 최신 커널, 하한선·준수/미달, 재부팅 필요, 태그 필터, CSV |
| 소프트웨어 | 유형별 검색 → 설치 버전 → 설치 호스트 → 정확한 제품·버전의 CVE 조회. 설치 호스트 상세에서 CSV 내보내기 |
| 호스트 | IP 열·IP 검색, 상태(정상/수집 오류/수집 끊김) 필터, 상세(커널·**인터페이스·열린 포트**·SW 목록·변경 이력), 태그 편집, 폐기 호스트 삭제 |
| 네트워크 | IP·MAC 인벤토리(검색·충돌 표시·CSV), 열린 포트 요약(프로토콜·노출 범위·주의 포트 필터)과 포트별 호스트 목록(CSV) |
| 변경 이력 | 유형·호스트·기간 필터, CSV |
| AI 리포트 | 조치 중심 문서형 보고서 생성·조회·마크다운 저장·인쇄/PDF 저장·삭제, 근거 집계(facts) 확인 |
| 업무용 앱·승인 | source/name/arch 기준 분류, 서버별 제품 승인과 설치 버전별 정책 준수 확인 |
| SW 사용 승인 | 호스트별 신청 또는 SW 목록에서 여러 서버에 일괄 신청. 중앙 사전 허용은 출처·패키지명·아키텍처가 일치하는 모든 서버에 적용 |
| 취약점 | CISA KEV·NVD 자료, 제품·버전 필터, 호스트별 설치·자산 담당자 근거와 영향 판정, 서버별 CSV 추출 |
| 설정 | 커널 하한선 편집, 취약점 피드 상태와 자동·수동 동기화, AI 연결(엔드포인트·모델·키·추가 헤더·신뢰 영역·TLS) 설정과 연결 테스트 |

호스트명·패키지명처럼 수집된 값은 React가 텍스트로 렌더링한다. 서버는 CSP 헤더를 제공한다.
CSV 는 엑셀 수식 주입(`=`, `+`, `-`, `@` 로 시작하는 셀)을 막는다. 소유팀·환경은 수집이 아니라 **태그**(`team=infra`)로 서버에서 관리한다.

**취약점 영향 조회 → CSV 추출하기**는 현재 검색어·판정·KEV·호스트·제품·버전 조건을 모든 페이지에 적용한다. 설치된 SW와 연결된 CVE만 내보내며 서버·패키지·설치 버전·CVE 조합마다 한 행씩 기록한다. 기본 화면은 영향 확인과 확인 필요를 포함한다. 자산대장의 정·부 담당자, 심각도, CVSS 점수, 취약점 설명, KEV 권고 조치와 기한이 포함된다. 담당자 계정은 할당된 서버만 조회할 수 있다.

## 커널 하한선

설정 화면(또는 `PUT /v1/settings/kernel-policy`, admin)에서 **OS 계열별 최소 허용 커널**을 정한다.
**실행 중 커널**이 이보다 낮으면 "미달"로 표시된다 — 개요 카드, 커널 화면(필터·CSV), 호스트 목록·상세, AI 리포트에 반영된다.

| 계열 | 예시 |
|---|---|
| `debian` (Debian/Ubuntu) | `5.15.0-100` |
| `rhel` (RHEL 계열) | `5.14.0-427` |
| `windows` | `10.0.22631.3155` |
| `*` | 위 계열 규칙이 없는 모든 계열의 기본값 |

비교는 숫자 단위(`5.15.0-91 < 5.15.0-100`)이고 계열 규칙이 `*` 보다 우선한다. 저장 즉시 반영되며(새 수집을 기다리지 않음),
규칙이 없는 계열이나 커널 정보가 없는 호스트는 "판정 안 함"으로 미달에 세지 않는다. 빈 목록으로 저장하면 하한선이 해제된다.

## 취약점 영향 조회

취약점 화면은 CISA KEV와 NVD CVE 자료에 현재 설치 환경의 자동 판정을 연결한다. 제품별 CVE 등록이나 관리자 로그인 없이 매일 예약 실행으로 갱신된다. 기존 수동 판정이 있으면 지정된 설치 버전에서만 우선한다. CISA KEV 등재 여부는 우선 확인 표시이며, 정확한 제품·설치 버전과 검토 근거 없이는 영향이 확정되지 않는다. 판정되지 않은 항목은 영향 없음으로 간주하지 않는다. 취약점 목록은 기본적으로 영향 확인·확인 필요 항목을 보여 주며, CVE 또는 설치 제품명으로 검색할 수 있다. CVE 행을 펼치면 현재 호스트·제품·버전 필터 안에서 설치 내역을 확인할 수 있다. 판정별 대수를 누르면 해당 호스트와 자산 담당자가 표시된다. 모바일에서는 펼침 화면에 호스트와 설치 버전을 함께 표시한다.

### 자동 매핑 범위와 판정 기준

| 대상 | 자동 매핑 근거 |
|---|---|
| Debian·Ubuntu 커널 및 OS 패키지 | dpkg의 원본 패키지명과 원본 버전, OS 릴리스에 해당하는 OSV 공지를 대조한다. Ubuntu LTS는 릴리스 번호로 구분한다. 서명된 커널 이미지에 단일 원본 커널과 버전이 `Built-Using`으로 명시돼 있으면 해당 원본을 사용한다. |
| Rocky Linux·AlmaLinux | RPM의 `SOURCERPM`에서 원본 이름과 버전을 확인한다. `kernel-core`의 동시 설치 버전과 아키텍처는 각각 판정한다. |
| 프로젝트 라이브러리 | npm, PyPI, crates.io, Maven, Packagist, NuGet, RubyGems의 패키지명과 수집된 정확한 버전을 OSV와 대조한다. |
| Windows OS·설치 프로그램 | NVD의 제품·버전 경계와 적용 조건을 검사한다. 레지스트리의 프로그램 표시명은 제조사·제품명과 비교한다. 아키텍처나 OS 빌드 조건이 있으면 함께 검사한다. 핫픽스 번호만으로 패치 여부를 추측하지 않는다. |

- [OSV 규격](https://ossf.github.io/osv-schema/)과 [Ubuntu OSV 자료](https://documentation.ubuntu.com/security/security-updates/osv/)에 따라 CVE 식별자, 별칭, 배포판의 개별 CVE 공지를 처리한다. 묶음 공지의 `upstream`으로만 연결되는 후보나 제조사가 불분명한 프로그램은 자동으로 **확인 필요**로 구분한다. 철회된 공지와 단순 연관 관계인 `related`는 영향 근거에서 제외한다.
- 같은 이름·버전이라도 배포판이나 원본이 다르면 근거를 분리한다. 설치된 취약 커널은 재부팅 후에도 제거 전까지 설치 목록에 남는다. 실행 릴리스 일치 여부는 커널과 설치 패키지를 같은 최신 스냅샷에서 수집한 경우에만 표시한다. 실행 릴리스만 있거나 Red Hat Enterprise Linux 저장소 스트림을 식별할 수 없는 경우에는 임의로 CVE를 확정하지 않는다.
- Linux 에이전트를 갱신하고 인벤토리를 다시 수집하면 새 원본 정보가 다음 자동 실행에 반영된다. 새 설치가 기존 판정과 같은 배포판·원본·버전이면 즉시 해당 근거를 사용한다. 새 버전은 이전 확정 판정을 물려받지 않는다.

### 취약점 피드 자동 동기화

서버는 기본적으로 **매일 03:00(Asia/Seoul)** 에 동기화한다. 처음 설치하거나 이 버전으로 업그레이드하면 다음 예약 시각부터 시작한다. 개인 관리자가 **설정 → 취약점 동기화**에서 자동 실행 여부, 시각, IANA 시간대, 실패 시 재시도 횟수(0~5회)를 변경할 수 있다. 저장 즉시 일정이 DB에 반영되며 마지막 자동 성공 시각과 다음 실행 시각을 함께 표시한다.

- **일반 서버**에서는 Python 3.14 환경에서 `python -m pip install -e ".[server,postgres]"`로 의존성을 갱신하고 기존 서버 서비스를 재시작한다. Linux와 Windows에서 같은 FastAPI 시작·종료 절차로 스케줄러가 동작한다. 기존 서비스가 실행하는 명령은 `python -m uvicorn swinventory.server.main:create_app_from_env --factory`다. ASGI lifespan을 활성화한 상태로 유지한다. 별도의 cron이나 작업 스케줄러 등록은 필요 없다.
- **Docker Compose**에서는 서버 이미지를 다시 빌드하고 재시작한다. 여러 서버가 같은 PostgreSQL을 공유하면 한 곳에서만 실행한다. 로컬 SQLite 파일을 사용하는 경우 DB 옆에 `.feeds.lock` 파일을 만들 수 있어야 한다. 실행 중 잠금 파일을 삭제하지 않는다.
- 각 서버는 매분 일정을 확인한다. 서버 중단 중 놓친 일정은 재시작 시 한 번으로 합친다. 예약 시각에 수동 동기화가 진행 중이면 잠금 해제 후 다시 확인한다. 자동 실행을 끄면 다음 예약과 대기 중인 재시도를 취소하며 이미 진행 중인 작업은 마무리한다.
- 자동 실행은 CISA KEV, NVD 수정 구간의 모든 페이지, OSV 패키지 매핑, Windows 빌드와 설치 프로그램의 판정을 처리한다. 실패하면 기본적으로 **10분 뒤부터 최대 3회** 실패한 피드만 재시도한다. NVD 갱신이 실패하면 Windows 판정은 NVD가 완료될 때까지 미룬다. 다음 일일 실행 시각이 오면 전체 동기화를 우선한다.
- 자동·수동 모두 CISA, NVD, OSV로 HTTPS 요청을 보낸다. **OSV 조회 시 해당 패키지의 생태계, 이름, 버전을 외부로 전송한다.** 외부 전송이 제한된 환경에서는 첫 예약 전에 자동 동기화를 끈다. NVD API 키가 있으면 서버의 `SWINV_NVD_API_KEY`에 설정할 수 있다.

### 수동 동기화

개인 관리자 계정으로 로그인한 뒤 **설정 → 취약점 동기화 → 피드 동기화** 또는 **취약점 → 피드 동기화**를 실행한다. 최초 NVD 조회는 최근 120일간의 수정분에서 시작한다. 한 번에 최대 200건을 가져오며, `partial`이면 다음 실행에서 해당 구간의 다음 페이지를 이어 받는다. 이전 페이지에서 성공한 KEV·OSV 조회는 이어받는 동안 생략하고 Windows 빌드 판정은 새 NVD 자료에 맞춰 갱신한다. 다음 구간은 이전 조회 종료 시각에서 2분을 겹쳐 시작한다. 실패 시 기존 자료와 커서를 유지한다. 동시에 실행한 두 번째 요청은 HTTP 409를 반환한다.

**기존 DB를 업그레이드할 때** 서버가 처음 시작되면 수동 ‘영향 없음’과 ‘확인 필요’를 그 시점에 설치된 버전에 한정한다. 수동 ‘영향 확인’은 지정한 버전 목록을 유지한다. 이후 새 버전에는 해당 설치 환경의 자동 판정이 적용될 수 있다. 이전 자동 판정에는 배포판·원본 패키지 정보가 없어 재동기화 전까지 미평가로 표시된다. 자동 동기화가 활성화돼 있으면 다음 예약 시각에 갱신한다. 설정 화면에서 OSV와 Windows 판정의 마지막 성공 시각을 확인할 수 있다.

기존 PostgreSQL DB의 `vulnerability_feed_status.data_version`이 `VARCHAR(64)`이면 서버 시작 시 저장된 값을 보존하며 `TEXT`로 확장한다. 이 변경을 배포한 뒤 서버를 재시작해 마이그레이션을 적용한다. NVD의 페이지 커서와 완료 상태는 길이를 자르지 않고 유지한다.

## 업무용 소프트웨어 승인과 CVE 영향

제품 분류 키는 수집 출처(source)·패키지 이름(name)·아키텍처(arch)다. 자동 수집된 패키지 유형이 OS 패키지나 프로젝트 의존성을 나타내면 해당 유형으로 분류하고, 관리자가 지정한 수동 분류가 우선한다. 근거가 없는 제품은 needs_review로 남기며 사용 승인 신청을 허용한다. 사용 승인은 제품과 서버를 기준으로 하며, 버전 정책과 CVE 영향은 개별 설치 버전으로 판정한다.

에이전트는 dpkg·rpm 설치 항목과 Windows 핫픽스를 OS 패키지로, Windows 제거 레지스트리의 제품을 설치형 애플리케이션으로 표시한다. Linux에서는 /home, /srv, /opt, /var/www, /workspace, /workspaces, /app 아래를, Windows에서는 사용자 프로필, C:\src, C:\workspace, C:\workspaces, C:\inetpub\wwwroot 아래를 제한된 깊이로 탐색한다.

프로젝트 의존성은 npm package-lock.json·npm-shrinkwrap.json, Python Pipfile.lock·poetry.lock·requirements*.txt, Cargo.lock, Composer composer.lock, NuGet packages.lock.json, Gemfile.lock, Gradle gradle.lockfile에서 수집한다. 잠금 파일의 고정 버전만 전송한다. npm의 개발 표시와 인접 package.json, Python 잠금 파일의 그룹 및 requirements-dev·requirements-test 같은 파일명을 범위 근거로 사용한다. 다른 형식에서 실행/개발 구분 근거를 얻을 수 없으면 unknown으로 남긴다. requirements 파일은 ==로 고정한 행만 수집한다.

에이전트 설정에 project_scan_roots 경로 배열을 지정하면 기본 경로 대신 그 위치만 탐색한다. SWINV_PROJECT_SCAN_ROOTS 환경변수도 경로 구분자 목록 또는 JSON 배열을 받는다. 빈 배열은 프로젝트 스캔을 끈다. 예시 설정은 {"project_scan_roots":["/srv/apps","/opt/service"]} 이다. 탐색은 깊이 8, 디렉터리 6,000개, lockfile 2,000개, 패키지 50,000개, 파일당 8 MiB로 제한한다. .git, node_modules, 가상환경·빌드 디렉터리와 심볼릭 링크는 건너뛴다. 서버에는 패키지명·버전·범위만 전송하며 프로젝트 경로와 파일 내용은 보내지 않는다. 잠금 파일이나 탐색 경로 일부를 읽지 못하면 해당 수집기를 실패 처리해 기존 의존성 목록을 잘못 삭제하지 않는다.

서버는 수집된 유형으로 OS 패키지·프로젝트 의존성·설치형 애플리케이션을 자동 분류한다. 관리자 수동 분류가 있으면 그 값을 우선한다. 출처만으로 구분할 근거가 없는 제품은 분류 확인 대상으로 남는다.

### SW 사용 승인과 버전 정책

**SW 사용 신청**에서 두 가지 방법을 선택할 수 있다. 담당자 개인 계정은 할당된 서버만, 관리자는 모든 서버를 대상으로 신청한다.

- **호스트에서 신청**으로 서버 한 대를 선택하고 업무용 SW를 묶어서 신청하거나 SW별로 신청한다.
- **SW 목록에서 신청**으로 여러 서버에 설치된 제품을 조회한다. 제품을 펼치면 서버별로 선택할 수 있다. **전체 추가**는 검색 결과에서 이미 승인되거나 중앙에서 허용된 제품과 본인이 신청해 처리 중인 제품을 제외한다. 공통 사유를 한 번 입력해 제출하면 서버별로 최대 100개 제품씩 신청 번호를 발급한다. 도중에 신청 범위나 설치·승인 상태가 바뀌어 제출할 수 없는 항목이 있으면 전체를 취소한다.

서버별 사용 승인은 같은 출처·패키지명·아키텍처의 모든 버전에 적용한다. 한 서버에 여러 버전이 있어도 한 번만 신청한다. 기존 신청에 저장한 버전은 신청 시점의 참고 정보다. 승인 전 해당 서버에서 제품이 삭제되거나 업무용 앱 분류가 해제되면 승인할 수 없다. 관리자는 승인할 때 유효 기한 또는 **무기한 승인**을 선택하며, 무기한 승인도 취소할 수 있다. 처리 기한은 승인 만료일과 별개다.

기존 기한부 승인은 만료일을 유지하며 제품 전체로 적용 범위가 바뀐다. 중앙 사전 허용 역시 같은 제품의 모든 버전에 적용된다. 이전에 여러 버전으로 등록한 중앙 허용 규칙은 한 줄로 표시되고, 허용 해제 시 함께 해제된다.

관리자 개인 계정으로 **소프트웨어 → 업무용 앱**에서 제품 행의 **중앙 허용 등록**을 누르면 패키지명·출처·아키텍처가 자동으로 채워진다. 적용 범위를 확인하고 **사전 허용 등록**을 누르면 모든 서버에 적용된다. 등록한 제품은 **중앙 허용됨**을 눌러 중앙 허용 목록을 조회하고 해제할 수 있다. 버전 정책과 CVE 판정은 유지된다.

관리자 개인 계정으로 **소프트웨어 → 업무용 앱 → 버전 정책**에서 계열별 최소 버전과 제한 버전을 쉼표나 줄바꿈으로 입력한다. 제한 버전은 설치 문자열이 정확히 일치하면 우선 적용한다. 최소 버전은 주·부 버전이 같은 계열별로 하나씩 지정한다. 지정한 최고 계열보다 높은 계열도 허용하며, 그보다 낮은 미등록 계열은 위반이다. 숫자로 비교할 수 없는 설치 버전은 확인 필요로 표시한다. 두 칸을 모두 비우고 저장하면 제한이 해제된다.

| 최소 버전 | 제한 버전 | 허용 예시 | 위반 예시 |
|---|---|---|---|
| 3.13.14, 3.14.9 | 3.15.1 | 3.13.14, 3.14.10, 3.15.0 | 3.12.99, 3.13.13, 3.14.8, 3.15.1 |

**서버 상세 → 소프트웨어 → 버전 위반**에서 위반 항목을 조회한다. 버전 위반과 CVE 판정은 사용 승인을 변경하지 않으며, 승인해도 위반과 취약점 표시는 유지된다.

철회되었거나 유효 기간이 지난 승인은 `not_active`다. 현재 요청 상태는 승인 여부와 별도 필드로 표시되므로 `needs_changes` 같은 요청이 기존 승인을 지우거나 대신하지 않는다. 설치된 버전이 CVE의 확정 영향 버전과 일치하면 `confirmed`, 검토 대기 매핑이 있으면 `needs_review`, 모든 연결 판정이 명시적으로 `not_affected`이면 `not_affected`, 제품 매핑은 있지만 설치 버전이 확정 영향 버전과 다르면 `no_observed_match`, 연결된 CVE 판정이 없으면 `not_assessed`다. 마지막 두 상태를 안전 판정으로 취급하지 않는다.

조회 역할은 호스트 소프트웨어 요약을 볼 수 있지만 승인 요청 상태와 요청 번호는 받지 않는다. 담당자 계정은 현재 할당 서버에 대한 본인 요청만, 관리자는 전체 요청을 조회한다. `assigned_to_me=true`는 관리자 세션의 담당자 필터이며 `mine=true`는 요청자 본인 필터다. 승인 요청 큐의 `scope`는 `pending|all|assigned|overdue`이며, 기본 정렬은 미완료 우선·기한 오름차순(기한 없음은 뒤)·생성 시각과 요청 ID 순이다. `status`와 `security_impact`를 함께 지정하면 같은 child가 두 조건을 모두 만족해야 한다. 정렬은 `sort=host|requester|status|due|batch_no` 및 `direction=asc|desc`를 지원하며, 필터·정렬·전체 건수 계산은 페이지 자르기 전에 적용한다.

취약점 목록의 `product_source`, `product_name`, `product_arch`, `product_version`, `host`는 정확 일치 필터다. `q`는 CVE ID·설명·KEV 제품·영향 제품명 검색에 쓴다. 빈 설치 버전도 정확한 빈 문자열로 조회할 수 있다. `impact=affected`는 영향 확인과 확인 필요를 함께 거르고, 목록의 판정별 대수는 조회 범위 안에서 고유 호스트를 센다. 같은 설치는 CVE 하나에 한 상태만 가지며, 다른 설치가 있으면 한 호스트가 여러 상태에 포함될 수 있다. 미평가 대수는 해당 CVE와 연결된 제품의 관측 설치만 센다. 확인된 설치와 검토할 설치가 함께 있는 CVE는 두 필터에서 모두 조회된다. `sort=cve|score|kev|confirmed|needs_review|not_affected|no_observed_match|modified`와 `direction=asc|desc`는 페이지 구분 전에 적용한다. CVE 상세는 기존 `installations` 근거를 유지하고 `observed_installations`에 해당 제품의 다른 설치 버전과 개별 판정을 추가한다.

## 자산 관리: VM/물리·시리얼·도메인·IP

웹 **자산** 탭에서 자산번호·구분(물리/VM)·시리얼·호스트명·도메인·관리 IP·상위 물리 호스트(VM 이 올라간 장비)·정/부 담당자·비고를 입력한다(쓰기는 관리자 토큰). 담당자는 계정에 연결하지 않는 문자열(각 128자 이하)이며, 사용자 계정이 없는 외부 담당자도 기록할 수 있다. 에이전트 재수집은 이 값을 변경하지 않는다.
**자산 대장이 없어도 에이전트가 수집한 값은 모든 목록에 그대로 보인다** — 자산이 없으면 자산번호만 "미등록"이고 구분·도메인은 감지 값이다.

- **연결**: 대장과 수집 호스트는 읽을 때마다 자동 계산해 잇는다(저장하지 않아 어긋난 연결이 남지 않는다). 우선순위 **명시 지정 > 시리얼 > 호스트명 > IP**. **모호하면 연결하지 않는다**(클론된 VM 의 같은 시리얼, 같은 짧은 이름 등) — 잘못 묶는 것보다 '미수집'으로 남는 편이 안전하다. 자동 연결이 안 되는 장비는 편집 화면에서 호스트를 직접 지정한다.
- **상태**: 연결됨 / **미수집**(대장에만 있음 — 에이전트가 없는 사각지대) / **자산 미등록**(수집됐지만 대장에 없음). 대장 값과 수집 값이 다르면 구분·시리얼·IP **불일치** 배지.
- **연계**: 호스트·커널·소프트웨어 상세·변경 이력·IP·포트 상세·개요 목록에 자산번호·구분 열이 붙고(CSV 포함), 호스트 상세에는 "장비·자산" 패널, 미등록 호스트에는 수집값으로 미리 채워 주는 "자산으로 등록" 버튼이 있다.
- **담당자**: 정/부 각각 비워 둘 수 있고 한쪽만 지정해도 된다. 자산의 PUT 은 전체 교체이므로 필드를 생략하면 빈 값이 저장된다. 자산 목록 검색(`q`)과 CSV 에 두 담당자가 포함되고, 연결 호스트 상세 자산 정보에서도 표시된다.
- 기존 SQLite/PostgreSQL 자산 테이블에는 정/부 담당자 열을 서버 시작 때 자동 추가한다. 기존 자산 행은 유지되고 담당자만 빈 값으로 시작한다.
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
- **root 권한 분리**: 런타임 소켓은 root 만 쓸 수 있고 에이전트는 root 가 아니다. `install.sh` 가 `crictl`·`docker` 가 있으면 **읽기 전용 root 헬퍼**(`containers-helper.sh`, systemd timer 15분)를 함께 설치한다. 헬퍼는 고정된 조회 명령만 실행해 **원본 출력**을 `/var/lib/swinventory-helper`(`root:swinventory 2750`, 파일 640)에 쓰고, **해석은 비특권 에이전트**가 한다. 에이전트 계정은 런타임 소켓을 직접 못 쓰고 결과 파일도 못 쓴다(e2e 가 확인). `--no-containers` 로 끄고 `--containers` 로 강제한다.
- 헬퍼는 해시로 고정된 에이전트 `.pyz` 안에 들어 있어 **별도로 내려받지 않는다**. 컨테이너 환경변수·마운트·명령줄·라벨(파드 이름·네임스페이스 제외)은 가져오지 않고, kubeconfig 에서는 `server:` 줄만 뽑는다(인증서·토큰·키는 복사하지 않음).
- **클러스터 구분은 CA 인증서 해시**(공개 정보, 모든 노드가 같음)로 한다. API 주소는 표시용이다 — k3s 는 모두 `127.0.0.1` 이라 키로 못 쓴다. CA 를 읽지 못한 노드는 "클러스터 미확인"으로 묶인다.
- **변경 이력은 이미지 단위**(`container_image_added/removed/changed`, 저장소별 태그 집합 비교). 파드 이름·컨테이너 ID 는 재시작마다 바뀌어 비교하지 않는다. 종료된 컨테이너는 실행 중인 이미지로 세지 않는다.
- 헬퍼 결과가 3시간 넘게 오래되면(타이머 정지) 마지막 값을 현재 상태로 믿지 않고 `containers` 수집 오류로 표시한다. 헬퍼가 없는 호스트는 오류가 아니라 '적용 대상 아님'이다.
- API: `GET /v1/containers`, `GET /v1/images[/{repo}?cluster=]`, `GET /v1/k8s/clusters[/{id}]`, `PUT /v1/k8s/clusters/{id}/name`(관리자). 검증: `scripts/e2e_k8s.sh`(진짜 k3s 노드) · `scripts/e2e_docker.sh`(도커).

## 네트워크: IP·MAC·열린 포트

에이전트가 서버마다 **인터페이스(이름·MAC·상태·전역 IP)** 와 **리슨 중인 포트(프로토콜·포트·바인딩 주소)** 를 수집하고, 서버는 현재 상태와 변경 이력을 관리한다.

| 수집 | 방법(Linux) | 비고 |
|---|---|---|
| 인터페이스 | `ip -j addr show`(iproute2) | 루프백·링크 로컬(fe80::, 169.254.x.x)·`veth*`(컨테이너가 만드는 쌍)·MAC도 주소도 없는 가상 장치(`gre0`, `ip6tnl0` 등)는 제외. MAC 형식이 아닌 값(터널 끝점)은 MAC 으로 받지 않는다 |
| 열린 포트 | `/proc/net/{tcp,tcp6,udp,udp6}` 직접 읽기 | `ss` 같은 도구도 root 도 필요 없다. TCP 는 LISTEN 만, UDP 는 연결 안 된 소켓 중 **시스템 임시 포트 범위(`ip_local_port_range`)를 제외**(DHCP·NTP 클라이언트 소켓이 가짜 변경을 만든다). IPv4 매핑 주소(`::ffff:a.b.c.d`)는 IPv4 로 정규화 |

- **프로세스 이름은 수집하지 않는다.** root 가 아니면 다른 사용자의 프로세스를 볼 수 없고, 보이는 것만 보이면 값이 들쭉날쭉해 가짜 변경이 생긴다(에이전트는 root 없이 동작해야 한다는 원칙).
- **노출 판정은 바인딩 주소 기준**이다: `any`(0.0.0.0·`::`), `specific`(특정 주소), `loopback`(이 호스트에서만). **방화벽 규칙은 알 수 없으므로** `any`/`specific` 은 "외부에서 접근 가능한 후보"일 뿐 실제 도달 가능성이 아니다.
- **주의 포트**(`common/ports.py`): 평문·관리·데이터 서비스(telnet, ftp, rdp, smb, snmp, redis, memcached, mongodb, mysql, postgresql, mssql, docker api 등)가 **루프백이 아닌 주소**에 바인딩된 경우. 루프백 전용(예: `127.0.0.1:5432`)은 주의 포트가 아니다.
- **IP 충돌**: 같은 IP 를 **서로 다른 호스트**가 쓰는 경우. 한 호스트의 여러 인터페이스가 같은 IP 를 갖는 것(가상 IP·본딩)은 충돌이 아니다.
- **변경 이력**: `ip_added` / `ip_removed` / `mac_changed` / `port_opened` / `port_closed`. 접두사 길이만 바뀐 것(`/24`→`/16`)이나 IP 가 인터페이스 사이를 옮겨간 것은 이벤트가 아니다. MAC 은 양쪽에 값이 있을 때만 비교한다. 루프백→전체 바인딩 같은 노출 변화는 `port_closed`+`port_opened`(detail.exposure)로 남는다.
- **기준선**: 인터페이스와 포트는 각각 처음 수집된 회차가 기준선이다. 이미 등록된 호스트의 에이전트를 올려 네트워크 데이터가 처음 도착해도 이벤트가 쏟아지지 않는다. 수집기가 실패한 회차는 이전 상태를 그대로 둔다.
- **Windows**: `Get-NetAdapter`/`Get-NetIPAddress`/`Get-NetTCPConnection -State Listen`/`Get-NetUDPEndpoint`(동적 포트 49152+ 제외)로 같은 모델에 담는다. Fake 로만 검증했다.
- **필요 조건**: 인터페이스 수집에는 iproute2(`ip`)가 필요하다(없으면 `network.interfaces` 만 실패하고 나머지는 계속 수집). 서버는 구버전 에이전트(네트워크 수집 없음)도 계속 받는다.
- AI 리포트에도 반영된다: IP 충돌, 노출된 주의 포트, 네트워크 정보를 보고하지 않는 호스트.

## AI 종합 분석 리포트

서버가 인벤토리를 집계(`GET /v1/reports/facts` — AI 설정 없이도 열람 가능)한 뒤, 설치 버전 영향이 확인된 CVE/KEV, 재검토할 CVE 판정, 커널 기준 미달·재부팅 필요·수집 오류·수집 끊김·IP 충돌·주의 포트 바인딩처럼 조치가 필요한 항목만 선별한다. 선별된 항목과 근거만 OpenAI 호환 API 로 보내 요약·조치 권고·근거 순서의 한국어 보고서를 받는다. 보고서 상세에서 문서 형식으로 확인하고 마크다운 저장 또는 브라우저 인쇄/PDF 저장을 할 수 있다.
조치 후보가 없으면 AI 를 호출하지 않고 규칙 판정으로 "조치 필요 항목 없음"을 기록한다. **숫자와 목록은 서버가 계산**하고 AI 는 제공된 항목의 서술만 한다. 리포트에는 전체 근거 집계와 실제 AI 입력(action_items)을 함께 보관한다.

**연결 설정**(설정 화면 > AI 연결, admin) — tclient 의 사내 AI 엔드포인트 설정 규약과 같다:

| 항목 | 설명 |
|---|---|
| 엔드포인트(base_url) | OpenAI 호환 `/chat/completions` 의 기준 주소. 예) `https://llm.corp.example/v1`, 로컬 `http://127.0.0.1:11434/v1`(해당 호스트는 허용 목록에 등록해야 함) |
| 모델 | 업스트림 모델명 |
| 신뢰 영역 | `internal`(사내 게이트웨이) / `external`(외부 서비스 — **https 필수, TLS 검증 해제 불가, API 키 또는 사용자 인증 헤더 필요**). `api.openai.com` 은 external 로 고정 |
| API 키 | **쓰기 전용**. Bearer `Authorization` 값으로 전송하고 암호화(Fernet, `enc:v1:`)해 저장한다. 화면·API 응답에는 저장 여부만 보인다. 비워 저장하면 기존 키 유지. 설정에 없으면 환경변수 `OPENAI_API_KEY` 폴백. 키 없는 사내 게이트웨이(로컬 Ollama 등)는 비워도 된다 |
| 추가 HTTP 헤더 | 사내 게이트웨이의 `api-key`, `X-...` 같은 헤더를 추가·수정·삭제할 수 있다. 값은 암호화해 저장하고 조회 응답에는 이름과 `has_value`만 보낸다. API에서 같은 이름(대소문자 무시)의 `null`/생략은 기존 값 보존, `""`는 빈 값을 뜻한다. 새 이름에는 `null`/생략으로 기존 값을 연결할 수 없어 빈 값으로 저장되며, 화면에서는 이름 변경 시 새 값을 입력해야 한다. 화면에서 기존 값 칸을 비우면 기존 값을 유지하고 행 삭제로 헤더를 제거한다. 최대 32개, 이름 128자, 값 4,096자, 전체 16 KiB다. 헤더 이름은 HTTP token 형식이어야 하며 중복·`Host`·`Content-Length`·전송 제어 헤더는 거부한다. 값은 Latin-1 범위여야 하고 CR/LF/NUL 등 제어문자를 거부한다. |
| 사용자 인증 헤더 | 추가 헤더 중 하나를 인증 헤더로 명시할 수 있다. external 은 API 키 또는 값이 있는 사용자 인증 헤더가 필요하며, `X-Request-Id` 같은 일반 헤더만으로 이 조건을 충족하지 않는다. 추가 `Authorization`은 Bearer API 키와 함께 쓸 수 없어, 충돌하면 설정 저장을 거부한다. 사용자 `Authorization`을 쓰려면 설정 API 키를 지우고, `OPENAI_API_KEY` 환경변수도 설정되어 있지 않아야 한다. |
| TLS 검증 | 기본 검증. 자가서명 사내 게이트웨이는 **사설 CA 파일(`ca_file`) 지정을 권장**하고, 검증 끄기는 internal 에서만 허용 |
| 제한 | 공식 `api.openai.com` 외의 모든 AI 엔드포인트는 `SWINV_AI_ENDPOINT_ALLOWLIST`에 호스트를 정확히 등록해야 한다(쉼표 구분). 비우면 공식 OpenAI API만 허용한다. 등록되지 않은 공개·사설 주소로 API 키나 추가 헤더를 보낼 수 없다. 링크 로컬·클라우드 메타데이터 주소와 URL 자격증명(`user:pw@`, `?api_key=`)은 항상 거부한다. |

base URL 의 scheme, 호스트 또는 포트를 바꾸면 기존 추가 헤더 비밀값은 새 대상으로 자동 전송되지 않는다. 저장하려면 남길 헤더의 값을 새로 입력하거나 해당 행을 삭제해야 한다. 같은 origin 안에서 경로만 바꾸면 저장값을 유지한다. "저장된 설정 연결 테스트"는 저장 완료된 설정을 사용하며 AI 리포트 생성에도 같은 헤더가 적용된다. 오류 메시지는 API 키와 추가 헤더 값을 가린다.

"연결 테스트"로 확인한 뒤 AI 리포트 화면에서 생성한다(admin, 동기 호출이라 수십 초~수 분, 동시에 하나만).
조회 권한 사용자는 리포트를 열람할 수 있고 생성·설정은 관리자만 가능하다.

> ⚠️ **리포트를 생성하면 호스트명·태그·커널/패키지 집계가 설정한 엔드포인트로 전송된다.** external 을 고르면 사내 인벤토리가 외부로 나가므로 신뢰 영역을 확인한다.
> 호스트명·오류 메시지 등은 에이전트가 보낸 신뢰할 수 없는 값이라, 정제·길이 제한·구분자 이스케이프·시스템 프롬프트 지침으로 프롬프트 인젝션을 막는다. AI 가 쓴 내용은 근거 집계와 대조해 확인한다.
> 암호화 키는 `SWINV_SECRET_KEY` 또는 키 파일(`SWINV_SECRET_FILE`, 없으면 자동 생성 0600)이다. **키를 잃으면 암호화된 자산·이력·보고서와 저장된 AI 키를 복구할 수 없다**(Docker 는 `/data` 볼륨에 보관).

## 에이전트

명령: `collect`(기본) · `print` · `flush` · `run --interval 3600`. 운영은 `run` 보다 **systemd timer**(install.sh 가 등록) 권장.

설정(`agent.json`, 환경변수 `SWINV_<KEY>`, CLI 옵션 순으로 덮어씀):

```json
{ "server_url": "https://inventory.example.com", "token_file": "/etc/swinventory/token",
  "ca_file": "/etc/swinventory/ca.pem", "client_cert": "…/client.pem", "client_key": "…/client.key",
  "spool_path": "/var/lib/swinventory/spool.db", "spool_max_items": 200, "timeout": 30 }
```

- `server_url` 은 https 만 허용(실험실 전용 `allow_insecure_http`). 사설 CA(`ca_file`)·mTLS 지원, 호스트명 검증은 항상 켜져 있다.
  ⚠️ Python 3.13+ 는 엄격한 인증서 검증이 기본이라 **basicConstraints/keyUsage 가 없는 대충 만든 사설 CA 는 거부**된다(3.9~3.12 는 통과). CA 를 올바른 확장으로 만든다.
- **스풀**은 재시도할 스냅샷을 오래된 순서대로 전송한다. 대기·격리 저장 데이터는 각각 기본 200건, 최대 128 MiB다. 격리본은 14일 후 정리한다. 기존 SQLite 스풀은 비워진 페이지를 새 항목에 재사용한다. 400/413/422 응답 항목은 재시도 대기열에서 제외한다.
- **종료 코드:** 0 성공(스풀 보관 포함) · 1 수집/전송 실패 · 2 설정 오류 · 3 미지원 플랫폼 · 4 서버 영구 거절 · 5 flush 미완료.
- **수집기 하나가 실패해도 나머지는 계속한다.** 실패는 `snapshot.errors[이름]` 에 기록된다.
- `host_id` 는 `/etc/machine-id`(비었거나 없으면 `/var/lib/dbus/machine-id`). 둘 다 없으면 `systemd-machine-id-setup` 안내와 함께 실패한다(복제된 이미지·컨테이너에서 실제로 발생).

## 수집 방법

| 플랫폼 | 소프트웨어 | 커널 / 재부팅 필요 |
|---|---|---|
| Debian/Ubuntu | `dpkg-query` (보류를 포함한 실제 설치 상태) → `software.dpkg` | `uname -r` + `linux-image-<ver>` 패키지(메타 패키지 제외). 설치된 최신 > 실행 중이면 재부팅 필요. 패키지가 없으면(컨테이너) 실패가 아니라 실행 중 커널만 보고 |
| RHEL 계열 | `rpm -qa` (EVR·SOURCERPM, `gpg-pubkey` 제외) → `software.rpm` | `kernel-core`(RHEL8+) → 없으면 `kernel`. 동일 규칙 |
| Windows | HKLM Uninstall(64/32비트) + `Get-HotFix` → `software.win_registry`, `software.win_hotfix` | `10.0.<CurrentBuildNumber>.<UBR>`, `RebootPending`/`RebootRequired` 키 존재 여부 |

버전 비교는 숫자/문자 토큰 기반 **근사치**다(dpkg·rpm 의 완전한 규칙이 아님).

RPM의 0이 아닌 Epoch가 있는 기존 패키지는 새 수집 이후 버전이 달라진다. 버전 정책이나 CVE 영향 판정에 정확 버전을 지정했다면 새 EVR과 대조한다.

## 서버 동작 규칙 (diff)

- 호스트의 **첫 스냅샷은 기준선**이라 이벤트를 만들지 않는다.
- **수집기가 실패한 source 는 그 회차에 동기화하지 않는다**(`snapshot.collected` 에 있는 source 만) → 일시 오류로 "전부 삭제됨"이 쏟아지지 않는다.
- 호스트에서 **처음 성공한 source 도 그 source 의 기준선**이다(첫 회차에 실패했다가 나중에 성공한 경우).
- 같은 `(source, name, arch)` 의 **다중 버전 공존**(rpm `kernel-core`)은 버전 집합으로 비교한다. 양쪽 버전이 정확히 1개이고 다를 때만 `package_version_changed`, 그 외는 차집합만 `installed`/`removed`.
- 같은 `collected_at` 재전송은 `duplicate`, 현재 상태보다 오래된 스냅샷은 `stale`(보관만). 동시에 같은 스냅샷이 들어와도 유니크 충돌을 롤백 후 1회 재시도해 500 없이 수렴한다(PostgreSQL 경합 테스트로 검증).

## API

인증: `Authorization: Bearer <token>`. 역할은 `ingest`(수집 전용), `read`(전체 조회), `request`(할당된 호스트 조회와 SW 사용 신청), `admin`(관리)으로 나뉜다. 비교는 `hmac.compare_digest`.

| 메서드 | 경로 | 설명 |
|---|---|---|
| GET | `/healthz` | 헬스체크(무인증, DB 확인). 실패 시 503, 내부 오류는 노출 안 함 |
| POST | `/v1/ingest` | 스냅샷 적재 → `{status, event_count}`. 본문 상한 `SWINV_MAX_BODY_BYTES`(기본 32MiB) 초과 시 413 |
| GET | `/v1/overview` | 호스트 수, 정상률, 재부팅 필요·수집 오류·수집 끊김·**하한선 미달** 수, 커널 분포, 최근 변경 |
| GET | `/v1/whoami` | 이 토큰의 역할 `{role}`(admin, request 또는 read)(화면이 관리자 전용 컨트롤을 미리 비활성화하는 데 쓴다. 서버 권한 검사는 그대로) |
| GET | `/v1/hosts?tag=k:v&ip=&q=&status=&reboot_required=&format=csv` , `/v1/hosts/{id}` | 호스트 목록(`status`: ok/error/stale, `ips`, `q`=호스트명·ID·OS·자산번호·도메인·IP 부분 일치) / 상세(`interfaces`, `ports`) |
| PUT, DELETE | `/v1/hosts/{id}/tags` , `/v1/hosts/{id}` | 태그 전체 교체 / 폐기 호스트와 이력 삭제 (admin) |
| GET | `/v1/kernels` , `/v1/kernels/hosts?reboot_required=&running=&compliant=&platform=&distribution=&tag=&q=&format=csv` | 커널 분포 / 호스트별 커널과 OS 계열·배포판(`platform=windows|linux|unknown`, `distribution`=OS 이름, `min_kernel`·`compliant` 포함) |
| GET | `/v1/software-hosts?q=&host=` | 서버별 설치 항목 수(패키지 본문 제외), 서버·패키지 이름 필터 |
| GET | `/v1/software?q=&host=&limit=` , `/v1/software/{name}?host=&version=&below=&format=csv` | 소프트웨어 이름별 호스트·버전 수 집계 / 버전 목록·설치 호스트(`version`=정확히 일치, `below`=그 버전 미만) |
| GET | `/v1/software-products?q=&category=` , `/v1/hosts/{id}/software-summary` | 업무용 앱 분류 목록 / 호스트의 제품별 분류·승인과 설치 버전별 정책·CVE 판정(read) |
| POST | `/v1/assets/import` | 관리자 전용 CSV 행 일괄 추가·수정. `{mode: "upsert"|"insert"|"update", rows:[...]}`; 자산번호 기준, 5,000행 이하, 전체 행 검증 성공 시 반영 |
| GET | `/v1/software-request-batches?scope=&status=&host=&security_impact=&assigned_to_me=&sort=&direction=&page=` | 호스트별 승인 요청 큐(request는 본인, admin은 전체·담당자 필터) |
| GET, POST, DELETE | `/v1/software-preapprovals`, `/v1/software-preapprovals/{id}` | 중앙 사전 허용 조회(read), 제품 단위 허용 등록 및 해제(admin 개인 세션). 설치 전에 등록 가능 |
| PUT | `/v1/software-products/version-policy` | 관리자 개인 세션으로 `source,name,arch,minimum_versions,blocked_versions` 저장. 수정할 때 기존 정책의 `expected_revision` 필요 |
| GET | `/v1/software-request-batches/installations` | 접근 가능한 서버의 업무용 앱·분류 확인 대상과 사용 승인 및 본인 신청 상태 |
| POST | `/v1/software-request-batches/bulk` | `{purpose,items:[{host_id,source,name,arch}]}` 서버별 제품 일괄 신청. 신청 번호는 `batches`로 반환 |
| POST | `/v1/software-request-batches` | `{host_id,items:[{source,name,arch}],purpose}`로 묶음 생성(request 개인 세션, admin 개인 세션 또는 admin 토큰). `mode: "individual"`이면 항목마다 독립 신청서를 만들고 `batches` 배열로 접수 번호 반환. 각 항목의 선택적 `purpose`로 공통 사유를 대체 |
| GET | `/v1/software-request-batches/{id}` | 승인 요청과 호스트·항목별 상세(request 본인/admin) |
| POST | `/v1/software-request-batches/{id}/actions` | 승인 요청의 선택 항목에 개별 또는 원자적 일괄 배정·보완·승인·반려·철회·승인 취소. 승인 결정은 관리자 개인 세션 필요. `approval_until` 또는 `indefinite: true` 중 하나만 지정 |
| GET | `/v1/software-requests?pending=&assigned_to_me=&security_impact=&sort=&direction=&page=` | SW 승인 요청 큐. 요청자는 본인 요청만, 관리자는 전체 또는 담당자 본인 필터(request/admin) |
| GET, POST | `/v1/software-requests` , `/v1/software-requests/{id}/actions` | 요청 생성(request 개인 세션, admin 개인 세션 또는 admin 토큰)·본인 요청 조회 / 배정·보완·승인·반려·철회·승인 취소(권한별) |
| GET | `/v1/events?host=&type=&since=&limit=&format=csv` | 변경 이력 |
| GET | `/v1/network/ips?host=&q=&tag=&conflicts=&format=csv` , `/v1/network/ip-conflicts` | IP·MAC 인벤토리(`duplicate`=IP 충돌) / 충돌 목록 |
| GET | `/v1/network/ports?host=&proto=&exposure=` , `/v1/network/listening?host=&proto=&port=&exposure=&notable=&tag=&q=&format=csv` | 포트 요약(호스트 수·외부 바인딩 수) / 호스트×포트 평면 목록(감사·내보내기). `exposure`: any·specific·loopback·exposed(루프백 제외) |
| GET, PUT | `/v1/settings/kernel-policy` | 커널 하한선 조회(read) / 저장(admin) |
| GET, PUT, POST | `/v1/settings/ai` , `/v1/settings/ai/test` | AI 연결 설정 조회·저장·연결 테스트 (admin) |
| GET | `/v1/vulnerability-feeds` , `/v1/vulnerabilities?host=&product_source=&product_name=&product_arch=&product_version=&q=&kev=&impact=&page=&format=` , `/v1/vulnerabilities/{cve_id}` | 피드 상태(read) / 제품명 검색·정확 제품·버전·호스트 범위와 설치 상세(read). `impact=affected&format=csv`는 영향 확인과 확인 필요에 해당하는 설치 전체를 추출 |
| GET, PUT | `/v1/settings/vulnerability-sync` | 일정·자동 실행 상태 조회(read), 설정 변경(개인 관리자 세션). 저장 시 `enabled`, `time`, `timezone`, `retries`와 조회한 `revision`을 `expected_revision`으로 보낸다. |
| POST | `/v1/vulnerabilities/sync` | CISA KEV 전체 및 NVD 다음 페이지 갱신(관리자 로그인 세션) |
| PUT | `/v1/vulnerabilities/matches` | 설치 제품별 CVE 영향 상태와 근거 저장(admin) |
| GET | `/v1/reports/facts` | AI 에 전달되는 집계(read) |
| POST, GET, DELETE | `/v1/reports` , `/v1/reports/{id}` | 리포트 생성(admin, 502=AI 실패 · 409=미설정 · 429=생성 중) / 목록·조회(read) / 삭제(admin) |

"정상" 은 마지막 수집에 오류가 없고 `SWINV_STALE_AFTER_HOURS`(기본 48) 안에 수집된 호스트다. `/docs` 는 OpenAPI.

## 운영

- **보존 정리**: `python -m swinventory.server prune --snapshot-days 30 --event-days 365 --host-days 180` (지정한 항목만 지운다, 기본값 없음). compose: `docker compose --profile maintenance run --rm prune` 를 cron 으로. 스냅샷 기록은 중복·역순 판정용이라 짧게, 이벤트는 길게 둔다.
- **토큰 교체**는 새 호스트별 토큰을 발급해 대상의 토큰 파일을 갱신하고 첫 수신을 확인한 뒤 이전 토큰을 회수한다. 전환 중에 한해 공용 토큰을 함께 사용할 수 있다.
- **수집 시각**은 에이전트가 자료를 수집한 `last_snapshot_at`이고 마지막 통신은 서버가 수신한 `last_seen`이다. 어느 한쪽이 기준보다 오래되면 수집 끊김으로 표시한다. 보존 정리는 마지막 통신 시각을 기준으로 한다.
- **폐기 서버**는 화면의 "호스트 삭제" 또는 `DELETE /v1/hosts/{id}`로 삭제한다. SW 신청 범위·신청·승인 이력에 연결된 호스트는 HTTP 409로 보호한다. 일괄 정리는 해당 호스트를 건너뛰고 `hosts_skipped`에 개수를 기록한다. 삭제한 `host_id`가 다시 수집되면 새 호스트로 등록된다.
- **입력 정제**: 수집 문자열의 제어문자(특히 PostgreSQL 이 저장하지 못하는 NUL)는 제거하고 받는다. 태그·AI 설정의 제어문자는 422, URL 의 `%00` 은 400. 네트워크 항목은 형식이 틀린 개별 항목(잘못된 IP·포트·프로토콜·MAC)만 걸러내고 나머지는 받는다 — 항목 하나가 호스트 전체 수집을 막지 않게.
- **수집 순서**는 서버가 호스트별로 직렬화한다. 서버 수신 시각보다 기본 300초를 넘게 앞선 스냅샷은 거절한다(`SWINV_MAX_FUTURE_SECONDS`).
- 서버는 시작할 때 기존 수집 토큰에 호스트 ID를 저장할 열을 추가한다. 배포 전에 PostgreSQL과 암호화 키를 백업한다.

## 에이전트↔서버 계약

`contracts/snapshot.v1.schema.json` 은 서버 수신 모델에서 **생성**한다(`PYTHONPATH=src python -m swinventory.server.contract --write`).
모델을 바꾸면 `tests/server/test_contract.py` 가 실패한다. `contracts/golden/` 예시는 서버 모델이 수용해야 한다.
**에이전트를 다른 언어로 구현해도 이 스키마만 맞추면 된다.** 서버는 미지의 필드를 무시한다.

## 테스트

```bash
make test                                   # 전체(SQLite, 약 15초)
SWINV_TEST_DB_URL=postgresql+psycopg://u:p@127.0.0.1:5432/swinv_test make test-pg   # 같은 서버 테스트를 PostgreSQL 로
scripts/e2e_docker.sh                       # 서버+PostgreSQL(compose) ← 실제 Linux 컨테이너 3종 에이전트 종단 검증(하한선·AI 리포트·컨테이너 재생성 후 키 복호화 포함)
```

`SWINV_TEST_DB_URL` 의 DB 는 매 테스트마다 **모든 테이블을 DROP** 하므로 이름에 `test` 가 없으면 거부한다.
e2e 는 실제로 패키지를 설치/제거한 뒤 재수집해 이벤트를 확인하고, 서버를 내렸다 올려 스풀·재전송까지 검증한다. 가짜 OpenAI 서버(`scripts/fake_openai.py`)로 AI 리포트를 생성하고, 서버 컨테이너를 재생성한 뒤에도 암호화된 키가 복호화되는지 확인한다.

GitHub Actions는 푸시와 PR에서 에이전트와 수집 계약, SQLite·PostgreSQL 서버, 프런트엔드 번들, Chromium 화면을 검증한다. 로컬 화면 테스트에는 `ui-test` 의존성을 설치하고 `python -m playwright install chromium`을 실행한 뒤 `python -m pytest tests/ui`를 사용한다.

## 디렉터리

```
src/swinventory/
  common/    모델·버전 비교(agent·server 공유, 표준 라이브러리만)
  agent/     runtime/(명령·파일·레지스트리 추상화) collectors/ profiles/ transport/ orchestrator cli config
  server/    repo/(Repository ABC + SQLAlchemy Core) services/ingest diff policy secrets ai/(llm·config·facts·prompt·service) api/ web/(화면) auth middleware cli main app contract
contracts/   JSON Schema + golden 예시          deploy/agent/   install.sh (+ systemd unit 생성)
scripts/     build_agent.py seed_demo.py fake_openai.py e2e_docker.sh      Dockerfile · docker-compose.yml · Makefile
tests/       agent/ common/ server/ test_e2e.py(에이전트→서버 층간 계약)
```

## 한계

- 컨테이너 수집은 **containerd(k3s)·docker 만 실제 출력으로 검증**했다. CRI-O·rke2·kubeadm 의 `crictl`/`kubelet.conf` 경로와 podman 은 코드에 경로·형식 처리만 있고 실제 클러스터에서 확인하지 못했다. Windows 컨테이너는 수집하지 않는다.
- 쿠버네티스 노드의 파드는 에이전트가 설치된 노드만 보인다(API 미사용). 설치되지 않은 노드의 파드·워크로드는 알 수 없다.
- 장비 정보 수집은 Windows(`Win32_BIOS` 시리얼을 LOCAL SERVICE 로 조회, CIM 조회)를 실제 Windows 에서 검증하지 못했다. Linux 는 Docker 컨테이너에서 검증했고 **물리 서버·실제 VM 의 DMI 값(`product_name` 등)은 실제 장비에서 확인하지 못했다**(판정 규칙은 공유 벡터·단위 테스트로만 검증). 첫 배포 때 대표 장비 몇 대에서 '구분'이 맞는지 확인한다.
- 자산 연결·집계는 서버가 요청마다 파이썬으로 계산한다(수천 대 규모 가정, 호스트 목록 계열 조회마다 대장·호스트·장비 정보를 한 번씩 읽는다).
- Ansible 역할의 Windows 부분(WinRM, `win_*` 모듈)은 실제 Windows 에서 실행하지 못했다. Linux 부분은 e2e 로 검증했다.
- 호스트별 수집 토큰은 발급한 관리자가 만료 전에 교체한다. 자동 교체에는 별도의 자격 증명 배포가 필요하다.
- Windows 의 한 줄 설치(`install.ps1` 의 실제 실행·예약 작업·ACL)와 사설 CA 로 서버가 서빙될 때의 Windows 다운로드는 실제 Windows 에서 검증하지 못했다(다운로드·해시 검증 로직만 PowerShell 7 에서 검증).

- 에이전트의 **systemd 유닛 파일은 시스템에서 실제로 구동해 보지 못했다**(컨테이너에는 systemd 가 없어 `--no-systemd` 경로로 검증). 첫 배포 때 `systemctl status swinventory.timer` 로 확인한다.
- Windows 에이전트(C#)는 레지스트리·PowerShell·예약 작업·ACL 을 실제 Windows 에서 돌려 보지 못했다(위 "Windows 에이전트"의 검증 범위 참고). 첫 배포 때 한 대에서 `doctor` 로 먼저 확인한다.
- RHEL 7/8 의 기본 Python(3.6)은 지원하지 않는다(3.9+ 필요 — RHEL 9 기본 3.9 는 검증됨).
- AI 리포트의 "동시에 하나만 생성" 잠금은 프로세스 단위다(uvicorn 워커가 여러 개면 워커마다 하나). 리포트 생성은 동기 호출이라 프록시 타임아웃을 120초 이상으로 둔다.
- 하한선 판정과 네트워크 집계(IP 충돌·포트 요약·노출 판정)는 서버가 요청마다 파이썬에서 계산한다(수천 대 규모 가정). 수만 대로 늘면 캐시 또는 수집 시점 계산이 필요하다.
- 노출 판정은 바인딩 주소 기준이라 방화벽·보안그룹·NAT 은 반영되지 않는다. 프로세스(어떤 서비스가 여는지)는 root 가 필요해 수집하지 않는다.
- AI 리포트 품질(문장·판단)은 모델에 달렸고 이 저장소의 테스트는 실제 LLM 이 아니라 호환 서버로 요청·응답 처리와 안전성만 검증했다.
- HA 구성(서버 다중화), 스키마 마이그레이션(Alembic), 감사 로그는 아직 없다.


## OpenAPI·MCP 연동

문서 경로는 기본적으로 비활성화되어 있습니다. 개발 환경에서만 `SWINV_API_DOCS_ENABLED=true`를 지정하면 서버와 같은 주소에 다음 경로를 제공합니다.

| 경로 | 용도 |
|---|---|
| `/docs` | Swagger UI. **Authorize**에 JWT 또는 기존 배포 토큰을 입력해 호출 |
| `/redoc` | API 문서 |
| `/openapi.json` | 라우트·입력 모델·Bearer 인증·필요 권한(`x-required-role`) 스키마 |
| `/mcp` | 인증 필수 MCP Streamable HTTP(끝의 `/`도 지원) |

문서 경로를 켜더라도 실제 데이터 API에는 역할 검사가 적용됩니다. `/v1/auth/login`에서
받은 `access_token` 또는 관리자 화면의 **API 토큰**에서 활성 조회 사용자에게 발급한
`read` JWT를 연동에 사용하세요. Swagger는 인증값을 영구 저장하지 않습니다.

MCP 클라이언트에서 서버 URL을 `https://<서버>/mcp`로 등록하고 HTTP 헤더
`Authorization: Bearer <조회 JWT>`를 설정합니다. 사용자 지정 Bearer 헤더를 지원하는
클라이언트가 필요합니다. OAuth 자동 로그인·동의 서버는 제공하지 않습니다.
외부 연결은 HTTPS를 사용하세요. 별도 MCP 프로세스·포트는 필요 없습니다.

조회 도구는 `inventory_overview`, `inventory_hosts`, `inventory_kernels`,
`inventory_software`, `inventory_ips`, `inventory_ip_conflicts`, `inventory_ports`,
`inventory_port_summary`, `inventory_containers`, `inventory_images`,
`inventory_clusters`, `inventory_assets`, `inventory_events`입니다.
호출 입력 스키마는 기존 REST 필터에서 생성합니다. `host`는 서버 ID,
`tag`는 `team=ops` 같은 문자열 배열입니다(해당 필터를 지원하는 도구에서 사용).
소프트웨어·IP·포트·컨테이너는 해당 서버 소유 정보와 함께 반환합니다.

목록은 `{items, total, offset, next_offset}`으로 반환합니다. `page_size` 기본 100·최대 500,
`offset` 기본 0이며 조회 중 데이터가 바뀌면 페이지 결과도 바뀔 수 있습니다.
이벤트의 `limit`는 원본 API 조회 상한이므로 `total`도 그 안에서 계산합니다.
도구 결과의 JSON 데이터는 2 MiB, MCP 요청은 256 KiB로 제한합니다. 결과가 크면 조건이나 페이지 크기를 줄이세요.

MCP는 매 HTTP 요청과 내부 REST 조회에서 기존 인증을 다시 검사합니다.
만료·회수·사용자 비활성화·권한 변경은 다음 요청부터 적용되며 수집 전용 토큰은 거부합니다.
조회 도구는 명시된 GET 경로만 호출하고 계정·토큰 발급·설정 변경·삭제는 노출하지 않습니다.
Origin이 있으면 서버 주소와 일치해야 합니다. 프록시 환경은 `SWINV_PUBLIC_URL`을
클라이언트에서 접속하는 공개 주소로 설정하세요.

서버 설치 의존성에 공식 MCP SDK(`mcp>=1.30,<2`)를 포함합니다. 수집 에이전트에는 추가 의존성이 없습니다.
구현 기준: [공식 Python SDK의 ASGI 전송·수명 관리](https://github.com/modelcontextprotocol/python-sdk/blob/v1.x/docs/server.md).
