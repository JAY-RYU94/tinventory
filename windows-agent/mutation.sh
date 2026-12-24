#!/bin/bash
# C# 에이전트 결함 주입(변이) 검증: 저장소 사본에 결함을 하나씩 넣고 시험이 실패하는지 본다. 원본은 건드리지 않는다.
#   windows-agent/mutation.sh [이름의 일부]            # .NET SDK 컨테이너에서
#   windows-agent/mutation.sh --local [이름의 일부]    # .NET SDK 가 설치된 곳에서(CI)
# 기준 시험이 모두 통과할 때만 시작한다. 살아남았거나 적용되지 않은 결함이 하나라도 있으면 종료 코드 1 로 끝난다.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "${1:-}" != --local ]; then
  exec docker run --rm -v "$PWD:/repo:ro" -v swinv-nuget:/root/.nuget/packages -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
    mcr.microsoft.com/dotnet/sdk:10.0@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e bash /repo/windows-agent/mutation.sh --local "$@"
fi
ONLY=${2:-}
WORK=$(mktemp -d)
tar -c --exclude=bin --exclude=obj --exclude=artifacts windows-agent contracts | tar -x -C "$WORK"
cd "$WORK/windows-agent"
TESTS=tests/Swinventory.Agent.Tests

dotnet test $TESTS -v q --nologo >"$WORK/baseline.log" 2>&1 || {
  tail -30 "$WORK/baseline.log"
  echo "기준 시험이 통과하지 않아 시작하지 않는다(이미 실패하는 시험은 어떤 결함도 잡은 것처럼 보인다)"
  exit 1
}
grep "Passed!" "$WORK/baseline.log"

total=0 problems=0
report() { printf '%-9s %s%s\n' "$1" "$2" "${3:+ — $3}"; }

# 이름, 파일, 원래 코드, 넣을 코드. 경고가 오류로 처리되므로 도달할 수 없는 코드가 생기지 않는 형태로 쓴다.
mutate() {
  [[ "$1" == *"$ONLY"* ]] || return 0
  local label=$1 file=$2 verdict detail=""
  total=$((total + 1))
  cp "$file" "$WORK/original.cs"
  if ! OLD=$3 NEW=$4 perl -0777 -pi -e '$n = s/\Q$ENV{OLD}\E/$ENV{NEW}/g; END { exit($n == 1 ? 0 : 1) }' "$file"; then
    verdict="적용안됨" detail="원래 코드가 정확히 한 번 있어야 한다"
  elif ! dotnet build $TESTS -v q --nologo >"$WORK/build.log" 2>&1; then
    verdict="적용안됨" detail=$(grep -m1 -oE "error [A-Z]+[0-9]+: [^[]*" "$WORK/build.log" || echo "빌드 실패")
  elif timeout 300 dotnet test $TESTS --no-build -v q --nologo -- xUnit.StopOnFail=true >"$WORK/test.log" 2>&1; then
    verdict="살아남음"
  else
    verdict="잡힘"
  fi
  cp "$WORK/original.cs" "$file"
  [ "$verdict" = "잡힘" ] || problems=$((problems + 1))
  report "$verdict" "$label" "$detail"
}

SRC=src/Swinventory.Agent
HTTP=$SRC/Transport/Http.cs TLS=$SRC/Transport/Tls.cs API=$SRC/Transport/ServerApi.cs SPOOLING=$SRC/Transport/SpoolingTransport.cs
SPOOL=$SRC/Transport/FileSpool.cs LOG=$SRC/Runtime/AgentLog.cs RUNTIME=$SRC/Runtime/Runtime.cs CONFIG=$SRC/Config.cs CLI=$SRC/Cli.cs
ENROLL=$SRC/Enroll.cs DOCTOR=$SRC/Doctor.cs ORCHESTRATOR=$SRC/Orchestrator.cs COLLECTORS=$SRC/Collectors/Collectors.cs HARDWARE=$SRC/Collectors/Hardware.cs

# --- HTTP·TLS
mutate "HTTP: 리다이렉트를 따라감(토큰 유출)" $HTTP 'AllowAutoRedirect = false,' 'AllowAutoRedirect = true,'
mutate "HTTP: 본문부터 보내 먼저 온 거절을 잃음" $HTTP 'request.Headers.ExpectContinue = body is not null;' 'request.Headers.ExpectContinue = false;'
mutate "HTTP: 응답을 끝없이 읽음" $HTTP 'MaxResponseBytes = 64 * 1024;' 'MaxResponseBytes = 64 * 1024 * 1024;'
mutate "HTTP: 끊긴 거절 응답의 상태까지 버림" $HTTP 'when (!response.IsSuccessStatusCode && ex is' 'when (response.IsSuccessStatusCode && ex is'
mutate "HTTP: 끊긴 성공 응답을 성공으로 봄" $HTTP 'when (!response.IsSuccessStatusCode && ex is' 'when (ex is'
mutate "HTTP: 시간 제한이 본문을 읽는 동안 풀림" $HTTP 'stream.ReadAsync(buffer.AsMemory(length), limit.Token)' 'stream.ReadAsync(buffer.AsMemory(length), CancellationToken.None)'
mutate "TLS: 인증서를 거부한 이유를 버림" $HTTP 'when (_trust.Problem is not null)' 'when (_trust.Problem is not null && _trust.Problem.Length == 0)'
mutate "TLS: 클라이언트 인증서를 보내지 않음" $HTTP 'if (_identity is not null) tls.ClientCertificates = new X509CertificateCollection { _identity.Certificate };' ''
mutate "TLS: 어떤 인증서든 통과시킴" $TLS 'return Problem is null;' 'return Problem is null || Problem.Length > 0;'
mutate "TLS: 이름이 다른 인증서를 통과시킴" $TLS 'Problem = errors == SslPolicyErrors.None ?' 'Problem = (errors & ~SslPolicyErrors.RemoteCertificateNameMismatch) == SslPolicyErrors.None ?'
mutate "TLS: ca_file 을 지정해도 시스템 저장소를 믿음" $TLS 'CertificateChainPolicy = _private,' 'CertificateChainPolicy = null,'
mutate "TLS: 폐기 검사 설정을 버림" $TLS '_revocation = checkRevocation ? X509RevocationMode.Online' '_revocation = checkRevocation ? X509RevocationMode.NoCheck'
mutate "TLS: 인증서가 없는 CA 파일을 받아들임" $TLS 'if (_private.CustomTrustStore.Count == 0)' 'if (_private.CustomTrustStore.Count < 0)'
mutate "TLS: 깨진 CA 파일이 설정 오류가 아님" $TLS 'ex is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException' 'ex is UnauthorizedAccessException'
mutate "TLS: CNG 에 넘기는 RSA 키의 형식이 틀림" $TLS '0x32415352' '0x31415352'
mutate "TLS: CNG 에 넘기는 EC 키의 형식이 틀림" $TLS '32 => 0x32534345' '32 => 0x31534345'

# --- 서버 API
mutate "API: 보낸 시각을 붙이지 않음" $API '["X-Swinventory-Sent-At"]' '["X-Swinventory-Sent"]'
mutate "API: 토큰을 가리지 않음" $API 'redactor.Protect(token);' ''
mutate "API: 403 을 토큰 거부로 보지 않음" $API '401 or 403 =>' '401 =>'
mutate "API: 413 을 다시 시도할 실패로 봄" $API '413 => new PermanentTransportException(' '413 => new TransportException('
mutate "API: 413 에 보낸 크기를 적지 않음" $API '{sentBytes:N0}' '{0:N0}'
mutate "API: 400·422 를 다시 시도할 실패로 봄" $API '400 or 422 => new PermanentTransportException(' '400 or 422 => new TransportException('
mutate "API: 5xx 를 세지 않음" $API '>= 500 => new ServerErrorException(' '>= 500 => new TransportException('
mutate "API: 다른 서버의 200 응답에서 예외로 끝남" $API 'ex is JsonException or InvalidOperationException or KeyNotFoundException or FormatException' 'ex is FormatException'
mutate "API: 연결 실패의 안쪽 원인을 버림" $API 'e = e.InnerException)' 'e = null)'

# --- 스풀
mutate "스풀: 두 번째 실패부터 건너뜀" $SPOOLING 'if (suspects.Count > suspects[0].Item.Failures - 2) throw;' 'if (suspects.Count > suspects[0].Item.Failures - 1) throw;'
mutate "스풀: 처리하지 못하는 항목이 뒤를 막음" $SPOOLING 'if (suspects.Count > suspects[0].Item.Failures - 2) throw;' 'if (suspects.Count > 0) throw;'
mutate "스풀: 서버가 고장 나도 버림" $SPOOLING '                suspects.Add(new Suspect(spool.RecordFailure(item), ex));' '                suspects.Add(new Suspect(spool.RecordFailure(item), ex)); if (suspects[0].Item.Failures > 2) { Quarantine(suspects); continue; }'
mutate "스풀: 뒤의 것이 성공해도 격리하지 않음" $SPOOLING $'            Quarantine(suspects);\n            sent++;' '            sent++;'
mutate "스풀: 현재 스냅샷이 성공해도 격리하지 않음" $SPOOLING 'try { Quarantine(suspects); }' 'try { suspects.Clear(); }'
mutate "스풀: 실패 횟수가 이어지지 않음" $SPOOL 'var failures = item.Failures + 1;' 'var failures = 1;'
mutate "스풀: 현재 스냅샷의 5xx 를 세지 않음" $SPOOLING 'failures: attempted && cause is ServerErrorException ? 1 : 0' 'failures: attempted && cause is ServerErrorException ? 0 : 0'
mutate "스풀: 현재 스냅샷이 남은 것을 앞지름" $SPOOLING 'catch (TransportException ex) { return Keep(snapshot, ex, attempted: false); }' 'catch (TransportException ex) { log.Error(ex.Message); }'
mutate "스풀: 옛 호스트 ID 의 403 이 뒤를 막음" $SPOOLING 'currentHost is not null && stored.HostId != currentHost' 'currentHost is null && stored.HostId != currentHost'
mutate "스풀: 토큰 만료(401)에 옛 호스트의 것을 버림" $SPOOLING 'TokenRejectedException { Status: 403 }' 'TokenRejectedException'
mutate "스풀: 같은 호스트의 403 에 버림" $SPOOLING 'stored.HostId != currentHost && ' ''
mutate "스풀: 토큰 거부를 성공으로 알림" $SPOOLING 'return cause is TokenRejectedException ? throw cause : SendOutcome.Spooled;' 'return SendOutcome.Spooled;'
mutate "스풀: 재전송이 끝없이 이어짐" $SPOOLING 'if (clock() - started > budget)' 'if (clock() < started)'
mutate "스풀: 읽지 못하면 현재 스냅샷도 보내지 않음" $SPOOLING 'catch (SpoolException ex) { log.Error($"{ex.Message}. 현재 스냅샷은 바로 보냅니다"); }' ''
mutate "스풀: 보관하지 못하면 현재 스냅샷을 버림" $SPOOLING 'catch (SpoolException ex) when (!attempted)' 'catch (SpoolException ex) when (!attempted && spool.Count < 0)'
mutate "스풀: 보관한 이유를 남기지 않음" $SPOOLING 'log.Warning($"전송하지 못해 스풀에 보관했습니다(대기 {spool.Count}건): {cause.Message}");' ''
mutate "스풀: 개수 상한이 없음" $SPOOL '++kept <= _max &&' '++kept > 0 &&'
mutate "스풀: 용량 상한이 없음" $SPOOL 'bytes <= _maxBytes &&' 'bytes > 0 &&'
mutate "스풀: 격리한 것을 끝없이 보관함" $SPOOL 'DateTime.UtcNow.AddDays(-14)' 'DateTime.UtcNow.AddDays(-14000)'
mutate "스풀: 폴더를 다른 사용자도 읽음" $SPOOL 'else Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);' 'else Directory.CreateDirectory(dir);'
mutate "스풀: 최신순으로 꺼냄" $SPOOL 'Files(_dir).Order(StringComparer.Ordinal)' 'Files(_dir).OrderDescending(StringComparer.Ordinal)'
mutate "스풀: 손상된 파일이 큐를 막음" $SPOOL 'when (ex is JsonException or NotSupportedException or ArgumentException)' 'when (ex is NotSupportedException)'

# --- 기록
mutate "기록: 자른 뒤에 가려 토큰 앞부분이 남음" $LOG 'Clean(text) is var clean && clean.Length > maxLength ? clean[..maxLength] + "…" : clean' 'Clean(text.Length > maxLength ? text[..maxLength] + "…" : text)'
mutate "기록: 모르는 Bearer 값을 가리지 않음" $LOG 'Bearer().Replace(text, "Bearer ***")' 'text'
mutate "기록: 응답의 줄바꿈으로 가짜 줄이 생김" $LOG 'Unprintable().Replace(Bearer().Replace(text, "Bearer ***"), " ").Trim()' 'Bearer().Replace(text, "Bearer ***").Trim()'
mutate "기록: 파일이 끝없이 커짐" $LOG 'file.Length >= maxBytes' 'file.Length >= maxBytes * 1000'
mutate "기록: 쓰지 못하면 수집이 멈춤" $LOG 'when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)' 'when (ex is NotSupportedException)'
mutate "기록: 폴더를 직접 만들어 설치를 막음" $LOG 'if (!Directory.Exists(Path.GetDirectoryName(path))) return;' 'Directory.CreateDirectory(Path.GetDirectoryName(path)!);'
mutate "기록: BOM 이 없음" $LOG 'encoderShouldEmitUTF8Identifier: true' 'encoderShouldEmitUTF8Identifier: false'

# --- 설정·명령
mutate "설정: http 주소를 받아들임" $CONFIG 'if (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && AllowInsecureHttp))' 'if (uri.Scheme.Length == 0)'
mutate "설정: 계정 정보가 든 주소를 받아들임" $CONFIG "c is '?' or '#' or '@' ||" "c is '?' or '#' ||"
mutate "설정: 공백이 든 토큰을 받아들임" $CONFIG "c is < '!' or > '~'" "c is > '~'"
mutate "설정: 토큰 파일의 BOM 을 지우지 않음" $CONFIG "text.Trim().TrimStart('\\uFEFF').Trim()" 'text.Trim()'
mutate "설정: --json-dir 를 줘도 설정 파일의 서버로 보냄" $CONFIG $'            values.Remove(one);\n            values.Remove(other);\n' ''
mutate "설정: 한곳에서 둘 다 정해도 통과함" $CONFIG 'if (chosen.Length > 1) throw' 'if (chosen.Length > 2) throw'
mutate "설정: 스캔 경로를 비워도 기본 경로를 훑음" $CONFIG 'values.GetValueOrDefault("project_scan_roots") is { } roots' 'values.GetValueOrDefault("project_scan_roots") is { Length: > 0 } roots'
mutate "명령: Windows 가 아닌데 수집함" $CLI 'if (!rt.IsWindows)' 'if (!rt.IsWindows && rt.Sleep is null)'
mutate "명령: 예외가 호출 스택으로 끝남" $CLI 'catch (Exception ex) { log.Error($"실패했습니다: {ex.GetType().Name}: {ex.Message}"); return Failed; }' ''
mutate "명령: --require-delivery 를 무시함" $CLI 'return outcome == SendOutcome.Spooled && options.RequireDelivery ? Undelivered : Ok;' 'return Ok;'
mutate "명령: 토큰이 거부돼도 0 으로 끝남" $CLI 'return TokenRejected;' 'return Ok;'
mutate "명령: 콘솔에만 남기고 파일에는 쓰지 않음" $CLI 'if (rt.LogFile is { } file) sinks.Add(new RotatingFileSink(file));' ''
mutate "명령: 수집이 끝날 때 mTLS 키를 정리하지 않음" $CLI 'using var api = cfg.ServerUrl' 'var api = cfg.ServerUrl'
mutate "명령: 재전송이 끝날 때 mTLS 키를 정리하지 않음" $CLI 'using var api = rt.Connect(cfg, log);' 'var api = rt.Connect(cfg, log);'
mutate "명령: 상주 실행이 한 회차의 실패로 끝남" $CLI 'ExitCode(() => Collect(options, rt, log), log)' 'Collect(options, rt, log)'
mutate "명령: 상주 실행이 처음부터 틀린 설정으로 계속 돎" $CLI 'if (code == ConfigError && runs == 1) return code;' ''
mutate "명령: 상주 실행이 도중의 설정 오류에 멈춤" $CLI 'code == ConfigError && runs == 1' 'code == ConfigError'
mutate "명령: 15자로 잘린 이름을 보냄" $CLI 'Dns.GetHostName,' '() => Environment.MachineName,'
mutate "등록: 저장된 토큰을 두고 새로 등록함" $ENROLL 'Stored(cfg, api, hostId, log) ?? ' ''
mutate "등록: 다른 서버의 토큰을 그대로 씀" $ENROLL 'api.Identity(token).HostId == hostId' 'api.Identity(token).HostId is not null'
mutate "등록: 설정 파일에 적힌 토큰을 저장된 것으로 보지 않음" $ENROLL 'cfg.Token is null && !File.Exists' '!File.Exists'
mutate "등록: 이미 이 서버용인 토큰을 실패로 봄" $ENROLL 'root.GetProperty("created").GetBoolean() ? root.GetProperty("token").GetString() ?? "" : received' 'root.GetProperty("token").GetString() ?? ""'
mutate "등록: 이미 등록된 서버(409)를 연결 실패로 알림" $ENROLL 'if (response.Status == 409) throw new PermanentTransportException(api.Detail(response));' ''
mutate "진단: 다른 서버의 토큰을 정상으로 봄" $DOCTOR 'if (_hostId is not null && token.HostId != _hostId)' 'if (_hostId is null && token.HostId != _hostId)'
mutate "진단: 등록용 토큰을 정상으로 봄" $DOCTOR 'if (token.HostId is null)' 'if (token.HostId is "")'
mutate "진단: 만료가 다가와도 알리지 않음" $DOCTOR 'expires - rt.Clock() < ExpiresSoon' 'expires - rt.Clock() < ExpiresSoon - ExpiresSoon'
mutate "진단: 거부된 토큰을 통과시킴" $DOCTOR 'catch (TokenRejectedException ex) { Add("FAIL"' 'catch (TokenRejectedException ex) { Add("PASS"'

# --- 수집
mutate "실행: 현재 폴더의 powershell 을 실행함" $COLLECTORS 'Environment.SystemDirectory + @"\WindowsPowerShell\v1.0\powershell.exe"' '"powershell"'
mutate "실행: 이름만 준 명령을 실행함" $RUNTIME 'if (!Path.IsPathFullyQualified(args[0]))' 'if (args.Count == 0)'
mutate "실행: 인자를 한 문자열로 합침" $RUNTIME 'foreach (var a in args.Skip(1)) psi.ArgumentList.Add(a);' 'psi.Arguments = string.Join(" ", args.Skip(1));'
mutate "수집: 업데이트 항목을 프로그램으로 셈" $COLLECTORS 'if (UpdateTypes.Contains(Values.Str(values, "ReleaseType") ?? "") || KbKey.IsMatch(key)) continue;' ''
mutate "수집: SystemComponent 를 프로그램으로 셈" $COLLECTORS 'if (Values.Str(values, "SystemComponent") is "1" || Values.Str(values, "ParentKeyName") is not "") continue;' ''
mutate "수집: UDP 임시 포트를 넣음" $COLLECTORS 'raw.Udp.Where(e => e.Port < ephemeralStart)' 'raw.Udp.Where(e => e.Port < ephemeralStart || e.Port >= 0)'
mutate "수집: 루프백 장치를 넣음" $COLLECTORS 'if (pi.InterfaceType == "Loopback") continue;' ''
mutate "수집: 링크 로컬 주소를 넣음" $COLLECTORS '!IPAddress.IsLoopback(a.Ip) && !NetUtil.IsLinkLocal(a.Ip)' '!IPAddress.IsLoopback(a.Ip)'
mutate "수집: 식별 정보 없는 장치를 넣음" $COLLECTORS 'if (mac.Length == 0 && addresses.Count == 0) continue;' ''
mutate "수집: IPv4 매핑 주소를 그대로 둠" $COLLECTORS 'return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;' 'return address;'
mutate "수집: 재부팅 필요 키 하나를 보지 않음" $COLLECTORS 'new[] { WindowsKeys.RebootPending, WindowsKeys.RebootRequired }' 'new[] { WindowsKeys.RebootPending }'
mutate "수집: 핫픽스가 하나면 실패함" $COLLECTORS 'doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement.EnumerateArray().ToList() : new List<JsonElement> { doc.RootElement }' 'doc.RootElement.EnumerateArray().ToList()'
mutate "수집: 스캔 경로를 비워도 수집기를 둠" $ORCHESTRATOR 'if (_scansProjects) collectors.Add(' 'collectors.Add('
mutate "수집: 시각을 UTC 로 바꾸지 않음" $ORCHESTRATOR 'clock().ToUniversalTime().ToString' 'clock().ToString'
mutate "계약: JSON 키가 PascalCase" $SRC/Models/Models.cs 'PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,' ''
mutate "장비: 워크그룹을 도메인으로 봄" $HARDWARE 'var domain = joined ? Str(sys, "Domain").ToLowerInvariant() : "";' 'var domain = Str(sys, "Domain").ToLowerInvariant();'
mutate "장비: 컨테이너로 판정하지 않음" $HARDWARE 'if (!string.IsNullOrEmpty(container) && container != "none") return ("container", container);' ''
mutate "장비: 시리얼 자리표시자를 받아들임" $HARDWARE '"to be filled by o.e.m.", ' ''
mutate "장비: 선행 점에서 도메인을 만들어 냄" $HARDWARE "TrimEnd('.')" "Trim('.')"
mutate "장비: 근거 없이 물리로 단정함" $HARDWARE 'return haystack.Length > 0 ? ("physical", "") : ("unknown", "");' 'return ("physical", "");'
mutate "장비: 제어문자를 지우지 않음" $HARDWARE 'Control().Replace(value ?? "", "").Trim()' '(value ?? "").Trim()'
mutate "장비: BIOS 를 조회하지 못하면 모두 버림" $HARDWARE 'ex is IOException or TimeoutException or InvalidOperationException' 'ex is TimeoutException or InvalidOperationException'
mutate "장비: BIOS 조회가 느리면 모두 버림" $HARDWARE 'ex is IOException or TimeoutException or InvalidOperationException' 'ex is IOException or InvalidOperationException'
mutate "장비: 수집 결과를 싣지 않음" $HARDWARE 'protected override void Contribute(SnapshotBuilder b, HardwareInfo value) => b.Hardware = value;' 'protected override void Contribute(SnapshotBuilder b, HardwareInfo value) { }'
mutate "장비: 수집기를 빼먹음" $ORCHESTRATOR ', new WinHardware(runner),' ','
mutate "장비: 스냅샷에 옮기지 않음" $ORCHESTRATOR 'snapshot.Hardware = builder.Hardware;' ''
mutate "장비: 시스템 조회 실패를 성공으로 봄" $HARDWARE 'if (sys.ExitCode != 0)' 'if (sys.ExitCode < 0)'
mutate "장비: vmware 를 알아보지 못함" $HARDWARE '(Rx("vmware"), "vmware"),' ''

# --- 수집: 버전·재부팅·부분 수집
mutate "버전: 2012 의 앞자리를 10.0 으로 추측함" $COLLECTORS '[Value("CurrentVersion")]' '["10.0"]'
mutate "버전: Windows 10 부터는 6.3 으로 보냄" $COLLECTORS 'Value("CurrentMajorVersionNumber") is "" ?' 'Value("CurrentMajorVersionNumber") is not null ?'
mutate "버전: UBR 이 없으면 0 으로 채움" $COLLECTORS 'build.Append(Value("UBR"))' 'build.Append(Value("UBR") is { Length: > 0 } ubr ? ubr : "0")'
mutate "버전: 일부만 알아도 성공으로 알림" $COLLECTORS 'if (build.Any(string.IsNullOrEmpty))' 'if (build.All(string.IsNullOrEmpty))'
mutate "버전: 빌드 22000 을 Windows 10 으로 봄" $COLLECTORS 'FirstWindows11Build = 22000' 'FirstWindows11Build = 22001'
mutate "버전: Server 2025 의 이름까지 바꿈" $COLLECTORS '@"^Windows 10\b"' '@"^Windows\b"'
mutate "재부팅: 읽지 못한 표시를 없는 것으로 봄" $COLLECTORS '{ required = null; }' '{ }'
mutate "재부팅: 표시 하나를 읽지 못하면 나머지를 보지 않음" $COLLECTORS '{ required = null; }' '{ return null; }'
mutate "레지스트리: 읽지 못한 항목 하나가 전체를 막음" $COLLECTORS 'when (AccessFailure.Is(ex)) { unreadable++; }' 'when (ex is TimeoutException) { unreadable++; }'
mutate "레지스트리: 읽지 못한 항목을 알리지 않음" $COLLECTORS 'skipped.Add(Unreadable, raw.Unreadable);' ''
mutate "레지스트리: 서버가 받지 않는 긴 이름을 보냄" $COLLECTORS 'name is { Length: <= MaxName }' 'name is not null'
mutate "레지스트리: 서버가 받지 않는 긴 버전을 보냄" $COLLECTORS 'version is { Length: <= MaxVersion }' 'version is not null'
mutate "레지스트리: 글자가 아닌 이름을 말없이 버림" $COLLECTORS 'int or long => Convert.ToString(v[key], CultureInfo.InvariantCulture),
        _ => null,' 'int or long => Convert.ToString(v[key], CultureInfo.InvariantCulture),
        _ => "",'
mutate "핫픽스: 형식이 다른 항목 하나가 전체를 막음" $COLLECTORS 'item.ValueKind == JsonValueKind.Object && item.TryGetProperty' 'item.TryGetProperty'
mutate "부분 수집: 하나도 읽지 못한 것을 0건으로 알림" $COLLECTORS 'packages.Count == 0 && Summary()' 'packages.Count < 0 && Summary()'
mutate "부분 수집: 서버에 알리지 않음" $ORCHESTRATOR 'if (result.Warning is { } skipped) snapshot.Warnings[result.Name] = skipped;' ''
mutate "부분 수집: 로그에 남기지 않음" $CLI 'foreach (var (name, reason) in snapshot.Warnings) log.Warning($"일부만 수집함(계속 진행): {name}: {reason}");' ''
mutate "부분 수집: 진단에서 정상으로 보임" $DOCTOR 'Add("WARN", name, $"{detail(builder)}, {skipped}")' 'Add("PASS", name, $"{detail(builder)}, {skipped}")'
mutate "진단: 재부팅 판정 불가를 필요 없음으로 보임" $DOCTOR '"재부팅이 필요한지 알 수 없음"' '"재부팅 필요 없음"'
mutate "끈 수집기: 서버에 알리지 않음" $ORCHESTRATOR 'Disabled = [.. profile.DisabledCollectors()],' ''
mutate "끈 수집기: 다른 이름으로 알림" $ORCHESTRATOR '[ProjectDependencySoftware.CollectorName]' '["project_dependencies"]'
mutate "인터페이스: 서버가 받지 않는 긴 이름을 보냄" $COLLECTORS 'Shorten(pi.Name)' 'pi.Name'
mutate "인터페이스: 앞부분이 같은 이름을 하나로 합침" $COLLECTORS '~{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name)))[..8]}' '~00000000'

echo
echo "결함 $total 개 중 $problems 개가 잡히지 않았거나 적용되지 않았다"
[ $total -gt 0 ] && [ $problems -eq 0 ]
