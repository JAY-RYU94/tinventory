# Linux 에서 install.ps1 을 실제로 실행하는 시험(tests/test_install_ps1*.py)이 쓰는 PowerShell 이미지.
# MCR 의 PowerShell 이미지는 amd64 위주라 Apple Silicon 에서는 에뮬레이션으로 불안정하다 → 네이티브 .NET SDK 위에 공식 PowerShell 도구를 고정 설치한다.
#   docker build -t swinv-pwsh -f tests/tools/pwsh.Dockerfile tests/tools      (make pwsh-image)
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e
ENV DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_ROLL_FORWARD=LatestMajor PATH="${PATH}:/root/.dotnet/tools"
RUN dotnet tool install --global PowerShell --version 7.5.12
