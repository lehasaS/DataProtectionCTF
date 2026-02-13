.PHONY: restore build run e2e

restore:
	HOME=/tmp DOTNET_CLI_HOME=/tmp DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
	NUGET_PACKAGES="$(CURDIR)/.nuget/packages" \
	dotnet restore DataProtectionCTF.csproj

build: restore
	HOME=/tmp DOTNET_CLI_HOME=/tmp DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
	dotnet build DataProtectionCTF.csproj -c Release --no-restore

run: build
	HOME=/tmp DOTNET_CLI_HOME=/tmp DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
	ASPNETCORE_URLS=http://127.0.0.1:5055 ASPNETCORE_ENVIRONMENT=Development \
	DP_KEYS_PATH="$(CURDIR)/dp-keys" CTF_FLAG_PATH="$(CURDIR)/flag.txt" \
	dotnet run --no-build -c Release

e2e:
	python3 scripts/e2e.py
