#!/usr/bin/env bash
set -euo pipefail

command -v dotnet >/dev/null || { echo "Install the .NET 10 SDK first."; exit 1; }
dotnet --list-sdks | grep -q '^10\.' || { echo "Install the .NET 10 SDK first."; exit 1; }

if [[ -z "${PDH_ADMIN_PASSWORD:-}" ]]; then
  read -rsp "Set a strong PDH admin password: " PDH_ADMIN_PASSWORD
  echo
  export PDH_ADMIN_PASSWORD
fi

export PDH_DATA_DIR="${PDH_DATA_DIR:-$PWD/data}"
umask 077
mkdir -p "$PDH_DATA_DIR"
chmod 700 "$PDH_DATA_DIR"
export ASPNETCORE_URLS="${ASPNETCORE_URLS:-http://127.0.0.1:5080}"

cd "$(dirname "$0")/src/PersonalDevHub"
dotnet restore
dotnet run
