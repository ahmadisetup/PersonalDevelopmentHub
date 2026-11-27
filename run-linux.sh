#!/usr/bin/env bash
set -euo pipefail

command -v dotnet >/dev/null || { echo "Install .NET 8 SDK first."; exit 1; }

if [[ -z "${PDH_ADMIN_PASSWORD:-}" ]]; then
  read -rsp "Set a strong PDH admin password: " PDH_ADMIN_PASSWORD
  echo
  export PDH_ADMIN_PASSWORD
fi

export PDH_DATA_DIR="${PDH_DATA_DIR:-$PWD/data}"
export ASPNETCORE_URLS="${ASPNETCORE_URLS:-http://127.0.0.1:5080}"

cd "$(dirname "$0")/src/PersonalDevHub"
dotnet restore
dotnet run
