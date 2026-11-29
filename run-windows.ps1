$ErrorActionPreference = "Stop"

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    Write-Host ".NET 10 SDK is required. Install it from https://dotnet.microsoft.com/download/dotnet/10.0" -ForegroundColor Red
    exit 1
}
if (-not (dotnet --list-sdks | Where-Object { $_ -match '^10\.' })) {
    Write-Host ".NET 10 SDK is required. Install it from https://dotnet.microsoft.com/download/dotnet/10.0" -ForegroundColor Red
    exit 1
}

if (-not $env:PDH_ADMIN_PASSWORD) {
    $secure = Read-Host "Set a strong PDH admin password for first run" -AsSecureString
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $env:PDH_ADMIN_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
}

if (-not $env:PDH_DATA_DIR) { $env:PDH_DATA_DIR = Join-Path $PSScriptRoot "data" }
if (-not $env:ASPNETCORE_URLS) { $env:ASPNETCORE_URLS = "http://localhost:5080" }

Set-Location (Join-Path $PSScriptRoot "src/PersonalDevHub")
dotnet restore
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
dotnet run
