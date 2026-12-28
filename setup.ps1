# Installs Quaywall inside this folder. Run it with:
#   powershell -ExecutionPolicy Bypass -File .\setup.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Invoke-Step($Name, $Program, $Arguments) {
    Write-Host "$Name..."
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Name failed." }
}

$python = ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    # Use the newest supported Python that is installed.
    $version = $null
    if (Get-Command py -ErrorAction SilentlyContinue) {
        $installed = (& py -0p) -join " "
        $version = "3.14", "3.13", "3.12", "3.11" | Where-Object { $installed -match "[-:]$([regex]::Escape($_))\b" } | Select-Object -First 1
    }
    if ($version) {
        Invoke-Step "Creating the Python environment ($version)" "py" @("-$version", "-m", "venv", ".venv")
    } elseif (Get-Command python -ErrorAction SilentlyContinue) {
        Invoke-Step "Checking for Python 3.11 or newer" "python" @("-c", "import sys; sys.exit(sys.version_info < (3, 11))")
        Invoke-Step "Creating the Python environment" "python" @("-m", "venv", ".venv")
    } else {
        throw "Install Python 3.11 or newer from https://www.python.org/downloads/"
    }
}
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    throw "Install Node.js 22 or newer from https://nodejs.org/"
}
Invoke-Step "Installing Python packages" $python @("-m", "pip", "install", "--quiet", "--disable-pip-version-check", "-r", "requirements.txt")
Invoke-Step "Installing dashboard packages" "npm" @("ci", "--prefix", "dashboard", "--no-fund", "--no-audit")
Invoke-Step "Building the dashboard" "npm" @("run", "build", "--prefix", "dashboard")
Write-Host "`nDone. Start the demo with:  .venv\Scripts\python -m demo.run_demo"
