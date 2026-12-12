param(
    [string]$Python = ""
)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

if (-not $Python) {
    $venvPython = Join-Path (Split-Path -Parent $here) ".venv\Scripts\python.exe"
    $Python = if (Test-Path $venvPython) { $venvPython } else { "python" }
}

& $Python -m pip install -r requirements.txt pyinstaller
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }

& $Python -m PyInstaller --onefile --clean --noconfirm --name cldlenc `
    --distpath dist --workpath _build --specpath _build cldlenc.py
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }

Write-Host "Built: $here\dist\cldlenc.exe"
