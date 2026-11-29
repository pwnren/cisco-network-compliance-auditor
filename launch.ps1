Set-Location $PSScriptRoot
if (Get-Command py -ErrorAction SilentlyContinue) { py -3 app.py }
elseif (Get-Command python -ErrorAction SilentlyContinue) { python app.py }
else { Write-Host 'Install Python 3 from python.org first.'; Read-Host 'Press Enter' }
