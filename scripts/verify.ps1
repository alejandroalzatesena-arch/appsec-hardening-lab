# Uso exclusivo en local / autorizado.
Set-Location (Join-Path $PSScriptRoot '..')
docker compose --profile verify run --rm verify
exit $LASTEXITCODE
