# Faz upsert do payload global (uma DLL compartilhada por TODAS as licenses).
# Roda uma vez por deploy; todas as licenses passam a servir essa DLL no
# /payload/fetch (global_payload row id=1).
# Uso:
#   .\deploy-payload.ps1 -Dll "C:\path\map.dll"
param(
    [Parameter(Mandatory)] [string]$Dll
)

if (-not (Test-Path -LiteralPath $Dll -PathType Leaf)) {
    throw "DLL nao encontrada: $Dll"
}

$key = "$env:USERPROFILE\.ssh\id_ed25519"
$ssh = @("-i", $key,
         "-o", "StrictHostKeyChecking=accept-new",
         "root@65.108.60.114")

$size = (Get-Item -LiteralPath $Dll).Length
$sha  = (Get-FileHash -LiteralPath $Dll -Algorithm SHA256).Hash

Write-Host "subindo payload global: $Dll ($size bytes, sha256=$sha) ..." -NoNewline

# Mesmo padrao do new-license.ps1: scp pro VPS, docker cp pro container, e o
# upsert com pg_read_binary_file vem pelo stdin do psql.
scp -i $key -o StrictHostKeyChecking=accept-new $Dll `
    "root@65.108.60.114:/tmp/deploy-payload.dll" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "falhou scp" }

ssh @ssh "docker cp /tmp/deploy-payload.dll integration-postgres-1:/tmp/deploy-payload.dll" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "falhou docker cp" }

@"
INSERT INTO global_payload (id, pe_bytes) VALUES (1, pg_read_binary_file('/tmp/deploy-payload.dll'))
  ON CONFLICT (id) DO UPDATE SET pe_bytes = EXCLUDED.pe_bytes, updated_at = now();
"@ | ssh @ssh "docker exec -i integration-postgres-1 psql -U secblind -d secblind -q" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "falhou upsert global_payload" }

# Limpa os arquivos temporarios do container e do VPS.
ssh @ssh "docker exec integration-postgres-1 rm -f /tmp/deploy-payload.dll; rm -f /tmp/deploy-payload.dll" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "falhou cleanup" }

Write-Host " ok" -ForegroundColor Green

# Verificacao pro operador: updated_at + tamanho gravados.
"SELECT updated_at, octet_length(pe_bytes) FROM global_payload WHERE id=1;" |
    ssh @ssh "docker exec -i integration-postgres-1 psql -U secblind -d secblind -q"
if ($LASTEXITCODE -ne 0) { throw "falhou verificacao" }
