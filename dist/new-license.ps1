# Cria nova license no VPS e copia a key pro clipboard.
# O payload (DLL) e global e sobe separado com deploy-payload.ps1.
# Uso:
#   .\new-license.ps1                 # prefix=MV
#   .\new-license.ps1 -Prefix ABC
param(
    [string]$Prefix = "MV"
)

$ssh = @("-i", "$env:USERPROFILE\.ssh\id_ed25519",
         "-o", "StrictHostKeyChecking=accept-new",
         "root@65.108.60.114")

# Key gerada LOCALMENTE (16 bytes aleatorios, hex maiusculo). O INSERT passa
# pelo stdin do psql pra nenhuma quoting cruzar a fronteira PowerShell -> ssh
# -> remote-bash.
$hex = -join ((1..16) | ForEach-Object { '{0:X2}' -f (Get-Random -Maximum 256) })
$key = "$Prefix-$hex"

"INSERT INTO licenses (license_key) VALUES ('$key');" |
    ssh @ssh "docker exec -i integration-postgres-1 psql -U secblind -d secblind -q" | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Error "falhou criar license"; exit 1 }

Write-Host "LICENSE_KEY: $key" -ForegroundColor Green

$key | Set-Clipboard
Write-Host "(copiada pro clipboard)"
