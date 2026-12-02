# Xom TPM (PCP'siz) to'liq tekshiruv: rawtpm-probe + MakeCredential uch manbadan (C#, Node act-gen.mjs, server PHP Credential.php).
#   powershell -ExecutionPolicy Bypass -File act-raw2.ps1 [-Dir <papka>] [-NoAdmin]
# 1) prepare (oddiy foydalanuvchi): EK/SRK, AK+DSK, Certify, Quote, Sign, qayta yuklash; ActivateCredential -> TBS 0x80280400 kutiladi
# 2) creds.txt: Node (act-gen.mjs) va PHP (Docker yep-php:dev, src/Modules/Desktop/Protocol/Tpm) MakeCredential
# 3) activate: administrator (bitta UAC) -> ActivateCredential rc va sir mosligi
# Talab: rawtpm-probe yig'ilgan (tools/probe/rawtpm-probe/out), node, docker (PHP uchun; bo'lmasa PHP qatori o'tkazib yuboriladi).
param([string]$Dir = "$env:TEMP\ob-rawtpm", [switch]$NoAdmin)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $here 'rawtpm-probe\out\rawtpm-probe.exe'
$repo = (Resolve-Path (Join-Path $here '..\..\..\..')).Path
New-Item -ItemType Directory -Force $Dir | Out-Null

& $exe prepare $Dir
if ($LASTEXITCODE -ne 0) { "prepare yiqildi ($LASTEXITCODE)"; exit 1 }

$st = @{}; Get-Content (Join-Path $Dir 'state.txt') | ForEach-Object { $k, $v = $_ -split '=', 2; $st[$k] = $v }
$lines = @()
# Node act-gen.mjs: {ek_n, name} -> good/badHmac/badName (cred||sec)
$in = Join-Path $Dir 'act-in.json'
@{ ek_n = $st.ek_n_hex; name = $st.ak_name_hex } | ConvertTo-Json | Set-Content -Path $in -Encoding ascii
$g = node (Join-Path $here 'act-gen.mjs') $in | ConvertFrom-Json
$sec = (Get-Content (Join-Path $Dir 'act-secret.txt') -Raw).Trim()
function Split-Blob([string]$h, [string]$label, [string]$expect) {
  $cl = ([Convert]::ToInt32($h.Substring(0, 4), 16) + 2) * 2
  "$label|$($h.Substring(0, $cl))|$($h.Substring($cl))|$sec|$expect"
}
$lines += Split-Blob $g.good 'node' 'ok'
$lines += Split-Blob $g.badHmac 'node-bad-hmac' 'integrity'
$lines += Split-Blob $g.badName 'node-wrong-name' 'integrity'
# Server PHP
try {
  $php = docker run --rm -v "${repo}\src\Modules\Desktop\Protocol\Tpm:/tpm:ro" -v "${here}:/probe:ro" -v "${Dir}:/st:ro" yep-php:dev php /probe/act-php.php /st/state.txt /tpm
  $lines += $php
} catch { "PHP o'tkazib yuborildi: $_" }
Set-Content -Path (Join-Path $Dir 'creds.txt') -Value $lines -Encoding ascii
"creds: " + ($lines | ForEach-Object { ($_ -split '\|')[0] }) -join ', '

if ($NoAdmin) { & $exe activate $Dir; exit $LASTEXITCODE }
"UAC: ActivateCredential administrator huquqida (bitta oyna)"
Start-Process -FilePath $exe -ArgumentList @('activate', "`"$Dir`"") -Verb RunAs -Wait -WindowStyle Hidden
Get-Content (Join-Path $Dir 'activate.log')
