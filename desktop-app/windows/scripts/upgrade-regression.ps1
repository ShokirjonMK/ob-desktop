# Ketma-ket yangilash regressiya testi (ADMIN PowerShell, FAQAT test kompyuterida / egasining ruxsati bilan).
# Ishlatish: powershell -ExecutionPolicy Bypass -File upgrade-regression.ps1 -Msi A.msi,B.msi,C.msi
# Har MSI /qn bilan o'rnatiladi (ustidan = yangilash), to'liq log %TEMP%\ob-upgrade-N.log. Har qadamdan keyin:
# exe bor, xizmat Running, ObOvoz.exe --status javob beradi. Biror shart bajarilmasa 1 bilan chiqadi.
param([Parameter(Mandatory)][string[]]$Msi)
$exe = 'C:\Program Files\ObOvoz\ObOvoz.exe'
$fail = $false
$i = 0
foreach ($m in $Msi) {
  $i++
  $log = Join-Path $env:TEMP "ob-upgrade-$i.log"
  $p = Start-Process msiexec.exe -ArgumentList @('/i', "`"$m`"", '/qn', '/l*v', "`"$log`"") -Wait -PassThru
  Start-Sleep -Seconds 8
  $svc = Get-Service ObOvozSvc -ErrorAction SilentlyContinue
  $hasExe = Test-Path $exe
  $ver = if ($hasExe) { (Get-Item $exe).VersionInfo.FileVersion } else { '-' }
  $st = if ($hasExe) { (& $exe --status 2>&1 | Out-String).Trim() } else { '' }
  $ok = ($p.ExitCode -eq 0) -and $hasExe -and $svc -and ($svc.Status -eq 'Running') -and ($st.Length -gt 0)
  '{0}. {1}: msiexec={2} exe={3} ver={4} svc={5} status={6} => {7}' -f $i, (Split-Path $m -Leaf), $p.ExitCode, $hasExe, $ver, $(if ($svc) { $svc.Status } else { 'YO''Q' }), $(if ($st.Length -gt 80) { $st.Substring(0, 80) } else { $st }), $(if ($ok) { 'OK' } else { 'XATO' })
  if (-not $ok) { $fail = $true; "   log: $log" }
}
if ($fail) { exit 1 }
