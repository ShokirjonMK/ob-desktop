<#
.SYNOPSIS
  Hyper-V Generation 2 Ubuntu VM + vTPM (sinov uchun). Windows 11 Pro / Enterprise, ADMIN PowerShell.
.DESCRIPTION
  Faqat VM yaratadi: Generation 2, Secure Boot (shablon "Microsoft UEFI Certificate Authority", Ubuntu uchun), vTPM yoqiladi
  (mahalliy kalit himoyachisi), ISO DVD'ga ulanadi va birinchi yuklash qurilmasi qilinadi. Hech narsa yuklab OLMAYDI; ISO yo'lini
  o'zingiz berasiz. Mavjud nomdagi VM bo'lsa to'xtaydi (o'chirmaydi). Host TPM'iga, BitLocker'ga, diskka TEGMAYDI.

  MUHIM (sinov chegarasi): Hyper-V vTPM sertifikati TPM ishlab chiqaruvchisi zanjiriga ega EMAS (Windows "VM" EK). Server buni
  `vm_detected` / EK zanjiri rad deb qaytaradi. To'liq oqim faqat dev sozlamasi bilan sinaladi: panelda `desktop.ek.roots` ga
  vaqtincha shu vTPM EK emitentini qo'shish (FAQAT dev/LAN server; prod'da emas). Qarang: docs/13-TEST-VARIANTLARI.md.
.PARAMETER IsoPath      Ubuntu 24.04 desktop ISO to'liq yo'li (majburiy; mavjud fayl).
.PARAMETER VmName       VM nomi (standart OB-Ubuntu-Test).
.PARAMETER MemoryGB     Ishga tushirish xotirasi, GB (standart 4; xost bo'sh xotirasi < 6 GB bo'lsa 3 ga tushiring).
.PARAMETER DiskGB       Dinamik VHDX hajmi, GB (standart 40).
.PARAMETER CpuCount     Virtual protsessorlar (standart 2).
.PARAMETER SwitchName   Virtual kommutator (standart "Default Switch": NAT, LAN serverga chiqadi).
.PARAMETER VmRoot       VM fayllari papkasi (standart: Hyper-V standart yo'li).
.PARAMETER DryRun       Faqat nima qilinishini chop etadi, hech narsa yaratmaydi.
.EXAMPLE
  .\hyperv-ubuntu-vm.ps1 -IsoPath D:\iso\ubuntu-24.04.1-desktop-amd64.iso -DryRun
  .\hyperv-ubuntu-vm.ps1 -IsoPath D:\iso\ubuntu-24.04.1-desktop-amd64.iso
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$IsoPath,
  [string]$VmName = 'OB-Ubuntu-Test',
  [ValidateRange(2, 64)][int]$MemoryGB = 4,
  [ValidateRange(20, 500)][int]$DiskGB = 40,
  [ValidateRange(1, 16)][int]$CpuCount = 2,
  [string]$SwitchName = 'Default Switch',
  [string]$VmRoot,
  [switch]$DryRun
)
$ErrorActionPreference = 'Stop'

function Step($m) { Write-Host "== $m" -ForegroundColor Cyan }
function Run([scriptblock]$sb, [string]$what) { if ($DryRun) { Write-Host "[dry-run] $what" } else { & $sb } }

# --- oldindan tekshiruvlar
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Administrator PowerShell kerak.'
}
if (-not (Test-Path -LiteralPath $IsoPath -PathType Leaf)) { throw "ISO topilmadi: $IsoPath" }
$feat = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -ErrorAction SilentlyContinue
if (-not $feat -or $feat.State -ne 'Enabled') {
  throw "Hyper-V yoqilmagan. Yoqish (qayta yuklash kerak): Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All"
}
if (Get-VM -Name $VmName -ErrorAction SilentlyContinue) { throw "VM '$VmName' allaqachon bor (o'chirilmaydi). Boshqa -VmName bering." }
if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) {
  $names = (Get-VMSwitch | Select-Object -ExpandProperty Name) -join ', '
  throw "Kommutator '$SwitchName' yo'q. Mavjud: $names"
}
$freeMB = [int]((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024)
Write-Host "Xostda bo'sh xotira: $freeMB MB; VM uchun: $($MemoryGB * 1024) MB"
if ($freeMB -lt ($MemoryGB * 1024 + 1500)) { Write-Warning "Bo'sh xotira kam: boshqa dasturlarni yoping yoki -MemoryGB ni kamaytiring." }

if (-not $VmRoot) { $VmRoot = (Get-VMHost).VirtualMachinePath }
$vmDir = Join-Path $VmRoot $VmName
$vhd = Join-Path $vmDir "$VmName.vhdx"

Step "VM yaratish (Generation 2) -> $vmDir"
Run { New-Item -ItemType Directory -Path $vmDir -Force | Out-Null
      New-VM -Name $VmName -Generation 2 -MemoryStartupBytes ($MemoryGB * 1GB) -NewVHDPath $vhd -NewVHDSizeBytes ($DiskGB * 1GB) `
             -SwitchName $SwitchName -Path $VmRoot | Out-Null } "New-VM $VmName Gen2, $MemoryGB GB, VHDX $DiskGB GB, switch '$SwitchName'"

Step 'Protsessor / xotira / kontrol punktlari'
Run { Set-VMProcessor -VMName $VmName -Count $CpuCount
      Set-VMMemory -VMName $VmName -DynamicMemoryEnabled $false
      Set-VM -Name $VmName -CheckpointType Disabled -AutomaticCheckpointsEnabled $false } "CPU=$CpuCount, statik xotira, checkpoint o'chiq (vTPM holati checkpoint bilan buziladi)"

Step 'Secure Boot: Microsoft UEFI Certificate Authority (Ubuntu shim imzosi)'
Run { Set-VMFirmware -VMName $VmName -EnableSecureBoot On -SecureBootTemplate 'MicrosoftUEFICertificateAuthority' } 'Set-VMFirmware SecureBoot On, template MicrosoftUEFICertificateAuthority'

Step 'vTPM yoqish (mahalliy kalit himoyachisi)'
Run { Set-VMKeyProtector -VMName $VmName -NewLocalKeyProtector
      Enable-VMTPM -VMName $VmName } 'Set-VMKeyProtector -NewLocalKeyProtector; Enable-VMTPM'

Step 'ISO ulash va yuklash tartibi'
Run { $dvd = Add-VMDvdDrive -VMName $VmName -Path $IsoPath -Passthru
      Set-VMFirmware -VMName $VmName -FirstBootDevice $dvd } "Add-VMDvdDrive -Path '$IsoPath'; birinchi yuklash = DVD"

Step 'Integratsiya xizmatlari (vaqt sinxroni qoladi; fayl nusxalash uchun Guest Service)'
Run { Enable-VMIntegrationService -VMName $VmName -Name 'Guest Service Interface' } 'Enable-VMIntegrationService Guest Service Interface'

Write-Host ''
Write-Host "Tayyor: VM '$VmName'." -ForegroundColor Green
Write-Host @"
Keyingi qadamlar (qo'lda):
  1) vmconnect localhost $VmName      (yoki Hyper-V Manager)  ->  Start-VM -Name $VmName
  2) Ubuntu'ni o'rnating (Try/Install Ubuntu, minimal o'rnatish yetarli), qayta yuklang, ISO avtomatik chiqadi.
  3) VM ichida TPM tekshiruvi:   ls -l /dev/tpmrm0 ; cat /sys/class/tpm/tpm0/tpm_version_major   (2 chiqishi kerak)
  4) Paketni VM'ga uzating (Copy-VMFile yoki umumiy papka/scp) va o'rnating:
       sudo apt install ./ob-companion_1.0.1-1_amd64-lan.deb        # LAN/dev server http://172.28.83.82:8090
  5) bash field-test.sh   (desktop-app/linux/scripts/field-test.sh)
  6) Server vTPM EK'ni rad etadi (vm_detected / ek zanjiri): dev panelda desktop.ek.roots ga vaqtincha istisno qo'shing
     (faqat dev, prod'da EMAS). Tafsilot: desktop-app/docs/13-TEST-VARIANTLARI.md (Linux, variant b).
O'chirish: Stop-VM -Name $VmName -TurnOff; Remove-VM -Name $VmName -Force; Remove-Item -Recurse '$vmDir'
"@
