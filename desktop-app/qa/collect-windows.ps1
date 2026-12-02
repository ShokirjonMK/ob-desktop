<#
.SYNOPSIS
  Open Budget kompyuter ilovasi: qurilma matritsasi uchun ma'lumot yig'ish (Windows 10 22H2 / 11, x64 va ARM64).

.DESCRIPTION
  FAQAT O'QIYDI: hech narsa o'rnatmaydi, sozlamani o'zgartirmaydi, tarmoqqa hech narsa yubormaydi, administrator
  huquqi KERAK EMAS (oddiy foydalanuvchi). Natija bitta JSON fayl (schema ob-qa-device-1, qa/README dagi format);
  testchi uni QA jamoasiga o'zi yuboradi.

  Maxfiy/yagona qiymatlar (seriyalar, SMBIOS UUID, EK sertifikati, EK ochiq kaliti) faqat XESH ko'rinishida:
  "qa-h1:" + SHA-256("ob-qa-h1|" + Salt + "|" + maydon + "|" + qiymat) ning birinchi 16 hex belgisi. Kompyuter nomi,
  foydalanuvchi nomi, IP/MAC manzillar, fayl yo'llari YIG'ILMAYDI.

  TPM ma'lumoti: TBS (Tbsi_GetDeviceInfo, TPM2_GetCapability, TPM2_NV_ReadPublic/NV_Read EK sertifikat indekslari) -
  lokalizatsiyaga bog'liq emas; qo'shimcha `tpmtool getdeviceinformation`. EK sertifikati: Windows sertifikat ombori
  (HKLM\...\TPM\WMI\Endorsement\EKCertStore, oddiy foydalanuvchi o'qiy oladi) va TPM NV (0x01C00002 RSA, 0x01C0000A ECC).
  Get-Tpm / Get-TpmEndorsementKeyInfo / Win32_Tpm ISHLATILMAYDI (administrator talab qiladi).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File collect-windows.ps1 -MatrixId W11-PTT-24H2 -Tester t07 -AppResult ok
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File collect-windows.ps1 -AppResult fail -ReasonCode vm_detected -Note "VBS yoqiq"
#>
[CmdletBinding()]
param(
  [string]$MatrixId = '',
  [string]$Tester = '',
  [ValidateSet('', 'ok', 'fail', 'partial', 'not_run')][string]$AppResult = '',
  [string]$ReasonCode = '',
  [string]$Note = '',
  [string]$Salt = 'ob-qa-2026',
  [string]$Out = ''
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$CollectorVersion = 'collect-windows.ps1/1.0'

function Try-Get([scriptblock]$sb) { try { & $sb } catch { $null } }

$Invalid = @('', 'TO BE FILLED BY O.E.M.', 'DEFAULT STRING', 'SYSTEM SERIAL NUMBER', 'NOT APPLICABLE', 'N/A', 'NONE', '0',
  '00000000-0000-0000-0000-000000000000', 'FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF', '03000200-0400-0500-0006-000700080009', '123456789', 'CHASSIS SERIAL NUMBER')
$sha = [System.Security.Cryptography.SHA256]::Create()
function HexOf([byte[]]$b) { -join ($b | ForEach-Object { $_.ToString('x2') }) }
function Get-QaHash([string]$field, $value) {
  if ($null -eq $value) { return $null }
  $v = ([string]$value).Trim() -replace '\s+', ' '
  if ($Invalid -contains $v.ToUpperInvariant()) { return $null }
  $bytes = [Text.Encoding]::UTF8.GetBytes("ob-qa-h1|$Salt|$field|$v")
  return 'qa-h1:' + (HexOf $sha.ComputeHash($bytes)).Substring(0, 16)
}
function Get-QaHashBytes([string]$field, [byte[]]$b) {
  if ($null -eq $b -or $b.Length -eq 0) { return $null }
  $pre = [Text.Encoding]::UTF8.GetBytes("ob-qa-h1|$Salt|$field|")
  return 'qa-h1:' + (HexOf $sha.ComputeHash([byte[]]($pre + $b))).Substring(0, 16)
}
function Clean($s) { if ($null -eq $s) { return $null }; $t = ([string]$s).Trim() -replace '\s+', ' '; if ($t -eq '') { return $null }; return $t }

# ------------------------------------------------------------------ TBS (no admin): device info, GetCapability, NV
$tbsSrc = @'
using System;
using System.Runtime.InteropServices;
public static class ObQaTbs {
  [StructLayout(LayoutKind.Sequential)] public struct CTX2 { public uint version; public uint flags; }
  [StructLayout(LayoutKind.Sequential)] public struct DEVINFO { public uint structVersion; public uint tpmVersion; public uint tpmInterfaceType; public uint tpmImpRevision; }
  [DllImport("tbs.dll")] static extern uint Tbsi_Context_Create(ref CTX2 p, out IntPtr ctx);
  [DllImport("tbs.dll")] static extern uint Tbsip_Context_Close(IntPtr ctx);
  [DllImport("tbs.dll")] static extern uint Tbsip_Submit_Command(IntPtr ctx, uint loc, uint prio, byte[] cmd, uint cmdLen, byte[] res, ref uint resLen);
  [DllImport("tbs.dll")] static extern uint Tbsi_GetDeviceInfo(uint size, out DEVINFO info);
  public static uint[] DeviceInfo() {
    DEVINFO d; uint rc = Tbsi_GetDeviceInfo((uint)Marshal.SizeOf(typeof(DEVINFO)), out d);
    if (rc != 0) return new uint[] { rc, 0, 0, 0 };
    return new uint[] { 0, d.tpmVersion, d.tpmInterfaceType, d.tpmImpRevision };
  }
  static IntPtr ctx = IntPtr.Zero;
  public static uint Open() { CTX2 p; p.version = 2; p.flags = 4; /* include TPM 2.0 */ return Tbsi_Context_Create(ref p, out ctx); }
  public static void Close() { if (ctx != IntPtr.Zero) { Tbsip_Context_Close(ctx); ctx = IntPtr.Zero; } }
  public static byte[] Submit(byte[] cmd) {
    byte[] res = new byte[4096]; uint len = (uint)res.Length;
    uint rc = Tbsip_Submit_Command(ctx, 0, 200, cmd, (uint)cmd.Length, res, ref len);
    if (rc != 0) throw new Exception("TBS 0x" + rc.ToString("x8"));
    byte[] o = new byte[len]; Array.Copy(res, o, len); return o;
  }
}
'@
if (-not ('ObQaTbs' -as [type])) { Add-Type -TypeDefinition $tbsSrc -Language CSharp }

function BE16([int]$v) { [byte[]]@((($v -shr 8) -band 255), ($v -band 255)) }
function BE32([long]$v) { [byte[]]@((($v -shr 24) -band 255), (($v -shr 16) -band 255), (($v -shr 8) -band 255), ($v -band 255)) }
function RdBE([byte[]]$b, [int]$o, [int]$n) { $v = [long]0; for ($i = 0; $i -lt $n; $i++) { $v = $v * 256 + $b[$o + $i] }; return $v }
function TpmCmd([int]$tag, [long]$cc, [byte[]]$body) {
  $size = 10 + $body.Length
  $cmd = [byte[]]((BE16 $tag) + (BE32 $size) + (BE32 $cc) + $body)
  $res = [ObQaTbs]::Submit($cmd)
  $rc = RdBE $res 6 4
  return @{ rc = $rc; res = $res }
}
function Ascii4([long]$v) { $s = ''; foreach ($sh in 24, 16, 8, 0) { $c = ($v -shr $sh) -band 255; if ($c -ge 32 -and $c -lt 127) { $s += [char]$c } }; return $s.Trim() }

$tpm = [ordered]@{ present = $false; source = 'tbs' }
$ekNv = [ordered]@{}
$di = Try-Get { [ObQaTbs]::DeviceInfo() }
if ($di -and $di[0] -eq 0) {
  $tpm.present = $true
  $tpm.tbs_tpm_version = @{ 1 = '1.2'; 2 = '2.0' }[[int]$di[1]]
  $tpm.tbs_interface = @{ 0 = 'unknown'; 1 = 'tis_io'; 2 = 'trustzone'; 3 = 'hw'; 4 = 'emulator'; 5 = 'spb' }[[int]$di[2]]
  if ($di[1] -eq 2 -and ([ObQaTbs]::Open()) -eq 0) {
    try {
      # TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES, TPM_PT_FIXED 0x100, 64)
      $r = TpmCmd 0x8001 0x17A ([byte[]]((BE32 6) + (BE32 0x100) + (BE32 64)))
      if ($r.rc -eq 0) {
        $b = $r.res; $n = RdBE $b 15 4; $props = @{}
        for ($i = 0; $i -lt $n; $i++) { $props[[int](RdBE $b (19 + 8 * $i) 4)] = RdBE $b (23 + 8 * $i) 4 }
        $tpm.family = Ascii4 $props[0x100]
        $tpm.spec_revision = if ($props.ContainsKey(0x102)) { '{0:N2}' -f ($props[0x102] / 100) } else { $null }
        $tpm.spec_year = $props[0x104]
        $tpm.manufacturer_id = Ascii4 $props[0x105]
        $tpm.vendor_string = ((0x106..0x109 | ForEach-Object { if ($props.ContainsKey($_)) { Ascii4 $props[$_] } }) -join '').Trim()
        if ($props.ContainsKey(0x10B)) { $f1 = $props[0x10B]; $f2 = $props[0x10C]; $tpm.fw_version = '{0}.{1}.{2}.{3}' -f ($f1 -shr 16), ($f1 -band 0xFFFF), ($f2 -shr 16), ($f2 -band 0xFFFF) }
      } else { $tpm.getcap_rc = '0x{0:x}' -f $r.rc }
      # EK certificate NV indices: NV_ReadPublic (size), NV_Read with the empty password session (index auth)
      foreach ($idx in @(@{ n = 'rsa'; h = 0x01C00002 }, @{ n = 'ecc'; h = 0x01C0000A })) {
        $p = TpmCmd 0x8001 0x169 (BE32 $idx.h)
        if ($p.rc -ne 0) { $ekNv[$idx.n] = [ordered]@{ present = $false; rc = ('0x{0:x}' -f $p.rc) }; continue }
        $pb = $p.res; $nvPubSize = RdBE $pb 10 2; $dataSize = RdBE $pb (12 + $nvPubSize - 2) 2
        $data = New-Object System.Collections.Generic.List[byte]; $off = 0; $rcRead = 0
        while ($off -lt $dataSize) {
          $chunk = [Math]::Min(512, $dataSize - $off)
          $auth = [byte[]]((BE32 0x40000009) + (BE16 0) + [byte[]]@(0) + (BE16 0))
          $body = [byte[]]((BE32 $idx.h) + (BE32 $idx.h) + (BE32 $auth.Length) + $auth + (BE16 $chunk) + (BE16 $off))
          $rr = TpmCmd 0x8002 0x14E $body
          if ($rr.rc -ne 0) { $rcRead = $rr.rc; break }
          $len = RdBE $rr.res 14 2
          for ($k = 0; $k -lt $len; $k++) { $data.Add($rr.res[16 + $k]) }
          $off += $len
          if ($len -eq 0) { break }
        }
        $e = [ordered]@{ present = $true; size = $dataSize }
        if ($rcRead) { $e.read_rc = '0x{0:x}' -f $rcRead }
        elseif ($data.Count -gt 0) {
          $der = $data.ToArray()
          # some TPMs pad the NV area: cut at the DER length
          if ($der[0] -eq 0x30 -and $der[1] -eq 0x82) { $l = 4 + $der[2] * 256 + $der[3]; if ($l -le $der.Length) { $der = $der[0..($l - 1)] } }
          $c = Try-Get { New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]]$der) }
          if ($c) { $e.issuer = $c.Issuer; $e.not_before_year = $c.NotBefore.Year; $e.key_alg = $c.PublicKey.Oid.FriendlyName; $e.cert_h = Get-QaHashBytes 'ek_cert' $der }
          else { $e.parse = 'not X.509' }
        }
        $ekNv[$idx.n] = $e
      }
    } catch { $tpm.tbs_error = $_.Exception.Message } finally { [ObQaTbs]::Close() }
  }
} elseif ($di) { $tpm.tbs_rc = '0x{0:x8}' -f $di[0] }

# tpmtool (localized output on some systems: parsed only when the English keys are present)
$tt = Try-Get { & tpmtool.exe getdeviceinformation 2>$null }
if ($tt) {
  $kv = @{}
  foreach ($l in $tt) { if ($l -match '^\s*-(.+?):\s*(.*)$') { $kv[$Matches[1].Trim()] = $Matches[2].Trim() } }
  $map = [ordered]@{ manufacturer_name = 'TPM Manufacturer Full Name'; manufacturer_version = 'TPM Manufacturer Version'; spec_version = 'TPM Spec Version';
    pc_client_version = 'PC Client Version'; capable_for_attestation = 'Is Capable For Attestation'; ready_for_attestation = 'Ready For Attestation';
    vulnerable_firmware = 'TPM Has Vulnerable Firmware'; is_initialized = 'Is Initialized'; ppi_version = 'PPI Version' }
  $t2 = [ordered]@{}
  foreach ($k in $map.Keys) { if ($kv.ContainsKey($map[$k])) { $t2[$k] = $kv[$map[$k]] } }
  if ($t2.Count) { $tpm.tpmtool = $t2 } else { $tpm.tpmtool = 'localized/unparsed' }
}

# EK certificates provisioned by Windows (store blob: property list, CERT_CERT_PROP_ID = 0x20 holds the DER)
$ekStore = @()
$ekKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\TPM\WMI\Endorsement\EKCertStore\Certificates'
foreach ($k in (Try-Get { Get-ChildItem $ekKey }) ) {
  $blob = Try-Get { (Get-ItemProperty $k.PSPath).Blob }
  if (-not $blob) { continue }
  $o = 0; $der = $null
  while ($o + 12 -le $blob.Length) {
    $id = [BitConverter]::ToUInt32($blob, $o); $len = [BitConverter]::ToUInt32($blob, $o + 8)
    if ($id -eq 0x20) { $der = [byte[]]$blob[($o + 12)..($o + 11 + $len)]; break }
    $o += 12 + $len
  }
  if (-not $der) { continue }
  $c = Try-Get { New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, $der) }
  if (-not $c) { continue }
  $aia = $null
  foreach ($x in $c.Extensions) { if ($x.Oid.Value -eq '1.3.6.1.5.5.7.1.1') { $m = [regex]::Match($x.Format($false), 'https?://([^/\s,]+)'); if ($m.Success) { $aia = $m.Groups[1].Value } } }
  $ekStore += [ordered]@{ issuer = $c.Issuer; not_before_year = $c.NotBefore.Year; key_alg = $c.PublicKey.Oid.FriendlyName; aia_host = $aia; cert_h = Get-QaHashBytes 'ek_cert' $der }
}
$ekPub = Try-Get { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\TPM\WMI\Endorsement').EkPub }
$tpm.ek_cert_store = $ekStore
$tpm.ek_cert_nv = $ekNv
$tpm.ek_pub_h = if ($ekPub) { Get-QaHashBytes 'ek_pub' ([byte[]]$ekPub) } else { $null }

# TPM / Pluton device nodes (Win32_PnPEntity, no admin): hardware ids MSFT0101 = TPM 2.0 (CRB/TIS), Pluton devices by name
$sec = @(Try-Get { Get-CimInstance Win32_PnPEntity -Filter "PNPClass='SecurityDevices'" } | ForEach-Object { [ordered]@{ name = $_.Name; hwid = (@($_.HardwareID) | Select-Object -First 2) -join ';'; status = $_.Status } })
$pluton = @(Try-Get { Get-CimInstance Win32_PnPEntity -Filter "Name LIKE '%Pluton%'" } | ForEach-Object { $_.Name })
$tpm.devices = $sec
$tpm.pluton_device = ($pluton.Count -gt 0)

# kind guess (QA only; the server decides by the EK chain): INTC = Intel PTT (firmware), AMD = fTPM, IFX/NTC/STM/NTZ = discrete, MSFT = Pluton or Hyper-V vTPM
$mid = $tpm['manufacturer_id']
$issuers = (@($ekStore | ForEach-Object { $_.issuer }) + @($ekNv.Values | Where-Object { $_ -is [System.Collections.IDictionary] -and $_.Contains('issuer') } | ForEach-Object { $_.issuer })) -join ' | '
$tpm.kind_guess = switch -regex ($mid) {
  '^INTC$' { 'firmware_intel_ptt' } '^AMD' { 'firmware_amd_ftpm' } '^(IFX|NTC|STM|NTZ|ATML|NSM|SMSC|BRCM)$' { 'discrete' }
  '^MSFT$' { if ($tpm.pluton_device -or $issuers -match 'Pluton') { 'pluton' } elseif ($issuers -match 'Virtual|vTPM') { 'virtual_hyperv' } else { 'msft_unknown' } }
  default { if ($tpm.present) { 'unknown' } else { 'none' } }
}

# ------------------------------------------------------------------ OS, CPU, system, firmware, virtualisation
$cv = Try-Get { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' }
$osw = Try-Get { Get-CimInstance Win32_OperatingSystem }
$cs = Try-Get { Get-CimInstance Win32_ComputerSystem }
$csp = Try-Get { Get-CimInstance Win32_ComputerSystemProduct }
$bios = Try-Get { Get-CimInstance Win32_BIOS }
$bb = Try-Get { Get-CimInstance Win32_BaseBoard }
$cpus = @(Try-Get { Get-CimInstance Win32_Processor })
$build = if ($cv) { [int]$cv.CurrentBuild } else { 0 }
$archRaw = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
$arch = @{ AMD64 = 'x64'; ARM64 = 'arm64'; x86 = 'x86' }[$archRaw]
if (-not $arch) { $arch = $archRaw }

$fwSrc = @'
using System; using System.Runtime.InteropServices;
public static class ObQaFw { [DllImport("kernel32.dll")] static extern bool GetFirmwareType(out uint t);
  public static string Type() { uint t; if (!GetFirmwareType(out t)) return null; return t == 1 ? "bios" : t == 2 ? "uefi" : "unknown"; } }
'@
if (-not ('ObQaFw' -as [type])) { Add-Type -TypeDefinition $fwSrc -Language CSharp }
$sbState = Try-Get { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State').UEFISecureBootEnabled }
$dg = Try-Get { Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard }
$svcRun = if ($dg) { @($dg.SecurityServicesRunning) } else { @() }
$model = Clean $cs.Model; $vendor = Clean $cs.Manufacturer
$vmGuess = if ("$vendor $model" -match 'VMware|VirtualBox|innotek|QEMU|KVM|Xen|Parallels|Bochs') { 'vm' }
  elseif ($model -match 'Virtual Machine' -and $vendor -match 'Microsoft') { 'vm_hyperv' }
  elseif (Test-Path 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters') { 'vm_hyperv_guest' } else { 'oem' }
$remote = ($env:SESSIONNAME -like 'RDP-*')

# installed app (read-only: uninstall registry, service state)
$app = $null
foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall') {
  foreach ($u in @(Try-Get { Get-ChildItem $root })) {
    $p = Try-Get { Get-ItemProperty $u.PSPath }
    if ($p -and ($p.PSObject.Properties.Name -contains 'DisplayName') -and $p.DisplayName -match 'ObOvoz|Open Budget') { $app = [ordered]@{ name = $p.DisplayName; version = $p.DisplayVersion } }
  }
}
$svc = Try-Get { (Get-Service ObOvozSvc).Status.ToString() }

$result = [ordered]@{
  schema = 'ob-qa-device-1'
  collector = $CollectorVersion
  collected_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  matrix_id = $MatrixId; tester = $Tester
  os = [ordered]@{
    family = 'windows'; product = Clean $cv.ProductName; display_version = Clean (Try-Get { $cv.DisplayVersion }); edition = Clean $cv.EditionID
    build = $build; ubr = Try-Get { [int]$cv.UBR }; caption = Clean $osw.Caption; install_type = Clean $cv.InstallationType
    win11 = ($build -ge 22000); tls13_native = ($build -ge 20348)
    allowed_by_default = (($build -eq 19045) -or ($build -ge 22631))
  }
  arch = $arch
  cpu = @($cpus | ForEach-Object { [ordered]@{ vendor = Clean $_.Manufacturer; model = Clean $_.Name; cores = $_.NumberOfCores; threads = $_.NumberOfLogicalProcessors } })
  system = [ordered]@{ manufacturer = $vendor; model = $model; family = Clean (Try-Get { $cs.SystemFamily }); board_vendor = Clean $bb.Manufacturer; board_product = Clean $bb.Product }
  firmware = [ordered]@{ type = [ObQaFw]::Type(); vendor = Clean $bios.Manufacturer; version = Clean $bios.SMBIOSBIOSVersion; secure_boot = if ($null -eq $sbState) { $null } else { [bool]$sbState } }
  tpm = $tpm
  virt = [ordered]@{
    hypervisor_present = [bool](Try-Get { $cs.HypervisorPresent })
    vbs_status = if ($dg) { @{ 0 = 'off'; 1 = 'enabled_not_running'; 2 = 'running' }[[int]$dg.VirtualizationBasedSecurityStatus] } else { $null }
    hvci_running = ($svcRun -contains 2); credential_guard_running = ($svcRun -contains 1)
    hyperv_host_services = [bool](Try-Get { Get-Service vmcompute -ErrorAction Stop })
    wsl_installed = (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LxssManager')
    vm_guess = $vmGuess; remote_session = $remote
  }
  ids_h = [ordered]@{ smbios_uuid = Get-QaHash 'smbios_uuid' $csp.UUID; system_serial = Get-QaHash 'system_serial' $bios.SerialNumber; board_serial = Get-QaHash 'board_serial' $bb.SerialNumber }
  app = [ordered]@{ installed = $app; service = $svc; result = $AppResult; reason_code = $ReasonCode }
  note = $Note
}

$json = $result | ConvertTo-Json -Depth 8
$id = if ($result.ids_h.smbios_uuid) { $result.ids_h.smbios_uuid.Substring(6, 8) } else { 'nouuid' }
if (-not $Out) { $Out = Join-Path (Get-Location) ("ob-qa-win-{0}-{1}.json" -f $id, (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmm')) }
[IO.File]::WriteAllText($Out, $json, (New-Object Text.UTF8Encoding $false))

Write-Host ("OS: {0} {1} build {2}.{3} {4}" -f $result.os.product, $result.os.display_version, $build, $result.os.ubr, $arch)
Write-Host ("TPM: present={0} mfr={1} kind={2} fw={3} | EK cert: store={4} nv_rsa={5}" -f $tpm.present, $mid, $tpm.kind_guess, $tpm['fw_version'], $ekStore.Count, ($ekNv['rsa'] -and $ekNv['rsa'].present))
Write-Host ("VBS={0} HVCI={1} hypervisor={2} vm_guess={3} SecureBoot={4}" -f $result.virt.vbs_status, $result.virt.hvci_running, $result.virt.hypervisor_present, $vmGuess, $result.firmware.secure_boot)
Write-Host "Natija: $Out  (faylni ochib ko'ring: unda kompyuter nomi, foydalanuvchi, IP yo'q; seriyalar faqat xesh)"
