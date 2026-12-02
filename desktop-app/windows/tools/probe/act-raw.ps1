$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class TBS {
  [StructLayout(LayoutKind.Sequential)] public struct P2 { public uint version; public uint flags; }
  [DllImport("tbs.dll")] public static extern uint Tbsi_Context_Create(ref P2 p, out IntPtr ctx);
  [DllImport("tbs.dll")] public static extern uint Tbsip_Submit_Command(IntPtr ctx, uint loc, uint prio, byte[] cmd, uint cl, byte[] resp, ref uint rl);
}
'@
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class NC {
  [DllImport("ncrypt.dll", CharSet=CharSet.Unicode)] public static extern int NCryptOpenStorageProvider(out IntPtr h, string n, uint f);
  [DllImport("ncrypt.dll", CharSet=CharSet.Unicode)] public static extern int NCryptCreatePersistedKey(IntPtr p, out IntPtr k, string alg, string name, uint spec, uint f);
  [DllImport("ncrypt.dll", CharSet=CharSet.Unicode)] public static extern int NCryptSetProperty(IntPtr o, string prop, byte[] b, int cb, uint f);
  [DllImport("ncrypt.dll", CharSet=CharSet.Unicode)] public static extern int NCryptGetProperty(IntPtr o, string prop, byte[] b, int cb, out int res, uint f);
  [DllImport("ncrypt.dll")] public static extern int NCryptFinalizeKey(IntPtr k, uint f);
  [DllImport("ncrypt.dll")] public static extern int NCryptDeleteKey(IntPtr k, uint f);
  [DllImport("ncrypt.dll")] public static extern int NCryptFreeObject(IntPtr k);
  public static byte[] Get(IntPtr o, string prop, out int rc) { int n; rc = NCryptGetProperty(o, prop, null, 0, out n, 0); if (rc != 0) return null; var b = new byte[n]; rc = NCryptGetProperty(o, prop, b, n, out n, 0); if (rc != 0) return null; Array.Resize(ref b, n); return b; }
}
'@
$prov = [IntPtr]::Zero
[void][NC]::NCryptOpenStorageProvider([ref]$prov, "Microsoft Platform Crypto Provider", 0)
$key = [IntPtr]::Zero
$rc = [NC]::NCryptCreatePersistedKey($prov, [ref]$key, "RSA", "ObOvoz-acttest", 0, 0x80)
"create $rc"
[void][NC]::NCryptSetProperty($key, "Length", [BitConverter]::GetBytes([uint32]2048), 4, 0)
[void][NC]::NCryptSetProperty($key, "PCP_KEY_USAGE_POLICY", [BitConverter]::GetBytes([uint32]8), 4, 0)
"finalize " + [NC]::NCryptFinalizeKey($key, 0)
$r = 0
$bind = [NC]::Get($key, "PCP_TPM12_IDBINDING", [ref]$r)
$len = ($bind[0] -shl 8) + $bind[1]
$tpmt = $bind[2..(1 + $len)]
$sha = [Security.Cryptography.SHA256]::Create()
$name = [byte[]](0, 0x0b) + $sha.ComputeHash([byte[]]$tpmt)
$ek = [NC]::Get($prov, "PCP_EKPUB", [ref]$r)
$cbExp = [BitConverter]::ToUInt32($ek, 8); $cbMod = [BitConverter]::ToUInt32($ek, 12)
$mod = $ek[(24 + $cbExp)..(24 + $cbExp + $cbMod - 1)]
$scr = Split-Path -Parent $MyInvocation.MyCommand.Path
$o = @{ ek_n = ([BitConverter]::ToString([byte[]]$mod) -replace '-', '').ToLower(); name = ([BitConverter]::ToString([byte[]]$name) -replace '-', '').ToLower() } | ConvertTo-Json
Set-Content -Path "$scr\act-in.json" -Value $o -Encoding ascii
node "$scr\act-gen.mjs" "$scr\act-in.json" > "$scr\act-out.json"
$v = Get-Content "$scr\act-out.json" -Raw | ConvertFrom-Json

function Hx([string]$s) { $b = New-Object byte[] ($s.Length / 2); for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($s.Substring(2 * $i, 2), 16) }; ,$b }
function Hex([byte[]]$b) { ([BitConverter]::ToString($b) -replace '-', '').ToLower() }
$ph = [NC]::Get($prov, "PCP_PLATFORMHANDLE", [ref]$r); $ctx = [IntPtr][BitConverter]::ToInt64($ph, 0)
$kh = [NC]::Get($key, "PCP_PLATFORMHANDLE", [ref]$r); $akH = ("{0:x8}" -f [BitConverter]::ToUInt32($kh, 0))
"ak handle $akH"
function Tpm([string]$hex) {
  $cmd = Hx $hex; $resp = New-Object byte[] 8192; $rl = [uint32]8192
  $rc = [TBS]::Tbsip_Submit_Command($ctx, 0, 200, $cmd, [uint32]$cmd.Length, $resp, [ref]$rl)
  if ($rc -ne 0) { "TBS rc 0x{0:X8}" -f $rc; return $null }
  $out = New-Object byte[] $rl; [Array]::Copy($resp, $out, $rl); $out
}
function Sz([string]$body, [string]$tag, [string]$cc) { $tag + ("{0:x8}" -f (10 + $body.Length / 2)) + $cc + $body }
$pw = "400000090000000000"
# EK = DOIMIY 0x81010001 (modulusi PCP_EKPUB va sertifikatniki bilan bir xil, haqiqiy TPM'da tasdiqlangan). CreatePrimary(shablon) BOSHQA kalit beradi.
$ek = "81010001"
$rp = Tpm ("8001" + "0000000e" + "00000173" + $ek)
$psz = $rp[10] * 256 + $rp[11]; $m2 = $rp[(12 + $psz - 256)..(11 + $psz)]
"EK 0x81010001 modulus equals PCP_EKPUB: " + (([BitConverter]::ToString([byte[]]$m2)) -eq ([BitConverter]::ToString([byte[]]$mod)))
# StartAuthSession(tpmKey=NULL, bind=NULL, nonceCaller 16B, salt empty, sessionType=policy(01), symmetric NULL, authHash SHA256)
$nc = "00112233445566778899aabbccddeeff"
$r2 = Tpm (Sz ("40000007" + "40000007" + "0010" + $nc + "0000" + "01" + "0010" + "000b") "8001" "00000176")
"StartAuthSession rc " + (Hex $r2[6..9]); $sess = Hex $r2[10..13]; "session $sess"
# PolicySecret(authHandle=ENDORSEMENT, policySession; auth: password empty)
$a2 = "40000009" + "0000" + "00" + "0000"
$r3 = Tpm (Sz ("4000000b" + $sess + ("{0:x8}" -f ($a2.Length / 2)) + $a2 + "0000" + "0000" + "0000" + "00000000") "8002" "00000151")
"PolicySecret rc " + (Hex $r3[6..9])
# ActivateCredential(AK, EK; sessions: pw for AK, policy for EK)
$blob = Hx $v.good
$cl = ($blob[0] * 256 + $blob[1]) + 2
$credHex = Hex $blob[0..($cl - 1)]; $secHex = Hex $blob[$cl..($blob.Length - 1)]
$auths = $pw + $sess + "0000" + "01" + "0000"
$r4 = Tpm (Sz ($akH + $ek + ("{0:x8}" -f ($auths.Length / 2)) + $auths + $credHex + $secHex) "8002" "00000147")
"ActivateCredential rc " + (Hex $r4[6..9])
if ((Hex $r4[6..9]) -eq "00000000") { "secret: " + (Hex $r4[14..(13 + 2 + 32)]) ; "expected: " + (Get-Content "$scrct-secret.txt" -Raw) }
[void][NC]::NCryptDeleteKey($key, 0)
