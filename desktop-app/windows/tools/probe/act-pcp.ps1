$ErrorActionPreference = 'Stop'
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
foreach ($p in $v.PSObject.Properties) {
  $b = [byte[]]::new($p.Value.Length / 2)
  for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($p.Value.Substring(2 * $i, 2), 16) }
  $s = [NC]::NCryptSetProperty($key, "PCP_TPM12_IDACTIVATION", $b, $b.Length, 0)
  $big = New-Object byte[] 4096; $n2 = 0; $g2 = [NC]::NCryptGetProperty($key, "PCP_TPM12_IDACTIVATION", $big, 4096, [ref]$n2, 0); "  direct get: 0x{0:X8} n={1}" -f $g2, $n2
  $g = 0; $out = [NC]::Get($key, "PCP_TPM12_IDACTIVATION", [ref]$g)
  "{0}: set=0x{1:X8} get=0x{2:X8} len={3} secretok={4}" -f $p.Name, $s, $g, ($(if ($out) { $out.Length } else { -1 })), ($(if ($out) { ([BitConverter]::ToString($out) -replace '-', '').ToLower() -eq (Get-Content "$scr\act-secret.txt" -Raw).Trim() } else { $false }))
}
[void][NC]::NCryptDeleteKey($key, 0)
