<?php
// Server MakeCredential (src/Modules/Desktop/Protocol/Tpm/Credential.php) ni haqiqiy EK/AK bilan ishlatadi: rawtpm-probe "activate" uchun qator.
// php act-php.php <state.txt> <src/Modules/Desktop/Protocol/Tpm dir>  ->  php|cred_hex|sec_hex|secret_hex|ok
declare(strict_types=1);
$dir = rtrim($argv[2], '/');
foreach (['Der', 'Asn1', 'TpmtPublic', 'Credential'] as $f) {
    require_once "$dir/$f.php";
}
use App\Modules\Desktop\Protocol\Tpm\Credential;
use App\Modules\Desktop\Protocol\Tpm\TpmtPublic;

$st = [];
foreach (file($argv[1], FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $l) {
    [$k, $v] = explode('=', trim($l), 2);
    $st[$k] = $v;
}
$ek = TpmtPublic::parse(hex2bin($st['ek_pub_hex']));
$ak = TpmtPublic::parse(hex2bin($st['ak_pub_hex']));
fwrite(STDERR, 'server: ekTemplateOk=' . var_export($ek->ekTemplateOk(), true) . ' akOk=' . var_export($ak->akOk(), true)
    . ' akName==probe ' . var_export(bin2hex($ak->name()) === $st['ak_name_hex'], true) . "\n");
$secret = random_bytes(32);
$c = Credential::make($ek, $ak->name(), $secret);
echo 'php|' . bin2hex($c['credential_blob']) . '|' . bin2hex($c['encrypted_secret']) . '|' . bin2hex($secret) . "|ok\n";
// server name bilan, lekin boshqa AK nomi: integrity kutiladi
$bad = $ak->name();
$bad[33] = chr(ord($bad[33]) ^ 1);
$c2 = Credential::make($ek, $bad, $secret);
echo 'php-wrong-name|' . bin2hex($c2['credential_blob']) . '|' . bin2hex($c2['encrypted_secret']) . '|' . bin2hex($secret) . "|integrity\n";
