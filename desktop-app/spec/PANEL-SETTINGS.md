# PANEL-SETTINGS: desktop ilovasining barcha boshqariladigan sozlamalari (v1)

Sana: 2026-11-26 (yangilangan 2026-11-30: §6 `desktop.local.origins` brauzer siyosati izohi, §17 panel kaliti bo'lmagan mijoz doimiylari; yangilangan 2026-11-27 (5): xavfsizlik auditi kalitlari §15, `desktop.ak.sig_hashes` olib tashlandi). Holat: **v1 qoralama, normativ**. Egasi qarori: **hammasi paneldan, standart = ENG QATTIQ**.

## 1. Qoidalar

1. Har kalit mavjud registr naqshida e'lon qilinadi: bitta sinf `src/Modules/Desktop/DesktopLimits.php`, `Limit::group('Desktop: ...', 'limits_desktop', [...])`, `config/common/settings.php` ga bitta qator (src/Platform/Settings README uslubi). O'qish: `Limits::int/string/list` (har doim min..max ga qisiladi), sozlamalar ombori javob bermasa **build standarti** (hech qachon "tekshiruvsiz" emas).
2. Barcha `desktop.*` kalitlari `critical: true`, yumshatish yo'nalishi (`loosen`) belgilangan: yumshatish = superadmin + step-up + kritik audit + incident (mavjud qoida). Superadmin uchun qo'shimcha ogohlantirish/sabab so'ralmaydi (memory qarori: audit jim yoziladi).
3. "App" ustuni: qiymat imzolangan `config_doc.settings` orqali ilovaga yetkaziladi (`schemas/server-docs.json`). Server qiymatni baribir o'zi qo'llaydi; ilovadagi nusxa faqat xulq uchun.
4. O'zgarish ~2 s da barcha serverlarda (mavjud registr), ilovalarga WS `config` freymi bilan darhol (yangi `seq`).
5. **Protokol invariantlari panelda EMAS** (o'zgarsa protokol versiyasi o'zgaradi): kanonik JSON qoidasi, domen yorliqlari, imzo algoritmlari, `invalid_values`/`bogus_uuids`, fingerprint formulasi, reg_number formulasi, nonce o'lchamlari.
6. Mavjud kalitlar **takrorlanmaydi**: quyida "MAVJUD" deb belgilanganlar o'z joyida qoladi; desktop moduli ularni o'qiydi.
7. Panel qo'llanmasi har o'zgarishda yangilanadi (memory qarori).

Turlar: `int`, `bool`, `enum` (`loosen: 'order'` = variantlar eng qattiqdan yumshoqqa), `list` (`string_list`, `origin_list`, `host_list`; `loosen: 'grow'` = yangi element yumshatadi), `string` (`format` bilan).

## 2. Rejim va kirish

| Kalit | Tur | Standart | Diapazon / variantlar | Loosen | App | Tavsif |
|---|---|---|---|---|---|---|
| `vote.registry.computer_vote` (MAVJUD) | enum | **`desktop_app_required`** (hozirgi kod standarti `web`: o'zgartirish kerak) | `off`, `desktop_app_required`, `web` | order | - | kompyuterdan ovoz faqat ro'yxatdan o'tgan ilova orqali; brauzer qurilmasi rad |
| `VoteChannelPolicy.mobileAppOnly` (MAVJUD, `VoteChannelStore`) | rejim | **`app_only`** | `app_only`, `web`, `off` | order | - | telefon/planshet saytga kirsa ovoz mobil ilovaga yo'naltiriladi |
| `desktop.kill_switch` | bool | false | | down (o'chirish yumshatadi) | ha | yoqilsa hech qanday desktop amali yo'q (`desktop_disabled`, WS 4050); mavjud ovoz kill-switch'idan alohida |
| `desktop.tpm.policy` | enum | **`reject`** | v1: faqat `reject` | - | - | TPM 2.0 siz kompyuter rad. v1 da dasturiy kalit yo'li yo'q (`desktop_soft` proto v2 da bo'lishi mumkin) |
| `desktop.attestation.apple_se` | enum | **`reject`** | `reject`, `allow` | order | - | macOS App Attest (2026-11-27 (7), APPLE.md): `allow` = Apple Silicon + macOS 27+ + App Attest Mac lar `apple_se` bilan ro'yxatdan o'tadi; Team ID / imzo identifikatori / ildiz sozlanmagan bo'lsa baribir rad (`attestation_kind_unsupported`, `reason = apple_not_configured`). Qolgan kalitlar: §16 |
| `desktop.tpm.allow_virtual` | bool | **false** | | up | - | FAQAT DEV: virtual TPM (zanjirsiz MSFT EK) + VM belgilari rad sababi emas, ishonch `dev_virtual` (registr `vote.registry.max.dev_virtual`, standart 1), jurnal `register.dev_virtual_allowed`; prodda kod e'tiborsiz qoldiradi, preflight FAIL |
| `desktop.vm.policy` | enum | **`reject`** | `reject`, `flag` | order | - | VM/emulyator belgisi (CPUID hypervisor bit, SMBIOS VM vendor, virtual TPM) bo'lsa ro'yxat va ovoz rad |
| `desktop.cloud_asn.policy` | enum | **`reject`** | `reject`, `flag` | order | - | ulanish IP'si bulut/hosting ASN'idan bo'lsa rad |
| `desktop.cloud_asn.list` | list `string_list` | (bulut ASN ro'yxati, ops to'ldiradi) | <= 2000 | grow emas: **olib tashlash** yumshatadi | - | `AS<raqam>` |
| `desktop.os.allowed` | list `string_list` | `windows-10:19045`, `windows-11:22631`, `ubuntu:22.04`, `ubuntu:24.04`, `ubuntu:26.04` (egasi qarori 2026-12-11), `debian:12`, `kali:rolling`, `rhel:9` | <= 50 | grow | - | format: `windows-<10/11>:<minimal build>` (Windows 10 faqat 22H2 = 19045); Linux `<distro_id>:<VERSION_ID prefiksi>` (`rhel:9` = 9.x; `kali:rolling` = har qanday Kali). Ro'yxatda yo'q `ID` `platform.distro_id_like` (os-release `ID_LIKE`) so'zlari bo'yicha moslanadi (Rocky/Alma 9 -> `rhel:9`). macOS yo'q |
| `desktop.arch.allowed` | list `string_list` | `x64` | `x64`, `arm64` | grow | - | ARM64 PoC'dan keyin |

## 3. Ilova versiyasi

| Kalit | Tur | Standart | Diapazon | Loosen | App | Tavsif |
|---|---|---|---|---|---|---|
| `desktop.app.min_version` | string `semver` | `1.0.0` (har relizda ko'tariladi) | | pasaytirish yumshatadi | ha | undan past: `426 app_outdated`, WS 4026, ovoz yo'q |
| `desktop.app.force_update` | bool | **true** | | down | ha | `min_version` dan past ilova o'zini yangilaydi (rasmiy hostdan, imzolangan manifest) |
| `desktop.app.channels` | list `string_list` | `stable` | `stable`, `pilot` | grow | - | qabul qilinadigan kanallar |
| `desktop.download.host` | string `host` | rasmiy domen | | - | ha (manifest URL tekshiruvi) | o'rnatgich faqat shu hostdan |

### 3.1. Platformalar bo'yicha versiya siyosati (panel "Versiyalar" sahifasi)

Limit registrida emas (tuzilmali jadval): `desktop_versions` qatorlari, `/control/desktop/versions`. Qator yo'q = platforma rad (standart eng qattiq). Tahrirlash: `desktop.versions.manage` + step-up + audit; **yumshatish** (`min_version` yoki `recommended_version` ni pasaytirish, `force_update` ni o'chirish, versiyani blokdan chiqarish) faqat superadmin, kritik audit + incident. Qoidalar: PROTOCOL.md §4.3. Sahifada qurilmalar versiyalar bo'yicha statistikasi va "hozir yangilashga majburlash" (ulangan kompyuterlarga `update_required`).

## 4. Aloqa (presence)

| Kalit | Tur | Standart | Diapazon | Loosen | App | Tavsif |
|---|---|---|---|---|---|---|
| `desktop.hb.interval` | int, s | **15** | 5..120 | up | ha (`heartbeat_s`) | heartbeat oralig'i |
| `desktop.presence.ttl` | int, s | **35** | 10..300 | up | ha | heartbeat kelmasa presence o'chadigan vaqt; server `max(ttl, 2*interval+5)` qo'llaydi |
| `desktop.presence.grace` | int, s | **0** | 0..60 | up | ha (`offline_grace_s`) | uzilgandan keyin ovoz iste'moli uchun kechirim; 0 = darhol yopiladi |
| `desktop.hb.sign_every` | int | **1** | 1..20 | up | ha (`hb_sign_every`, ixtiyoriy; yo'q = 1) | har N-chi heartbeat imzolanadi; 1 = har biri |
| `desktop.clock.skew` | int, s | **30** | 10..300 | up | ha | `ts` oynasi |
| `desktop.ws.hello_timeout` | int, s | **10** | 3..30 | up | - | challenge'dan `hello` gacha |
| `desktop.gateway.config_check_ms` | int, ms | **2000** | 500..60000 | up | - | gateway (uzoq jarayon) shu oraliqda sozlamalar reviziyasini (`ConfigRevision`) tekshiradi; o'zgarsa barcha sozlamalarni qayta o'qiydi va config `seq` oshgan bo'lsa ulangan ilovalarga darhol `config {config}` kadrini yuboradi (2026-11-27). Kechikish <= shu oraliq + 2 s (APCu) |
| `desktop.tls.min_version` | enum | **`1.3`** | `1.3`, `1.2` | order | - | base_url edge'ining minimal TLS (REST va WS). Windows 10 SChannel'da TLS 1.3 yo'q: 1.3 da faqat Windows 11 ulanadi; 1.2 ga tushirish (faqat ECDHE + AEAD) = loosen |
| `desktop.tls.pins` | list `string_list` | (joriy + zaxira pin) | 2..6 | grow | ha (`tls_pins`) | config faqat qo'shadi, build pinlari qoladi |

## 5. Yuklash va ulash

| Kalit | Tur | Standart | Diapazon | Loosen | App | Tavsif |
|---|---|---|---|---|---|---|
| `desktop.download.token_ttl` | int, s | **900** | 60..3600 | up | - | user-bound bir martalik yuklash tokeni |
| `desktop.download.max_per_user_day` | int | **5** | 1..50 | up | - | |
| `desktop.link.ttl` | int, s | **60** | 15..300 | up | - | ulash challenge'i umri |
| `desktop.link.require_same_ip` | bool | **true** | | down | - | mahalliy port faqat sessiya bilan bir xil ommaviy manzildan ulangan kompyuterlarga beriladi; `false` bo'lsa `url_scheme` rejimi ham berilmaydi (PROTOCOL §4.4) |
| `desktop.link.url_scheme` (2026-11-27 (4)) | bool | **true** | | up | ha (`link_url_scheme` = shu VA `require_same_ip`) | `obvote://link` orqali server vositachiligidagi ulash (Safari, LNA/siyosat bloklagan brauzerlar; PROTOCOL §4.4, LOCAL-PORT §8). `false`: `site/link/begin` faqat `local_port` beradi, ilova `link_claim` yubormaydi (config), ochiq `url_scheme` linklari yoqiladi (keyingi da'vo `link_gone`) |

## 6. Mahalliy port (tasodifiy; faqat Origin allowlist)

| Kalit | Tur | Standart | Diapazon | Loosen | App | Tavsif |
|---|---|---|---|---|---|---|
| `desktop.local.origins` | list `origin_list` | `https://openbudget.uz`, `https://www.openbudget.uz` | <= 20 | grow | ha | aynan teng Origin. Ilova shu ro'yxatni Chromium brauzer **korporativ siyosatiga** ham yozadi (`LoopbackNetworkAllowedForUrls`, `LocalNetworkAccessAllowedForUrls`, `AutoLaunchProtocolsFromOrigins`; LOCAL-PORT §4.1: Windows HKLM, Linux root yordamchi, macOS statik/MDM), shuning uchun faqat **ishonchli `https` Origin'lar** qo'shiladi (siyosatga tushgan sayt brauzerda ruxsat so'ramasdan mahalliy portga ulanadi va `obvote://` ni so'rovsiz ochadi); brauzer menyusida "Tashkilot tomonidan boshqariladi" yozuvi chiqadi. Faqat shu kalit manba: boshqa joydan Origin qo'shilmaydi |

## 7. Attestatsiya (EK, AK, quote)

| Kalit | Tur | Standart | Diapazon | Loosen | App | Tavsif |
|---|---|---|---|---|---|---|
| `desktop.ek.roots` | list `string_list` | **bo'sh** (bo'sh = hech kim ro'yxatdan o'tmaydi; ishga tushirishdan oldin to'ldiriladi) | `^[0-9a-f]{64}$`, <= 100 | grow | - | ishonchli EK ildiz sertifikatlari, `SHA-256(DER)` |
| `desktop.ek.manufacturers` | list `string_list` | `IFX`, `STM`, `NTC`, `INTC`, `AMD` | <= 30 | grow | - | `tcg-at-tpmManufacturer` ID'lari; `MSFT` (Hyper-V vTPM va Pluton), swtpm, bulut vTPM kiritilmagan |
| `desktop.ek.fetch_hosts` | list `host_list` | Intel va AMD EK sertifikat xizmatlari hostlari [T] | <= 20 | grow | - | server EK leaf / oraliq / CRL ni faqat shu hostlardan oladi |
| `desktop.ek.intermediates` (2026-11-27) | list `x509_list` | **bo'sh** | base64 DER / PEM, CA:TRUE, <= 50 | - | - | oraliq sertifikatlar hovuzi, FAQAT yo'l qurish uchun (ishonch langari emas; zanjir baribir `desktop.ek.roots` ga yetishi shart) |
| `desktop.ek.aia_fetch` (2026-11-27) | bool | **`false`** | - | - | - | yetishmagan issuer'ni AIA caIssuers'dan faqat `desktop.ek.fetch_hosts` dan olish |
| `desktop.ek.aia_cache_ttl` (2026-11-27) | int, s | `2592000` | 3600..7776000 | - | - | AIA sertifikatlari kesh muddati |
| `desktop.ek.crl` | enum | **`require`** | `require`, `best_effort`, `off` | order | - | bekor qilish ro'yxati |
| `desktop.ek.expiry` | enum | **`strict`** | `strict`, `ignore_leaf` | order | - | zanjir muddati |
| ~~`desktop.ak.sig_hashes`~~ | - | **olib tashlandi** (2026-11-27 (5)) | - | - | - | AK sxemasi faqat RSASSA + SHA-256 (CRYPTO §5.3): algoritm protokol invarianti (§1-5), panelda emas. Windows ilovasi xom TPM2 yo'li bilan SHA-256 AK ishlatadi; SHA-1 (PCP AIK) = `ak_invalid`. Server kodida kalit qolgan bo'lsa yagona qiymat `sha256` |
| `desktop.ek.roca` (2026-11-27 (5)) | enum | **`reject`** | `reject`, `flag` | order | - | EK, AK, DSK modulusida ROCA (CVE-2017-15361) barmoq izi: `reject` = `tpm_untrusted` (`details.reason = roca`), `flag` = faqat jurnal |
| `desktop.quote.pcrs` | string `pcr_list` | `0,1,2,3,4,5,6,7` | 0..23 | kamaytirish yumshatadi | - | SHA-256 bank |
| `desktop.quote.on_vote` | bool | **true** | | down | - | har vote intent'ga AK quote |
| `desktop.crypto.allow_es256` | bool | **false** | | up | - | zaxira (v1 da ECC yo'q) |
| `desktop.reg.session_ttl` | int, s | **120** | 30..600 | up | - | `reg_session`, `nonce`, `secret` umri |

## 8. Drift

| Kalit | Tur | Standart | Diapazon | Loosen | App | Tavsif |
|---|---|---|---|---|---|---|
| `vote.registry.hard.desktop` (MAVJUD) | list | **`board, cpu, manufacturer, model, os, serial, sysdisk, tpm_mfr`** (hozirgi kod standarti `manufacturer, model, board, cpu, serial, os`: yangilash kerak) | komponent nomlari | olib tashlash yumshatadi | - | o'zgarishi hard drift bo'lgan komponentlar (INVENTORY §5) |
| `desktop.drift.soft` | list `string_list` | `bios, disk, gpu, net, os_build, ram, screen, tpm_fw, usb` | | - | - | o'zgarishi flag; ro'yxatlarda yo'q komponent = signal |
| `desktop.drift.hard_action` | enum | **`quarantine`** | `quarantine`, `flag` | order | - | hard drift harakati |
| `desktop.drift.hard_missing_action` | enum | **`signal`** | `quarantine`, `signal` | order | - | ma'lum hard qiymat hisobotda yo'q (o'qilmadi): `signal` = jurnal ogohlantirishi, `quarantine` = qattiq drift. 2026-11-27 dan `desktop.drift.hard_missing` o'rniga; server qoidasi: drift faqat ikki ma'lum qiymat farqi (null -> qiymat = birinchi kuzatuv, qiymat -> null = kuzatilmadi, o'chirilgan inventar bo'limi hisobga olinmaydi) |
| `desktop.drift.soft_burst` | int | **3** | 0..50 (0 = o'chiq) | up / 0 | - | 24 soatda shundan ko'p soft o'zgarish = karantin |
| `desktop.drift.clone_action` | enum | **`quarantine_both`** | `quarantine_both`, `quarantine_new`, `flag` | order | - | boshqa EK bilan bir xil `fp_hard` |
| `desktop.drift.fp_mismatch` | enum | **`reject`** | `reject`, `flag` | order | - | mijoz `fp` server hisobiga mos emas |

Har parametr bo'yicha harakat: komponentni `hard` yoki `soft` ro'yxatiga qo'yish yoki ikkalasidan ham olib tashlash (signal) orqali; harakat turi `hard_action`.

## 9. Ovoz

| Kalit | Tur | Standart | Diapazon | Loosen | App | Tavsif |
|---|---|---|---|---|---|---|
| Qurilma siyosati limiti (MAVJUD, `/control/vote/devices`) | int | **5** | | up | - | bitta qurilmadan mavsumda ovoz (`DeviceGuard`) |
| `vote.registry.max.desktop_attested` (MAVJUD) | int | **5** | 0..50 | up | - | trust darajasi bo'yicha qo'shimcha limit; kichigi qo'llanadi |
| `desktop.vote.offer_ttl` | int, s | **120** | 30..600 | up | ha (`vote_offer_ttl_s`) | taklif + intent token umri |
| `desktop.vote.path_ttl` | int, s | **180** | 60..600 | up | - | desktop kanalidagi vote path umri (umumiy `vote.paths.ttl` = 600 dan qisqa) |
| `desktop.vote.require_inventory_fresh` | bool | **true** | | down | - | intent `fp_all` oxirgi inventarga teng bo'lishi shart |

## 10. Inventar

| Kalit | Tur | Standart | Diapazon | Loosen | App | Tavsif |
|---|---|---|---|---|---|---|
| `desktop.inventory.gpu` / `.ram` / `.network` / `.lan` / `.displays` / `.peripherals` / `.ids` | bool (har biri) | **true** | | down | ha (`inventory`) | ixtiyoriy bo'limlarni yig'ish (to'liq inventar = eng qattiq); majburiy bo'limlar o'chirilmaydi |
| `desktop.inventory.interval` | int, s | **86400** | 3600..604800 | up | ha | davriy hisobot |
| `desktop.inventory.max_bytes` | int | 65536 | 16384..262144 | up | - | kanonik inventar hajmi |
| `desktop.inventory.raw_serials` | enum | **`off`** (V1: faqat xesh) | v1: faqat `off` | - | - | V2 (shifrlangan xom seriyalar) uchun band; yurist tasdig'i kerak |

## 11. Saqlash muddatlari (kun)

| Kalit | Standart | Diapazon | Tavsif |
|---|---|---|---|
| `desktop.retention.lan_ip_days` | 30 | 1..365 | xom ichki IP; keyin `/24` + xesh |
| `desktop.retention.public_ip_days` | 365 | 30..1095 | chiqish IP, ASN, ulanish jurnali |
| `desktop.retention.inventory_days` | 730 | 180..1825 | inventar tarixi (mavsum + 1 yil) |
| `desktop.retention.downloads_days` | 730 | 90..1825 | yuklash reyestri |
| `desktop.retention.sessions_days` | 365 | 30..1095 | WS ulanish/uzilish jurnali (ovoz mazmunisiz) |

Saqlash muddatlarida "loosen" yo'q (maxfiylik va audit muvozanati), lekin hammasi `critical` (audit). Registr qatori va jurnali o'zgarmas (muddatsiz).

## 12. Rate limitlar

| Kalit | Standart | Diapazon | Loosen |
|---|---|---|---|
| `desktop.rate.register_ip_hour` | 10 | 1..1000 | up |
| `desktop.rate.register_asn_hour` | 500 | 10..100000 | up |
| `desktop.rate.register_ek_day` | 5 | 1..100 | up |
| `desktop.rate.ws_connect_device_min` | 6 | 1..60 | up |
| `desktop.rate.request_device_min` | 60 | 10..600 | up |
| `desktop.rate.intent_device_min` | 10 | 1..60 | up |
| `desktop.rate.download_ip_hour` | 20 | 1..1000 | up |
| `desktop.rate.link_user_min` | 12 | 1..120 | up |
| `desktop.rate.link_status_user_min` (2026-11-27 (4)) | 90 | 30..600 | up |
| `desktop.rate.link_claim_device_min` (2026-11-27 (4)) | 6 | 1..60 | up |

## 13. `DesktopLimits.php` uchun namuna (shakl)

```php
Limit::group('Desktop: presence', 'limits_desktop', [
    'desktop.hb.interval' => Limit::int(15, 5, 120, 'Heartbeat interval', unit: 's', loosen: 'up', critical: true,
        desc: 'The app sends a signed heartbeat this often over the WebSocket.'),
    'desktop.presence.grace' => Limit::int(0, 0, 60, 'Offline grace for the vote', unit: 's', loosen: 'up', critical: true,
        desc: '0: a vote path is refused the moment the app is offline.'),
]),
Limit::group('Desktop: attestation', 'limits_desktop', [
    'desktop.vm.policy' => Limit::enum('reject', ['reject', 'flag'], 'Virtual machines', loosen: 'order', critical: true),
    'desktop.local.origins' => Limit::list(['https://openbudget.uz', 'https://www.openbudget.uz'], 'origin_list', 'Sites allowed on the local port', loosen: 'grow', critical: true, maxItems: 20),
]),
```

Yangi `format`/`schema` qiymatlari (`semver`, `port_range`, `pcr_list`, `host`) `LimitRules` ga qo'shilishi kerak (kod ishi, bu spetsifikatsiyada emas).

## 14. Buzishga qarshi himoya (2026-11-27, TAMPER.md)

Har signal uchun harakat: `desktop.tamper.<signal>`, enum `quarantine | block_vote | flag | ignore` (`loosen: order`, eng qattiqdan yumshoqqa), `critical`. Harakat ma'nosi TAMPER.md §5.

| Kalit | Standart | Kalit | Standart |
|---|---|---|---|
| `desktop.tamper.debugger` | **quarantine** | `desktop.tamper.report_missing` | **block_vote** |
| `desktop.tamper.hook` | **quarantine** | `desktop.tamper.bin_unknown` | **block_vote** |
| `desktop.tamper.preload` | **block_vote** | `desktop.tamper.code_sig` | **block_vote** |
| `desktop.tamper.remote_session` | **block_vote** | `desktop.tamper.injected_module` | **block_vote** |
| `desktop.tamper.remote_control` | **block_vote** | `desktop.tamper.unknown_flag` | **block_vote** |
| `desktop.tamper.automation_tool` | **block_vote** | `desktop.tamper.hb_rhythm` | **block_vote** |
| `desktop.tamper.injected_input` | **block_vote** | `desktop.tamper.vote_speed` | **block_vote** |
| `desktop.tamper.bin_location` | **block_vote** | `desktop.tamper.vote_rhythm` | **block_vote** |

| Kalit | Tur | Standart | Diapazon | Loosen | App | Tavsif |
|---|---|---|---|---|---|---|
| `desktop.tamper.block_hold` | int, s | **3600** | 0..86400 | down | - | `block_vote` signalidan keyin qurilma shuncha vaqt ovozga yaroqsiz (signal takrorlansa yangilanadi) |
| `desktop.tamper.signers` | list `string_list` | **bo'sh** (= hech bir Windows ilovasi o'tmaydi) | `^[0-9a-f]{64}$`, <= 10 | grow | ha (`code_signers`) | rasmiy Authenticode leaf sertifikatlari SHA-256 (EV, vazirlik nomida) |
| `desktop.tamper.dev_signing` | enum | **`reject`** | `reject`, `allow` | order | - | `untrusted_root` (dev o'z-imzo) faqat dev/test serverda `allow` |
| `desktop.tamper.modules_allowed` | list `string_list` | **bo'sh** | <= 200 | grow | - | ilova jarayoniga yuklanishi ruxsat etilgan begona modullar (antivirus, IME) fayl nomi, kichik harf |
| `desktop.anomaly.hb_window` | int | **20** | 10..200 | up | - | heartbeat ritmi oynasi (oraliqlar soni) |
| `desktop.anomaly.hb_min_jitter_ms` | int, ms | **150** | 0..5000 (0 = o'chiq) | down | - | oraliqlar og'ishi shundan kichik = `hb_rhythm` |
| `desktop.anomaly.min_confirm_ms` | int, ms | **0** (o'chiq: ilova o'zi imzolaydi, oynada odam yo'q) | 0..30000 | down | - | offer'dan intentgacha shundan tez = `vote_speed` |
| `desktop.anomaly.confirm_rhythm_ms` | int, ms | **0** (o'chiq) | 0..5000 (0 = o'chiq) | down | - | oxirgi 3-5 tasdiq vaqti og'ishi shundan kichik = `vote_rhythm` |
| `desktop.anomaly.ip_devices_hour` | int | **10** | 1..10000 | up | - | bir IP'dan soatiga intent yuborgan turli kompyuterlar |
| `desktop.anomaly.ip_intents_min` | int | **5** | 1..1000 | up | - | bir IP'dan daqiqasiga intentlar |
| `desktop.anomaly.asn_intents_min` | int | **600** | 10..100000 | up | - | bir ASN'dan daqiqasiga intentlar (ASN ma'lum bo'lsa) |
| `desktop.client.base_url` | string `https_base` | bo'sh | <= 300 | - (kritik) | ha (`base.url`) | ilovaning bitta bazaviy manzili (PROTOCOL §2.4) |
| `desktop.client.allow_http` | bool | **false** | | up | - | http:// base (faqat dev/LAN; prodda server e'lon qilmaydi) |
| `desktop.client.base_url_allowed_hosts` | list `host_list` | bo'sh | <= 20 | grow | - | base uchun ruxsat etilgan hostlar (prodda bo'sh = e'lon qilinmaydi) |
| `desktop.client.base_pins` | list `string_list` | bo'sh | 2..6 | grow | ha (`base.pins`) | base SPKI pinlari (joriy + zaxira) |
| `desktop.client.base_url_next` / `base_pins_next` / `base_next_not_before` | string / list / int (s) | bo'sh / bo'sh / 0 | | - | ha (`base.next`) | ko'chish bosqichi (manzil, pinlar, boshlanish vaqti) |
| `desktop.consent.mode` | enum | **`site`** | `app_full`, `app_short`, `site`, `off` | order (o'ngga = loosen) | ha (`consent.mode`) | rozilik qayerda olinadi (PROTOCOL §2.5) |
| `desktop.consent.version` | string | `2026-11-27` | `YYYY-MM-DD[.n]` | - | ha (`consent.version`) | matn versiyasi (oshirilsa hamma qayta so'raladi) |
| `desktop.consent.short.<til>` / `desktop.consent.full.<til>` | string (5 til) | yuridik qoralama | 400 / 4000 | - | - | qisqa jumla va to'liq matn (yurist tasdiqlaydi) |

Ruxsat etilgan binar xeshlari limit registrida emas: `desktop_release_bins` jadvali, panel "Versiyalar" sahifasidagi "Ruxsat etilgan binar xeshlari" bo'limi (`desktop.versions.manage` + step-up; qo'shish = yumshatish emas, bekor qilish = qattiqlashtirish; har amal audit). Hodisalar: `/control/desktop/tamper`.

## 15. Xavfsizlik auditi kalitlari (2026-11-27 (5), `ob-docs/xavfsizlik/desktop/04` §4, spec patch S-11)

Hammasi `critical: true`, standart kodda (eng qattiq, o'tish davri istisnolari izohda), panelda o'zgaradi; yumshatish = superadmin + step-up + kritik audit + incident (§1-2). "App" = imzolangan `config_doc.settings` ga chiqadimi.

| Kalit | Tur | Standart | Diapazon / variantlar | Loosen | App | Tavsif |
|---|---|---|---|---|---|---|
| `desktop.vote.require_entry` | bool | **true** | | down | - | `desktop/start` va vote path oldidan `VoteEntry::opened(session, initiative, browser_device)` shart; yo'q = `403 entry_required` (v1 va v2) |
| `desktop.vote.accounts_per_device_season` | int | **5** (egasi qarori 2026-11-28) | 1..10 | up | - | bitta kompyuterga mavsumda bog'lanadigan turli hisoblar (`desktop_device_accounts`, hisob xeshi; tashabbus saqlanmaydi); oshsa `link/finish`, `link_claim`, `desktop/start` rad: `409 device_account_limit` (CONFORMANCE E16, E22). Server kaliti `vote.registry.max.desktop_attested` (alias, alohida qiymat yo'q); Mac: `desktop.apple.device_quota` = `vote.registry.max.apple_se` |
| `desktop.vote.offer_ttl` (MAVJUD, §9) | int, s | 120 (**60 tavsiya**) | 30..600 | up | ha | v1 taklif umri; v2 da `desktop.v2.offer_ttl` ishlatiladi. Standart qiymat o'zgartirilmadi (egasi qarori): 60 ga tushirish qattiqlashtirish |
| `desktop.vote.app_confirm` | bool | **false** (egasi qarori 2026-11-28: ilova tasdiqsiz, oynasiz imzolaydi) | - | on -> off = yumshatish | ha (`app_confirm`) | true bo'lsa ilova vote-intent'dan oldin qisqa tasdiq oynasini ko'rsatadi (kelajak uchun; hozirgi ilovalar maydonni e'tiborsiz qoldiradi va tasdiqsiz ishlaydi) |
| `desktop.vote.user_presence` | enum | **`none`** (egasi qarori kutilmoqda) | `none`, `click`, `hello` | order (`hello` -> `click` -> `none` = yumshatish) | ha (`user_presence`) | v2 intentdan oldin inson harakati: `click` = tray'da bosish, `hello` = Windows Hello / OS foydalanuvchi tekshiruvi; `intent.presence` |
| `desktop.update.rollout_percent` (versiya qatorida, `desktop_versions`) | int | **0** (yangi versiya) | 0..100 | - | - (`dk-rollout-2.percent`) | avtomatik yangilanish tarqatish foizi (bucket, PROTOCOL §4.5) |
| `desktop.update.halted` (versiya qatorida) | bool | false | | - | - (`dk-rollout-2.halted`) | yangilanishni to'xtatish |
| `desktop.update.krl` (2026-12-12) | string (dk-krl-2 JSON) | **bo'sh** (= e'lon qilinmaydi) | <= 16384, `server-docs#krl`, `iss` = ROOT; prodda `MKdev-` = e'lon qilinmaydi + preflight FAIL | - (kritik) | `GET /api/desktop/v2/krl` | ROOT bilan oflayn imzolangan bekor qilingan kalitlar ro'yxati (ochiq ma'lumot); server imzoni tekshirmaydi, ilovalar tekshiradi (E-KC-1/2/6) |
| `desktop.rate.update_check_device_hour` | int | **12** | 1..120 | up | - | `update/check` qurilma bo'yicha |
| `desktop.rate.update_file_device_day` | int | **3** | 1..20 | up | - | `update/file/{token}` qurilma bo'yicha |
| `desktop.tamper.register_policy` | enum | **`flag`** (v1 o'tish davri: eski ilovalar `app_attest` yubormaydi), v2 ilovalar bilan **`reject`** | `reject`, `flag` | order | - | ro'yxatda noma'lum binar / imzolovchi / `app_attest` yo'q (TAMPER §4) |
| `desktop.tamper.blocked_signers` | list `string_list` | bo'sh | `^[0-9a-f]{40,64}$`, <= 50 | olib tashlash yumshatadi | - | bloklangan Authenticode leaf SHA-256 / GPG barmoq izlari: rad + karantin |
| `desktop.tamper.pcr_changed` | enum | **`flag`** | `quarantine`, `block_vote`, `flag`, `ignore` | order | - | PCR0/PCR7 bazaviy qiymatdan farq qilsa (TAMPER §4) |
| `desktop.anomaly.new_account_gap_s` | int, s | **86400** | 0..2592000 | down | - | bir kompyuterga yangi hisob bog'lanishlari orasidagi minimal vaqt; tezroq = signal |
| `desktop.asn.db_max_age_days` | int | **14** | 1..90 | up | - | ASN bazasi shundan eski bo'lsa preflight WARN va panel ogohlantirishi |
| `desktop.protocol.min_version` | int | **1** (o'tish davri; prod go-live v2 bilan: samarali 2, preflight) | 1..2 | down | ha (`protocol.min` = samarali minimum) | server qabul qiladigan eng past protokol (PROTOCOL §11) |
| `desktop.protocol.max_version` | int | **2** | 1..2 | down (1 = v2 "kill switch") | ha (`protocol.max`) | server taklif qiladigan eng yuqori protokol |
| `desktop.protocol.v1_sunset` | int, ms | **0** (= yo'q) | 0 yoki kelajak sana | kechiktirish / 0 ga qaytarish | ha (`protocol.sunset`, faqat > 0) | shu vaqtdan keyin samarali `min = 2` |
| `desktop.protocol.sunset_warn_days` | int | **14** | 1..90 | - | - (`hb_ack.proto_warn`) | sunset'dan oldin v1 ilovalarga ogohlantirish |
| `desktop.v2.srv_key_days` | int | **14** | 7..30 | up | - | ONLINE `srv` kalit sertifikati umri (CRYPTO-v2 §3) |
| `desktop.v2.offer_ttl` | int, s | **60** | 30..120 | up | - (offer `exp - iat`) | v2 ovoz taklifi umri |
| `desktop.v2.rekey_s` | int, s | **600** | 60..3600 | up | - (`ready.rekey_s`) | sessiya kalitini yangilash oralig'i |
| `desktop.v2.session_max_s` | int, s | **21600** | 3600..86400 | up | - | v2 sessiya maksimal umri (keyin to'liq qayta handshake) |

Preflight (prod, server ishi, 04 P0-5): samarali `desktop.protocol.min_version < 2` (v2 chiqqandan keyin), `MKdev-*` kalit yoki `env = dev` kcert yuklangan, `DESKTOP_REL_SEED` serverda bor = FAIL.

## 16. macOS (App Attest) va `obvote://` ulash (2026-11-27 (7), server qo'llagan)

| Kalit | Tur | Standart | Qiymatlar | Yumshatish | Ilovaga | Ma'nosi |
|---|---|---|---|---|---|---|
| `desktop.apple.environment` | enum | **`production`** | `production`, `development` | order | - | AAGUID `appattest` / `appattestdevelop` + sandbox `appattestsandbox` (2026-12-12); prodda `development` = preflight FAIL |
| `desktop.apple.team_id` | string(10) | `""` | `[A-Z0-9]{10}` | - | - | bo'sh = macOS yopiq |
| `desktop.apple.bundle_id` | string | `""` | imzo identifikatori | - | - | RP ID = `<team_id>.<bundle_id>` |
| `desktop.apple.root_pem` | string | `src/Modules/Desktop/resources/apple-roots/Apple_App_Attestation_Root_CA.pem` | .pem yo'li yoki PEM matni | - | - | o'qilmasa macOS yopiq (`not_configured`) |
| `desktop.apple.root_sha256` | string | `1cb9823b…c932` | 64 hex yoki bo'sh | - | - | ildiz DER pini |
| `desktop.apple.acl_policy` | enum | **`strict`** | `strict`, `flag` | order | - | aclBlob SIP + Full Security; `flag` = qabul + karantin |
| `desktop.apple.validation_categories` | list | **`[6]`** | 1..10 | grow | - | 6 = Developer ID, 4 = Mac App Store, 2 = TestFlight, 3 = development (staging). **Prodda faqat 2/4/6 qabul qilinadi**, qolgani (3, 7 local signing...) e'tiborsiz (2026-12-11) |
| `desktop.apple.min_bundle_version` | string | `""` | | - | - | bo'sh = tekshirilmaydi |
| `desktop.apple.min_os` | string | **`27.0`** | >= 14.0 (server qavati) | - | - | `apple_os_too_old`; egasi qarori: macOS 15 Mac'lar ishlashi kerak, demo panelida 15.0 (App Attest qaysi versiyadan ishlashi jonli sinovda tasdiqlanadi) |
| `desktop.apple.assert_every` | int | **1** | 1..20 | up | - | har N-chi imzolangan hb da assertion |
| `desktop.apple.counter_window` | int | **0** | 0..16 | up | - | 0 = qat'iy CAS; N > 0 faqat yangi bir martalik server nonce bilan |
| `vote.registry.max.apple_se` | int | **2** | 0..50 | up | - | Mac uchun mavsumdagi ovozlar (registr) |
| `vote.registry.max.dev_virtual` | int | **1** | 0..5 | up | - | FAQAT DEV: virtual TPM kompyuter |
| `desktop.link.url_scheme` | bool | **false** | | up | `settings.link_url_scheme` | `obvote://` ulash; faqat `require_same_ip = true` VA shlyuz `link_claim` ni qabul qilsa beriladi |
| `desktop.rate.link_status_user_min` | int | **60** | 10..240 | up | - | `site/link/status` (bir kishi, daqiqa) |
| `desktop.rate.link_claim_device_min` | int | **6** | 1..60 | up | - | `link_claim` (bir kompyuter, daqiqa) |

## 17. Panel kaliti BO'LMAGAN mijoz doimiylari (2026-11-30; ochiq savol)

Quyidagilar mijoz kodidagi doimiylar (Windows 1.0.4-1.0.15 amaldagi xulqi; Linux/macOS ham shuni bajaradi) va `config_doc.settings` orqali yetkazilmaydi. §1 qoida 1 ("hammasi paneldan") bilan ziddiyat: panelga o'tkazish-o'tkazmaslik **egasi qarori kutilmoqda** (README ochiq savol 12). Panelga o'tsa kalit nomlari shu jadvalga qo'shiladi; hozircha qiymatlarni o'zgartirish = ilova relizi.

| Doimiy | Qiymat | Manba (spec) | Nega kodda |
|---|---|---|---|
| Ruxsat etilgan brauzerlar ro'yxati va imzolovchi/Team ID/yo'l qoidasi | Chrome, Edge, Firefox, Brave, Opera, Vivaldi, Yandex (Windows jadvali: `client-rules.json`) | LOCAL-PORT §3.1 | ilova xavfsizlik chegarasi: soxta config ro'yxatni kengaytirib begona jarayonga yo'l ochmasligi uchun (imzolangan config buzilsa ham) |
| Ro'yxat 4xx dan keyingi eng kam kutish | 300 s | PROTOCOL §2.7.2 | server limiti (`register_*`) bilan juftlik; panel `desktop.rate.register_*` ni o'zgartirsa moslash kerak bo'lishi mumkin |
| `Retry-After` chegarasi / jitter | 3600 s / +0..20% | PROTOCOL §2.7.1 | |
| `registration_paused` kutish oralig'i | 15 daqiqa..6 soat | PROTOCOL §2.7.3 | |
| Config'ni oldindan yangilash | `expires_at` ga < 3 soat, tekshiruv har 5 daqiqa | PROTOCOL §2.7.5 | server `config` muddati bilan bog'liq (config TTL panel kalitida emas) |
| Intent qayta yuborish | <= 2 marta, 300 / 1000 ms | PROTOCOL §2.7.6 | |
