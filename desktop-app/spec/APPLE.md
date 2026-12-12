# APPLE: macOS ilovasi uchun protokol qo'shimchasi (App Attest, `apple_se`), v1

Sana: 2026-11-27. Holat: **v1 qoralama, normativ** (PROTOCOL.md / CRYPTO.md ga qo'shimcha; ular bilan zid kelgan joyda macOS uchun shu hujjat ustun). Server implementatsiyasi: `src/Modules/Desktop/Apple/`, `RegistrationService` ga ulangan (2026-12-02 holati: `begin`/`finish` ichida `apple_se` tarmog'i — `beginApple`/`finishApple`, `AppleAttestationVerifier`, bitta App Attest kaliti = bitta kompyuter (`key_reused`), `desktop_keys` es256 counter 0, jurnal `register.apple_se`; ulash tartibi: `src/Modules/Desktop/Apple/INTEGRATION.md`). Vektorlar: `test-vectors/apple.json` (`tools/gen_apple_vectors.mjs`, deterministik). Tahlil asosi: `desktop-app/docs/09-MACOS-TAHLIL.md`.

Belgilar: **SHART** / **TAQIQ** / **TAVSIYA** (CRYPTO.md bilan bir xil). **[F]** = Apple rasmiy hujjati shu seansda o'qilgan; **[F-2]** = forum/ikkilamchi; **[T]** = taxmin, PoC'da tekshiriladi.

## 1. Egasi qarorlari (kirish shartlari)

| # | Qaror |
|---|---|
| Q1 | `apple_se` ishonch darajasi = **Apple Silicon + macOS 27 yoki yangi + App Attest + seriya/UUID xeshi** |
| Q2 | **Rad**: Intel Mac (T2 ham), virtual mashina, SIP o'chiq, Reduced/Permissive Security, Rosetta ostida ishlash |
| Q3 | Telefon tasdig'i **yo'q** (PROTOCOL §2.6 bilan bir xil) |
| Q4 | Safari: `ws://127.0.0.1` ishlamaydi, shuning uchun macOS'da ulash **server orqali** `obvote://` havolasi bilan (alohida spec, §11) |
| Q5 | Apple Developer hisobi bor; **Team ID keyin beriladi** (`desktop.apple.team_id`). Team ID o'zgarsa barcha macOS kalitlari yangidan attestatsiya qilinadi (reg o'zgarmaydi, §5) |
| Q6 | Panel standarti eng qattiq: `desktop.attestation.apple_se = reject` (yoqish = yumshatish: superadmin + step-up + audit) |

## 2. Ishonch modeli (qisqa)

TPM'da qurilma = EK (ishlab chiqaruvchi zanjiri). macOS'da Apple qurilma identifikatorini **bermaydi** [F]; o'rniga:

1. **App Attest attestatsiyasi** (Apple serveri imzolagan `credCert`, Apple App Attestation Root CA'ga zanjir): kalit haqiqiy Apple qurilmasining Secure Enclave'ida, bizning imzolangan o'zgartirilmagan ilovamiz (RP ID = Team ID + imzo identifikatori) ichida yaratilgan; macOS'da kalit siyosati **SIP + Full Security** ga bog'langan (`aclBlob`, §6.1 #6) [F].
2. **Seriya + UUID xeshi** shu attestatsiyalangan so'rovning `clientData` ichida keladi: qurilma ID (reg) qayta o'rnatishdan omon qoladi (§5).
3. **Secure Enclave DSK** (CryptoKit `SecureEnclave.P256.Signing`, ES256): mavjud protokoldagi DSK rolini bajaradi (so'rov, `hello`, `hb`, intent, ulash imzosi). U attestatsiya `clientData`'sida nomlanadi = App Attest kalitiga bog'lanadi.
4. **Har muhim freymda App Attest assertion**: o'sha DSK imzolagan baytlar ustida, `counter` monoton (replay va kalit nusxasi himoyasi).

Qoldiq xavf (09 §2.5): macOS yadro 0-day, Apple xizmatiga bog'liqlik (faqat ro'yxat vaqtida; assertion lokal tekshiriladi), haqiqiy Mac fermalari (kvota 2, tamper/anomaliya qoidalari).

## 3. Kodlash

- base64url paddingsiz (CRYPTO §3). Maydon nomlaridagi `_b64` qo'shimchasi tarixiy: qiymat **base64url** (qat'iy decoder).
- Attestation va assertion obyektlari Apple bergan **CBOR** baytlari, o'zgartirilmasdan yuboriladi.
- ES256 imzolar (DSK): **xom `r || s`, 64 bayt** (CryptoKit `rawRepresentation`), base64url (86 belgi). App Attest assertion ichidagi imzo esa Apple'ning DER ECDSA'si (o'zgartirilmaydi).
- Domen ajratish: `M(label, doc)` (CRYPTO §2.4). Yangi yorliqlar: `ob.dk.apple.attest.v1` (attestatsiya clientData), `ob.dk.apple.dsk.v1` (DSK egalik isboti).

### 3.1. Qat'iy CBOR (server SHART, mijoz TAVSIYA)

| Qoida | Buzilsa (`apple.json -> cbor.cases[].error`) |
|---|---|
| Faqat aniq uzunlik (definite); indefinite / `break` | `indefinite` |
| Butun son PHP int64 oralig'ida | `int_range` |
| Matn = to'g'ri UTF-8 | `bad_utf8` |
| Map kaliti faqat int yoki matn; takror kalit yo'q | `bad_key`, `dup_key` |
| Major 7: faqat `false`/`true`/`null`; float yo'q; `undefined` va boshqa simple yo'q | `float`, `simple` |
| Teglar (major 6) yo'q; additional info 28-30 | `tag`, `reserved` |
| Chuqurlik <= 8 (skalyar 7 ta massiv ichida = 8), konteynerda <= 256 element, hujjatda <= 4096 element, kirish <= 64 KiB (attestatsiya 32 KiB, assertion 4 KiB) | `too_deep`, `too_many`, `too_large` |
| Har uzunlik o'qishdan **oldin** qolgan baytlar bilan solishtiriladi | `truncated` |
| To'liq hujjatdan keyin bayt qolmaydi | `trailing` |
| Minimal uzunlik kodlash talab **qilinmaydi** (Apple encoderi kanonik deb hujjatlanmagan) | - |

## 4. Ro'yxat ketma-ketligi (macOS)

### 4.1. Ilova tomonida oldindan

1. `DCAppAttestService.shared.isSupported` (faqat macOS 27+, to'liq ilova jarayoni, foydalanuvchi konteksti [F-2]). `false` = `UNSUPPORTED` holati, serverga hech narsa yuborilmaydi.
2. Posture signallari (§4.2 `posture`) yig'iladi; ilova o'zi ham rad qiladi (Intel/Rosetta/VM/SIP), lekin **qaror serverda**.
3. App Attest kaliti: `generateKey` -> `keyId` (Keychain'da saqlanadi; Apple: "har foydalanuvchi va qurilma uchun bitta kalit").
4. DSK: `SecureEnclave.P256.Signing.PrivateKey()` (data-protection keychain, eksport qilinmaydi); `dsk_spki` = uning SubjectPublicKeyInfo DER (91 bayt).
5. `serial_hash = H("system.serial", "serial", IOPlatformSerialNumber)`, `uuid_hash = H("firmware.smbios_uuid", "uuid", IOPlatformUUID)` (INVENTORY §4.4; inventardagi `system.serial_h` / `firmware.smbios_uuid_h` bilan **bir xil** qiymat).

### 4.2. `POST /api/desktop/v1/register/begin`

So'rov PROTOCOL §4 dagidek (`proto`, `install_id`, `app` (`platform = "macos"`, `arch = "arm64"`), `inventory`, `fp`, `consent?`), faqat `attestation`:

```json
"attestation": {
  "kind": "apple_se",
  "apple_se": {
    "dsk_spki": "<base64url P-256 SPKI DER>",
    "hw_model": "Mac15,12",
    "os": "27.1",
    "arch": "arm64",
    "posture": { "sip": true, "security": "full", "vmm": false, "translated": false }
  }
}
```

| Maydon | Manba (ilova) | Qoida |
|---|---|---|
| `hw_model` | `sysctl hw.model` | `^[A-Za-z]{2,20}[0-9]{1,3},[0-9]{1,3}$` |
| `os` | `ProcessInfo.operatingSystemVersion` | `NN.N[.N]` |
| `arch` | `uname -m` / native arch | `arm64` |
| `posture.sip` | `csrutil status` ekvivalenti (`csr_get_active_config`) [T] | `true` |
| `posture.security` | Startup Security (LocalPolicy) [T] | `full` / `reduced` / `permissive` |
| `posture.vmm` | `sysctl kern.hv_vmm_present` | `false` |
| `posture.translated` | `sysctl sysctl.proc_translated` | `false` |

Transport xatolari (tana kanonik JSON emas = `bad_canonical`, tana hajmi chegarasi, PROTOCOL §2.3) so'rov tanasini o'qish bosqichida, har qanday endpoint tekshiruvidan **oldin** qaytadi; quyidagi tartib ulardan keyingi tekshiruvlarga tegishli.

Server tekshiruvi (birinchi rad bilan to'xtaydi): `desktop.attestation.apple_se = allow` va `desktop.apple.*` sozlangan (aks holda `attestation_kind_unsupported`); sxema; versiya siyosati (`macos/arm64`); rate limit; **posture** (`AppleDeviceIdentity::checkPosture`): VM -> `apple_vm`; `arch != arm64` / Rosetta / ma'lum Intel model -> `apple_unsupported_hw`; SIP yoki xavfsizlik rejimi -> `apple_sip_off`; `os < desktop.apple.min_os` -> `apple_os_too_old` (`details.min_os`); `dsk_spki` kanonik P-256 SPKI (aks holda `apple_attest_invalid`/`dsk`); inventar + `fp` (mavjud qoidalar). Posture o'z-o'zidan isbot emas: soxta mijoz yolg'on yozishi mumkin, **isbot = attestatsiya** (aclBlob, RP ID, Apple zanjiri).

Javob (`begin_response`, macOS varianti; TPM maydonlari yo'q):

```json
{ "data": { "reg_session": "<16 B>", "nonce": "<32 B>", "expires_in": 120, "server_time": 1795780800000, "kind": "apple_se" } }
```

### 4.3. Ilova: attestatsiya

```
clientData     = M("ob.dk.apple.attest.v1", {
                   "dsk": hex(SHA-256(dsk_spki DER)), "hw_model", "inv": hex(SHA-256(OB-CJ1(inventory))), "key_id": base64url(keyId),
                   "nonce": <begin nonce>, "os", "reg_session", "serial_hash", "uuid_hash" })
clientDataHash = SHA-256(clientData)
attestation    = DCAppAttestService.attestKey(keyId, clientDataHash)
dsk_sig        = ES256_DSK( M("ob.dk.apple.dsk.v1", {"key_id": base64url(keyId), "nonce", "reg_session"}) )     ; xom r||s
```

`attestKey` `serverUnavailable` qaytarsa ilova keyinroq **shu kalit** bilan qayta urinadi; boshqa xatoda kalitni tashlab yangisini yaratadi (Apple) [F].

### 4.4. `POST /api/desktop/v1/register/finish`

```json
{ "reg_session": "...", "apple_se": {
    "attestation_b64": "<base64url CBOR>", "key_id_b64": "<base64url 32 B>",
    "serial_hash": "<hex64>", "uuid_hash": "<hex64>", "hw_model": "Mac15,12", "os": "27.1",
    "dsk_sig": "<base64url 64 B>" } }
```

Server (`AppleRegistration::finish`, birinchi rad bilan to'xtaydi):

1. Sessiya bir martalik (`reg_session_gone`).
2. `hw_model`, `os` = begin'dagi (aks holda `apple_attest_invalid`/`binding`).
3. `serial_hash`, `uuid_hash` = 64 hex; begin inventaridagi `system.serial_h`/`firmware.smbios_uuid_h` berilgan bo'lsa ular bilan teng (`identity`).
4. `clientData` ni **server o'zi** quradi (sessiyadagi nonce, reg_session, DSK xeshi, inventar xeshi + finish maydonlari) va attestatsiyani §6.1 bo'yicha tekshiradi.
5. `dsk_sig` (ES256, begin'dagi DSK) (`dsk`).
6. `reg_source = AppleDeviceIdentity::regSource(serial_hash, uuid_hash)` -> `RegistryPort::deviceIdOf(reg_source)` (EK xeshi o'rnida); `revoked`/`blocked` holat qayta o'rnatishdan keyin ham saqlanadi.
7. Registr: kanal `desktop`, ishonch `apple_se` (kvota `desktop.apple.device_quota`, standart 2); `desktop_keys` ga App Attest ochiq kaliti (PEM), `key_id`, `counter = 0`, receipt, DSK SPKI (`alg = es256`); javob `finish_response` (`trust_level = "apple_se"`).

Bir `key_id` boshqa qurilmaga allaqachon bog'langan bo'lsa rad (Apple: "public key boshqa foydalanuvchiga bog'lanmaganini tekshiring") [F] - INTEGRATION 4-qadam.

### 4.7. Mac App Store yig'masi (`apple_se.channel = "store"`, egasi qarori 2026-12-09)

**Nima uchun.** App Store qoidalari (5.1.1, 5.1.2) va privacy talablari doimiy apparat identifikatorini (seriya, platforma UUID, disk/MAC/USB/displey seriyasi xeshi) yig'ishni taqiqlashi mumkin. Shuning uchun Store yig'masi **hech qanday apparat identifikatorini o'qimaydi va yubormaydi**. Developer ID (`.pkg`) yig'masi o'zgarmaydi (§4.1-4.4, §5).

**Identifikatsiya:**
- Kompyuter = attestatsiyadan o'tgan App Attest kaliti:
  ```
  reg_source = hex(SHA-256("reg1|desktop|mac-store|" + hex(key_id)))
  ```
- Qayta o'rnatish yangi kalit beradi, ya'ni yangi reg. Qayta o'rnatishdan keyin saqlanadigan yagona narsa Apple **DeviceCheck**: qurilma va jamoa (Team) uchun 2 bit, Apple serverida saqlanadi.
  - `bit0` = bu Mac ilova bilan avval ro'yxatdan o'tgan. Har Store ro'yxatida server uni `true` qiladi.
  - `bit1` = bu Mac xodim tomonidan bekor qilingan yoki bloklangan. Panelda revoke/block qilinganda `true`, "release" qilinganda `false` bo'ladi.
- Server DeviceCheck tokenidan apparat identifikatorini **bilmaydi**: token shaffof emas, faqat Apple uni ochadi.

**Ilova tomonida (4.1 o'rniga).**
1. `DCAppAttestService.isSupported`, App Attest kaliti, Secure Enclave DSK: §4.1 dagidek.
2. IOKit seriya/UUID **o'qilmaydi**. `serial_hash`/`uuid_hash` yo'q.
3. `DCDevice.current.isSupported` tekshiriladi.
4. Har ro'yxatdan o'tishda **yangi** `DCDevice.current.generateToken()` olinadi. Bu `token` baytlari.
5. Inventar (INVENTORY.md) shu yig'mada **identifikatorsiz** yuboriladi. Har bir `*_h` maydon (`system.serial_h`, `firmware.smbios_uuid_h`, `storage[].serial_h`/`wwn_h`, `network.adapters[].mac_h`/`perm_mac_h`, `usb[].serial_h`, `displays[].serial_h`, `*.machine_id_h` va h.k.) **yo'q yoki `null`**.
   - Qolgan ochiq matnli maydonlar avvalgidek yuboriladi: model, chip, yadrolar, RAM, OS, displey o'lchami, `virt`.
   - `fp` shu inventardan odatdagidek hisoblanadi: `null` komponentlar `null`.

**`POST /api/desktop/v1/register/begin`** (so'rov PROTOCOL §4 dagidek):

```json
{
  "proto": 2,
  "install_id": "q83vEjRWeJq83vEjRWeJqw",
  "app": { "version": "1.1.12", "platform": "macos", "arch": "arm64", "channel": "stable" },
  "attestation": {
    "kind": "apple_se",
    "apple_se": {
      "channel": "store",
      "dsk_spki": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...",
      "hw_model": "Mac15,12",
      "os": "27.1",
      "arch": "arm64",
      "posture": { "sip": true, "security": "full", "vmm": false, "translated": false }
    }
  },
  "inventory": { "schema": "dk-inv-1", "platform": { "os": "macos", "arch": "arm64", "os_version": "27.1" },
                 "system": { "manufacturer": "Apple Inc.", "product": "Mac15,12", "serial_h": null, "chassis": "laptop" },
                 "firmware": { "smbios_uuid_h": null }, "storage": [{ "system": true, "type": "nvme", "size_gb": 512, "serial_h": null }], "...": "..." },
  "fp": { "...": "..." },
  "consent": { "...": "..." }
}
```

Server tekshiruvi. §4.2 dagi tartib saqlanadi, posture'dan keyin quyidagilar qo'shiladi:
- `desktop.apple.store = allow` **va** DeviceCheck sozlangan bo'lishi kerak:
  - `desktop.apple.devicecheck_key_id` (10 belgi);
  - `desktop.apple.team_id`;
  - server maxfiy qiymati `DESKTOP_DEVICECHECK_KEY` yoki `DESKTOP_DEVICECHECK_KEY_FILE` (.p8).

  Biri yetmasa: `403 attestation_kind_unsupported`, `details.reason = "store_not_configured"`.
- Inventarda biror `*_h` qiymat bo'lsa: `422 inventory_invalid`, `details.reason = "store_identifiers"`, `details.path` = birinchi topilgan maydon.

Javob §4.2 dagidek: `{ "data": { "reg_session", "nonce", "expires_in", "server_time", "kind": "apple_se" } }`.

**Ilova: attestatsiya** (4.3 o'rniga; label boshqa, `serial_hash`/`uuid_hash` o'rnida `dc`):

```
clientData     = M("ob.dk.apple.attest.store.v1", {
                   "dc": hex(SHA-256(token)), "dsk": hex(SHA-256(dsk_spki DER)), "hw_model", "inv": hex(SHA-256(OB-CJ1(inventory))),
                   "key_id": base64url(keyId), "nonce": <begin nonce>, "os", "reg_session" })
clientDataHash = SHA-256(clientData)
attestation    = DCAppAttestService.attestKey(keyId, clientDataHash)
dsk_sig        = ES256_DSK( M("ob.dk.apple.dsk.v1", {"key_id": base64url(keyId), "nonce", "reg_session"}) )     ; §4.3 bilan bir xil
```

**`POST /api/desktop/v1/register/finish`:**

```json
{ "reg_session": "Rz3xU0dXz2m3o2hYkq8x1A",
  "apple_se": {
    "channel": "store",
    "attestation_b64": "<base64url CBOR>",
    "key_id_b64": "<base64url 32 B>",
    "hw_model": "Mac15,12",
    "os": "27.1",
    "dsk_sig": "<base64url 64 B>",
    "devicecheck_token": "<base64url DCDevice token>" } }
```

`serial_hash`/`uuid_hash` maydoni **bo'lmasligi kerak**. Bo'lsa sxema rad etadi, kod ichida esa `apple_attest_invalid`/`identity`.

Server (`AppleRegistration::finishStore` + `RegistrationService`), birinchi rad bilan to'xtaydi:
1. Sessiya bir martalik (`reg_session_gone`).
2. begin va finish bitta kanalni nomlaydi (`bad_schema`, `$.apple_se.channel`).
3. `hw_model`, `os` = begin'dagi (`binding`).
4. `devicecheck_token` 1..8192 bayt (`apple_attest_invalid`/`devicecheck`).
5. `clientData` ni server o'zi quradi va attestatsiyani §6.1 bo'yicha tekshiradi.
   - Validation category faqat `desktop.apple.store_categories` dan, standarti `[4]` (App Store). TestFlight = 2, uni panelda qo'shish mumkin.
   - Developer ID toifasi (6) Store yo'lini, Store toifasi (4) Developer ID yo'lini **ochmaydi**.
6. `dsk_sig` (`dsk`).
7. `reg_source = hex(SHA-256("reg1|desktop|mac-store|" + hex(key_id)))`. Registrdagi `revoked`/`blocked` holat saqlanadi (o'sha kalit).
8. **DeviceCheck** (`query_two_bits`):
   - Apple javob bermadi, vaqt o'tdi (`desktop.apple.devicecheck_timeout_ms`, 3000) yoki noma'lum javob keldi: `503 registry_unavailable`, `details.reason = "devicecheck"`, `retry_after = 30`. Ro'yxat **qilinmaydi** (fail-closed).
   - Apple tokenni rad etdi (HTTP 400: boshqa jamoa ilovasi, buzilgan yoki eski token): `403 apple_attest_invalid`/`devicecheck`. Ilova yangi token bilan qayta boshlaydi.
   - `bit1 = true`: `403 device_blocked`, `details.reason = "devicecheck"`.
   - `bit0 = true` va bu kalit registrda yo'q, ya'ni qayta o'rnatish: `desktop.apple.store_reinstall` ga qarab:
     - `reject` = `403 device_blocked`/`store_reinstall`;
     - `quarantine` = ro'yxatga olinadi va karantinga tushadi;
     - `flag` (standart) = ro'yxatga olinadi, jurnalga `register.store_reinstall` yoziladi;
     - `allow` = jim ro'yxatga olinadi.

     Bundan tashqari, bir tarmoqdan (/24, /48) kuniga `desktop.apple.store_reinstall_net_day` (3) tadan ko'p bo'lsa: `429 rate_limited`.
   - `bit0 = false` bo'lsa server `update_two_bits(bit0 = true, bit1 = false)` qiladi. Yozib bo'lmasa: `registry_unavailable`/`devicecheck`.
9. Registr: ishonch `apple_se` (kvota `desktop.apple.device_quota`, 2).
   - `desktop_devices.distribution = "store"`.
   - DeviceCheck tokeni **shifrlangan** holda `dc_token_enc` ga yoziladi. U faqat xodim block/revoke/release qilganda `bit1` ni o'zgartirish uchun ishlatiladi.
   - `dc_seen_before` = qayta o'rnatish belgisi.
   - Klon tekshiruvi (bir xil `fp_hard`) Store'da **qilinmaydi**: seriyasiz inventarda bir modeldagi barcha Mac'lar bir xil `fp_hard` ga ega.

Muvaffaqiyatli javob §4.4 dagidek (`201` yangi / `200` ma'lum):

```json
{ "data": { "device_id": "3f1c...", "reg_number": "DK-...", "trust_level": "apple_se", "status": "active", "created": true,
            "drift": { "hard": [], "soft": [], "signal": [] }, "config": { "...": "..." }, "server_time": 1795780800000 } }
```

`status` qayta o'rnatishda (`quarantine` siyosati) `"quarantined"` bo'ladi.

**Xato namunalari:**

```json
{ "error": { "code": "attestation_kind_unsupported", "message": "...", "details": { "reason": "store_not_configured" } } }
{ "error": { "code": "inventory_invalid", "message": "...", "details": { "reason": "store_identifiers", "path": "$.inventory.system.serial_h" } } }
{ "error": { "code": "registry_unavailable", "message": "...", "retry_after": 30, "details": { "reason": "devicecheck" } } }
{ "error": { "code": "device_blocked", "message": "...", "details": { "reason": "devicecheck" } } }
{ "error": { "code": "device_blocked", "message": "...", "details": { "reason": "store_reinstall" } } }
{ "error": { "code": "apple_attest_invalid", "message": "...", "details": { "reason": "devicecheck" } } }
```

Yangi xato kodi **yo'q**: mavjud kodlar yangi `details.reason` lar bilan ishlatiladi. Ilova: `store_not_configured` holatida "Mos emas / xizmat yopiq" ko'rsatiladi, `registry_unavailable` holatida `retry_after` dan keyin qayta uriniladi.

**Ro'yxatdan keyin.** Assertion, freymlar, ovoz va ulash §6.2 va §7 dagidek, o'zgarishsiz: DSK + App Attest assertion. Inventar yangilanishi (`POST /inventory`) ham identifikatorsiz yuboriladi.

**Xavfsizlik farqi (ochiq aytilgan).**
- Developer ID: qayta o'rnatilgan Mac **o'sha** reg bo'ladi (seriya), shuning uchun ovoz limiti nolga qaytmaydi.
- Store: qayta o'rnatish yangi reg beradi. Server faqat "bu Mac avval bo'lgan" (`bit0`) yoki "bloklangan" (`bit1`) ekanini biladi, eski reg bilan bog'lay olmaydi.
- Ferma qayta o'rnatish orqali yangi ovoz o'rni olishga urinsa, unga qarshi:
  - `desktop.apple.store_reinstall` (`quarantine`/`reject` gacha qattiqlashtiriladi);
  - tarmoq limiti;
  - hisob limitlari va OneID;
  - xodim bloklasa, `bit1` qayta o'rnatishdan keyin ham saqlanadi.

**Panel sozlamalari** ("Kompyuter ilovasi: macOS (App Attest)" guruhi):

| Sozlama | Standart | Ma'nosi |
|---|---|---|
| `desktop.apple.store` | `reject` | Store yig'masi yopiq yoki ochiq |
| `desktop.apple.store_categories` | `["4"]` | Store yo'lining validation category ro'yxati |
| `desktop.apple.store_reinstall` | `flag` | `reject` / `quarantine` / `flag` / `allow` |
| `desktop.apple.store_reinstall_net_day` | 3 | bir tarmoqdan kuniga qayta o'rnatish ro'yxatlari |
| `desktop.apple.devicecheck_key_id` | bo'sh | Apple Developer > Keys (DeviceCheck yoqilgan kalit) Key ID |
| `desktop.apple.devicecheck_environment` | `production` | `development` = Xcode'dan ishga tushirilgan yig'ma (faqat staging) |
| `desktop.apple.devicecheck_timeout_ms` | 3000 | Apple javobini kutish |

.p8 shaxsiy kalit faqat server maxfiy qiymati: `DESKTOP_DEVICECHECK_KEY` (PEM matni) yoki `DESKTOP_DEVICECHECK_KEY_FILE`. U hech qachon panelda yoki jurnalda bo'lmaydi.

**Test vektorlari.** `test-vectors/apple.json` -> `registration_store`:
- begin bloki;
- `client_data_doc`/`client_data_hex`;
- finish bloki;
- kutilgan `reg_source`, `key_id`, category 4;
- salbiy vektor: Developer ID toifasi Store yo'lida.

Generator: `tools/gen_apple_vectors.mjs`.

## 5. Qurilma identifikatori (reg)

```
serial_hash = H("system.serial", "serial", IOPlatformSerialNumber)        ; INVENTORY §4.4, kalitsiz domen ajratilgan SHA-256
uuid_hash   = H("firmware.smbios_uuid", "uuid", IOPlatformUUID)
reg_input   = "reg1|desktop|mac|" + hex(SHA-256(serial_hash + "|" + uuid_hash))
reg_source  = hex(SHA-256(reg_input))            ; RegistryPort::deviceIdOf(reg_source) -> device_id (K_device HMAC)
reg_fp      = hex(HMAC-SHA256(pepper, reg_input))   ; 09 §2.2 dagi shakl (alohida pepper kerak bo'lsa)
```

- Xom seriya serverga **yetmaydi** (09 M15). Xeshlar **faqat** attestatsiya tekshiruvidan o'tgan `clientData` ichida qabul qilinadi.
- 09 §2.2 dagi `sha256(serial || uuid)` o'rniga ikkita domen ajratilgan inventar xeshi ishlatiladi: server xom qiymatni bilmaydi, inventar bilan solishtirish va drift (seriya yoki UUID alohida o'zgardimi) mumkin bo'ladi.
- Qayta o'rnatish / yangi macOS foydalanuvchisi: yangi App Attest kaliti, **reg o'sha** (limit nolga qaytmaydi). `desktop.macos.reinstall_limit` (09 §5) shu reg bo'yicha yangi kalitlar sonini sanaydi (INTEGRATION).

## 6. Server tekshiruvlari

### 6.1. Attestatsiya (`AppleAttestationVerifier`, xato `apple_attest_invalid` + `details.reason`)

| # | Qadam | `reason` | Manba |
|---|---|---|---|
| 1 | Qat'iy CBOR `{fmt, attStmt {x5c, receipt}, authData}` (aynan shu kalitlar) | `cbor` | [F] |
| 2 | `fmt = "apple-appattest"` | `fmt` | [F] |
| 3 | `x5c` = `[credCert, intermediate, ...]` (2-4 ta DER, har biri <= 8 KiB) | `x5c` | [F] |
| 4 | Zanjir: credCert -> oraliq -> **sozlangan ildiz** (`desktop.apple.root_pem`, ixtiyoriy pin `desktop.apple.root_sha256`); issuer baytlari = subject baytlari; OpenSSL imzo tekshiruvi; issuer'larda `CA:TRUE` **va** keyUsage `keyCertSign`, credCert CA emas (2026-11-28 audit); barcha sertifikatlar va ildiz hozir amal qiladi | `chain`, `root`, `expired` | [F] |
| 5 | `nonce = SHA-256(authData || clientDataHash)` = credCert kengaytmasi **1.2.840.113635.100.8.2** ichidagi yagona OCTET STRING | `nonce` | [F] |
| 6 | macOS: kengaytma **1.2.840.113635.100.8.6** (`aclBlob`) ichidagi yagona OCTET STRING = `MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB` (base64). Apple: bu qiymat "SIP va full security mode ikkalasi yoqilgan" kalit siyosatining xeshi, "faqat aynan shu qiymatga ishoning", "macOS versiyalari bo'ylab o'zgarmaydi". `desktop.apple.acl_policy = strict` (standart) rad; `flag` = qabul + `acl_ok = false` (karantin/jurnal uchun) | `acl` | [F] |
| 7 | credCert kaliti P-256, X9.62 siqilmagan nuqta; `SHA-256(nuqta) = keyId` | `key`, `key_id` | [F] |
| 8 | authData: 32+1+4, AT bayrog'i, aaguid, credentialId uzunligi 32, COSE kalit, ixtiyoriy kengaytmalar xaritasi (qolgan baytlar aynan bitta CBOR map; ED bit'iga ishonilmaydi, chunki Apple namunasida ED yo'q, kengaytma bor) | `auth_data` | [F] + Apple namunasi |
| 9 | `rpIdHash = SHA-256(TeamID + "." + imzo_identifikatori)` (macOS'da bundle ID o'rnida **signing identifier**) | `rp_id` | [F] |
| 10 | `counter = 0` | `counter` | [F] |
| 11 | `aaguid`: production = `"appattest"` + 7 x `0x00`, development = `"appattestdevelop"` yoki sandbox `"appattestsandbox"` (Apple "Preparing to use the App Attest service": production entitlement'isiz Apple Development yig'masi; 2026-12-12) (`desktop.apple.environment`); aralashtirilmaydi: production faqat birinchisini qabul qiladi, noma'lum qiymat rad. Rad javobida `details.aaguid` (kelgan muhit nomi: production / development / sandbox / unknown) va `details.expected` | `aaguid` | [F] |
| 12 | `credentialId = keyId` | `credential_id` | [F] |
| 13 | COSE kaliti EC2/ES256/P-256 va credCert kaliti bilan bir xil nuqta (WebAuthn izchilligi; Apple ro'yxatida yo'q, qo'shimcha) | `cose_key` | WebAuthn |
| 14 | `apple_validation_category_01` ruxsat ro'yxatida (`desktop.apple.validation_categories`, standart `[6]` = Developer ID). Qiymat: CBOR uint **yoki** 4 baytli little-endian bayt satri (Apple namunasi: `01 00 00 00`) | `category` | [F] + namuna |
| 15 | `apple_bundle_version_01` >= `desktop.apple.min_bundle_version` (berilgan bo'lsa) | `bundle_version` | [F] |
| - | Team ID / imzo identifikatori / ildiz sozlanmagan | `not_configured` | fail-closed |

Validation category qiymatlari (XNU `cs_blobs.h`): 1 platform, 2 TestFlight, 3 development, 4 App Store, 5 enterprise, **6 Developer ID**, 7 local signing, 8 Rosetta, 9 OOP-JIT, 10 none [F].

Receipt saqlanadi (fraud metric uchun keyingi alohida job: `data.appattest.apple.com`, Apple Root CA G3) - v1 server unga murojaat qilmaydi.

### 6.2. Assertion (`AppleAssertionVerifier`)

| # | Qadam | Xato / `reason` |
|---|---|---|
| 1 | Qat'iy CBOR `{signature: bytes, authenticatorData: bytes}` (aynan 2 kalit, <= 4 KiB) | `apple_assertion_invalid` / `cbor` |
| 2 | authData 37 bayt + ixtiyoriy kengaytmalar; AT bayrog'i TAQIQ | `apple_assertion_invalid` / `auth_data` |
| 3 | `clientDataHash = SHA-256(M(label, freym - sig - assertion))` (server o'zi qayta quradi); `nonce = SHA-256(authenticatorData || clientDataHash)`; ECDSA P-256/SHA-256 imzosi `nonce` **xabari** ustida (ya'ni egri `SHA-256(nonce)` ni imzolaydi; Apple "signature is valid for nonce") | `apple_assertion_invalid` / `signature` |
| 4 | `rpIdHash` = App ID xeshi | `apple_assertion_invalid` / `rp_id` |
| 5 | **Qat'iy:** `counter > saqlangan counter` (attestatsiyadan keyin 0); klon kalitni aniqlash. Zaxira `desktop.apple.counter_window = N > 0`: `saqlangan - N <= counter < saqlangan` ham qabul, **faqat** ko'rilmagan counter va `clientDataHash` ichidagi server nonce yangi va bir martalik bo'lsa | `apple_assertion_replay` / `counter` |
| 6 | Kengaytmada `apple_validation_category_01` bo'lsa ruxsat ro'yxatida [T: macOS assertion'da kengaytma bo'lishi hujjatda aniq emas; yo'q = qabul] | `apple_assertion_invalid` / `category` |
| 7 | Challenge: freym ichidagi server nonce zanjiri (`n`, offer `n`, link `challenge`) mavjud qoidalar bo'yicha tekshiriladi; boshqa challenge = boshqa xesh = 3-qadam | - |

Server har kalit uchun oxirgi `counter` ni **atomik** saqlaydi (compare-and-set). Ikki parallel so'rov bir counter bilan o'tolmaydi; `counter <= oxirgi` = rad (standart `counter_window = 0`).

**Ilova tomoni:** assertion YARATISH va YUBORISH bitta serial FIFO navbat orqali (WS, REST, sayt/link yo'llari uchun bir xil tartib): keyingisi oldingisi serverga yetkazilgandan keyin yaratiladi, shu sabab server qat'iy tartibni ko'radi.

## 7. Assertion bilan imzolanadigan freymlar (Mac)

Mac qurilmasida `sig` = **ES256 (DSK)**, qo'shimcha `assertion` a'zosi (base64url CBOR). Ikkalasi ham **bir xil baytlar** ustida: `M(label, freym - sig - assertion)`.

| Freym / so'rov | Yorliq | `assertion` |
|---|---|---|
| WS `hello` | `ob.dk.ws.hello.v1` | SHART |
| WS `hb` (imzolanganlari, `desktop.hb.sign_every`) | `ob.dk.hb.v1` | har `desktop.apple.assert_every`-chi imzolangan hb (standart 1 = har biri) |
| vote intent | `ob.dk.vote.v1` | SHART (TPM quote o'rnida) |
| ulash javobi (`site/link/finish` dagi qurilma imzosi) | LOCAL-PORT / §11 | SHART |
| `POST /inventory`, `POST /revoke` | `ob.dk.req.v1` | SHART |
| boshqa imzolangan REST (`/config`) | `ob.dk.req.v1` | TAVSIYA (yo'q bo'lsa faqat DSK) |

HTTP so'rovlarda assertion `X-DK-Assert: <base64url>` sarlavhasida (imzolangan so'rov qoidasi CRYPTO §8.3, imzo satri o'zgarmaydi). Apple assertion soniga cheklov qo'ymaydi [F]; 15 s heartbeat = sutkada ~5 760 counter, uint32 yetarli.

## 8. Xato kodlari (yangi)

| Kod | HTTP | WS | Qayta urinish | Ilova harakati | Ma'nosi |
|---|---|---|---|---|---|
| `apple_unsupported_hw` | 403 | - | yo'q | `show_unsupported` | Apple Silicon emas (Intel/T2) yoki Rosetta; `details.reason` = `intel`/`rosetta`/`model` |
| `apple_vm` | 403 | - | yo'q | `show_unsupported` | macOS virtual mashina (`VirtualMac*`, `kern.hv_vmm_present`) |
| `apple_sip_off` | 403 | - | yo'q | `show_unsupported` | SIP o'chiq yoki Reduced/Permissive Security; `details.reason` = `sip`/`security` |
| `apple_os_too_old` | 403 | - | yo'q | `update_os` (yangi) | macOS < `desktop.apple.min_os`; `details.min_os` |
| `apple_attest_invalid` | 403 | - | yo'q | `restart_registration` | attestatsiya rad (§6.1 `reason`). Ilova (MAC-JAVOBLAR-2 §4, 2026-12-11 aniqlashtirildi): avtomatik qayta urinmaydi, xato holatida to'xtaydi; foydalanuvchi "Qayta ro'yxatdan o'tish" bilan kalitni tashlab yangisini yaratadi |
| `apple_assertion_invalid` | 401 | 4401 | yo'q | `reregister` | assertion rad (§6.2) |
| `apple_assertion_replay` | 401 | 4401 | yo'q | `reregister` | counter o'smadi (replay yoki kalit ombori nusxasi) |

`attestation_kind_unsupported` (mavjud) = panelda `apple_se = reject` yoki sozlanmagan. Katalogga qo'shish: INTEGRATION 1-qadam (`errors.json` + `Errors::CODES`).

## 9. Panel sozlamalari (taklif; `AppleConfig::SETTINGS`)

| Kalit | Standart (eng qattiq) | Qiymatlar | Yumshatish | Izoh |
|---|---|---|---|---|
| `desktop.attestation.apple_se` | **`reject`** | `reject` / `allow` | `allow` | mavjud kalit; `allow` qo'shiladi |
| `desktop.apple.environment` | **`production`** | `production` / `development` | `development` | development faqat staging |
| `desktop.apple.team_id` | `""` | 10 belgi `[A-Z0-9]` | - | panel sozlamasi; bo'sh = macOS yopiq (fail-closed) |
| `desktop.apple.bundle_id` | `uz.openbudget.desktop` | imzo identifikatori (App ID) | - | RP ID = `<team_id>.uz.openbudget.desktop` |
| `desktop.apple.counter_window` | **0** | 0..16 | oshirish | 0 = qat'iy; >0: oxirgi N ichidagi ko'rilmagan counter qabul, faqat yangi bir martalik server nonce bilan |
| `desktop.apple.root_pem` | `resources/apple-roots/` dagi Apple App Attestation Root CA (DesktopLimits standarti) | PEM fayl yo'li (yoki PEM matni) | - | bo'sh/o'qilmaydi = yopiq |
| `desktop.apple.root_sha256` | `""` | 64 hex | - | ildiz DER pini (TAVSIYA: to'ldiring) |
| `desktop.apple.acl_policy` | **`strict`** | `strict` / `flag` | `flag` | aclBlob (SIP + Full Security) |
| `desktop.apple.validation_categories` | **`[6]`** | 1..10 ro'yxat | kengaytirish | 6 Developer ID, 4 App Store, 2 TestFlight; prodda faqat 2/4/6 (3 development va 7 local signing e'tiborsiz, 2026-12-11) |
| `desktop.apple.min_bundle_version` | `""` | versiya | pasaytirish | ixtiyoriy |
| `desktop.apple.min_os` | **`27.0`** | >= 14.0 (server qavati) | pasaytirish | egasi qarori: macOS 15 Mac'lar ishlashi kerak (demo panelida 15.0; App Store build'i 27.0); App Attest qaysi versiyadan ishlashi jonli sinovda tasdiqlanadi |
| `desktop.apple.device_quota` | **2** | 0..5 | oshirish | ovoz/Mac/mavsum (`vote.registry.max.apple_se`; TPM = 5) |
| `desktop.apple.assert_every` | **1** | 1..20 | oshirish | har N-chi imzolangan hb'da assertion |
| `desktop.apple.store` | **`reject`** | `reject` / `allow` | `allow` | Mac App Store kanali (§4.7); DeviceCheck sozlanmagan bo'lsa `allow` ham yopiq |
| `desktop.apple.store_categories` | **`[4]`** | 1..10 | kengaytirish | Store build'ining validation kategoriyasi |
| `desktop.apple.store_reinstall` | **`flag`** | `allow` / `flag` / `quarantine` / `reject` | - | DeviceCheck bit0 = avval ro'yxatdan o'tgan Mac. Bit0 faqat **muvaffaqiyatli** ro'yxatdan keyin yoziladi (2026-12-11) |
| `desktop.apple.devicecheck_key_id`, `devicecheck_environment`, `devicecheck_timeout_ms` | `""`, `production`, 3000 | - | - | .p8 kalit faqat `DESKTOP_DEVICECHECK_KEY(_FILE)` muhit o'zgaruvchisida |

Bundan tashqari 09 §5 dagi `desktop.macos.*` / `desktop.apple.risk_metric.*` / `devicecheck.*` kalitlari keyingi bosqichda (receipt/metric jobi, DeviceCheck PoC) qo'shiladi. Panel qo'llanmasi (`12-PANEL-YORIQNOMA.md`) shu kalitlar ulanganda yangilanadi.

## 10. Test vektorlari (`test-vectors/apple.json`)

| Bo'lim | Nima | Kim tekshiradi |
|---|---|---|
| `cbor` | 26 holat (ijobiy + xato kodlari), chegaralar | server (PHP), mijoz (Swift ObCore) |
| `identity` | seriya/UUID -> `serial_hash`, `uuid_hash`, `reg_input`, `reg_source`, `reg_fp_hmac` | ikkalasi |
| `ca` | TEST ildiz + oraliq (P-384), **Apple'niki emas** | server |
| `registration` | begin bloki, nonce, `clientData` (hex), `clientDataHash`, attestation obyekti, `dsk_sig`, finish bloki, kutilgan natijalar; development varianti | server; mijoz `clientData`/`dsk_sig` qismini |
| `attestation_negative` | 20 mutatsiya (nonce, acl, aaguid, counter, rp_id, key_id, credential_id, cose_key, category, chain (+ keyCertSign'siz oraliq, CA leaf: 2026-11-28), expired, fmt, cbor, bundle_version) | server |
| `assertions` | hb (counter 1), intent (counter 2), DSK imzolari; replay, boshqa kalit/clientData/RP ID, CBOR xato | server; mijoz `clientDataHash`/DSK qismini |
| `apple_doc_sample` | Apple'ning **o'z** namunasi (Attestation Object Validation Guide, iOS) va undan ajratib olinishi kerak bo'lgan qiymatlar | server (zanjir faqat leaf -> oraliq) |

ECDSA tasodifiy bo'lgani uchun generator RFC 6979 deterministik `k` ishlatadi (har imzo `node:crypto` bilan qayta tekshiriladi); `--check` bayt-bayt bir xillikni tekshiradi. Haqiqiy Mac attestatsiyasi PoC'da olinib, vektorlarga **alohida** (`apple_poc_*`) qo'shiladi.

## 11. Mahalliy port va `obvote://` (egasi qarori)

Egasi qarori: **Chrome/Firefox/Edge** uchun macOS'da ham **tasodifiy mahalliy port** (`127.0.0.1:0`, PROTOCOL / LOCAL-PORT bo'yicha: loopback, Origin allowlist, `Host`, subprotocol, `hello.local_port`). **Safari** uchun server-mediated **`obvote://link`**: sayt `site/link/begin` -> server `obvote://link?c=<challenge>` (`desktop.link.url_scheme`) -> ilova havolani ochadi, challenge'ni DSK + assertion bilan imzolab **serverga** yuboradi (`link_claim`) -> sayt holatni so'raydi. Bu yo'lda **`desktop.link.require_same_ip = true` majburiy** (link_claim va `site/link/*` bir IP'dan). Server `desktop.local.enabled = false` qilib portni o'chira oladi (config `local_enabled`): ilova portni e'lon qilmaydi, sayt to'g'ridan-to'g'ri `url_scheme` ga o'tadi. Avvalgi "macOS'da mahalliy port yo'q" (09 M9, `desktop.macos.local_port = off`) bekor qilindi. Tafsilot: `macos/docs/SPEC-QOSHIMCHA.md` §3.

## 12. Taxminlar va ochiq savollar

1. **aclBlob o'rami** [T]: Apple qiymatni "yagona OCTET STRING" deydi; namunada u `[3]` explicit teg ichida. Server ikkala shaklni (teg bilan va tegsiz) qabul qiladi, qiymat esa **aynan** tenglik bilan solishtiriladi. Haqiqiy macOS 27 attestatsiyasida kengaytma doim borligi PoC'da tasdiqlanadi; bo'lmasa `acl_policy = flag` bilan vaqtincha yumshatiladi.
2. **Apple namunasidagi nomuvofiqliklar** [F-2, forum 842509]: namunada `clientDataHash` o'rnida xom challenge, `bundle_version = "1"` (matnda "1.0"), category = 4 baytli LE bayt satri, ED bitsiz kengaytma. Server shularning hammasini **bir ma'noda** hal qiladi (§6.1 #8, #14); `clientDataHash` har doim mijoz `attestKey` ga bergan 32 bayt (bizda `SHA-256(clientData)`).
3. **Assertion imzo xeshi**: Apple "signature is valid for nonce"; amaliyotda ECDSA-SHA256 `nonce` xabari ustida (ikki marta xesh) [F-2, forum 662477/803133]. iOS 27 da kengaytmali assertion tekshiruvi muammosi haqida ochiq savol bor [F-2, forum 852281] -> PoC'da haqiqiy Mac assertion bilan tasdiqlanadi.
4. **Assertion kengaytmalari** macOS'da bormi [T]; yo'q bo'lsa qabul.
5. **Posture signallari** (`csr_get_active_config`, LocalPolicy security mode o'qish usuli) [T]; isbot baribir aclBlob.
6. **Intel model ro'yxati** [T]: noma'lum oila rad etilmaydi (yangi model nomlari bloklanmasin), attestatsiya hal qiladi.
7. **Developer ID ilovasi production AAGUID oladimi** [F-2, forum 850096: dev build'da ham production]; category 6 hujjatda bor [F].
8. Team ID va haqiqiy Apple ildiz sertifikati **hali yo'q**: egasi beradi / ruxsat beradi (ildizni yuklab olish = alohida ruxsat).

## Manbalar

- Validating apps that connect to your server (attestatsiya va assertion qadamlari, macOS aclBlob, signing identifier, category/bundle version): https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
- Attestation Object Validation Guide (Apple namunasi va kutilgan qiymatlar): https://developer.apple.com/documentation/devicecheck/attestation-object-validation-guide
- Establishing your app's integrity (kalit, challenge >= 16 bayt, serverUnavailable, reinstall'da yangi kalit): https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity
- ValidationCategory: https://developer.apple.com/documentation/lightweightcoderequirements/validationcategory ; raqamlar: XNU `osfmk/kern/cs_blobs.h` (https://github.com/apple-oss-distributions/xnu)
- Apple PKI (App Attest root): https://www.apple.com/certificateauthority/private
- Namunadagi nomuvofiqlik: https://developer.apple.com/forums/thread/842509 ; assertion ikki marta xesh: https://developer.apple.com/forums/thread/662477 , https://developer.apple.com/forums/thread/803133 ; iOS 27 assertion savoli: https://developer.apple.com/forums/thread/852281
- WebAuthn authenticator data / extensions: https://www.w3.org/TR/webauthn/#sec-authenticator-data ; CBOR: RFC 8949 ; COSE: RFC 8152
- Repo: `desktop-app/docs/09-MACOS-TAHLIL.md`, `spec/PROTOCOL.md`, `spec/CRYPTO.md`, `spec/INVENTORY.md` §4.4
