# PROTOCOL: kompyuter ilovasi <-> server, v1

Sana: 2026-11-26 (yangilangan 2026-11-30: §2.7 mijoz majburiyatlari: ro'yxat 4xx dan keyin kutish, `Retry-After` chegarasi va jitter, WS upgrade rad sarlavhalari, `ws_unavailable`, config'ni oldindan yangilash, intent'ni qayta yuborish; wire o'zgarmagan; yangilangan 2026-11-27 (5): xavfsizlik auditi spec patch S-2: protokol v2 qismlari **v2** deb belgilangan, v1 o'zgarmagan va parallel). Holat: **v1 qoralama, normativ**; v2 qismlari **v2 qoralama, normativ** (kriptografiya: CRYPTO-v2.md). Bu hujjat Windows (C#), macOS (Swift), Linux (Rust) ilovalari va server (`src/Modules/Desktop`, PHP; WebSocket gateway) uchun **yagona** shartnoma. 05-hujjatdagi `/dk/v1/...` yo'llari va freym nomlari shu hujjat bilan **almashtiriladi** (05 tadqiqot edi). Kriptografiya: CRYPTO.md; inventar: INVENTORY.md; sayt<->ilova: LOCAL-PORT.md; sozlamalar: PANEL-SETTINGS.md; sxemalar: `schemas/`; xato katalogi: `test-vectors/errors.json`.

Belgilar: **SHART** / **TAQIQ** / **TAVSIYA** (CRYPTO.md bilan bir xil).

## 1. Ishtirokchilar va ishonch chegaralari

```
 [Brauzer: sayt, OneID sessiya] ──HTTPS──> [Yii3 monolit: src/Modules/Desktop + mavjud Vote/*] <──Redis/Postgres──> [WS gateway]
        │  (ixtiyoriy, ishonchsiz)                                                                    ▲
        └── ws://127.0.0.1:<port> ──> [Ilova: tray + holat oynasi + xizmat]  ──HTTPS (REST)──────────┘ (REST ham monolitga)
                                              │                └──WSS /api/desktop/v1/ws──> [gateway]
                                              └── TPM 2.0 (EK, AK, DSK)
```

| Komponent | Ishonch | Vazifa |
|---|---|---|
| TPM | ishonchli (ishlab chiqaruvchi zanjiri bilan) | kalitlar eksport qilinmaydi; EK, AK, DSK |
| Ilova | **ishonchsiz** (buzilishi mumkin) | faqat TPM isbotlarini tashiydi, foydalanuvchi tasdig'ini oladi |
| Brauzer / sayt JS | ishonchsiz | foydalanuvchi interfeysi; isbot emas |
| Mahalliy port | ishonchsiz | faqat sessiyani kompyuterga bog'laydi: server challenge'ini TPM bilan imzolatadi (LOCAL-PORT.md) |
| `obvote://link` URL (2026-11-27 (4)) | **ishonchsiz** (istalgan sayt ochishi mumkin) | faqat "qaysi server linkini da'vo qilish" ni ilovaga yetkazadi; ilova brauzerga hech narsa qaytarmaydi, da'voni WSS orqali serverga yuboradi (§4.4) |
| Server (monolit) | haqiqat manbai | barcha qarorlar: registr, presence, limit, ovoz |
| Gateway | server qismi | WS ulanishlari, presence (Redis), push |

Qoida: **har bir qaror serverda, iste'mol paytida qayta tekshiriladi; javob bermagan ombor = rad (fail-closed)** (mavjud tamoyil, 03 §4).

## 2. Transport

### 2.1. TLS

- Manzil: **bitta `base_url`** (§2.4): REST va WS bir origin'da; alohida `gw.` hosti MAJBURIY EMAS (2026-11-27: eski `gw.<domen>` = shunchaki `base_url` ning bir qiymati). CDN'siz (05 §1). Panel `desktop.tls.min_version`: standart **TLS 1.3**; `1.2` faqat panel yumshatsa (yumshatish = superadmin + step-up + kritik audit). **Windows 10 tizim TLS stekida (SChannel) TLS 1.3 yo'q**: standart 1.3 da Windows 10 22H2 ilovalari ulanmaydi (faqat Windows 11); Windows 10 ni kiritish uchun panel 1.2 ga tushiradi va faqat ECDHE + AEAD (`TLS_ECDHE_{ECDSA,RSA}_WITH_{AES_128,AES_256}_GCM_SHA256/384`, `..._CHACHA20_POLY1305_SHA256`). TLS 1.0/1.1, RSA kalit almashinuvi, CBC, kompressiya, renegotiation TAQIQ.
- Ilova tizim CA ombori **va** SPKI pinlari bilan tekshiradi: sertifikat zanjirida kamida bitta sertifikatning `sha256/<b64u(SHA-256(SPKI DER))>` qiymati pin to'plamida bo'lishi SHART.
- **Pin to'plami** = build'ga tikilgan pinlar (kamida 2: joriy server kaliti + oldindan yaratilgan zaxira kalit; TAVSIYA: + oraliq CA kaliti) ∪ imzolangan config'dagi `tls_pins` (faqat **qo'shadi**). Mos kelmasa: ulanish yo'q, foydalanuvchiga "xavfsiz ulanish o'rnatilmadi" (diagnostika kodi), pinsiz zaxira yo'l TAQIQ (korporativ TLS-inspeksiya proksisi orqali ishlamaydi: bu ataylab).
- Rotatsiya: CRYPTO.md §10.5.

### 2.2. Doimiy aloqa: WebSocket tanlandi

| Mezon | WebSocket `wss://.../api/desktop/v1/ws` | HTTPS `/heartbeat` (polling) |
|---|---|---|
| Uzilishni bilish | TCP FIN/RST darhol + TTL | faqat TTL (kamida 1 interval kechikish) |
| Server -> ilova push (revoke, config, vote offer, inventar so'rovi) | darhol, shu kanalda | yo'q (long-poll yoki qo'shimcha kanal kerak) |
| 2 mln qurilma, 15 s | ~133k kichik freym/s, TLS handshake yo'q | ~133k to'liq HTTPS so'rov/s (sarlavha, TLS resumption, PHP-FPM) |
| "Aloqa uzilsa ovoz yo'q, grace 0" | tabiiy: ulanish = presence | kechikish bilan |
| Murakkablik | alohida gateway (Go/Rust yoki RoadRunner), PHP-FPM WS ushlay olmaydi | oddiy |

**Qaror: WebSocket.** Presence = autentifikatsiyadan o'tgan, heartbeat zanjiri uzilmagan ochiq WS ulanishi. **v2** (2026-11-27 (5)): o'sha yo'l (`/api/desktop/v1/ws`), subprotocol `ob-dk.v2`; TLS ustidan X25519 + AES-256-GCM sessiya qatlami (§5.6, CRYPTO-v2 §7-§9). HTTPS REST faqat bir martalik amallar uchun (ro'yxat, config, inventar, intent, revoke, versiya). v1 da `/heartbeat` endpointi **yo'q** (yo'l zaxiralangan). Xavf: WS'ni bloklaydigan korporativ tarmoqlar (ochiq savol, README).

### 2.3. HTTP umumiy qoidalari

| Narsa | Qoida |
|---|---|
| Kodlash | `Content-Type: application/json; charset=utf-8`; tana <= 64 KiB (`register/begin` <= 256 KiB, sertifikatlar sababli) |
| So'rov sarlavhalari (ilova) | `X-DK-Proto: 1` (**v2**: `2`), `X-DK-App: <platform>/<arch>/<version>`; imzolangan so'rovlarda `X-DK-Device`, `X-DK-Ts`, `X-DK-Nonce`, `X-DK-Sig` (CRYPTO.md §8.3); **v2**: qo'shimcha `X-DK-Sid` (ixtiyoriy), `X-DK-Kid`, imzo `doc` ida `v, a, s, k` (CRYPTO-v2 §11.1) |
| Javob sarlavhalari | `X-DK-Server-Time: <ms>`, `Cache-Control: no-store`, xatoda `Retry-After` (sekund); **v2** so'roviga: `X-DK-Kid`, `X-DK-Resp-Sig` (Ed25519 javob imzosi; noto'g'ri yoki boshqa `n` = ilova javobni e'tiborsiz qoldiradi, CRYPTO-v2 §11.2) |
| Muvaffaqiyat | `{"data": {...}}` (mobil API konventsiyasi) |
| Xato | `{"error": {"code", "message", "retry_after"?, "details"?}}` (`schemas/error.json`) |
| Noma'lum maydon | ilova -> server: **rad** (`bad_schema`); server -> ilova: ilova `data` dagi noma'lum maydonlarni e'tiborsiz qoldiradi (oldinga moslik), imzolangan hujjatda ham (imzo tekshirilgandan keyin) |
| Sxema/profil tartibi | qat'iy parse + OB-CJ1 profil (imzolanadigan bo'lsa) -> sxema -> imzo -> biznes qoidalar |

### 2.4. Bitta bazaviy manzil (`base_url`) va uni almashtirish (2026-11-27, orqaga mos)

**Qoida.** Ilova serverga **bitta** bazaviy URL orqali ulanadi: `https://host[:port][/prefiks]` (kanonik: kichik harfli host, oxirida `/` yo'q, `:443` yozilmaydi, userinfo/query/fragment yo'q). Barcha manzillar undan hosil bo'ladi: REST = `{base_url}/api/desktop/v1/...`, WebSocket = `wss://{host[:port][/prefiks]}/api/desktop/v1/ws`. Ya'ni sayt (loyiha) turgan origin'ning o'zi: edge (nginx/ingress) `/api/desktop/v1/ws` ni gateway'ga, qolganini saytga yo'naltiradi (alohida port/host kerak emas). Kanonik shakl va hosil qilish: `test-vectors/base.json` (`url_rules`, `derive`).

**HTTP faqat dev/LAN (2026-11-27).** `desktop.client.allow_http` (standart `false` = eng qattiq; yoqish = loosen: superadmin + step-up + audit + incident) yoqiq bo'lsa va server prod bo'lmasa, base `http://host[:port][/prefiks]` bo'lishi mumkin (masalan `http://172.28.83.82:8090`; kanonik: `:80` yozilmaydi; LAN/IP host va allowlist'dagi host ruxsat). WS `ws://<base host>/api/desktop/v1/ws` (edge: nginx `desktop-ws.conf`). **TLS pin yo'q** (config `base.pins` bo'sh), butunlik faqat Ed25519 imzolangan hujjatlar (config, offer, revoke) va DSK imzolari bilan; **maxfiylik yo'q** (trafik ochiq) - prodda TAQIQLANGAN: prod server http base'ni sozlamadan qat'i nazar e'lon qilmaydi (`not_https`), prod build ilovasi http base'ni qabul qilmaydi. Prodda `allow_http` ni yoqish preflight'da FAIL bo'lishi kerak (umumiy preflight fayli: asosiy sessiya). Vektor: `base.json` (`allow_http`).

**URL qoidalari** (ilova, server va generator bir xil tartibda; sabab kodlari): `not_https` (boshi aynan `https://` emas) -> `not_canonical` (belgi/shakl) -> `bad_port` (0..65535 dan tashqari, 0 bilan boshlangan, `443`) -> `bad_prefix` (<= 4 segment, `.`/`..` yo'q) -> `host_forbidden` (IP-manzil, `localhost`, bitta yorliqli nom, `.local/.internal/.localhost/.home.arpa`; faqat **dev** yig'ilmada `localhost`/`127.0.0.1`/`[::1]` ruxsat) -> `host_not_allowed` (faqat server: panel allowlist'i). Server prodda host DNS orqali faqat **ommaviy** manzillarga yechilishini ham tekshiradi (SSRF; ilova ulanishdan oldin shaxsiy manzilga yechilgan hostni rad etadi).

**Imzolangan config'dagi blok** (`settings.base`, ixtiyoriy; sxema `server-docs.json#/$defs/base_block`): `{url, pins[2..6], next?: {url, pins[2..6], not_before(ms)}}`. Faqat TO'LIQ va to'g'ri blok e'lon qilinadi (server: kamida 2 pin, allowlist, `next` uchun sana).

**Ilova qoidalari (normativ; Windows va Linux mijozlari amalga oshiradi):**
1. **Bootstrap base HECH QACHON o'chirilmaydi**: build'ga tikilgan `base_url` + pinlar doimiy zaxira ro'yxat. Saqlangan (joriy) base alohida joyda turadi.
2. Faqat **imzosi to'g'ri** config (Ed25519, build'dagi `dk-srv` kaliti) `base` ni o'zgartira oladi; imzosiz/buzilgan/eski `seq` = e'tiborsiz (E-BASE-1). `http`, shaxsiy/IP manzil, noto'g'ri shakl = e'tiborsiz (downgrade taqiqi, E-BASE-2).
3. **O'tish**: `next` bor va `now >= next.not_before` bo'lsa maqsad = `next`, aks holda `base`. Maqsad joriy base'dan farq qilsa, ilova AVVAL yangi manzilga (maqsad pinlari bilan) ulanib `GET /api/desktop/v1/time` va `GET /api/desktop/v1/version` ni tekshiradi; ikkalasi muvaffaqiyatli bo'lsagina saqlaydi va o'tadi; aks holda eskisida qoladi, keyinroq qayta urinadi (E-BASE-3).
4. **Pin yangilash faqat imzolangan config orqali.** Manzil o'sha (host:port bir xil) bo'lsa yangi pinlar eski pinlar bilan **kamida 1 ta umumiy** pinga ega bo'lishi SHART (rotatsiya uzluksizligi), yangi manzil uchun kesishish shart emas (ishonch imzodan + ulanish sinovidan). Kamida 2 pin shart (E-BASE-4). Pin to'plami = shu base'ga tegishli pinlar; build pinlari bootstrap base uchun saqlanadi.
5. **(Eskirgan, 6-band bilan almashtirilgan.)** Avvalgi qoida "ko'chgan base'da 3 xato -> bootstrap'ga qaytish" endi halqa qoidasi (6-band) bilan almashtirilgan: bootstrap'ga qaytish halqaning bir qadami, alohida qoida emas. `fallback` vektorlari o'chirildi.
6. **Zaxira manzillar halqasi (Windows 1.0.22, qolgan platformalar ham shunday qilishi kerak).** Bootstrap ixtiyoriy `alt_bases: [{base_url, tls_pins[]}]` (ko'pi bilan 4, har biri https bo'lsa >=1 pin, config talab qilmaydi) olib yuradi. Ilova manzillar halqasi = [bootstrap, alt_bases..., oxirgi ishlagan (config bilan ko'chgan) manzil]. Joriy manzilga ketma-ket **2** transport xatosi (tarmoq/TLS/pin, Cloudflare 520..530 javobi, shuningdek **Retry-After'siz 502/504** — oldidagi proksi/perimetr backend'ga yetolmadi; S9, 2026-12-04. 503 va Retry-After'li 502/504 transport xatosi EMAS: server ataylab "keyinroq" deydi, ilova shu manzilda kutadi) bo'lsa halqadagi KEYINGI manzilga o'tadi (oxirgidan keyin yana bootstrap), kutish backoff'i qayta boshlanadi. Config seq qulfi faqat config'ning *eski base'iga qaytmaslik* uchun amal qiladi va halqa bo'ylab aylanishni to'xtatmaydi: bootstrap yetib bo'lmasa ham ilova abadiy oflayn qolmaydi.
6. WebSocket va REST har doim bir base'ni ishlatadi; o'tish ochiq WS yopilgach, keyingi ulanishda amalga oshadi.
Qarorlar vektori: `test-vectors/base.json` (`config_decisions`, `alt_bases`, `transport_failure`, `ring_rotation`, `ring_sequences`); imzolangan hujjat: `signatures.json` -> `server_config_base`.

**Panel** (`desktop.client.*`, kritik: superadmin + step-up + audit + incident): `base_url`, `base_url_allowed_hosts`, `base_pins`, `base_url_next`, `base_pins_next`, `base_next_not_before`; sahifa `/control/desktop/connection` (edge TLS pini mosligi, "ulanishni tekshirish").

### 2.5. Rozilik rejimlari (`desktop.consent.mode`, 2026-11-27, orqaga mos)

| Rejim | Rozilik qayerda | Ilova | Server |
|---|---|---|---|
| `site` (STANDART) | saytda yuklash tugmasi yonida bitta qisqa jumla; tugma bosilishi = rozilik | rozilik oynasi **YO'Q** | `POST download/token` `consent {version, lang}` talab qiladi (yo'q/eski versiya = `bad_schema $.consent`), yuklash reyestriga yoziladi (versiya, til, vaqt, user, IP); `pair/begin` faqat rozilikli yuklash yozuvi bor hisobga kod beradi |
| `app_short` | ilovada bitta jumla + "Davom etish" | bitta qisqa oyna | `register/begin.consent` (joriy `version` bilan) shart |
| `app_full` | ilovaning uzun rozilik oynasi (avvalgi xulq) | uzun oyna | shu |
| `off` | hech qayerda (yuridik asos boshqa joyda) | oyna yo'q | talab yo'q; yoqish = loosen |

Imzolangan config: `settings.consent {mode, version}` — server uni **har doim** yuboradi (ConfigService shartsiz qo'yadi; 2026-12-02, S7). Mijozda "yo'q = `app_full`" faqat fail-closed zaxira qoidasi (eski/buzilgan config), oddiy holat emas. Matn versiyasi oshirilsa: `site` da sayt yangi versiyani yozadi, `app_*` da ilova rozilikni qayta ko'rsatadi. Matnlar (5 til) paneldan; `GET /api/desktop/v1/consent?lang=` (ommaviy; `&html=1` = o'qish sahifasi). `register/begin.consent` endi ixtiyoriy (rejimga qarab). Vektor: `test-vectors/consent.json`.

### 2.6. Ilovani hisobga ulash va ovoz tasdig'i (soddalashtirilgan, 2026-11-27)

Telefon tasdig'i, raqam moslash, juftlash kodi, saytda kod/seriya kiritish va ilovadagi ovoz tasdiq oynasi **YO'Q**. Ilova birinchi ishga tushganda serverda o'zi ro'yxatdan o'tadi (TPM); foydalanuvchi bilan bog'lanish ovoz paytida avtomatik (§4.2, LOCAL-PORT). Ovozni foydalanuvchi **saytda** bosadi; ilova faqat TPM bilan imzolaydi (tray holati o'zgaradi, boshqa oyna yo'q): server taklifi -> ilovaning TPM imzolagan vote-intent'i -> server tekshiruvi (ro'yxat, holat, drift, tamper, versiya, limit, `vote_citizen_state`, presence, ulash) -> **darhol** 180 s ovoz yo'li (intent javobi `next = "site_confirm"`). Qoldiq xavf: yig'ilgan OneID loginlari + haqiqiy TPMli kompyuter (ferma) telefon 2FA'siz ovoz bera oladi; qoplanadi: qurilma limiti, tamper va anomaliya qoidalari, bir manzil sharti, karantin.

### 2.7. Mijoz majburiyatlari: kutish, qayta urinish, yangilash (2026-11-30, orqaga mos)

Yangi maydon, endpoint va xato kodi **yo'q**: mavjud javoblar (`Retry-After`, `X-DK-Error`, `error.retry_after`) mijoz tomonidan qanday ishlatilishi aniqlanadi. Windows 1.0.15 amaldagi xulqi; Linux/macOS shuni bajaradi. Vektorlar: `test-vectors/client-rules.json`; ssenariylar: CONFORMANCE E-RETRY-*, E-REG-HOLD-*, E-WS-REJ-*, E-CFG-1, E-INTENT-RETRY-1.

**2.7.1. `Retry-After` va jitter (hamma kutish uchun, SHART).**

1. Manba (birinchisi qo'llanadi): javob tanasi `error.retry_after` (soniya) -> `Retry-After` sarlavhasi (faqat butun soniya; HTTP-sana va noto'g'ri qiymat = 0, ya'ni berilmagan). WS: `bye.retry_after_s`, 4029 `retry_after_s`.
2. Oddiy backoff (§5.5: asos 1 s, maksimum 60 s, to'liq jitter) bilan birga kutish = `max(backoff, min(Retry-After, 3600 s))`: **Retry-After 1 soat bilan cheklanadi** (server 24 soat desa ham mijoz 1 soatdan keyin yana so'raydi). Istisnolar: `registration_paused` (2.7.3), `bye` (qiymat o'zgarmasdan ishlatiladi), 4050 (§5.5).
3. Serverning rad javobi yoki `Retry-After` bo'yicha hisoblangan kutishga (WS upgrade rad, REST xato harakatlari, ro'yxat 4xx pol'i) **+0..20% jitter** qo'shiladi (`kutish + floor(U * 0.2 * kutish)`, `U` in [0, 1) har safar tasodifiy; kutishni qisqartirmaydi): yuz minglab kompyuter bir soniyada qayta urinmasligi uchun. Cheksiz kutish (terminal holat) o'zgarmaydi. Oddiy to'liq-jitterli backoff (§5.5) ustiga qo'shimcha jitter shart emas (ro'yxat 5xx/tarmoq xatosi: Windows 1.0.15 qo'shmaydi).

**2.7.2. Ro'yxat rad etilgandan keyin kutish (SHART).** Server `register/begin` va `register/finish` ning **har** urinishini sanaydi (kompyuter/kun va manzil/soat limiti: `desktop.rate.register_*`; muvaffaqiyatsiz urinish ham); 2026-11-30 da 4 urinish 22 soniyada kunlik limitni yeb qo'ygan. Shuning uchun:

1. `register/begin` yoki `register/finish` **4xx** (400..499) bilan rad etilsa (masalan `quote_replay`, `rate_limited`, `credential_mismatch`, `reg_session_gone`), keyingi `register/begin` **kamida 5 daqiqadan** (300 000 ms) keyin: `kutish = jitter(max(backoff, min(Retry-After, 3600 s), 300 s))`. Jitter polni pasaytirmaydi (haqiqiy kutish >= 300 s).
2. Bu kutish tugamaguncha "Qayta ulash" (qo'lda urinish) ham `register/begin` yubormaydi (kompyuter hali ro'yxatdan o'tmagan bo'lsa); holat matni: `hold_wait` (docs/14 §2.1). Ro'yxat muvaffaqiyatli bo'lsa kutish bekor.
3. Pol **faqat** 4xx ga. 5xx va tarmoq xatosi (status 0) oddiy backoff (+`Retry-After`) bilan: server hisoblagichiga tegmagan bo'lishi mumkin va qisqa uzilish uzoq kutdirmasligi kerak.
4. Pol qo'llanmaydigan 4xx kodlari (o'z qoidasi bor): terminal holat kodlari (`tpm_required`, `app_outdated`, `app_version_blocked`, `proto_unsupported`, `tpm_untrusted`, `ek_invalid`, `vm_detected`, `os_unsupported`, `attestation_kind_unsupported`, `device_revoked`, `device_blocked`, `device_quarantined`, `device_clone_suspect`, `bad_schema $.consent`: qayta urinish yo'q, holat o'zgarguncha), `desktop_disabled` (5 daqiqa), `clock_skew` (server vaqti qo'llangach 1 s da qayta, `GET /time` bilan moslashtirish urinishi).

**2.7.3. `registration_paused` (503).** `kutish = min(6 soat, max(Retry-After, 15 daqiqa))`; ro'yxat urinishi bu vaqt oralig'ida yo'q (mavjud kompyuterlar ishlayveradi). Jitter TAVSIYA (Windows 1.0.15 qo'shmaydi).

**2.7.4. WebSocket upgrade rad etilsa (§5.1, SHART).** Server upgrade'ni `101` bilan emas, oddiy HTTP javob bilan rad etganda:

1. Xato kodi: `X-DK-Error: <kod>` sarlavhasi (qiymat `^[a-z0-9_]{1,64}$`, aks holda e'tiborsiz); sarlavha yo'q bo'lsa tana `{"error":{"code"}}`. **Tana bo'sh bo'lishi mumkin**: server `proto_unsupported` kabi kodni faqat sarlavhada beradi. Kutish: `Retry-After` sarlavhasi (2.7.1).
2. Qaror:

| Javob | Ilova nomi (`Fail`) | Harakat |
|---|---|---|
| kod `proto_unsupported`, `app_outdated`, `app_version_blocked` (sarlavhada yoki tanada) | shu kod | terminal "yangilash kerak" (`DK-VER-1`), qayta urinish yo'q (§5.5 1008 qatori kabi) |
| `4xx` + boshqa kod | shu kod | §9 jadvalidagi harakat: `device_revoked/blocked` = `REVOKED`, `device_quarantined` = karantin, `desktop_disabled` = 5 daqiqa, `device_unknown` = qayta ro'yxat; qolganlari backoff + `Retry-After` + jitter |
| `429` (kodsiz ham) | `rate_limited` | backoff + `Retry-After` + jitter (`DK-SRV-2`) |
| `4xx` kodsiz (429 emas) | `ws_blocked` | oddiy backoff (`DK-NET-5`) |
| `5xx` (500, 502, 503, 504; sarlavhada kod bo'lsa ham, yuqoridagi terminal kodlardan tashqari) | **`ws_unavailable`** | oddiy backoff; foydalanuvchiga `DK-SRV-2` ("server band"). `ws_blocked` / `DK-NET-5` **emas**: server qayta ishga tushayotganda proksi/firewall aybdor ko'rinmasin |
| javobsiz uzilish, taym-aut, TLS/proksi xatosi | `ws_timeout`, `ws_refused`, `ws_dns`, `ws_pin_mismatch`, `ws_proxy_*`, `ws_blocked` ... | tarmoq turi bo'yicha (docs/14 `DK-NET-*`), backoff |

**2.7.5. Imzolangan config'ni muddatidan oldin yangilash (SHART).** Ilova `ONLINE` holatida har <= 5 daqiqada `config.expires_at` ni tekshiradi; `expires_at - server_now < 3 soat` bo'lsa o'zi `GET /api/desktop/v1/config` (imzolangan REST, jadvaldagi 9-qator) qiladi va natijani odatdagi qoida bilan qabul qiladi (imzo, `seq`, muddat). Server faqat `seq` o'zgarganda `config` freymini push qiladi, shuning uchun bu yangilash bo'lmasa muddati o'tgan config eng qattiq build standartiga qaytadi va `obvote://` so'rovlari tashlanadi. Xato holat mashinasiga tegmaydi: keyingi tekshiruvda qayta uriniladi. Shu sikl e'lon qilingan yangi `base` manzilni (§2.4) taymer bilan sinaydi.

**2.7.6. Ovoz intent'ini qayta yuborish (v1 REST, SHART).** `POST <intent_url>` tarmoq xatosi (status 0) yoki `5xx` bilan tugasa ilova **xuddi shu tanani** (bir xil `intent`, `sig`, `quote`: qayta imzolamaydi, quote'ni qayta olmaydi) qayta yuboradi: ko'pi bilan **2 marta** (jami 3 yuborish), 1-qayta urinishdan oldin 300 ms, 2-sidan oldin 1000 ms; **faqat** offer muddati (`expires`) tugamagan va bekor qilinmagan bo'lsa. REST so'rov imzosi (`X-DK-Ts/Nonce/Sig`) har yuborishda yangi, tana bir xil. `4xx` da qayta urinish yo'q (xato kodi bo'yicha: `tamper_blocked`, `device_quarantined`, `offer_mismatch inventory_stale` va h.k.). Server idempotentligi shunga tayanadi: bir xil intent qayta = oldingi natija (`offer_used` + `details.state`), yangi ovoz yaratilmaydi (jadvaldagi 12-qator, §6.2-3). v2: intent shifrlangan WS ichida (§6.4), bu band qo'llanmaydi.

## 3. Autentifikatsiya turlari

| Tur | Kim | Qanday |
|---|---|---|
| `none` | ilova | ochiq endpoint, IP rate limit (`/time`, `/version`, `/register/*`) |
| `session` | sayt | mavjud OneID sessiyasi + CSRF (mavjud cabinet qoidasi) |
| `device` | ilova | imzolangan so'rov (DSK), qurilma `active` (aks holda holat kodi) |
| `ws` | ilova | challenge -> imzolangan `hello` -> zanjirli `hb` |
| `token` | brauzer | URL'dagi bir martalik token (yuklash) |

## 4. Endpointlar

Barcha yo'llar `{base_url}` ostida (§2.4): `{base_url}/api/desktop/v1/...`. "Idem." = qayta yuborilganda xulq.

| # | Yo'l | Metod | Auth | So'rov -> javob (sxema) | Xatolar (asosiy) | Idem. | Rate limit (panel) |
|---|---|---|---|---|---|---|---|
| 1 | `/api/desktop/v1/download/token` | POST | session | `site-and-device#download_token_request` -> `download_token_response` | `rate_limited`, `desktop_disabled`, `os_unsupported` | har chaqiruv yangi token | `desktop.download.max_per_user_day`, `desktop.rate.download_ip_hour` |
| 2 | `/api/desktop/v1/download/{token}` | GET | token | 302 -> qisqa muddatli imzolangan fayl URL'i (rasmiy host) | `download_token_gone` (410) | atomik sarflash, ikkinchisi 410 | IP |
| 3 | `/api/desktop/v1/time` | GET | none | -> `{"server_time"}` | `rate_limited` | ha | IP |
| 4 | `/api/desktop/v1/version?platform=&arch=&channel=&distro=&v=` | GET | none | -> `server-docs#release_doc` (Ed25519, release kaliti; platformaning versiya siyosati, §4.3) | `bad_request`, `os_unsupported` (siyosat yo'q) | ha (kesh 5 daq) | IP |
| 5 | `/api/desktop/v1/register/begin` | POST | none | `register#begin_request` -> `begin_response` | `app_outdated`, `tpm_required`, `attestation_kind_unsupported`, `tpm_untrusted`, `ek_cert_missing`, `ek_invalid`, `ak_invalid`, `vm_detected`, `os_unsupported`, `inventory_invalid`, `inventory_fp_mismatch`, `device_revoked/blocked`, `rate_limited` | har chaqiruv yangi sessiya (eskisi bekor) | `desktop.rate.register_ip_hour`, `..._asn_hour`, `..._ek_day` |
| 6 | `/api/desktop/v1/register/finish` | POST | none (+reg_session) | `register#finish_request` -> `finish_response` (201 yangi / 200 mavjud) | `reg_session_gone`, `credential_mismatch`, `quote_invalid`, `dsk_invalid`, `device_clone_suspect`, `device_quarantined` | sessiya bir martalik: takror = `reg_session_gone` | reg bilan bir |
| 9 | `/api/desktop/v1/config` | GET | device | -> `server-docs#config_doc` | holat kodlari | ha | `desktop.rate.request_device_min` |
| 10 | `/api/desktop/v1/inventory` | POST | device | `inventory_report_request` -> `inventory_report_response` | `inventory_invalid`, `inventory_fp_mismatch`, `nonce_replayed` (eski `seq`) | `seq` bo'yicha: bir xil `seq` + bir xil tana = oldingi javob | shu |
| 11 | `/api/desktop/v1/ws` | GET (Upgrade) | ws | §5 | yopish kodlari §5.5 | bitta ulanish/qurilma | `desktop.rate.ws_connect_device_min` |
| 12 | `/api/desktop/v1/vote/intent/{token}` (v1; **v2** da ishlatilmaydi: intent shifrlangan WS ichida, §6.4) | POST | device | `vote-intent#request` -> `response` | `offer_gone`, `offer_used`, `offer_mismatch`, `device_offline`, `quote_invalid`, `vote_not_allowed`, `device_limit`, `phone_required`, `device_quarantined` | bir xil intent qayta = oldingi natija (`offer_used` + `details.state`); boshqa intent = `offer_used` | `desktop.rate.intent_device_min` |
| 13 | `/api/desktop/v1/revoke` | POST | device | `revoke_request` -> `revoke_response` | holat kodlari | ha | shu |
| 14 | `/api/desktop/v1/site/link/begin` | POST | session + CSRF | (tana yo'q yoki `link_begin_request {prefer?}`) -> `site-and-device#link_begin_response`: `mode = local_port` (`challenge`, `ports[]`; `mode` yo'q = shu, o'zgarmagan) yoki `mode = url_scheme` (`link_id`, `challenge`, `url`, `expires_in`; §4.4) | `rate_limited`, `desktop_disabled`, `bad_schema $.consent` (rozilik rejimi `site`), `bad_schema $.prefer` | har chaqiruv yangi challenge/link; sessiyaning eski challenge/linki yoqiladi | `desktop.rate.link_user_min` |
| 15 | `/api/desktop/v1/site/link/finish` | POST | session + CSRF | `link_finish_request` -> `link_finish_response` | `bad_signature`, `link_gone`, `clock_skew`, `device_offline`, `device_quarantined`, `device_revoked`, `app_outdated`, `tamper_blocked` | challenge bir martalik | shu |
| 16 | `/api/desktop/v1/consent?lang=` | GET | none | `{mode, version, lang, short, full}` (`&html=1` = o'qish sahifasi) | `rate_limited` | ha | IP |
| 17 | `/api/desktop/v1/site/link/status?link_id=` (2026-11-27 (4)) | GET | session + CSRF | -> `site-and-device#link_status_response` (`pending` / `linked` / `failed {code, reason?}`; §4.4) | `link_gone` (410: `link_id` yo'q yoki boshqa sessiyaniki), `rate_limited` | ha (holatni o'qiydi) | `desktop.rate.link_status_user_min` |
| 18 | `/api/desktop/v1/update/check` (2026-11-27 (5), v1 va v2) | POST | device | `site-and-device#update_check_request` -> `update_check_response` (`dk-release-2` offline imzo + `dk-rollout-2` + bir martalik `download.url`; §4.5) | `update_unavailable` (404), holat kodlari, `rate_limited` | ha (yangi token) | `desktop.rate.update_check_device_hour` (12) |
| 19 | `/api/desktop/v1/update/file/{token}` (2026-11-27 (5)) | GET | device (+ token) | 200 + to'liq fayl (`X-Accel-Redirect`) | `update_token_gone` (410: ishlatilgan / muddati o'tgan / boshqa qurilmaniki) | token bir martalik | `desktop.rate.update_file_device_day` (3) |
| 20 | `/api/desktop/v1/update/report` (2026-11-27 (5)) | POST | device | `site-and-device#update_report_request` -> `{"data": {"ok": true}}` | holat kodlari | ha | `desktop.rate.request_device_min` |
| 21 | `/api/desktop/v2/time?n=` (**v2**) | GET | none | -> `server-docs#time_doc` (Ed25519 imzolangan, mijoz `n`; CRYPTO-v2 §5) | `rate_limited`, `bad_request` (`n` yo'q) | ha | IP |
| 22 | `/api/desktop/v2/krl` (**v2**) | GET | none | -> `server-docs#krl` (ROOT imzosi; CRYPTO-v2 §3.3); manba panel `desktop.update.krl` (2026-12-12) | `rate_limited`; ro'yxat yo'q = `update_unavailable` (404, ilova saqlanganini qoldiradi) | ha (kesh 5 daq) | IP |

Sayt (cabinet) endpointlari, mavjud uslubda (`DeviceAttestController` kabi `{state, message}` javob):

| Yo'l | Metod | Vazifa |
|---|---|---|
| `GET /{lang}/cabinet/vote/{id}/desktop/status` | GET | holat (`site_status_response`); sayt 2-5 s da so'raydi |
| `POST /{lang}/cabinet/vote/{id}/desktop/start` | POST | ovoz boshlash: server tekshiradi va ilovaga `vote_offer` yuboradi -> `DESKTOP_WAIT_APP` |
| `POST /{lang}/cabinet/vote/{id}/desktop/cancel` | POST | ochiq taklifni bekor qilish (`offer_cancel`) |
| `POST /{lang}/cabinet/vote/{id}` | POST | **mavjud** ovoz endpointi, `confirm` = bir martalik vote path; desktop kanalida iste'mol shartlari §6.3 |
| `GET /{lang}/cabinet/desktop` | GET | "mening kompyuterlarim": reg_number, oxirgi aloqa, holat, uzish |
| `POST /{lang}/cabinet/desktop/{reg_number}/remove` | POST | hisobdan uzish (registr qatori qoladi) |

Telefon/planshet (mavjud `VoteChannelPolicy`, mobil UA yoki sahifa signallari) ovoz sahifasiga kirsa: `APP_ONLY` + mobil ilovaga yo'naltirish (deep link, do'kon havolalari); desktop endpointlari telefon UA uchun ham `APP_ONLY` qaytaradi.

### 4.1. Ro'yxat ketma-ketligi

1. Ilova birinchi ishga tushadi -> rozilik (rejim `site`/`off`: oyna YO'Q; `app_short`/`app_full`: §2.5) -> TPM tekshiruvi (yo'q/o'chiq: yo'riqnoma, `tpm_required` holati, serverga hech narsa yuborilmaydi).
2. `GET /version` (min versiya), `GET /time` (offset).
3. AK yaratadi (yoki mavjudini o'qiydi), EK pub + sertifikatlarni o'qiydi, inventar va `fp` ni hisoblaydi.
4. `POST /register/begin` -> server: profil+sxema, versiya, OS allowlist, VM siyosati, EK tekshiruvi (CRYPTO §4.3), AK atributlari, inventar allowlist, `fp` qayta hisoblash, rate limit; `secret` + MakeCredential -> `begin_response`.
5. Ilova (**v2**: avval `begin_response.srv` imzosini ONLINE kalit sertifikati bilan tekshiradi, CRYPTO-v2 §11.3): `ActivateCredential` -> `secret`; DSK yaratadi; `TPM2_Certify(DSK, AK, qualifyingData)`; `TPM2_Quote(AK, pcrs, qualifyingData)`.
6. `POST /register/finish` -> server: sessiya (bir martalik), `secret` (doimiy vaqt), Certify, Quote, klon tekshiruvi (INVENTORY §7.3), `DeviceRegistry::register(...)`, `desktop_keys` yozuvi, drift (mavjud qurilma) -> `finish_response` (`device_id`, `reg_number`, imzolangan `config`).
7. Ilova mahalliy portni ochadi (`127.0.0.1:0`, tasodifiy) va WS ga ulanadi (§5), `hello.local_port` ni e'lon qiladi; holat `ONLINE`.

Ro'yxat (`begin`/`finish`) 4xx bilan rad etilsa keyingi urinish >= 5 daqiqadan keyin (§2.7.2): server har urinishni sanaydi.

### 4.2. Ulash ketma-ketligi (ovoz paytida, avtomatik; kod/seriya yo'q)

Ilova o'zi ro'yxatdan o'tgan (4.1), hisobga bog'lanmagan. Foydalanuvchi ovoz bosganda: `site/link/begin` (OneID sessiyasi) -> mahalliy port orqali challenge -> ilova DSK bilan imzolaydi -> `site/link/finish`: server imzoni tekshiradi, qurilma holati/onlayn/versiya/tamper (+ `desktop.link.require_same_ip`: bir xil ommaviy manzil) va `(user, session, device)` ni bir ovoz uchun bog'laydi (`desktop_links`). Batafsil: LOCAL-PORT §6. Hisobga bog'lanish doimiy emas: har ovozda qayta (jim) bajariladi.

**Ikki rejim (2026-11-27 (4), orqaga mos).** `local_port` (yuqoridagi, o'zgarmagan; Chrome/Firefox) va `url_scheme` (§4.4; Safari va mahalliy portni bloklaydigan brauzerlar/siyosatlar: Edge LNA siyosati, rad etilgan LNA ruxsati). Ikkalasining natijasi bir xil: `desktop_links (user, session, device)` yozuvi, keyin mavjud `desktop/start` -> `vote_offer` oqimi. Rejim tanlovi: LOCAL-PORT §8.1.

### 4.3. Versiya siyosati (panel "Versiyalar", 2026-11-26 qo'shildi, orqaga mos)

Egasi qarori: qaysi OT ga qaysi versiya majburiy ekanligi panelda boshqariladi. Har siyosat qatori kaliti: `os` (`windows`/`linux`/`macos`) + `arch` (`x64`/`arm64`) + `channel` (`stable`/`pilot`) + `distro` (`*` yoki Linux uchun `ubuntu`/`debian`/`kali`/`rhel`). Qiymatlari: `min_version` (pastda ishlamaydi, ovoz yo'q), `recommended_version` (pastda yangilash taklifi, ovoz bor), `latest` + rasmiy hostdagi `url` + `sha256` + `size` (`desktop.download.host` dan boshqa host rad), `force_update` (true = `latest` minimal hisoblanadi: darhol yangilash), `blocked_versions` (aniq zaif versiyalar), chiqarilgan sana, o'zgarishlar matni (uz/oz/ru/en/kp, qatorlar ro'yxati: OB-CJ1 boshqaruv belgisiz).

Linux `distro`: ilova `/etc/os-release` `ID` ni (Kali `kali-rolling` -> `kali`) yuboradi; `ID` panel ro'yxatida bo'lmasa server `ID_LIKE` (`platform.distro_id_like`) so'zlaridan birinchi mosini oladi (Rocky/Alma -> `rhel`). `X-DK-App` 5-qismi = shu moslangan `distro`.

**Tanlash va hukm** (normativ; `test-vectors/misc.json -> version_policy`, ikkala referens implementatsiyada): (1) Linux'da avval `distro` qatori, keyin `*` qatori; **qator yo'q = `os_unsupported`** (standart eng qattiq: noma'lum platforma rad); (2) samarali minimum = `force_update ? max(min_version, latest) : min_version`, ustiga panelning umumiy `desktop.app.min_version` pastki chegarasi; (3) tartib: versiya formati noto'g'ri -> `bad_request`; `blocked_versions` ichida -> `app_version_blocked`; samarali minimumdan past -> `app_outdated`; `recommended_version` dan past -> `update_available` (ovoz bor); aks holda `ok`.

**Qayerda tekshiriladi**: `register/begin` (`app`), har imzolangan so'rov (`X-DK-App: <platform>/<arch>/<version>[/<channel>[/<distro>]]`; 4- va 5-qism ixtiyoriy, eski ilova uchun `stable`), WS `hello` va har 4-heartbeatda (siyosat o'zgarsa darhol: `update_required {min_version}` freymi, keyin yopish `4026` / `4027`), vote intent (`intent.app_version`), ovoz iste'moli (presence'dagi versiya). `release_doc` ga qo'shilgan **ixtiyoriy** maydonlar: `distro`, `recommended_version`, `blocked_versions`, `force_update` (= `force`), `notes`; eski ilova ularni e'tiborsiz qoldiradi (imzo baribir to'liq hujjat ustida). Yangi xato kodi: `app_version_blocked` (426, WS 4027, ilova harakati `update`).

### 4.4. URL sxemasi orqali server vositachiligidagi ulash (`url_scheme`, 2026-11-27 (4), orqaga mos)

**Nima uchun.** Safari https sahifadan `ws://127.0.0.1` ga ulanmaydi; Chrome/Edge'da LNA ruxsati rad etilishi yoki korporativ siyosat (Edge `LocalNetworkAccess*` siyosatlari) bilan bloklanishi mumkin. Bu rejimda brauzer ilovaga **faqat OS orqali** (`obvote://` URL sxemasi) bitta server havolasini uzatadi; javob brauzerga emas, ilovaning ochiq WSS kanali orqali **serverga** ketadi. Mahalliy port kerak emas (macOS ilovasi uni umuman ochmasligi mumkin: `docs/09` §3 M9). `local_port` rejimi (LOCAL-PORT §1-7) o'zgarmaydi.

**Oqim (normativ):**

1. **Sayt -> server.** `POST /api/desktop/v1/site/link/begin` (OneID sessiyasi + CSRF + `Origin` = sayt origin'i), tana `{"prefer": "url_scheme"}` (`site-and-device#link_begin_request`). Server `url_scheme` ni faqat **`desktop.link.url_scheme = true` VA `desktop.link.require_same_ip = true`** bo'lganda beradi; aks holda `mode = local_port` javobi (sayt Safari'da "bu brauzerda ishlamaydi: Chrome/Firefox yoki telefon ilovasi" matnini ko'rsatadi). Javob (`link_begin_url_scheme`): `mode = "url_scheme"`, `link_id` (16 B tasodifiy, >= 128 bit, b64u), `challenge` (32 B), `url`, `expires_in` (= `desktop.link.ttl`), ixtiyoriy `poll_ms`, `state` (maslahat). Server saqlaydi: `SHA-256(link_id)`, `SHA-256(challenge)`, user, `session_hash`, sessiyaning ommaviy IP'si (IPv6: /64), `expires_at`, holat `pending`. Sessiyada bitta faol link/challenge: yangi `begin` eskisini yoqadi. Tana yo'q, `{}` yoki `prefer = local_port` = mavjud `local_port` javobi (o'zgarmagan; `mode` maydonisiz bo'lishi mumkin).
2. **`url` shakli:** `obvote://link?l=<link_id>&c=<challenge>[&b=<base tag>]`, `b = b64u(SHA-256("ob-dk-b1" || 0x00 || base_url))[0..8 bayt]` (11 belgi; `base_url` §2.4 kanonik shaklda). `b` faqat marshrut (ilova boshqa serverning linkini o'z serveriga yubormaydi), sir emas; server uni qo'shadi (TAVSIYA). Vektor: `link.json -> url`.
3. **Sayt -> OS -> ilova.** Sayt `url` ni foydalanuvchi bosishi bilan ochadi (`<a href>` yoki `location.href`; brauzer "ilovani ochish" so'rovini ko'rsatishi mumkin). OS ilovani faollashtiradi (ishlamayotgan bo'lsa ishga tushiradi). Ilova URL'ni LOCAL-PORT §8.3 qoidasi bilan tahlil qiladi (`link.json -> url_parse`) va **brauzerga hech narsa qaytarmaydi** (javob kanali yo'q).
4. **Ilova -> server (WSS).** Ilova `ONLINE` (§5.2 `ready` olingan) bo'lsa darhol, aks holda ulanib `ready` olgach (lekin URL olinganidan `desktop.link.ttl` ichida) `link_claim` freymini yuboradi (`ws-frames#link_claim`): `{t: "link_claim", link_id, challenge, reg, ts, sig}`; `reg` = o'z `reg_number`; `sig = RS256(DSK)` over `M("ob.dk.link.claim.v1", {link_id, challenge, reg, ts})` (freym `t`, `sig`, `app_attest` siz; vektor `link.json -> claim`). macOS: qo'shimcha `app_attest {key_id, assertion}` (App Attest assertion, `clientDataHash = SHA-256(o'sha M(...) xabari)`; APPLE.md). Ilova `link_claim` ni **faqat** imzolangan config'da `settings.link_url_scheme = true` bo'lsa yuboradi (eski server bu freymni bilmaydi va 4400 bilan yopadi); bir vaqtda bitta da'vo (`link_claim_ack` yoki 10 s kutadi); kutish paytida yangi URL kelsa faqat eng oxirgisi saqlanadi.
5. **Server tekshiruvi** (birinchi rad bilan to'xtaydi; normativ tartib va natija: `link.json -> decisions`): (1) rate limit `desktop.rate.link_claim_device_min` -> `rate_limited` (link o'zgarmaydi); (2) `link_id` yo'q -> `link_gone/unknown`; (3) `pending` emas -> `link_gone/used` (bir martalik: takror da'vo); (4) muddati o'tgan -> `link_gone/expired`; (5) `challenge` mos emas -> `link_gone/challenge_mismatch`; (6) `reg` shu WS ulanishining qurilmasi emas -> `bad_signature/reg_mismatch`; (7) `ts` oynasi (`desktop.clock.skew`) -> `clock_skew`; (8) DSK imzosi (ro'yxatdagi joriy DSK; macOS'da App Attest assertion ham, APPLE.md) -> `bad_signature`; (9) presence jonli va ovozga yaroqli -> `device_offline`; (10) registr holati `active` -> `device_quarantined` / `device_revoked` / `device_blocked`; (11) versiya siyosati -> `app_outdated`; (12) tamper `block_vote` -> `tamper_blocked`; (13) ilovaning WSS ulanish IP'si = linkdagi sessiya IP'si (IPv6 /64) -> `link_gone/ip_mismatch` (`url_scheme` linki faqat `require_same_ip = true` da beriladi, shuning uchun bu tekshiruv **har doim**). (5)-(13) rad bo'lsa link `failed` (sarflangan). Muvaffaqiyat: link `linked`, `desktop_links (user, session, device)` yoziladi (xuddi `site/link/finish` dagidek: qurilma-hisob limitlari, umr `desktop.vote.offer_ttl + desktop.vote.path_ttl`), jurnal `vote.desktop.link` (`mode = url_scheme`).
6. **Server -> ilova:** `link_claim_ack {t, link_id, result: "linked" | "failed", code?, reason?}` (`ws-frames#link_claim_ack`). Rad ulanishni **yopmaydi** (faqat sxema xatosi 4400). Ilova faqat tray holatini o'zgartiradi (oyna yo'q).
7. **Sayt kutadi:** `GET /api/desktop/v1/site/link/status?link_id=` (sessiya + CSRF) har `poll_ms` (standart 1500; 1000..2000) da, ko'pi bilan `expires_in` davomida: `{state: "pending", expires_in}` | `{state: "linked", reg_number}` | `{state: "failed", code, reason?}`. `code` mavjud xato katalogidan (`link_gone`, `bad_signature`, `device_offline`, `device_quarantined`, `device_revoked`, `device_blocked`, `app_outdated`, `tamper_blocked`, `clock_skew`, `rate_limited`); `reason`: `unknown | used | expired | challenge_mismatch | reg_mismatch | ip_mismatch`. Muddat o'tsa (ilova da'vo qilmadi: o'rnatilmagan, oflayn, URL ochilmadi) `failed {link_gone, expired}`. Boshqa sessiyaning yoki noma'lum `link_id` = `410 link_gone` (mavjudlik oshkor qilinmaydi). `linked` dan keyin mavjud oqim: `desktop/status` -> `desktop/start` -> `vote_offer` (§6).

**Xato katalogi o'zgarmaydi** (yangi kod yo'q): IP mos kelmasligi = `link_gone` + `reason = ip_mismatch` (katalog tavsifi "... yoki manzil mos emas" ni qamraydi).

**Xavfsizlik (normativ asoslash):**

- `obvote://` ni **istalgan** sayt ochishi mumkin, shuning uchun ilova URL'dagi ma'lumotga ishonmaydi: uni faqat serverga, o'z WSS kanali orqali, DSK imzosi bilan yuboradi; brauzerga hech narsa qaytmaydi, mahalliy port kerak emas.
- `link_id` faqat **bizning origin'imizdagi** OneID sessiyasi uchun yaratiladi (`site/link/begin`: sessiya cookie `SameSite`, CSRF token, `Origin` tekshiruvi): begona domen link yarata olmaydi. Begona sayt bizning foydalanuvchimizning `link_id` sini bilmaydi (>= 128 bit, faqat shu sessiyaga qaytariladi, jurnalda faqat xesh).
- **"Teskari ulash" hujumi**: fishing sayt O'Z sessiyasining (yig'ilgan OneID login) linkini qurbonning brauzerida ochtiradi; qurbon kompyuteri hujumchi hisobiga bog'lanib, keyin hujumchi uchun avtomatik imzolashi mumkin edi. Asosiy chora (13) **bir xil ommaviy IP**: hujumchi sessiyasi va qurbon ilovasi bir NAT ortida bo'lishi shart; shu sababli `url_scheme` faqat `require_same_ip = true` da beriladi. Qoldiq: umumiy NAT/CGNAT (ofis, universitet, mobil operator) ichidagi hujumchi; qoplanadi: qisqa TTL (standart 60 s), bir martalik link, qurilma-hisob limiti, `desktop.rate.link_claim_device_min`, tamper/anomaliya qoidalari (`ip_crowd`, `ip_burst`). **Qoldiq xavf** (README ochiq savol 11).
- Ilova bir vaqtda bitta `link_claim`; server qurilma bo'yicha rate limit; sayt holat so'rovi `desktop.rate.link_status_user_min`.
- Link yozuvi qisqa umrli (TTL + 10 daqiqa), keyin o'chiriladi; jurnalda `link_id` emas, `SHA-256(link_id)`.

### 4.5. Avtomatik yangilanish (2026-11-27 (5); v1 va v2 ilovalar uchun, orqaga mos)

Qurilma-autentifikatsiyalangan yangilanish (CRYPTO-v2 §12): ilova `update_required` olganda, ishga tushishda va kuniga bir marta `POST update/check` (DSK imzoli, v1 yoki v2 so'rov imzosi) yuboradi. Javobda offline imzolangan `dk-release-2` (RELEASE kaliti, ROOT -> kcert zanjiri), qurilmaga xos `dk-rollout-2` (foiz, to'xtatish, majburiylik) va bir martalik `download.url` (300 s, shu `device_id` ga bog'liq). Ilova faylni `GET update/file/{token}` (DSK imzoli) bilan oladi va **o'rnatishdan oldin** quyidagilarni shu tartibda tekshiradi (`v2-release.json -> update`): manifest imzosi va oynasi (`E-UP-1`) -> rollout (`halted` yoki yaroqsiz = kutadi) -> versiya pasaytirish taqiqi (`E-UP-5`) -> SHA-256 va hajm (`E-UP-2`) -> OS imzosi: Windows `WinVerifyTrust`, Linux paket GPG imzosi, macOS notarization (`E-UP-3`) -> imzolovchi manifestdagi `signers[]` **va** build'dagi pin ro'yxatida (`E-UP-4`). Birortasi o'tmasa o'rnatmaydi va `POST update/report {version, result, code}` yuboradi. v1 `GET /version` (`release_doc`, `dk-release-1`) va brauzer orqali qo'lda yuklash zaxira sifatida qoladi. Server: panel versiya qatorida `rollout_percent` (standart 0), `halted`; `bucket = uint16be(HMAC-SHA256(K_rollout, device_id|version)[0..2]) mod 100 < rollout_percent` bo'lsa taklif (minimal versiyadan past bo'lsa har doim); reyestr `desktop_update_downloads`.

## 5. WebSocket protokoli

### 5.1. Ulanish

`GET /api/desktop/v1/ws`, `Sec-WebSocket-Protocol: ob-dk.v1` (boshqasi = 400), `X-DK-Proto: 1`, `X-DK-App`. **v2** ilova: `Sec-WebSocket-Protocol: ob-dk.v2, ob-dk.v1`, `X-DK-Proto: 2`; server §11 qoidasi bilan bittasini tanlaydi va javobda qaytaradi; `ob-dk.v2` tanlansa §5.6 davom etadi. Faqat matn freymlari, har freym bitta JSON obyekt (`schemas/ws-frames.json`), <= 16 KiB. Siqish (`permessage-deflate`) TAQIQ (CRIME tipidagi xavf va kanonik o'lchamlar).

Upgrade `101` bilan emas, HTTP xato bilan rad etilsa (4xx: kod `X-DK-Error` sarlavhasida, tana bo'sh bo'lishi mumkin; `Retry-After`; 5xx = `ws_unavailable` / `DK-SRV-2`): mijoz xulqi §2.7.4.

### 5.2. Autentifikatsiya

1. Server -> `challenge {n, server_time, proto}`.
2. Ilova -> `hello` (`device_id`, `app`, `cfg_seq`, `n` = challenge, `ts`, `sig` RS256 DSK) **10 s ichida** (`desktop.ws.hello_timeout`).
3. Server: imzo (joriy DSK), `n`, `ts` oynasi, qurilma `active`, versiya >= min, kill-switch o'chiq, `hello.local_port` (ixtiyoriy, tasodifiy mahalliy port) serverga e'lon qilinadi va `desktop_sessions` ga yoziladi; presence ovozga yaroqli bo'lishi uchun ulash (§4.2) ovoz paytida alohida tekshiriladi.
4. Server -> `ready {conn_id, hb_s, presence_ttl_s, n_next, server_time, status}`; agar `cfg_seq` eski bo'lsa darhol `config` freymi.
5. Shu qurilmaning eski ulanishi bo'lsa unga `bye {reason: "replaced"}` va yopish `4009` (bitta kanal).

### 5.3. Heartbeat va presence

- Ilova har `hb_s * U` (standart 15 s; `U` har safar `[0.80, 1.00]` da tasodifiy, TAMPER.md §6.1) `hb {seq, n, ts, state, fp_all, tamper?, sig}` yuboradi; `tamper` (TAMPER.md §2) imzo ichida, yo'q bo'lsa server `report_missing` siyosatini qo'llaydi; `seq` 1 dan qat'iy +1; `n` = oxirgi `ready`/`hb_ack` dagi `n_next` (zanjir: eski yoki o'zga `n` = yopish `4401`).
- `desktop.hb.sign_every = 1` (standart): **har** heartbeat imzolangan. `N > 1` bo'lsa faqat `seq % N == 0` imzolangan, qolganlarida `sig` yo'q (kanal autentifikatsiyasiga tayanadi).
- Server har to'g'ri `hb` da `dk:pres:<device_id> = <gateway>|<conn_id>|<ts>` ni `presence_ttl_s` (standart 35 s) bilan yangilaydi va `hb_ack {seq, n_next, server_time, vote_block?, proto_warn?}` qaytaradi (`vote_block`: TAMPER.md §5; `proto_warn {v1_sunset}`: v1 tugash sanasi yaqin, ilova "ilovani yangilang" ko'rsatadi, eski ilova e'tiborsiz qoldiradi).
- `fp_all` oxirgi qabul qilingan inventarnikidan farq qilsa: server `inventory_request` yuboradi; 2 x `hb_s` ichida yangi inventar kelmasa presence **ovozga yaroqsiz** (ulanish qoladi).
- Presence o'chadi: ulanish yopilsa (darhol), TTL o'tsa, `revoke`/karantin/kill-switch. Presence o'chganda: shu qurilmaning barcha ochiq `vote_offer` lari bekor (`offer_cancel {reason: offline}` keyingi ulanishda emas, darhol saytga holat orqali), berilgan lekin iste'mol qilinmagan vote path'lar **iste'molda rad** bo'ladi (`device_offline`), chunki iste'mol presence'ni qayta tekshiradi. `desktop.presence.grace = 0` (standart): kechirim yo'q.
- Ilova: `hb_ack` 2 x `hb_s` davomida kelmasa ulanishni o'zi yopadi, holat `OFFLINE`, oynada "aloqa yo'q", ovoz tugmalari o'chadi.

### 5.4. Server -> ilova freymlari

| Freym | Ilova nima qiladi |
|---|---|
| `vote_offer {offer}` | Ed25519 imzo, `device_id`, muddat tekshiriladi; holat oynasini oldinga chiqaradi: tashabbus nomi, "Ovoz berasizmi?" (Ha/Yo'q), OS foydalanuvchi tasdig'i (Windows Hello / parol; mavjud bo'lmasa oddiy tugma) -> §6 |
| `offer_cancel` | oynadagi taklifni yopadi |
| `config {config}` | imzo, `seq`, muddat -> qo'llaydi |
| `revoke {revoke}` | imzo, `device_id`, `n` = joriy challenge -> holat `REVOKED`/`QUARANTINED`, ulanishni yopadi, qayta ulanmaydi (faqat foydalanuvchi "qayta tekshirish" bosganda bitta urinish) |
| `update_required` | `GET /version`, yangilashni boshlaydi; holat `OUTDATED` |
| `link_claim_ack` (2026-11-27 (4)) | `link_claim` natijasi (§4.4): `linked` = tray "ulandi"; `failed` = tray holati, ulanish ochiq qoladi |
| `inventory_request` | `POST /inventory` |
| `bye` | `retry_after_s` dan keyin qayta ulanadi |
| `error` | ko'rsatadi, server yopadi |

Ilova -> server freymlari: `hello`, `hb` va (2026-11-27 (4)) `link_claim` (§4.4; faqat `ready` dan keyin va imzolangan config'da `settings.link_url_scheme = true` bo'lsa).

### 5.5. Yopish kodlari

| Kod | Sabab | Ilova xulqi |
|---|---|---|
| 1000 / 1001 | normal / server ketmoqda | backoff bilan qayta |
| 1011, 1013 | ichki xato / vaqtincha (`registry_unavailable`) | backoff |
| 1008 | siyosat buzilishi (masalan subprotokol `ob-dk.v1` yo'q, ruxsatsiz kadr, `proto_unsupported`) | backoff bilan qayta; `proto_unsupported` bo'lsa qayta urinmaydi, "yangilash kerak" (`DK-UPD-*`/outdated) holatiga o'tadi |
| 4003 | `device_revoked` / `device_blocked` | qayta ulanmaydi |
| 4009 | boshqa ulanish bilan almashtirildi | 60 s kutadi, keyin bitta urinish (ikki nusxa ishlayotgan bo'lsa diagnostika) |
| 4026 | `app_outdated` | yangilash |
| 4027 | `app_version_blocked` (versiya panelda bloklangan) | yangilash |
| 4029 | `rate_limited` | `retry_after_s` |
| 4030 | `device_quarantined` | qayta ulanmaydi, oynada karantin |
| 4050 | `desktop_disabled` (kill-switch) yoki admin sessiyani uzdi (2026-11-27 (6)) | darhol qayta ulanmaydi: backoff (kamida 30 s, `retry_after` ga bo'ysunadi); kill-switch bo'lsa 5 daqiqada bir `GET /config`; ilova sabab kodi `DK-SRV-1` ("server to'xtatdi / sessiya uzildi") |
| 4400 | sxema/protokol xatosi | xato jurnali, backoff |
| 4401 | imzo/nonce/zanjir/vaqt xatosi | `GET /time`, qayta ulanish; ketma-ket 3 marta bo'lsa `reregister` |
| 4404 | `device_unknown` | qayta ro'yxat |
| 4408 | heartbeat kelmadi (TTL) | darhol qayta |
| 4421 | **v2** `aead_failed`: shifrlangan freym teg / `q` / epoch xatosi | yangi ulanish (yangi handshake), backoff; ketma-ket 3 marta bo'lsa diagnostika |
| 4422 | **v2** `rekey_required`: epoch limiti yoki sessiya umri tugadi | darhol yangi ulanish |

Qayta ulanish: eksponentsial backoff, to'liq jitter, asos 1 s, maksimum 60 s, `retry_after` ga bo'ysunadi (Rust qoralamasi `backoff.rs` bilan bir xil g'oya).

### 5.6. WebSocket v2 (`ob-dk.v2`, 2026-11-27 (5))

Kriptografiya va baytlar: CRYPTO-v2 §7-§9; sxema `schemas/ws-frames-v2.json`; vektorlar `v2-session.json`, `v2-frames.json`.

1. Server -> ochiq `challenge {proto: 2, conn, n, eph, server_time, kid, kch, kc, sig}` (ONLINE `srv` kaliti; ilova `kc` ni build'dagi ROOT bilan, `sig` ni `kc.pub` bilan tekshiradi; xato = ulanmaydi, `E-KC-*`).
2. Ilova -> ochiq `hello {proto: 2, versions, device_id, app, cfg_seq, local_port?, n, nc, eph, chh, ts, tamper?, sig}` `desktop.ws.hello_timeout` ichida; `versions` DSK imzosi ostida.
3. Ikki tomon X25519 + HKDF bilan sessiya kalitlarini hosil qiladi. Shundan keyin **faqat** `{t: "x", e, q, c}` freymlari; ochiq freym = 4400, teg/sanagich/epoch xatosi = 4421.
4. Server -> birinchi shifrlangan `ready {conn_id, hb_s, presence_ttl_s, rekey_s, server_time, status}`; `cfg_seq` eski bo'lsa shifrlangan `config` (`config_doc_v2`, ixtiyoriy `kc`, `krl`).
5. Ilova -> shifrlangan `hb {device_id, seq, ts, state, fp_all, tamper?, hc, sig}` (v1 dagi `n` zanjiri o'rniga xesh zanjiri `hc`); server -> `hb_ack {seq, server_time, vote_block?, proto_warn?}`. **Presence faqat birinchi to'g'ri shifrlangan `hb` dan keyin** yoziladi; qolgan presence qoidalari §5.3 bilan bir xil.
6. Har `desktop.v2.rekey_s` (600 s) da server `rekey {e: e+1}` yuboradi; `desktop.v2.session_max_s` (6 soat) o'tgach server `bye {reason: drain}` bilan to'liq qayta handshake talab qiladi.
7. Server -> ilova freymlari (shifrlangan): `vote_offer` (`dk-vote-offer-2`), `intent_result`, `rekey`, `config`, `revoke` (`dk-revoke-2`, `conn` ga bog'langan), `offer_cancel`, `update_required`, `inventory_request`, `link_claim_ack`, `bye`, `error`. Ilova -> server: `hb`, `intent` (§6.4), `link_claim` (§4.4, yorlig'i o'zgarmagan).

## 6. Ovoz oqimi

### 6.1. Qadamlar

| # | Kim | Nima | Server tekshiruvi (SHART, birinchi rad bilan to'xtaydi) |
|---|---|---|---|
| 1 | sayt | `GET .../desktop/status` -> `DESKTOP_NOT_LINKED` (sayt ulashni o'zi bajaradi, §4.2) yoki `DESKTOP_READY` | ulash, registr `active`, presence jonli va yaroqli, versiya, kill-switch, limit (oldindan ko'rsatish) |
| 2 | foydalanuvchi | saytda "Ovoz berish" | |
| 3 | sayt | `POST .../desktop/start` | sessiya, **VoteEntry ochilgan** (`VoteEntry::opened(session, initiative, browser_device)`, `desktop.vote.require_entry` standart true; yo'q = `403 entry_required`; 2026-11-27 (5), v1 va v2), `VoteChannelPolicy` = `desktop_app_required`, `VoteGate::eligibility(strictState)`, `stateRefusal`, presence (Redis, fail-closed), qurilma `active`, drift hard yo'q, ulash (`not_linked`), `DeviceGuard` limiti (tekshiruv, band qilish emas) |
| 4 | server | offer yaratadi: `offer_id`, `n` (32 B), intent token (24 B; faqat SHA-256 saqlanadi), bog'lanish: `acct_ref + device_id + season_id + initiative_id + session_hash`, TTL `desktop.vote.offer_ttl` (120 s); WS `vote_offer {offer}` | presence yo'q = offer yaratilmaydi (`device_offline`) |
| 5 | ilova | oynasiz, avtomatik: intent doc quradi, DSK bilan imzolaydi, AK bilan quote (qualifyingData = SHA-256(M("ob.dk.vote.v1", intent))) | |
| 6 | ilova | `POST <intent_url>` (imzolangan so'rov) | token (atomik, bir martalik), intent maydonlari = offer, `ts` oynasi, DSK imzo, quote (CRYPTO §6.3, PCR'lar), `fp_all` = oxirgi inventar, presence **hozir** jonli, qurilma `active`, drift hard yo'q, `stateRefusal` qayta, `DeviceGuard` |
| 6a | server | `intent.tamper` hukmi + `vote_speed`/`vote_rhythm`/`ip_*` anomaliyalari (TAMPER.md §5-6); qurilma `block_vote` ostida bo'lsa rad | `tamper_blocked`, karantin -> `device_quarantined` |
| 7 | server | `approve = true` -> offer `approved`, intent javobi `next: site_confirm` (telefon/raqam yo'q) | |
| 8 | sayt | status so'rovida `ELIGIBLE` + `confirm` (vote path) | path yaratishdan oldin: presence, `stateRefusal`, qurilma holati **yana**; `VotePaths::issue(acct, initiative, session, device_id, key_hash = hex(SHA-256(DSK SPKI)))`, TTL `desktop.vote.path_ttl` (180 s) |
| 9 | foydalanuvchi | saytda yakuniy tasdiq -> mavjud `POST /{lang}/cabinet/vote/{id}` (`confirm`) | §6.3 |
| 10 | server | qabul: kvitansiya; `vote_citizen_state` (kanal `desktop`), `vote_device_votes` +1, `DeviceRegistry::noteVote`; offer va intent o'chiriladi | |

### 6.2. Invariantlar

1. Presence yo'q -> offer yo'q, intent qabul qilinmaydi, vote path berilmaydi, vote path iste'mol qilinmaydi.
2. Vote path faqat imzolangan + quote'li intent bo'lgan offer uchun mavjud; brauzer DSK/AK'ni bilmaydi -> **front orqali aylanib bo'lmaydi** (07 E.3).
3. Bitta offer = bitta intent = bitta path = ko'pi bilan bitta ovoz; takrorlar idempotent (yangi ovoz yaratmaydi); shu sababli ilova intent'ni tarmoq xatosi/5xx da xuddi shu tana bilan qayta yuborishi mumkin (§2.7.6).
4. Offer, intent va path bir xil `acct_ref`, `device_id`, `season_id`, `initiative_id`, `session_hash` ga bog'langan; birortasi farq qilsa rad.
5. Ovoz siri: offer/intent/path yozuvlari qisqa TTL bilan, ovozdan keyin o'chiriladi; jurnalda hisob + tashabbus birga yozilmaydi (03 §9).

### 6.3. Iste'mol paytidagi qayta tekshiruv (mavjud vote endpointi, desktop kanali)

Atomik `VotePaths::consume(token, acct, initiative, session, device_id, key_hash)` + **presence jonli** (Redis Lua, fail-closed) + offer `approved` va ishlatilmagan + qurilma `active` + drift hard yo'q + `DeviceGuard::reserve` (5/mavsum, `vote.registry.max.desktop_attested`) + `VoteGate::stateRefusal` (allaqachon ovoz bergan / annulyatsiya) + telefon tasdig'i bajarilgan + kill-switch -> `VoteGate::voteNow` -> Core. Birortasi yo'q: rad, path sarflangan hisoblanadi, yangi urinish = yangi offer.

### 6.4. Ovoz oqimi v2 (2026-11-27 (5))

v1 dan farqi (CRYPTO-v2 §10; vektor `v2-intent.json`): (1) offer `dk-vote-offer-2` shifrlangan sessiyada keladi, **shu ulanishning `conn`** iga va VoteEntry'ga (`eb`) bog'langan, TTL `desktop.v2.offer_ttl` (60 s), `intent_url` tokeni yo'q; (2) ilova intentni (`dk-vote-intent-2`: `eb`, `th`, oxirgi `hc` bilan) DSK bilan imzolaydi, AK quote bilan bog'laydi va **shu ulanishda** ichki `intent {intent, sig, quote}` freymi bilan yuboradi (v1 dagi `POST /vote/intent/{token}` v2 da ishlatilmaydi); (3) server tekshiruvi CRYPTO-v2 §10.3 tartibida (boshqa ulanish / boshqa sessiya transkripti / eski `hc` = `session_unbound`, boshqa VoteEntry = `offer_mismatch`), natija ichki `intent_result {offer_id, status, next, code?}`; (4) imzolangan config `user_presence = click | hello` bo'lsa ilova intentdan oldin tray'da tasdiq oladi va `intent.presence` ni qo'yadi. Qolgan qadamlar (vote path, iste'mol, §6.2-§6.3 invariantlari) o'zgarmaydi.

## 7. Holat mashinalari

### 7.1. Ilova

| Holat | Kirish sharti | Chiqishlar |
|---|---|---|
| `CONSENT` | birinchi ishga tushish | rozilik -> `CHECK_TPM`; rad -> chiqish |
| `CHECK_TPM` | | TPM 2.0 yo'q/o'chiq -> `TPM_MISSING` (yo'riqnoma, qayta tekshirish tugmasi); bor -> `REGISTERING` |
| `REGISTERING` | | muvaffaqiyat -> `ONLINE`; vaqtinchalik xato -> backoff; doimiy rad (`tpm_untrusted`, `vm_detected`, `os_unsupported`, `attestation_kind_unsupported`) -> `UNSUPPORTED` |
| `OFFLINE` | ro'yxatdan o'tgan, WS yo'q | `ready` -> `ONLINE` |
| `ONLINE` | `ready` + `hb_ack` oqimi | `vote_offer` -> `OFFER_SHOWN`; uzilish -> `OFFLINE` |
| `OFFER_SHOWN` | taklif kelgan (oyna YO'Q: imzolash avtomatik, tray holati) | intent yuborildi / bekor / muddati -> `ONLINE` |
| `OUTDATED` | 426 / 4026 / `update_required` | yangilangach qayta ishga tushadi |
| `QUARANTINED` | 4030 / revoke(quarantined) | faqat foydalanuvchi "qayta tekshirish" (bitta `hello`); xodim qayta faollashtirsa `ONLINE` |
| `REVOKED` | 4003 / revoke | terminal (qayta o'rnatish ham bir xil EK -> baribir revoked) |
| `DISABLED` | 4050 / `kill_switch` | config kuzatadi |

Ovoz tugmasi faqat `ONLINE` va `OFFER_SHOWN` da faol (va versiya >= min). Tray belgisi rangi holatga mos (yashil = `ONLINE`).

### 7.2. Server: qurilma

Uch mustaqil o'q: (a) **registr holati** `active | quarantined | revoked | blocked` (mavjud, o'zgarishi faqat `setStatus` bilan, sababli, jurnalli); (b) **presence** `online | offline` (Redis TTL); (c) **ulash** (sessiya bilan, ovoz paytida) `open | linked | spent`. Ovozga yaroqlilik = `active` ∧ `online` ∧ inventar yangi ∧ juftlash `active` ∧ versiya ∧ kill-switch o'chiq.

### 7.3. Server: ovoz taklifi

`offered -> (intent: declined | approved) -> path_issued -> consumed`; har qaysi holatdan `expired`, `cancelled` (sayt), `offline` (presence o'chdi), `state_changed` (boshqa joyda ovoz berdi). Terminal holatlar qayta ochilmaydi.

## 8. Vaqt, nonce, replay

CRYPTO.md §9 jadvali normativ. Qisqacha: `|ts - server_time| <= desktop.clock.skew` (standart 30 s); har nonce bir martalik, saqlash muddati >= oynaning 2 barobari; server bergan nonce'lar (challenge, `n_next`, offer `n`, reg nonce) faqat o'z kontekstida (bir yorliq, bir ulanish, bir offer); WS zanjiri replay'ni ulanish ichida ham yopadi; TPM quote'da soat monotonligi (`quote_replay`). Vaqt testlari: `test-vectors/misc.json -> clock_skew`.

## 9. Xato kodlari

Manba: `test-vectors/errors.json` (2026-11-27 (5) dan 50 kod: `tamper_blocked` va 6 yangi kod oxiriga qo'shildi, mavjud qatorlar o'zgarmagan; HTTP, WS yopish kodi, qayta urinish, ilova harakati). Mavjud server kodlari (`device_limit`, `device_revoked`, `device_quarantined` va h.k.) bilan nomlar mos. Ilova foydalanuvchiga matnni **kod bo'yicha o'zi** (uz/oz/ru/kp) ko'rsatadi; `message` faqat jurnal uchun.

| Kod | HTTP | WS | Qayta urinish | Ilova harakati | Ma'nosi |
|---|---|---|---|---|---|
| `bad_request` | 400 | - | yo'q | `fix_client` | So'rov tuzilishi buzuq (JSON emas, sarlavha yetishmaydi) |
| `bad_schema` | 422 | 4400 | yo'q | `fix_client` | JSON Schema (spec/schemas) tekshiruvidan o'tmadi; details.path beriladi |
| `bad_canonical` | 422 | 4400 | yo'q | `fix_client` | OB-CJ1 qoidasi buzilgan (float, -0, bo'sh obyekt, takror kalit, taqiqlangan belgi) |
| `proto_unsupported` | 400 | 4400 | yo'q | `update` | X-DK-Proto / hello.proto server qo'llamaydi |
| `app_outdated` | 426 | 4026 | yo'q | `update` | Ilova versiyasi desktop.app.min_version dan past: majburiy yangilash |
| `app_version_blocked` | 426 | 4027 | yo'q | `update` | Ilova versiyasi panel ro'yxatida bloklangan (zaif versiya): majburiy yangilash, ovoz yo'q |
| `desktop_disabled` | 503 | 4050 | ha | `wait` | Kill-switch yoqilgan (desktop.kill_switch): hech qanday desktop amali yo'q |
| `clock_skew` | 401 | 4401 | ha | `resync_time` | ts server vaqtidan desktop.clock.skew_s dan ko'p farq qiladi; javobda server_time |
| `bad_signature` | 401 | 4401 | yo'q | `reregister` | Imzo kalitga mos emas (DSK/AK/Ed25519) |
| `nonce_replayed` | 401 | 4401 | yo'q | `retry_new_nonce` | Nonce allaqachon ishlatilgan |
| `nonce_unknown` | 401 | 4401 | ha | `retry_new_nonce` | Server bermagan yoki muddati o'tgan challenge/nonce |
| `device_unknown` | 401 | 4404 | yo'q | `reregister` | device_id registrda yo'q |
| `device_revoked` | 403 | 4003 | yo'q | `show_revoked` | Qurilma bekor qilingan (registry status revoked) |
| `device_blocked` | 403 | 4003 | yo'q | `show_blocked` | Qurilma bloklangan (registry status blocked) |
| `device_quarantined` | 403 | 4030 | yo'q | `show_quarantine` | Qurilma karantinda (hard drift, klon gumoni, qo'lda) |
| `device_offline` | 403 | - | ha | `reconnect` | Presence yo'q: ovoz/so'rov rad (fail-closed) |
| `tpm_required` | 403 | - | yo'q | `show_tpm_help` | TPM 2.0 yo'q yoki o'chiq (desktop.tpm.required) |
| `attestation_kind_unsupported` | 403 | - | yo'q | `show_unsupported` | attestation.kind qabul qilinmaydi (masalan apple_se, panel: reject) |
| `apple_unsupported_hw` | 403 | - | yo'q | `show_unsupported` | macOS (APPLE.md 8): Apple Silicon emas (Intel/T2) yoki Rosetta |
| `apple_vm` | 403 | - | yo'q | `show_unsupported` | macOS virtual mashinasi |
| `apple_sip_off` | 403 | - | yo'q | `show_unsupported` | SIP o'chiq yoki xavfsizlik rejimi to'liq emas |
| `apple_os_too_old` | 403 | - | yo'q | `update_os` | macOS versiyasi past (`details.min_os`) |
| `apple_attest_invalid` | 403 | - | yo'q | `restart_registration` | App Attest attestatsiyasi rad (`details.reason`) |
| `apple_assertion_invalid` | 401 | 4401 | yo'q | `reregister` | App Attest assertion rad (`details.reason`, `missing` = assertion yo'q) |
| `apple_assertion_replay` | 401 | 4401 | yo'q | `reregister` | App Attest hisoblagichi o'smadi (takror yoki klon kalit ombori) |
| `device_account_limit` | 409 | - | yo'q | `show_limit` | Bu kompyuterdan mavsumda ovoz bera oladigan hisoblar soni to'ldi (link/finish, link_claim_ack, desktop/start; 2026-11-28) |
| `diag_bad_envelope` | 400 | - | yo'q | `fix_client` | Diagnostika konverti yaroqsiz (diag; v/kid/epk/nonce/ct, AES-GCM tag, AAD) (diag; 2026-11-30) |
| `diag_kid_unknown` | 409 | - | yo'q | `retry_later` | Diagnostika kaliti (diag_kid) serverda noma'lum: configni yangilab, keyin yuboring (diag; 2026-11-30) |
| `diag_unconfigured` | 503 | - | ha | `retry_later` | Serverda diagnostika kaliti sozlanmagan (diag_pubkey yo'q); keyinroq (diag; 2026-11-30) |
| `payload_too_large` | 413 | - | yo'q | `fix_client` | Diagnostika hajmi chegaradan katta (256 KiB gacha) (diag; 2026-11-30) |
| `tpm_untrusted` | 403 | - | yo'q | `show_unsupported` | EK sertifikati zanjiri desktop.ek.roots ga yetmadi / ishlab chiqaruvchi ruxsat ro'yxatida emas / bekor qilingan |
| `ek_cert_missing` | 403 | - | ha | `retry_later` | EK sertifikati topilmadi (NV yo'q, ishlab chiqaruvchi URL javob bermadi) |
| `ek_invalid` | 403 | - | yo'q | `show_unsupported` | EK shabloni (L-1) yoki atributlari mos emas, sertifikat kaliti EK bilan mos emas |
| `ak_invalid` | 422 | - | yo'q | `reregister` | AK atributlari/algoritmi talabga mos emas |
| `dsk_invalid` | 422 | - | yo'q | `reregister` | DSK atributlari yoki Certify isboti noto'g'ri |
| `credential_mismatch` | 403 | - | yo'q | `reregister` | ActivateCredential natijasi (secret) mos emas |
| `quote_invalid` | 403 | - | yo'q | `reregister` | Quote imzosi/nonce/PCR tanlovi/digest noto'g'ri; details.reason |
| `quote_replay` | 403 | - | yo'q | `reregister` | TPM soati (resetCount, restartCount, clock) orqaga ketdi |
| `vm_detected` | 403 | - | yo'q | `show_unsupported` | Virtual mashina/bulut/emulyator (desktop.vm.policy = reject) |
| `os_unsupported` | 403 | - | yo'q | `show_unsupported` | OS/build desktop.os.allowed ro'yxatida emas |
| `inventory_invalid` | 422 | - | yo'q | `fix_client` | dk-inv-1 sxemasi/allowlist buzilgan yoki X-sinf maydon bor |
| `inventory_fp_mismatch` | 422 | - | yo'q | `fix_client` | Mijoz yuborgan fp server hisoblagani bilan mos emas |
| `device_clone_suspect` | 403 | - | yo'q | `show_quarantine` | Boshqa EK bilan bir xil fp_hard: ikkala qurilma karantin |
| `reg_session_gone` | 410 | - | yo'q | `restart_registration` | reg_session topilmadi/muddati o'tdi/ishlatilgan |
| `download_token_gone` | 410 | - | yo'q | `restart_download` | Yuklash tokeni muddati o'tgan yoki ishlatilgan |
| `not_linked` | 403 | - | yo'q | `relink` | Kompyuter bu sessiyaga ulanmagan (sayt avtomatik qayta ulaydi) |
| `link_gone` | 410 | - | yo'q | `relink` | Ulash challenge'i yo'q/muddati o'tgan/ishlatilgan yoki manzil mos emas |
| `offer_gone` | 410 | - | yo'q | `none` | Ovoz taklifi (vote offer) yo'q/muddati o'tgan/bekor |
| `offer_used` | 409 | - | yo'q | `none` | Taklif allaqachon ishlatilgan (idempotent: oldingi natija qaytariladi) |
| `offer_mismatch` | 403 | - | yo'q | `none` | Intent maydonlari taklifga mos emas (device, initiative, season, n) |
| `vote_not_allowed` | 403 | - | yo'q | `show_state` | Fuqaro holati ovozga yo'l qo'ymaydi (VoteGate::stateRefusal); details.state |
| `device_limit` | 403 | - | yo'q | `show_limit` | Qurilma mavsum limiti (DeviceGuard: 5) |
| `rate_limited` | 429 | 4029 | ha | `backoff` | Tezlik limiti; Retry-After / retry_after |
| `registry_unavailable` | 503 | 1013 | ha | `backoff` | Registr/Redis javob bermadi: fail-closed |
| `internal_error` | 500 | 1011 | ha | `backoff` | Kutilmagan xato (ichki tafsilot javobda yo'q) |
| `tamper_blocked` | 403 | - | yo'q | `show_tamper` | Buzish/avtomatlashtirish signali sababli ovoz vaqtincha bloklangan (TAMPER.md); details.signals, details.until |
| `aead_failed` (**v2**) | - | 4421 | ha | `reconnect` | v2: shifrlangan freym teg/sanagich (q)/epoch tekshiruvidan o'tmadi; yangi ulanish (yangi handshake) |
| `rekey_required` (**v2**) | - | 4422 | ha | `reconnect` | v2: epoch limiti (2^20 freym) yoki sessiya umri tugadi, ilova rekey'ga javob bermadi; yangi ulanish |
| `entry_required` | 403 | - | yo'q | `none` | Ovoz sahifasi (VoteEntry) shu sessiyada ochilmagan; sayt ovoz sahifasini qayta ochadi (v1 va v2) |
| `session_unbound` (**v2**) | 403 | - | yo'q | `reconnect` | v2: offer boshqa WS ulanishiga tegishli yoki intent th/hc joriy sessiyaga mos emas |
| `update_unavailable` | 404 | - | yo'q | `none` | Yangilanish yo'q yoki tarqatish (rollout) bu qurilmani hali qamramaydi |
| `update_token_gone` | 410 | - | yo'q | `retry_check` | Yangilanish faylining bir martalik tokeni ishlatilgan yoki muddati o'tgan; update/check qayta |
| `registration_paused` | 503 | - | ha | `wait` | Ro'yxatdan o'tish panelda vaqtincha to'xtatilgan (faqat register/*; mavjud qurilmalar ishlaydi); Retry-After bo'yicha uzoq kutish (2026-11-27 (6); ilova `DK-REG-PAUSED`) |

Mijoz tomonidagi (serverdan kelmaydigan) transport sabablari: `ws_unavailable` (WS upgrade'ga 5xx; `DK-SRV-2`), `ws_blocked`, `ws_timeout`, `ws_refused`, `ws_dns`, `ws_pin_mismatch` va h.k. (§2.7.4, docs/14). Kutish qoidalari (`Retry-After` chegarasi, jitter, ro'yxat 4xx pol'i): §2.7.

Ilova diagnostika kodlari (serverga `update/report` yoki jurnal; foydalanuvchiga kod bo'yicha matn; HTTP kodi emas): `E-KC-1` ROOT imzosi noto'g'ri / ROOT pinlanmagan, `E-KC-2` `env` / kid prefiksi build kanaliga mos emas, `E-KC-3` sertifikat muddati yoki umri, `E-KC-4` kid KRL'da, `E-KC-5` kalit roli hujjat turiga mos emas, `E-KC-6` KRL `seq` eski, `E-DG-1` protokol pasaytirish urinishi, `E-TM-1` imzolangan vaqt olinmadi, `E-UP-1` manifest imzosi/oynasi, `E-UP-2` xesh/hajm, `E-UP-3` OS imzosi, `E-UP-4` imzolovchi pinlanmagan, `E-UP-5` versiya pasaytirish.

## 10. Rate limitlar (standart, panel)

| Kalit | Standart | Hisob birligi |
|---|---|---|
| `desktop.rate.register_ip_hour` | 10 | IP (IPv6 /64) |
| `desktop.rate.register_asn_hour` | 500 | ASN |
| `desktop.rate.register_ek_day` | 5 | `ek_hash` |
| `desktop.rate.ws_connect_device_min` | 6 | `device_id` |
| `desktop.rate.request_device_min` | 60 | `device_id` (imzolangan REST) |
| `desktop.rate.intent_device_min` | 10 | `device_id` |
| `desktop.rate.download_ip_hour` | 20 | IP |
| `desktop.download.max_per_user_day` | 5 | hisob |
| `desktop.rate.link_user_min` | 12 | hisob |
| `desktop.rate.link_status_user_min` (2026-11-27 (4)) | 90 | hisob (`site/link/status` so'rovi) |
| `desktop.rate.link_claim_device_min` (2026-11-27 (4)) | 6 | `device_id` (`link_claim` freymi; oshsa `link_claim_ack failed rate_limited`, ulanish yopilmaydi) |

Limit oshsa `429 rate_limited` + `Retry-After`; hisoblagich javob bermasa **rad** (fail-closed, mavjud `AttemptLimiter` uslubi).

## 11. Versiyalash va muzokara (2026-11-27 (5))

`proto` = 1 yoki 2 (sarlavha `X-DK-Proto`, WS subprotocol `ob-dk.v1` / `ob-dk.v2` va `hello.proto`, `register/begin.proto` / `protos`). Moslik qoidalari: README.md §Versiyalash.

**Panel** (PANEL-SETTINGS §15): `desktop.protocol.min_version` (standart **1**), `desktop.protocol.max_version` (standart 2; 1 = v2 "kill switch"), `desktop.protocol.v1_sunset` (ms, 0 = yo'q), `desktop.protocol.sunset_warn_days` (14). Samarali minimum: `min_eff = max(min_version, now >= v1_sunset > 0 ? 2 : 1)`.

| Kanal | Mijoz taklifi | Server tanlovi | Pasaytirishdan himoya |
|---|---|---|---|
| WS | `Sec-WebSocket-Protocol: ob-dk.v2, ob-dk.v1` (v1 ilova: faqat `ob-dk.v1`) | `[min_eff, max_version]` dagi eng yuqori umumiy versiya; yo'q = HTTP 400 `proto_unsupported` | v2 `hello.versions` (DSK imzosi ostida) = mijoz taklifi va `proto` = eng yaxshi umumiy, aks holda 4400 `proto_unsupported` (sarlavhadan `ob-dk.v2` ni o'chirgan MITM) |
| REST | `X-DK-Proto: 2` (v1: `1`) | `[min_eff, max_version]` dan tashqari = `400 proto_unsupported` (ilova `update`) | v2 so'rov imzosida `v = 2`, javob imzosi |
| Ro'yxat | `register/begin.proto = 2`, `protos = [1, 2]` | javobda `proto` | `begin_response.srv` (ONLINE kalit imzosi) |

**Ilova qoidasi (SHART, v2 ilova):** shu `base_url` bilan bir marta v2 orqali muvaffaqiyatli ulangan yoki imzolangan config'da `settings.protocol.max >= 2` (yoki `min >= 2`) ni ko'rgan ilova server `ob-dk.v1` ni tanlasa **ulanmaydi** (`E-DG-1`, holat diskda saqlanadi); istisno: imzolangan config `settings.protocol.max = 1` (server v2 ni ataylab o'chirgan). v1 ilova `settings.protocol` ni e'tiborsiz qoldiradi (§2.3). Sunset'dan `sunset_warn_days` oldin server v1 ulanishlariga `hb_ack.proto_warn {v1_sunset}` qo'shadi. Vektor: `v2-negotiation.json`.

**O'tish bosqichlari** (README §Versiyalash): 0) server qattiqlashtirish (v1 ga ham), `min = 1`; 1) server v2 ni qo'llaydi, `min = 1, max = 2`; 2) ilovalar v2 pilot kanalida; 3) stable v2 + `v1_sunset` belgilanadi; 4) sunset: samarali `min = 2`; 5) sunset + 30 kun: v1 kodi olib tashlanadi. Reliz tartibi har doim: **server avval**, keyin ilovalar.

## Manbalar

`desktop-app/docs/03`, `05`, `07` (E bo'limi), `08`; `src/Modules/Vote/Site/DeviceAttestController.php` (vote path yaratish tartibi, `{state}` javoblari), `src/Modules/Vote/Device/{VotePaths,DeviceRegistry,AppDeviceProof}.php`, `ob-docs/api/mobil-qurilma-registri.md` (xato uslubi, `{"data"}`), Rust qoralamasi `desktop-app/crates/ob-core/src/{protocol,state,backoff,replay}.rs` (freym g'oyalari; imzo satrlari `|`-uslubidan OB-CJ1 + domen yorlig'iga o'tkazildi, heartbeat "har 10-chisi" o'rniga standart "har biri").

**obvote:// `b` tegi (1.0.23, §4.4 aniqlashtirish):** `b` ilovaning ISHONCHLI manzillar to'plamidagi ISTALGAN base'ga mos kelsa qabul qilinadi (bootstrap, `alt_bases`, joriy, kutayotgan `next`, config `base`/`base.next`) — hammasi bir server. Hech biriga mos kelmasa `base_mismatch`. Havola rad etilganda (`base_mismatch`/`bad_param`/`missing_param`/muddat) ilova jim qolmaydi: foydalanuvchiga tray bildirishnomasi ko'rsatadi (kod `DK-LINK-1` = manzil mos emas, `DK-LINK-2` = yaroqsiz/eskirgan; URL yoki qiymat ko'rsatilmaydi).

**obvote:// tasdiq (1.0.27, W5, egasi qarori 2026-12-01):** `obvote://` kelganda ilova DARHOL imzolamaydi. Havola tekshiruvdan (base `b`, `link_url_scheme`) o'tsa, tray belgisi/balloon va kontekst menyuda "Ulash so'rovini tasdiqlash / rad etish" paydo bo'ladi (modal oyna YO'Q). Foydalanuvchi "tasdiqlash" ni bosmaguncha `link_claim` yuborilmaydi; muddat (`ClaimTtlMs` = 60 s, tasdiqdan oldin ham, keyin ham) o'tsa so'rov jimgina yo'qoladi; "rad etish" = hech narsa yuborilmaydi. Pipe: `{"op":"link_ok"}` / `{"op":"link_no"}`, holat maydonlari `link_ask` (bool), `link_ask_seq`. Protokol (WSS freymlari) o'zgarmaydi. 2-bosqich (hisob oxiri ko'rsatkichi): `spec/proposals/W5-link-preview.md`.

**link_preview (W5 2-bosqich, 2026-12-01):** tasdiq so'rovi ko'rsatilishidan OLDIN ilova ochiq (autentifikatsiyalangan) kanalda `{"t":"link_preview","link_id"}` yuboradi (imzosiz, hech narsani o'zgartirmaydi); server `link_preview_ack {link_id, acct_hint?, expires_in?, error?}` bilan javob beradi (`acct_hint` va `error` bir-birini istisno qiladi, aynan bittasi bor). Server `acct_hint` ni FAQAT link qatori OPEN va muddatida bo'lsa VA ilova sessiyasi manzili link manzili bilan `desktop.link.ip_match` bo'yicha mos kelsa beradi (aks holda `error: link_gone`: begona tarmoqqa hisob ko'rsatkichi sizmaydi); `acct_hint` = hisob telefonining oxirgi 4 raqami (to'liq raqam/PINFL hech qachon). Ilova uchun MAJBURIY (MUST): (1) bir `link_id` ga BITTA so'rov; (2) 2 s ichida javob kelmasa, `rate_limited` yoki eski server (freym e'tiborsiz) => tasdiq ko'rsatkichsiz so'raladi; (3) `acct_hint` hech qayerga yozilmaydi (lokal port, jurnal, diag, disk) va tasdiq/rad/muddatdan keyin xotiradan o'chiriladi; (4) tasdiq muddati `min(60, expires_in)`. Server <= 2 so'rovni qabul qiladi. `rate_limited` = ko'rsatkich hozir berilmaydi (limit YOKI hisobda ko'rsatkich manbai yo'q); ilova ko'rsatkichsiz tasdiq so'raydi. Sxema: `ws-frames.json#/$defs/link_preview(_ack)`, vektor: `link.json -> preview`.

**TCG measured-boot log (W4, 2026-12-01):** `register/finish.tcg_log {fmt:"wbcl", alg:"sha256", gz, size}` (Windows; `register.json#/$defs/tcg_log`) HAR ro'yxatda (qayta ro'yxatda ham) yuboriladi. Log imzolanmaydi: server uni `desktop.quote.pcrs` (0..7, SHA-256) PCR'lariga replay qiladi va `quote.pcr_values` ga TENGligini tekshiradi (teng emas = `tcg_log_mismatch`, rad). Log yo'q/o'qilmadi = maydon YUBORILMAYDI (null emas); qarorni server `desktop.vm.tcg_log` (signal | require) bilan qiladi. Inventar xeshi va qualifyingData ga kirmaydi. Taklif matni: `spec/proposals/W4-tcg-log.md`.
