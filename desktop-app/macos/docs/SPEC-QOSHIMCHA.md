# macOS ilovasi: spec'ga qo'shimcha takliflar (2026-11-27)

Holat: **taklif** (normativ emas). Asos: `spec/APPLE.md` (2026-11-27, server agenti), `PROTOCOL.md` §4.4 (`url_scheme`, `link_claim`), `LOCAL-PORT.md` §8, egasi qarorlari. macOS ilovasi (`desktop-app/macos`) shu takliflar bilan amalga oshirilgan; server (`src/Modules/Desktop/Apple/`) va sxemalar ular qabul qilingach yangilanadi. Reliz tartibi: **avval server**.

## 0. Holat: nima allaqachon spec'da, nima taklif

| Mavzu | Spec | Ilova |
|---|---|---|
| `apple_se` ro'yxat (`begin.apple_se`, `clientData` `ob.dk.apple.attest.v1`, `dsk_sig` `ob.dk.apple.dsk.v1`, `finish.apple_se`) | APPLE.md §4 (normativ), `apple.json` | aynan (vektorlar bayt-bayt) |
| Identifikatsiya `serial_hash`/`uuid_hash` (INVENTORY H) | APPLE.md §5 | aynan |
| Assertion freymlarda (`assertion` a'zosi; REST `X-DK-Assert`) | APPLE.md §7 | aynan; intent'da a'zo hujjat ichida (§2) |
| Safari: `obvote://link` -> `link_claim` (WSS) | PROTOCOL §4.4, LOCAL-PORT §8, `link.json` | aynan (`app_attest {key_id, assertion}` sxema bo'yicha) |
| JSON sxemalar (`sig` ES256, `assertion`, `register.json` apple bloki) | **hali yangilanmagan** (`sig_rs256` only) | §1 taklif |
| macOS'da mahalliy port | APPLE.md §11: "ochilmaydi" | **egasi qarori: Chrome/Firefox uchun ochiladi** (§3) |
| Assertion counter tartibi (WS + REST + sayt orqali) | APPLE.md §6.2 #5: qat'iy CAS | §4 xavf + taklif |
| Tamper (macOS usullari, `code_sig` semantikasi) | TAMPER.md: macOS = Linux kabi | §5 taklif |
| INVENTORY macOS ustuni | yo'q ("apple_se qabul qilinmaydi") | §6 taklif |

## 1. JSON sxemalarga (orqaga mos) qo'shimchalar

1. `common.json`: `sig_es256` = `^[A-Za-z0-9_-]{86}$` (xom r||s, 64 bayt); `sig_device` = `oneOf [sig_rs256, sig_es256]`. Server algoritmni **ro'yxatdagi kalit turidan** oladi (mijoz maydoni emas).
2. `ws-frames.json`: `hello.sig`, `hb.sig`, `link_claim.sig` -> `sig_device`; `hello.assertion`, `hb.assertion` (ixtiyoriy, `b64u`, <= 4 KiB).
3. `vote-intent.json`: `intent_doc.sig` -> `sig_device`; `intent_doc.assertion` (ixtiyoriy); `request` = `oneOf [{intent, quote} (tpm2), {intent} (apple_se: assertion intent ichida)]`.
4. `local-port.json`: `link_result.sig` -> `sig_device`, `link_result.assertion` (ixtiyoriy); `error.code` enum'ga `no_tpm` (LOCAL-PORT §5 matnida bor, sxemada yo'q). `site-and-device.json -> link_finish_request.assertion` (ixtiyoriy; sayt ilovadan olganini o'zgarishsiz uzatadi).
5. `register.json`: `apple_se_attestation` = APPLE.md §4.2 bloki (`dsk_spki`, `hw_model`, `os`, `arch`, `posture {sip, security, vmm, translated}`); `begin_response` = `oneOf [tpm2 shakli, {reg_session, nonce, expires_in, server_time, kind: "apple_se"}]`; `finish_request` = `oneOf [tpm2, {reg_session, apple_se {attestation_b64, key_id_b64, serial_hash, uuid_hash, hw_model, os, dsk_sig}}]`; `finish_response.trust_level` enum `["desktop_attested", "apple_se"]`.
6. `server-docs.json -> settings`: ixtiyoriy `apple_assert_every` (1..20; yo'q = 1) — APPLE.md §9 `desktop.apple.assert_every` ilovaga shu orqali yetadi. Ilova uni o'qiydi.
7. `errors.json`: APPLE.md §8 kodlari va yangi ilova harakati `update_os` (ilova: holat "Mos emas (os_too_old)").

## 2. Vote intent'da assertion joyi (aniqlashtirish)

APPLE.md §7: "Mac qurilmasida `sig` = ES256 (DSK), qo'shimcha `assertion` a'zosi; ikkalasi `M(label, freym - sig - assertion)`" va jadvalda "vote intent: SHART (TPM quote o'rnida)". Ilova assertion'ni **`intent_doc` ichida** (`sig` yonida) yuboradi, so'rov tanasi `{"intent": {...}}` (quote yo'q). Sabab: (a) qoida bir xil (`freym - sig - assertion`), (b) sarlavhada (`X-DK-Assert`) ham yuborilsa bitta so'rovda ikki counter paydo bo'ladi va server ularni teskari tartibda tekshirsa `apple_assertion_replay` (§4). Shu sabab **intent so'rovida `X-DK-Assert` yo'q**; boshqa imzolangan REST (`/inventory`, `/revoke`, `/config`) da bor.

## 3. macOS'da mahalliy port (egasi qarori)

Egasi: Chrome/Firefox/Edge uchun **tasodifiy port `127.0.0.1:0`** (LOCAL-PORT §2-5), Safari uchun `obvote://link`. APPLE.md §11 dagi "macOS'da mahalliy port ochilmaydi" (09 M9) shu qaror bilan almashtiriladi. Taklif:

- Server `desktop.local.enabled` (config `local_enabled`) macOS uchun ham amal qiladi: `false` -> ilova portni e'lon qilmaydi (`hello.local_port` yo'q), sayt to'g'ridan-to'g'ri `url_scheme` ga o'tadi (LOCAL-PORT §8.1-2 zaxira qoidasi).
- macOS `link_result` da **`assertion`** (APPLE.md §7 "ulash javobi SHART"); `site/link/finish` uni tekshiradi (`ob.dk.link.v1` xabari ustida).
- Hujum yuzasi: faqat loopback (`NWParameters.acceptLocalOnly`), Origin bayt-bayt allowlist, `Host` (DNS rebinding), subprotocol `ob-local.v1`, 2 ulanish, 2 KiB, 5 s `hello`, PNA preflight — Windows/Linux bilan bir xil (ObCore'da, Linux'da testlangan).

## 4. Assertion counter tartibi (XAVF + taklif)

App Attest'da **bitta kalit = bitta monoton counter**. macOS ilovasi assertion'larni uch xil yo'l bilan yuboradi: WS (`hello`, `hb`, `link_claim`), REST (`X-DK-Assert`, intent), **sayt orqali** (`link_result` -> brauzer -> `site/link/finish`). APPLE.md §6.2 #5 `counter > saqlangan` (CAS). Yo'llar orasida yetib borish tartibi kafolatlanmagan: masalan ilova `link_result` (counter n) ni saytga berdi, so'ng `hb` (n+1) WS orqali serverga birinchi yetdi -> sayt `link/finish` (n) kelganda **replay** sifatida rad etiladi.

Ilovadagi chora (amalga oshirilgan): **bir vaqtda bitta assertion "yo'lda"** — keyingisi oldingisi tasdiqlanguncha yaratilmaydi: WS `hello` -> `ready` kelguncha, `hb` -> `hb_ack` kelguncha, `link_claim` -> `link_claim_ack` (<= 5 s), REST -> javob kelguncha, mahalliy `link_result` -> 3 s (sayt odatda <1 s da yuboradi). Bu ehtimolni keskin kamaytiradi, lekin sayt yo'lida nolga tushirmaydi.

Taklif (server): `counter` tekshiruvini **sirpanuvchi oyna** bilan (IPsec anti-replay, RFC 4303 §3.4.3): `max_seen` va 64 bitlik bitmap; `counter > max_seen` = qabul (oyna suriladi), `max_seen - 64 < counter <= max_seen` va bitmap'da yo'q = qabul (bit belgilanadi), aks holda `apple_assertion_replay`. Replay himoyasi saqlanadi (har counter bir marta), tartib talabi yumshaydi. Muqobil: sayt yo'li (`link/finish`) uchun alohida qoida `counter > attestatsiyadagi 0` + `challenge` bir martalikligi.

Yana: 4401 (`apple_assertion_*`) ketma-ket 3 marta bo'lsa ilova qayta ro'yxatdan o'tadi **yangi App Attest kaliti** bilan (o'sha `device_id`); server `desktop.macos.reinstall_limit` buni sanaydi.

## 5. Tamper (TAMPER.md) — macOS

| Nom | macOS usuli (ObMac/TamperProbe.swift) | Yolg'on ijobiy / cheklov |
|---|---|---|
| `debugger` | `sysctl KERN_PROC_PID` -> `kp_proc.p_flag & P_TRACED` (Apple QA1361); release'da `ptrace(PT_DENY_ATTACH)` | dasturchi Mac'i (dev yig'ma) |
| `preload` | `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `DYLD_FRAMEWORK_PATH`, `DYLD_FALLBACK_LIBRARY_PATH` | hardened runtime bularni baribir e'tiborsiz qoldiradi: signal = urinish |
| `remote_session` | `SSH_CONNECTION` / `SSH_CLIENT` / `SSH_TTY` | GUI Screen Sharing bu yerda emas (`remote_control`) |
| `remote_control` | jarayon nomlari: `screensharingd` (faol Screen Sharing/ARD), `ARDAgent`, AnyDesk, TeamViewer, RustDesk, Splashtop, ScreenConnect, VNC, Parsec, Chrome Remote Desktop | o'rnatilgan lekin ishlatilmayotgan xizmat (TeamViewer) ham flag |
| `automation_tool` | `cliclick`, Keyboard Maestro Engine, Hammerspoon, pyautogui, Automator Runner | Keyboard Maestro/Hammerspoon kundalik foydalanuvchilarda (panel `ignore`/`flag` mumkin) |
| `bin_location` | bundle `/Applications/ObOvoz.app` emas yoki foydalanuvchi `Contents/MacOS` ga yoza oladi | admin foydalanuvchi /Applications ga yoza oladi -> egasi root bo'lishi tekshiriladi [T] |
| `hook`, `injected_input` | yuborilmaydi (oyna/tugma yo'q) | |
| `mods` | `_dyld_get_image_name`: `/System/`, `/usr/lib/`, `/Library/Apple/` va bundle'dan tashqaridagi tasvirlar | hardened runtime + library validation begona dylib'ni yuklamaydi |
| `bin_sha256` | `Contents/MacOS/ObOvoz` baytlari (imzo ichida) SHA-256 | har reliz `dist/release-bins.txt` -> panel |
| `code_sig` | `SecStaticCodeCheckValidity` talabi `anchor apple generic and certificate leaf[subject.OU] = "<TeamID>"`: `valid` / `untrusted_root` (imzo to'g'ri, boshqa jamoa/ad-hoc) / `invalid` / `unsigned` / `error`; `signer` = leaf DER SHA-256 | |

Takliflar: (1) TAMPER §4 `code_sig`: macOS uchun Windows kabi `signer ∈ desktop.tamper.signers_macos` va `code_sig = valid` (hozir macOS Linux kabi `unsupported|valid` o'tadi — zaif). (2) Yangi mijoz flaglari `sip_disabled`, `vm`, `rosetta` (posture'ning heartbeat'dagi aksi; ro'yxatdan keyin SIP o'chirilsa App Attest kaliti ishlamay qoladi, lekin server buni keyingi attestatsiyagacha bilmaydi). Ilova ularni faqat bootstrap/config `extended_tamper_flags = true` bo'lganda yuboradi (eski server `unknown_flag` -> `block_vote` qilmasin).

## 6. INVENTORY — macOS manbalari (taklif: INVENTORY §3 ga ustun)

| Maydon | macOS (root'siz) | Izoh |
|---|---|---|
| `platform.os_version` / `os_build` / `kernel` | `ProcessInfo.operatingSystemVersion` ("27.1"), `kern.osversion` ("27B74"), `kern.osrelease` | |
| `tpm` | `{present: false, manufacturer: null, kind: "unknown"}` | TPM yo'q; `tpm_mfr` komponenti barqaror |
| `firmware.version` / `smbios_uuid_h` | IODeviceTree `/chosen` `system-firmware-version` (iBoot); `IOPlatformUUID` -> H | `uefi=false`, `secure_boot=null` (isbot = aclBlob) |
| `system.product` / `serial_h` / `chassis` | `hw.model` ("Mac15,12"); `IOPlatformSerialNumber` -> H; `MacBook*` yoki `AppleSmartBattery` bor = laptop | `serial_h`, `smbios_uuid_h` = APPLE.md `serial_hash`/`uuid_hash` (bir xil qiymat) |
| `board.product` | IODeviceTree `/` `target-type` (masalan `J514s`) | `board.serial_h = null` (ochiq API yo'q) |
| `cpu[]` | `machdep.cpu.brand_string`, `hw.physicalcpu`, `hw.logicalcpu`; family/model/stepping = null | |
| `ram.total_mb` | `hw.memsize` | unified memory: `modules` yo'q |
| `gpu[]` | `[]` | Apple Silicon integratsiyalashgan, PCI ID yo'q |
| `storage[]` | `IOBlockStorageDevice` "Device Characteristics" (Product Name, Serial Number), "Protocol Characteristics" (Physical Interconnect / Location) | birinchi ichki disk = `system: true` [T: Mac'da tasdiqlanadi] |
| `network.adapters[]` | `SCNetworkInterfaceCopyAll` (tur, apparat MAC = `perm_mac`), `getifaddrs` AF_LINK (joriy MAC, Wi-Fi private address) | |
| `network.lan[]` | `getifaddrs` ichki diapazonlar | shlyuz/DNS/SSID yo'q |
| `displays[]` | `CGGetOnlineDisplayList`, `CGDisplayVendorNumber` (PNP), `ModelNumber`, `SerialNumber`, `IsBuiltin`, `ScreenSize` | |
| `peripherals[]` | `IOUSBHostDevice` idVendor/idProduct/bDeviceClass/"USB Serial Number" | |
| `virt` | `kern.hv_vmm_present`, `hw.model` `VirtualMac*`, `sysctl.proc_translated` -> `emulation: rosetta` | |
| `ids` | `{machine_guid_h: null, machine_id_h: null}` | IOPlatformUUID allaqachon `smbios_uuid_h` |

Hard ro'yxat (`vote.registry.hard.desktop`) macOS'da `serial` (seriya+UUID), `model`, `cpu`, `sysdisk`, `manufacturer`, `os` ni qamraydi; Apple Silicon'da RAM/SSD lehimlangan, `ram` o'zgarishi shubhali (09 §5 `desktop.macos.hard_drift`).

## 7. Boshqa

1. **`posture.security`**: Startup Security (LocalPolicy) ochiq API orqali o'qilmaydi [T]. Ilova SIP o'chiq bo'lsa `permissive`, aks holda `full` yuboradi; isbot `aclBlob`. Taklif: enum'ga `unknown` qo'shish (server `unknown` ni rad etmaydi, aclBlob hal qiladi).
2. **Dev (LAN) sayti `http://` Origin**: `settings.local_origins` sxemasi faqat `https://`. Dev yig'ma (`OB_DEV`) `http://` Origin'ni qabul qiladi (masalan `http://172.28.83.82:8090`); taklif: server faqat `desktop.client.allow_http = true` va prod bo'lmaganda `http://` origin'ni config'ga qo'yadi. Prod yig'ma `http://` ni rad etadi.
3. **Versiya siyosati**: panelda `macos/arm64/<channel>/*` qatori bo'lmasa `GET /version` va ro'yxat `os_unsupported` (ilova: "Mos emas (os_unsupported)"). Dev bootstrap `channel = stable`.
4. **`url_scheme` ilovada**: config `link_url_scheme = true` bo'lmasa `obvote://link` e'tiborsiz (sabab faqat hisoblagichda); 3 s da 1 ta, bitta "yo'lda" (ack yoki 10 s), kutishda faqat oxirgi URL, `b` tegi joriy `base_url` bo'yicha (`link.json -> url_parse` bayt-bayt).
5. **Protokol v2** (`CRYPTO-v2.md`, 2026-11-27 (5)): macOS ilovasi hozir **v1** (min_version 1 standart). v2 (X25519 sessiya qatlami, kcert, imzolangan /time) keyingi bosqich; `errors.json` dagi v2 kodlari katalogda bor (`aead_failed`, `rekey_required` -> qayta ulanish).

## 8. Egasi qarorlari (2026-11-27, APPLE.md ga kiritildi)

- Mahalliy port: Chrome/Firefox/Edge uchun tasodifiy `127.0.0.1:0`; Safari uchun `obvote://link` (`desktop.link.url_scheme`, `desktop.link.require_same_ip = true` majburiy); server portni config orqali o'chira oladi (§3 bilan mos).
- Counter: QAT'IY oshish (§4 dagi 64 bitli oyna taklifi QABUL QILINMADI). Server har kalit uchun oxirgi counter'ni CAS bilan saqlaydi, `counter <= oxirgi` = rad. Ilova assertion yaratish+yuborishni bitta serial FIFO navbat orqali bajaradi (barcha yo'llar). Zaxira: `desktop.apple.counter_window` (standart 0, maks 16): >0 bo'lsa oxirgi N ichidagi ko'rilmagan counter ham qabul, lekin faqat `clientDataHash` dagi server nonce yangi va bir martalik bo'lsa.
- Bundle ID = `uz.openbudget.desktop` (App ID); Team ID = `desktop.apple.team_id` sozlamasi.

## 9. Paritet 1.0.4-1.0.15 (2026-11-30): spec'ga takliflar (spec/ o'zgartirilmadi)

Windows 1.0.4-1.0.15 o'zgarishlari macOS'ga ko'chirilganda spec matniga tegilmadi; quyidagilar egasi/spec muallifi ko'rib chiqishi uchun.

1. **LOCAL-PORT §3 (yangi qoida): chaqiruvchi jarayonni tekshirish (W-01 / P-01).** Ilova mahalliy portga ulangan jarayonni aniqlaydi (PID, foydalanuvchi, kod imzosi) va faqat tanilgan brauzerga javob beradi; boshqasiga HTTP 403 (imzo yo'q, fail-closed). Taklif: LOCAL-PORT'ga "MUST (ilova)" band va CONFORMANCE'ga E-ish vektori; platforma tafsilotlari spec'da emas (Mac: libproc + SecCode, Windows: GetExtendedTcpTable + Authenticode). Brauzer Team ID ro'yxati kodda (`ObCore/CallerPolicy.swift`), panel kaliti emas (Windows bilan bir xil qaror).
2. **LOCAL-PORT §5 `status` javobiga ixtiyoriy `latest`** (faqat `x.y.z`, <= 20 belgi): hozir `local-port.json` `status` sxemasi `additionalProperties: false`, `version` bor, `latest` yo'q. Mac menyusi `latest` ni IMZOLANGAN `release_doc.latest` dan oladi (mahalliy portga hali chiqarilmagan; sayt uchun kerak bo'lsa sxemaga qo'shish taklifi). Windows pipe `status` da `latest` bor.
3. **DK-SRV-2 / `ws_unavailable` (P-19):** PROTOCOL §5.5 yoki docs/14 ga: WS upgrade'ga 5xx = `ws_unavailable` (DK-SRV-2), `ws_blocked` (DK-NET-5) faqat javobsiz uzilish. Mac: `WSConnection.upgradeFailureStatus` (URLSessionTask.response).
4. **Ro'yxat rad etilgach kutish (P-17):** PROTOCOL §3 ga "mijoz 4xx register javobidan keyin >= 5 daqiqa kutishi KERAK (server har begin/finish ni sanaydi)" — Windows 1.0.15 bilan bir xil; hozir faqat ilova kodida.
5. **Brauzer siyosati (P-13) Mac'da bajarilmadi** — sabab hisobotda. Spec'da `desktop.local.origins` -> brauzer siyosati bog'lanishi platforma-maxsus (Windows HKLM) deb belgilansin; macOS uchun "qo'llab-quvvatlanmaydi (MDM kerak)" yozilsin.
6. **Masofaviy sessiya (P-05) Mac manbalari** TAMPER.md `remote_session` jadvaliga (macOS ustuni): `SSH_*` env, `utmpx` (masofaviy xostli USER_PROCESS), `netstat` da 22/5900/3283 kiruvchi ESTABLISHED. `netstat` ishlamasa signal "yo'q" (fail-closed EMAS; Windows ro'yxat olinmasa remote).

## 10. Audit-2 (2026-11-30, macOS 1.0.1): spec/server uchun takliflar (spec/ va server o'zgartirilmadi)

1. **TLS pin to'plami (M1).** PROTOCOL §2.4/§2.1 ga aniqlik: ilova transport pin to'plamini `saqlangan base.pins UNION build (bootstrap) pinlari UNION config settings.tls_pins` (bir xil host) deb hisoblaydi (Windows `PinsFor` bilan bir xil); `update_pins` (xuddi shu URL) endi build pinlarini YO'QOTMAYDI. Server/ops uchun: zaxira kalitga o'tishda eski va yangi pinni kamida bitta reliz davomida `tls_pins`da saqlang; build pinlaridan hech biri yangi sertifikatga mos kelmaydigan bo'lib qolsa, ilova o'zi tiklay olmaydi (faqat `tls_pins` yoki yangi reliz).
2. **WS upgrade rad javobi (M2).** PROTOCOL §5/§5.5 ga: upgrade'ni rad etishda server har doim `X-DK-Error: <katalog kodi>` sarlavhasini yuborsin (`proto_unsupported`, `desktop_disabled`, `rate_limited`, `device_revoked`...) va 429 da `Retry-After: <soniya>`. Ilova: 4xx = server javobi (tarmoq xatosi emas, manzil almashtirish hisobiga kirmaydi); `proto_unsupported` = "Yangilash kerak"; `Retry-After` hold qilinadi. IP gate (nginx/WAF) 429 ga `Retry-After` qo'shsin, aks holda ilova oddiy backoff ishlatadi.
3. **Retry-After chegarasi (M4).** Server to'liq oynani (86400 s) yuborishi mumkin: mijoz 1 soat bilan cheklaydi (+0..20% jitter). Spec'ga "mijoz `retry_after` ni <= 3600 s ga cheklashi KERAK" qo'shish taklifi. Shuningdek `bye.retry_after_s` shunday cheklanadi.
4. **4xx kutish (M3).** Mijoz har qanday server 4xx (429, ro'yxat rad, WS upgrade 4xx) dan keyin kutish tugaguncha (Retry-After, kamida backoff; ro'yxatda >= 5 daqiqa) qo'lda va tizim qayta urinishlarini ham bloklaydi (kvota: TPM/SE 5/kun, IP 10/soat). Menyuda qolgan vaqt ko'rsatiladi. PROTOCOL §3/§5.5 ga "KERAK" sifatida kiritish taklifi (4-band §9 ni kengaytiradi).
5. **Vote intent qayta yuborish (M5).** PROTOCOL §4 r.12 ("bir xil intent qayta = oldingi natija") ga tayanib mijoz tarmoq xatosi/5xx da XUDDI SHU tanani offer muddati ichida 3 martagacha qayta yuboradi (kutish 1 s, 2 s). Server shu idempotentlikni (javob yo'qolgan holat uchun: `offer_used` + `details.state = accepted`) SHART qilib belgilashi kerak; ilova `offer_used` ni baribir xato sanamaydi, faqat hisoblagich.
6. **"Revoked" qayta tekshirish (M6).** PROTOCOL §7.1 ga: `REVOKED` terminal emas, qo'lda "Qayta ulash" bitta tekshiruvga (config + hello) ruxsat beradi (>= 30 s oraliq; ro'yxat kvotasini yemaydi); server hamon `device_revoked`/4003 bersa holat qaytadi. Uyqudan uyg'onish/tarmoq signali tiriltirmaydi. Server tomonda: admin blokni olib tashlasa qurilma `active` ga qaytishi va hello qabul qilinishi kerak.
7. **Safari / WebKit chaqiruvchisi (M7).** LOCAL-PORT §3 ga: `com.apple.WebKit.Networking` va `.WebContent` chaqiruvchi sifatida RAD (har qanday ilovaning WKWebView'iga xizmat qiladi; chaqiruvchi ilovani ishonchli aniqlab bo'lmaydi). Safari baribir `obvote://link` (url_scheme) orqali ulanadi. Sayt Safari uchun doim `mode = url_scheme` tanlashi kerak (LOCAL-PORT §8.1).
8. **Diagnostika (M8).** Release'da jurnal yo'q (egasi qarori); o'rniga menyu "Diagnostikani saqlash": foydalanuvchi tanlagan faylga qisqa JSON (`schema, app_version, channel, platform, arch, os, state, dk, clock_offset_ms, registered, reached_ready, hold_remaining_s, app_confirm, base_is_bootstrap, generated_unix_s, last_errors[{code, age_s}] (<= 10), counters{}`). device_id, reg_number, kalit, manzil, pin, seriya YO'Q; serverga yuborilmaydi. Windows/Linux uchun xuddi shu shakl taklif qilinadi (qo'llab-quvvatlash bir xil bo'lishi uchun).
9. **`settings.app_confirm` (M11).** Ilova endi config'dan `settings.app_confirm` (ixtiyoriy bool, yo'q = false) o'qiydi, holatga (LinkBox) va diagnostikaga yozadi. **Hozircha hech narsa qilmaydi**: ilovada ovoz taklifida tasdiq oynasi YO'Q (egasi qarori, PROTOCOL §0) va `true` bo'lsa ham ilova avvalgidek imzolaydi. Oyna QO'SHISH egasi qarori; agar `true` bo'lganda oyna kerak bo'lsa, taklif: `vote_offer` kelganda NSAlert (taklif nomi + "Tasdiqlash/Rad etish", offer muddatigacha), rad = intent yuborilmaydi (`approve=false` yoki jim), taymaut = rad; oyna faqat `app_confirm = true` da. Server tomonda: `app_confirm = true` bo'lsa ham eski ilovalar (tasdiqsiz) ovoz berishini hisobga olish kerak (versiya siyosati bilan).
10. **Bad signature (M9).** Server `bad_signature` ni soat og'ishi/uzilgan so'rovda ham qaytarsa, mijoz uni ketma-ket 3 marta (>= 10 s oraliq) tasdiqlagandan keyingina ro'yxatni o'chiradi. Spec'ga: `bad_signature` GET so'rovlarda ro'yxat o'chirish sababi emas (faqat `device_unknown`) deb aniqlashtirish taklifi.

## 11. 1.1.0 (2026-11-30): spec/server uchun takliflar va holat (spec/ va server o'zgartirilmadi)

1. **Diagnostika konverti: server kontrakti bo'yicha amalga oshirildi** (`ob-docs/spec/desktop-diag-endpoint.md`, ixtiro yo'q): `POST /api/desktop/v1/diag` (device auth imzosi, 202 `{"stored":true}`),
   tana `{v:1, kid, epk, nonce, ct}`; `key = HKDF-SHA256(X25519(epk_priv, diag_pubkey), salt = epk, info = "ob.desktop.diag.v1")`; `aad = 0x01 || kid || device_id`; `ct = AES-256-GCM || tag16`;
   ochiq matn = gzip(JSON) (§4 shakli: `v, app, ts, log[{t,lvl,ev,d}], counters, chain_ok`; PII yo'q, `device_hint` yuborilmaydi). Config: `diag_pubkey` + `diag_kid`; yo'q bo'lsa menyu bandi YASHIRIN.
   409 `diag_kid_unknown` -> config qayta olinadi va BIR marta qayta yuboriladi. Mahalliy chegara 12 daqiqa (server 5/soat).
   Aniqlashtirish so'raladi (server): (a) spec'da test vektori yo'q: Windows bilan bir xillik uchun `ss`/`key`/`ct` aniq vektorini `desktop-app/spec/test-vectors/` ga qo'shing (macOS testi shu formulani mustaqil qayta hisoblaydi);
   (b) gzip: macOS ilovasi "stored" (siqilmagan) deflate bloklari bilan haqiqiy gzip konteyneri yuboradi (Foundation'da siqish yo'q, ochiq matn kichik) - server `gzdecode` bilan ochadi;
   (c) `device_id` AAD'ga ilovadagi 32 belgili qurilma id'si UTF-8 sifatida kiradi (so'rov sarlavhasidagi `X-DK-Device` bilan bir xil).
2. **Tamper signallari.** `integrity_fail` (o'z imzosi/jarayon kodi buzilgan; default block_vote) va `debugger` (mavjud nom) `tamper.flags`da hello + hb + intent bilan yuboriladi (alohida frame yo'q).
   `browser_debug` Mac'da ishlatilmaydi (ro'yxatda bor). `debugger_detected` nomi ISHLATILMAYDI. Ilova katalogi 10 nom (`TamperReport.catalogV1`), `macProposed` = `sip_disabled`, `vm`, `rosetta` (`extended_tamper_flags`).
   Hello freymiga `tamper` qo'shildi (imzolangan hujjat ichida): hello sxemasi (`ws-frames.json`) `tamper` ni qabul qilishi kerak (hozir Windows/Linux hello'da bo'lmasligi mumkin).
   Tekshirish (macOS): `code_sig` = `SecStaticCodeCheckValidity` + `SecCodeCheckValidity` (ishlayotgan jarayon); `invalid|unsigned|untrusted_root` = `integrity_fail`; `error`/`unsupported` degrade QILMAYDI (fail-open, qaror serverda).
3. **Degrade xulqi.** Himoya buzilsa ovoz imzolash to'xtaydi (offer e'tiborsiz, offer muddati o'tadi), holat kodi `DK-VOTE-1`; hb/presence davom etadi. Server `integrity_fail`/`debugger` ni `tamper` orqali ko'radi.
4. **Panel kaliti takliflari** (kodda xavfsiz standart bor; panel qiymati almashtiradi):
   - `boot_timeout_s` = `{check, register, connect}` soniya (5..900; standart 15 / 180 / 60) — ilova o'qiydi (`AppConfig.bootTimeouts`).
   - `diag_pubkey`, `diag_kid` — ilova o'qiydi (1-band). Taklif: `diag_min_interval_s` (hozir kodda 60 s), `diag_max_bytes` (hozir 256 KiB).
   - Taklif: `log_ring_size` (8..512, hozir kodda 96) va `pause_slice_ms` (kutish sikli, hozir 1000) — hozircha kodda, ilovada HALI O'QILMAYDI.
   - Kodda qolgan: registratsiya rad etilgach kamida 5 daqiqa (§9), App Attest taymautlari (generateKey 30 s, attestKey 90 s), bosqich taymautlari standartlari.
5. **hold_wait** (docs/14 §2.1) macOS menyusida: server 4xx kutishi (`DK-SRV-2`) paytida holat qatori "<hold_wait matni> (DK-SRV-2)", {0} = mahalliy HH:mm (24 soat). Boshqa kodlarda eski "Keyingi urinish: m:ss" qatori.
6. **Yangilash (D4/A4).** Server tomonida: pkg yangilashdan keyin ilova o'sha `device_id` bilan `hello` yuboradi (qayta ro'yxat yo'q); `desktop.macos.reinstall_limit` faqat haqiqiy qayta ro'yxatni sanashi kerak.
7. **Bootstrap/release.** `bootstrap.prod.json`da diag kaliti YO'Q (faqat imzolangan config'dan). Reliz xeshi (`dist/release-bins.txt`) strip'dan keyingi binar uchun hisoblanadi (panel "Ruxsat etilgan binar xeshlari").

## 12. 1.1.1 (2026-11-30): diagnostika konverti server bilan moslashtirildi

1. **KAT mos.** Server testi 4c399ce umumiy vektori (raw X25519 `0x11*32` / `0x22*32`, nonce `03*12`, kid `dk-diag-2026`, device_id hex MATN) `DiagEnvelopeTests.testServerSharedKAT` da: server_pub, epk, key, ct||tag bir bitga mos. Diag.swift formulasi o'zgarmadi.
2. **202 javobi o'ramsiz.** Server `/diag` da `{"stored":true}` ni `data` o'ramisiz qaytaradi (boshqa endpoint'lar `{"data":...}`). Mijoz buni faqat `/diag` uchun qabul qiladi (`bare2xx`); aks holda muvaffaqiyat xato ko'rinardi. Spec/PROTOCOL: shu istisno qayd etilsin.
3. **Xato kodi nomi.** 413 kodi `payload_too_large` (spec §7 jadvalida `too_large` deyilgan: spec va `Errors.php` farq qiladi; mijoz kodni emas, statusni ishlatadi).
4. **Config sxemasi.** `diag_pubkey`/`diag_kid` umumiy `desktop-app/spec/schemas/server-docs.json` da bor; macOS nusxasi `desktop-app/macos/spec/schemas/server-docs.json` da YO'Q (yangilanmadi, spec'ga tegilmaydi). Server `diag_kid` ni oddiy `string` deb e'lon qiladi; mijoz `^[A-Za-z0-9_.-]{1,64}$` talab qiladi (boshqacha kid = diagnostika yashirin): sxemaga shu pattern qo'shilishi taklif.
5. **Hold.** 429 -> `retry_after` (yo'q bo'lsa 1 soat); 503/413 -> 1 soat qayta urinmaslik, menyuda "yuborib bo'lmadi".

## 13. 1.1.2 (2026-11-30): ovoz bloki matnlari (taklif)

1. **`hb_ack.vote_block.signals`.** Ilova `signals` ni ixtiyoriy deb o'qiydi (yo'q = umumiy matn "keyinroq urinib ko'ring"). Server `signals` ni TAMPER §5 bo'yicha yuborsa, menyu yechimi aniq bo'ladi. Taklif: `vote_block` sxemasi `{until: int ms (server soati), signals: string[] (<= 16, ^[a-z0-9_]{1,40}$)}` deb `ws-frames.json` da qat'iy yozilsin (hozir TAMPER §5 matnda).
2. **Signal -> yechim guruhlari** (ilova ichki, foydalanuvchiga signal nomi ko'rsatilmaydi): remote_control/remote_session = masofaviy boshqaruvni yoping; automation_tool/injected_input = avtomatlashtirish/ekran boshqaruvini yoping; debugger/hook/preload/injected_module = nosozlik tuzatuvchi/kod kiritishni yoping + qayta ishga tushiring; integrity_fail/bin_unknown/code_sig = rasmiy saytdan qayta o'rnating; browser_debug = brauzerni nosozlik rejimisiz oching; vote_speed/vote_rhythm/ip_* = keyinroq urining; boshqasi = umumiy. Serverda yangi signal qo'shilsa, ilova umumiy matn ko'rsatadi (oldinga mos). `bin_unknown`/`code_sig`/`injected_module` ni ilova hozircha o'zi aniqlamaydi, server `tamper_blocked.details.signals` da yuborishi mumkin.
3. **`until` soati.** `until` server soatida (ms); ilova uni o'z soat og'ishi bilan mahalliy vaqtga o'tkazadi ("HH:MM gacha"). Server `tamper_blocked.details.until` ni ham doim yuborsin (yo'q bo'lsa ilova 60 s taxmin qiladi, `hb_ack` to'g'rilaydi).
4. **docs/14 DK-VOTE-1** matni macOS menyusida endi signalga qarab aniqlashadi; umumiy matn (docs/14 §3 jadvali) fallback sifatida qoladi. Spec/docs'ga tegilmadi.


## 14. 1.1.3 / 1.1.4 / 1.1.5 (2026-11-30): E-BASE-5 o'lik qulfi va bootstrap zaxira manzillar halqasi

1. **PROTOCOL §2.4 band 5 aniqlashtirilsin.** "Bootstrap'ga qaytgach yangi config qayta e'lon qilmaguncha qayta o'tmaydi" qulfi faqat bootstrap **haqiqatan javob bergandan** (imzosi tekshirilgan config yoki WS `ready`) keyin o'rnatilishi kerak. Aks holda bootstrap yetib bo'lmasa (LAN) qulf doimiy bo'ladi va ilova abadiy oflayn. macOS: qaytishda `pendingLockSeq` yoziladi; javob kelganda `bootstrapLockSeq = pendingLockSeq`. Vektor taklifi (`base.json -> fallback`): `{held: moved, bootstrap: unreachable, failures: 3} -> fallback_bootstrap` (lock yo'q) va `{held: bootstrap, failures: 3, known: [..]} -> rotate_next`.
2. **Aylanma (rotate).** Bootstrap ham yetib bo'lmasa (1.1.4: ketma-ket 2 xato; 1.1.3 da 3) ilova navbatdagi ma'lum manzilga o'tadi: tartib = bootstrap, `alt_bases`, oxirgi haqiqatan javob bergan base (`lastGood`); oxirgisidan keyin yana bootstrap. Backoff (1 s ... 60 s, to'liq jitter) saqlanadi; pin qoidasi (pinsiz https zaxira yo'q; 1.1.4: `alt_bases` uchun >= 1 pin, spec bo'yicha) har bir manzilga alohida.
3. **Bootstrap ro'yxat formati: spec berdi, 1.1.4 da moslandi.** PROTOCOL §2.4 band 6 (Windows 1.0.22, 86db4a0): `bootstrap.json` ixtiyoriy `alt_bases: [{base_url, tls_pins[]}]` (ko'pi bilan 4; https bo'lsa >= 1 pin; config talab qilmaydi); halqa = [bootstrap, alt_bases..., oxirgi ishlagan base]; **2** ketma-ket transport xatosi (tarmoq/TLS/pin, Cloudflare 520..530) = keyingi manzil, oxirgidan keyin bootstrap, backoff qayta boshlanadi; config seq qulfi halqani to'xtatmaydi. macOS 1.1.3 dagi taxminiy `fallbacks`/`bases` kalitlari, 3 xato chegarasi va 8 nomzod chegarasi OLIB TASHLANDI (hujjatlanmagan taxallus qoldirilmadi: spec bilan bir xil bo'lsin). Farqlar/izohlar: (a) noto'g'ri `alt_bases` elementi yoki 4 dan ortiq XOM yozuv (1.1.5: spec 3e721c6) Windows kabi butun bootstrap'ni yaroqsiz qiladi (`BootstrapList.parse` -> `nil`); (b) asosiy `pins` macOS prodda >= 2 (spec bootstrap uchun >= 1, Mac qattiqroq, o'zgartirilmadi); (c) E-BASE-5 "3 xato" (band 5) vektori (`base.json -> fallback`, `BaseURL.fallback`) saqlangan va testlanadi, lekin ilova ishlashida band 6 (2 xato, halqa) hal qiluvchi: ko'chirilgan base'dan 2 xatodan keyin halqadagi keyingi (ko'pincha bootstrap, qulf `pendingLockSeq` bilan) manzilga o'tiladi. 1.1.5: spec 3e721c6 band 5 ni eskirgan deb belgiladi, `fallback` vektorlarini o'chirdi va halqa vektorlarini qo'shdi (`alt_bases`, `transport_failure`, `ring_rotation`, `ring_sequences`): macOS ularni `VectorTests.testBase` da o'tkazadi, `BaseURL.fallback` olib tashlandi.
4. **Menyu (M-C).** Transport xatosi (`DK-NET-1..6`) paytida holat qatori "Serverga ulanib bo'lmadi (DK-NET-x)", ostida "Keyingi urinish: HH:mm" (mahalliy soat; backoff kutishi tugaydigan vaqt). Yangi DK kodi KIRITILMADI: docs/14 dagi mavjud DK-NET-1..6 ishlatiladi (DK-NET-1 = aloqa yo'q, 2 = TLS/pin, 3 = proksi, 4 = DNS, 5 = WS bloki, 6 = TLS qo'l siqish). Server 4xx kutishi (DK-SRV-2, `hold_wait`) o'zgarmagan. Matn kalitlari: `net_unreachable`, `net_retry_at` (5 til, `Strings110.swift`). URL, IP, pin, kalit ko'rsatilmaydi.
5. **Pinlar (1.1.4).** Ommaviy https zaxira manzil uchun barg (leaf) emas, oraliq CA + ildiz CA SPKI pinlari tavsiya (Windows: GTS WE1 + GTS Root R4): sertifikat yangilansa ham ishlaydi. Mac bootstrap'ida qiymatlar zaxira manzilning haqiqiy zanjiridan olinishi kerak; hujjatda va namunada ular o'ylab topilmagan (`Resources/bootstrap.prod.json.example` da joy ushlagichlar).
6. **1.1.5: dev bootstrap va build tekshiruvi.** `Resources/bootstrap.dev.json` ga Windows `bootstrap.lan.json` dagi `alt_bases` (Cloudflare tunnel, GTS WE1 + GTS Root R4 SPKI pinlari) aynan ko'chirildi; tunnel hostnomi vaqtinchalik quick-tunnel (o'zgarishi mumkin), CA SPKI pinlari amal qiladi. `scripts/build-mac.sh` Release va Dev bootstrap'ni `scripts/check-bootstrap.py` bilan tekshiradi (ObCore `BootstrapList.parse`/`BaseURL.check` qoidalari: <= 4 xom yozuv, https >= 1 pin, prodda http yo'q, takror jim tashlanadi); asosiy prod `pins` >= 2 o'zgarishsiz.

## 15. 1.1.6 (2026-12-01): obvote `b` tegi va rad etilgan havola (DK-LINK-1/2)

Spec'ga o'zgartirish so'ralmaydi: PROTOCOL oxiridagi "obvote:// `b` tegi (1.0.23)" bandi va `docs/14` DK-LINK-1/2 (Windows 1.0.23, 0cbbbddd) ni macOS aynan bajaradi.
1. **`b` ishonchli to'plam bo'yicha.** Qabul = to'plamning istalgan a'zosi (bootstrap, `alt_bases`, lastGood, joriy base, config `base.url`/`base.next.url`); aks holda `base_mismatch`. macOS'da "kutayotgan next" alohida saqlanmaydi (Windows `_pendingBase` kabi hol yo'q): config'dagi `base.next.url` shuni qoplaydi.
2. **Rad = menyu ogohlantirishi.** `base_mismatch` -> DK-LINK-1; `bad_param`/`missing_param`/`too_long`/muddat/`link_url_scheme` o'chiq -> DK-LINK-2 (qolgan sabablar ham DK-LINK-2, Windows kabi). Matn va kod 5 tilda, URL/qiymat yo'q.

## 16. 1.1.7 (2026-12-01): server xavfsizlik tekshiruvi (spec'ga o'zgartirish so'ralmaydi, takliflar)

1. **VM (M1).** `desktop-app/spec` da VM test vektori YO'Q (`test-vectors/fingerprint.json` faqat `vm_vendor_class: "oem"`). Taklif: `test-vectors/` ga "VM qoidasi" vektori (kirish `virt` obyekti -> `vm_guest` | `vm_hypervisor` | ok), unda macOS qatori: `{hypervisor_bit:false, hypervisor_vendor:"", vm_vendor_class:"oem"}` = ok va `{hypervisor_bit:true, hypervisor_vendor:""}` = `vm_guest`. macOS'da `hv_root_partition` tushunchasi yo'q (yuborilmaydi; bit=true bo'lsa har doim mehmon VM). `hypervisor_vendor` macOS'da DOIM `""` (CPUID vendor imzosi Apple Silicon'da yo'q; wire'da null/yo'q emas). Fingerprint `virt` komponenti `""` va `null` uchun bir xil (drift yo'q).
2. **Mahalliy port (M3).** LOCAL-PORT §3 allaqachon talab qiladi: Origin faqat `desktop.local.origins`; `null` rad; Host `127.0.0.1|localhost|[::1]:<port>`. Taklif (aniqlashtirish): "ilovada Origin ro'yxati manbasi FAQAT imzolangan config; bootstrap'dagi `local_origins` ruxsat ro'yxati emas, bo'sh ro'yxat = hech kim" (Windows `FromServer` kabi) va HTTP so'rov boshida obs-fold/nomda bo'shliq = 400. macOS 1.1.7 shunday.
3. **App Attest muhiti (M2).** Release yig'masi `production`, Dev `development` (entitlement); server preflight `development` ni prodda rad etadi. `scripts/check-release.py` shuni build'dan oldin tekshiradi.
4. **Base (M5).** PROTOCOL §2.4: "prodda http/ws yo'q" qoidasi saqlangan holatga ham (held/lastGood) tegishli; macOS yuklashda qayta tekshiradi. Yangi base e'lon qilinganda darhol sinov va qayta ulanish; sinov o'tmasa jonli sessiyada ~60 s da qayta sinash (Windows 1.0.26 `BaseProbeRetryMs`).
5. **Menyuda tasdiq (M4, egasi qarori).** `obvote://link` kelganda `link_claim` yuborilmaydi; menyuda "Tasdiqlash / Rad etish". Protokol o'zgarmagan (tasdiqdan keyin odatdagi `link_claim`). `desktop.vote.app_confirm` (ovoz tasdig'i sozlamasi) ALOHIDA narsa, bunga ta'sir qilmaydi. **2-bosqich (1.1.8 da AMALGA OSHIRILDI, §17):** `link_preview` / `link_preview_ack` spec'ga d0254109 bilan kiritilgan (taklif qabul qilindi); 1.1.7 da hisob ko'rsatkichi yo'q edi.

## 17. 1.1.8 (2026-12-01): W5 2-bosqich, link_preview amalga oshirildi (spec'ga o'zgartirish so'ralmaydi)

§16 band 5 dagi 2-bosqich taklifi spec'ga qabul qilindi (d0254109: PROTOCOL §4.4 MUST'lari, `ws-frames.json` `link_preview`/`link_preview_ack`, `link.json` -> `preview`; Windows 1.0.28, 87cf280d) va macOS'da aynan shunday bajarildi.
1. **MUST'lar bajarilgan:** (1) bir `link_id` ga bitta so'rov, qayta urinishsiz (qayta ulanishda ham); (2) 2 s javob yo'q / `rate_limited` / eski server -> ko'rsatkichsiz tasdiq; (3) `acct_hint` hech qayerga yozilmaydi (jurnal, diagnostika, mahalliy port, hisoblagich, disk) va tasdiq/rad/muddat/almashtirishdan keyin xotiradan o'chadi; (4) tasdiq muddati `min(60, expires_in)`.
2. **macOS'ga xos tanlovlar (spec'da aniq emas, shu tarzda qilindi; spec egasi rad etsa o'zgartiriladi):**
   - Sxemaning `additionalProperties: false` qoidasi ack'ga qat'iy qo'llanadi: ortiqcha kalitli ack = noto'g'ri = ko'rsatkichsiz (Windows 1.0.28 ortiqcha kalitga bardoshli). Hisob oxirini yo'qotish xavfsiz tomon.
   - `expires_in: 0` = so'rov yopiladi (DK-LINK-2), Windows'da jim tashlanadi.
   - `checking` bosqichi tugagach (2 s o'tgach yoki ack kelgach) kelgan ack e'tiborsiz: menyu foydalanuvchi ko'zi oldida o'zgarmaydi.
   - Tasdiq oynasi ack kelgan paytdan `min(<so'rov muddati>, hozir + expires_in)`; Windows so'rov yaratilgan paytdan sanaydi.
3. **Savol (server/spec uchun):** `rate_limited` hozir ikki ma'noda (limit VA hisobda manba yo'q); ilova ikkalasini bir xil ko'rsatkichsiz tasdiq deb biladi. Ajratish foydali bo'lsa alohida kod taklif qilinadi (hozir shart emas).
4. **Cheklov:** `acct_hint` xotirada bayt massivi sifatida nollanadi, lekin Swift `String` nusxasi (menyu uchun) va AppKit'ning `NSMenuItem.title` matni ARC bilan bo'shaydi, ishonchli nollanmaydi; menyu bandi so'rov yopilganda bo'shatiladi.

## 18. 0-bosqich (2026-12-02): konformans qamrovi va macOS uchun N/A ro'yxati

Server sessiyasi javobi (MAC-JAVOBLAR 2026-12-02): spec o'zgarmaydi, macOS < 27 = `UNSUPPORTED` (ro'yxat so'rovi yo'q). Mac'dagi `swift test` qamrovi:

| Talab | macOS | Test |
|---|---|---|
| V01, V02, V04, V05, V10, base.json | to'liq | `VectorTests` |
| V03 fingerprint | to'liq (+ `default_signal`) | `VectorTests.testFingerprint`, `VectorBuildersTests.testFingerprintDefaultSignal` |
| V07 signatures | `message_hex` ilova quruvchilari bilan (hello, hb, intent, link, http); Ed25519 server hujjatlari; `negative` ES256 analogi | `VectorTests.testSignatures`, `VectorBuildersTests` |
| V11 errors | http/ws/retry/`app_action` 63 kod; har DK kodi uchun 5 tilda matn | `VectorTests.testErrors`, `ServerErrorUITests` |
| V12 tamper | `signed` ilova quruvchilari bilan, `negative` hammasi (bad_signature ham) | `VectorTests.testTamper`, `VectorBuildersTests` |
| V13 link | url_parse, `b`, claim | `VectorTests`, `Link116Tests`, `Link118Tests` |
| V27 client-rules | 6 bo'lim, 54 holat (Engine shu funksiyalarga ulangan) | `ClientRulesVectorTests`, `ClientRulesEngineTests` |
| apple.json | cbor (26, depth_8 tuzilmasi bilan), identity, registration (mijoz qismi), assertions | `VectorTests`, `VectorBuildersTests` |
| E07 | `attestation_kind_unsupported` -> `UNSUPPORTED`, DK-MAC-1 | `E2ETests.testServerRejectsAppleSE`, `Stage0E2ETests` |

**N/A (macOS):** V06 credential, V08 attestation (TPM quote/certify), V09 keys (TPMT_PUBLIC/AK) — macOS'da TPM yo'q, o'rnida App Attest + Secure Enclave DSK (APPLE.md §2). V07/V12 dagi RS256 imzo baytlari — macOS DSK = ES256 xom r||s (APPLE.md §3). `caller_windows` — Windows jadvali (macOS qarori OS faktlari, E-CALLER-*). apple.json `ca`, `attestation_negative`, `apple_doc_sample` — server (APPLE.md §10; mijoz qo'shimcha tekshiradi).

**Ochiq (server sessiyasiga savol, SPEC-SAVOL.md):** V20–V26 (protokol v2) macOS'da amalga oshirilmagan (§7 band 5: v1); E-CONSENT-3 (ilovada rozilik oynasi yo'q, egasi qarori); V11 lokallashtirilgan matn har server kodi uchun emas, har DK kodi uchun.
