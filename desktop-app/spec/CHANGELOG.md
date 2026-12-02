# CHANGELOG: desktop ilovasi spetsifikatsiyasi

Har normativ o'zgarish: sana, band, fayl, mijozlar (Windows C#, Linux Rust, macOS Swift) uchun nima o'zgaradi. To'liq tarix README.md "O'zgarishlar" bo'limida.

## 2026-12-02 (3): `settings.consent` doim bor, docs/14 `DK-CFG-2` (wire o'zgarmagan)

Server sessiyasi javobi (macOS SPEC-SAVOL S6-S8):

| Band | Fayl(lar) | Nima |
|---|---|---|
| S7 | PROTOCOL.md §2.5; schemas/server-docs.json (`settings.consent` tavsifi) | server imzolangan config'ga `settings.consent {mode, version}` ni **har doim** qo'yadi (ConfigService). Sxemada ixtiyoriy qoladi; mijozda "yo'q = `app_full`" faqat fail-closed zaxira |
| S8 | docs/14 §2, §3 | `DK-CFG-2`: rozilik qayerda olinishi panelga bog'liq (`site` saytda, oyna yo'q; `app_short`/`app_full` ilova oynasi; `off` so'ralmaydi), 5 tilda yangi matn |
| S6 | — (spec o'zgarmagan) | ro'yxatdan oldingi xatolar uchun imzosiz diagnostika kanali **yo'q**: server rad etilgan registratsiyani `desktop_events` jurnalida sabab kodi bilan saqlaydi; mijoz menyuda sabab kodi va vaqtni nusxalash imkonini beradi (maxfiy qiymatsiz) |

Mijozlar: Windows/Linux — `DK-CFG-2` matnini docs/14 §3 bilan almashtirish. macOS — amalga oshirildi (menyu "Sabab kodini nusxalash").

## 2026-12-02 (2): config `seq` qoidasi (CRYPTO §8.2 va E-CFG-1 ziddiyati tuzatildi)

Server har `GET /config` da `seq` ni o'zgartirmasdan yangi `issued_at`/`expires_at` (+24 soat) bilan qayta imzolaydi (`seq` faqat `settings_hash` o'zgarganda oshadi). Avvalgi CRYPTO §8.2 matni ("teng `seq` faqat bayt-bayt bir xil bo'lsa qabul") bunday hujjatni rad etardi va ilova 24 soatdan keyin muddati o'tgan config bilan qolardi (E-CFG-1 ga zid). Yangi qoida: kichik `seq` rad; teng `seq` + kanonik bir xil `settings` + kattaroq `issued_at` = qabul (faqat `issued_at`/`expires_at` yangilanadi); teng `seq` + farqli `settings` = rad (`seq_conflict`) va jurnal hodisasi; katta `seq` qabul. Vektor `test-vectors/config-seq.json` (V28, `tools/gen_vectors.mjs`, `tools/check_vectors.py`). Wire o'zgarmagan. Mijozlar: Windows va Linux `ConfigRules` ni shu qoidaga moslashi kerak; macOS 2026-12-02 da moslandi.

## 2026-12-02: APPLE.md aniqlashtirish (wire o'zgarmagan)

`APPLE.md` 3-qator: Apple moduli `RegistrationService` ga ulangan (server sessiyasi javobi, MAC-JAVOBLAR 2026-12-02). §4.2: transport xatolari (`bad_canonical`, tana hajmi) har qanday endpoint tekshiruvidan oldin qaytadi; spec'dagi tekshiruv tartibi ulardan keyingisiga tegishli. Normativ xulq o'zgarmagan. Mijozlar: o'zgarish yo'q. `APPLE.html` keyingi HTML yig'ishda yangilanadi.

## 2026-11-30 (2): hello freymiga ixtiyoriy `tamper`

`schemas/ws-frames.json` -> `hello.properties.tamper` (`common.json#/$defs/tamper`, imzo ichida, ixtiyoriy; hb dagi kabi). Maqsad: server `integrity_fail`/`debugger` ni ulanish paytidayoq hukm qilsin. Orqaga mos (ixtiyoriy maydon). Mijozlar: macOS 1.1.0 yuboradi; Windows/Linux xohlasa yuborishi mumkin. Nusxalar: `windows/spec`, `linux/spec-vectors`, `macos/spec`, server `src/Modules/Desktop` sxema nusxasi sinxronlanishi shart (testSchemasAreTheSpecCopy).

## 2026-11-30: mijoz majburiyatlari va mahalliy port chaqiruvchisi (wire o'zgarmagan, orqaga mos)

Manba: Windows 1.0.4-1.0.15 amaldagi xulqi (`ObCompanion.Core`: `CallerPolicy`, `CompanionEngine`, `WebSocket`) + Linux 1.0.4 va macOS paritet takliflari (`linux/docs/SPEC-QOSHIMCHA.md`, `macos/docs/SPEC-QOSHIMCHA.md`, `docs/15-PARITET-MATRITSASI.md` P-01, P-13, P-17, P-19). Yangi maydon, endpoint, xato kodi va sxema **yo'q**; mavjud vektor qiymatlari bayt-bayt o'zgarmagan (yangi fayl `client-rules.json` qo'shildi). Server tomoni: hech narsa majburiy emas (WS upgrade rad javobida `X-DK-Error`/`Retry-After` berish hozirgi amalni normativ qildi).

| Band | Fayl(lar) | Nima |
|---|---|---|
| Chaqiruvchi tekshiruvi | LOCAL-PORT.md §3.1, §7; CONFORMANCE E-CALLER-1..4, P08-P10 | mahalliy portga ulangan TCP tomoni OS jadvalidan aniqlanadi, faqat ruxsat etilgan brauzer (nomi + imzo/yo'l egaligi/Team ID + interaktiv sessiya); aniqlanmasa `403`, javob o'qilmaydi, imzo yo'q (fail-closed). OS usullari: Windows `GetExtendedTcpTable` + Authenticode, Linux `/proc/net/tcp` inode -> pid -> exe + yo'l egaligi, macOS `proc_pidfdinfo` + SecCode Team ID |
| Brauzer siyosati | LOCAL-PORT.md §4.1; PANEL-SETTINGS §6; CONFORMANCE E-POLICY-1 | `local_origins` Chromium korporativ siyosatiga yoziladi (TAVSIYA); faqat ishonchli `https` Origin |
| Ro'yxat 4xx pol'i | PROTOCOL.md §2.7.2; CONFORMANCE E-REG-HOLD-1..2 | `register/begin|finish` 4xx dan keyin keyingi `begin` >= 5 daqiqa (server har urinishni sanaydi) |
| `Retry-After` | PROTOCOL.md §2.7.1, §2.7.3; E-RETRY-1, E-REG-HOLD-2..3 | 1 soat bilan cheklanadi, +0..20% jitter; `registration_paused` = min(6 soat, max(Retry-After, 15 daqiqa)) |
| WS upgrade rad | PROTOCOL.md §2.7.4, §5.1, §9; E-WS-REJ-1..3 | `X-DK-Error` / `Retry-After` sarlavhalari (tana bo'sh bo'lishi mumkin); 5xx = `ws_unavailable` (`DK-SRV-2`), `ws_blocked` emas |
| Config yangilash | PROTOCOL.md §2.7.5; E-CFG-1 | muddatiga < 3 soat qolganda `GET /config` (tekshiruv har <= 5 daqiqa) |
| Intent qayta yuborish | PROTOCOL.md §2.7.6, §6.2; E-INTENT-RETRY-1 | status 0 / 5xx da bir xil tana bilan <= 2 marta (300/1000 ms), offer muddati ichida |
| Sabab kodlari | docs/14: `DK-TPM-5`, §2.1 `hold_wait`, §2.2 holat -> kod xaritasi | yangi kod `DK-TPM-5` (Linux: TPM'ga ruxsat yo'q), 5 tilda matn |
| Vektorlar | `test-vectors/client-rules.json` (yangi), `tools/gen_vectors.mjs`, `tools/check_vectors.py`; CONFORMANCE V27 | `registration_wait`, `registration_paused`, `retry_after_wait`, `config_refresh`, `intent_retry`, `ws_upgrade_reject`, `caller_windows` |
| Panel | PANEL-SETTINGS §17 | panel kaliti bo'lmagan mijoz doimiylari ro'yxati (ochiq savol) |

### Mijozlar uchun nima o'zgaradi

**Windows (C#):** kod allaqachon shu xulqda (1.0.4 caller, 1.0.15 pol). Qilinadigan ish: `client-rules.json` ni o'qib testlash (V27), `hold_wait` matni docs/14 bilan solishtirish (kp matn imlosi), `DK-TPM-5` kerak emas.

**Linux (Rust):** (1) `ob-core` ga chaqiruvchi tekshiruvi (LOCAL-PORT §3.1 Linux qatori), E-CALLER-1..4; (2) ro'yxat 4xx pol'i 300 s, `Retry-After` chegarasi 3600 s, jitter, `registration_paused` 15 daqiqa..6 soat; (3) WS upgrade rad sarlavhalari va 5xx = `ws_unavailable`; (4) config'ni 3 soat oldin yangilash; (5) intent'ni qayta yuborish; (6) `DK-TPM-5` TPM'ga ruxsat yo'q holatida (hozir `DK-TPM-2`); (7) V27.

**macOS (Swift):** xuddi shu bandlar (2)-(5) va (7); chaqiruvchi tekshiruvi macOS qatori (`CallerPolicy.swift`); brauzer siyosati macOS'da "qo'llab-quvvatlanmaydi (MDM kerak)" yoki statik `.pkg`.

## 2026-11-27 (6): sabab kodlari, `registration_paused`, 4050 xulqi (orqaga mos)

| Band | Fayl(lar) | Nima |
|---|---|---|
| Sabab kodlari (K14) | `schemas/local-port.json` (`status_request`, `status`, `error.dk`, `dk`; `error.code` ga `no_tpm` qo'shildi: LOCAL-PORT.md bilan mos), LOCAL-PORT.md §5 | sayt mahalliy portdan `status` so'raydi: `{state, dk, version}`; `not_ready` / `no_tpm` xatosida ixtiyoriy `dk`. Kodlar ro'yxati: `desktop-app/docs/14-SABAB-KODLARI.md` |
| `registration_paused` | `tools/gen_vectors.mjs` (`ERR`), `test-vectors/errors.json`, PROTOCOL.md §9 | 503 + Retry-After, faqat `register/*`, harakat `wait`; `desktop_disabled` dan alohida. Ilova: uzoq backoff, `DK-REG-PAUSED` |
| 4050 | PROTOCOL.md §5.5 | kill-switch yoki admin sessiyani uzdi: ilova darhol qayta ulanmaydi (backoff, kamida 30 s), `DK-SRV-1` |

Server -> ilova va ilova -> server sxemalari (WS/REST) o'zgarmagan; sabab kodi serverga yuborilmaydi (hello/hb da maydon yo'q).

## 2026-11-27 (5): xavfsizlik auditi spec patch (S-1..S-14) va AK faqat SHA-256

Manba: `ob-docs/xavfsizlik/desktop/05-ILOVA-UCHUN-VAZIFALAR.md` §9 (asos: 01-AUDIT, 02-TAHDID-MODELI, 03-KRIPTO-PROTOKOL-v2, 04-SERVER-VAZIFALARI). Orqaga moslik: v1 o'zgarmagan va o'tish davrida parallel ishlaydi, `desktop.protocol.min_version` standarti **1**; v2 qismlari "v2" deb belgilangan. Mavjud v1 vektor qiymatlari bayt-bayt o'zgarmagan (`errors.json` va `keys.json` ga faqat oxiriga qo'shildi). Reliz tartibi: server avval, keyin ilovalar.

### Bandlar va fayllar

| Band | Fayl(lar) | Nima |
|---|---|---|
| AK SHA-256 (egasi ko'rsatmasi) | CRYPTO.md §1, §4, §4.1, §4.2, §5.1-§5.3, §6.2-§6.4; PANEL-SETTINGS §7; `register.json` (`ak_pub` tavsifi); `keys.json -> ak_scheme_cases`; CONFORMANCE V09, P02, E-AK-1 | Windows PCP SHA-1 istisnosi olib tashlandi: AK = RSASSA + SHA-256 **faqat**; Windows xom TPM2 (TBS, SRK `0x81000001`, AK `0x00050472`); boshqa sxema = `422 ak_invalid`; `desktop.ak.sig_hashes` olib tashlandi |
| S-1 | yangi CRYPTO-v2.md; CRYPTO.md §2.4, §4, §5.3, §10 | v2 kriptografiyasi (primitivlar, ROOT/srv/rel/upd ierarxiyasi, kcert/KRL, yorliqlar, imzolangan vaqt, handshake, key schedule, AEAD freym, `hc`, intent v2, REST v2, ro'yxat `srv` bloki, release-2/rollout-2, aylanish) |
| S-2 | PROTOCOL.md §2.2, §2.3, §4 (18-22-qatorlar, §4.5), §5.1, §5.5, §5.6, §6.1, §6.4, §9, §11 | subprotocol `ob-dk.v2`, WS v2, ovoz oqimi v2, avtomatik yangilanish, yangi xato kodlari, yopish kodlari 4421/4422, versiyalash va muzokara |
| S-3 | `schemas/common.json` | `kid_v2`, `kch`, `x25519_pub`, `proto` (`hex64` qayta ishlatiladi) |
| S-4 | yangi `schemas/ws-frames-v2.json` | `challenge`, `hello`, `x`, ichki `ready`, `hb`, `hb_ack`, `vote_offer`, `intent`, `intent_result`, `rekey`, `config`, `revoke` (+ v1 freymlari `$ref`) |
| S-5 | `schemas/server-docs.json`; `schemas/ws-frames.json` | `kcert`, `krl`, `config_doc_v2`, `revoke_doc_v2`, `offer_doc_v2`, `release_doc_v2`, `rollout_doc`, `time_doc`; `settings.protocol {min, max, sunset?}`, `settings.user_presence`; v1 `hb_ack.proto_warn` (ixtiyoriy) |
| S-6 | `schemas/register.json` | `begin_request.proto` 1 yoki 2, `protos`, `app_attest`; `begin_response.proto`, `begin_response.srv` |
| S-7 | `schemas/site-and-device.json` | `update_check_request/response`, `update_report_request`; `link_finish_request.v` |
| S-8 | `test-vectors/errors.json` (generator `ERR`) | `aead_failed` (WS 4421), `rekey_required` (4422), `entry_required` (403), `session_unbound` (403), `update_unavailable` (404), `update_token_gone` (410, `retry_check`) |
| S-9 | yangi `tools/gen_vectors_v2.mjs`, `test-vectors/v2-kcert.json`, `v2-time-resp.json`, `v2-negotiation.json`, `v2-session.json`, `v2-frames.json`, `v2-intent.json`, `v2-release.json`; `tools/gen_vectors.mjs`, `tools/check_vectors.py` | deterministik v2 vektorlari (seed `SHA-256("ob-dk-v2-test|" + nom)`), `gen_vectors.mjs --check` v1 + v2 ni birga tekshiradi; Python mustaqil v2 tekshiruvi |
| S-10 | CONFORMANCE.md | V20-V26, E60-E80, E-AK-1; V09, V11, P02 yangilandi |
| S-11 | PANEL-SETTINGS.md §15 | 04 §4 dagi barcha yangi kalitlar (standart, oraliq, yumshatish, App ustuni) |
| S-12 | LOCAL-PORT.md §5, §7; `schemas/local-port.json` | `link` imzosi v2: `M(L/link, {device_id, ch, ts, conn, origin})`, `link_result.v = 2`; tahdid "mahalliy jarayon Origin'ni soxtalashtiradi" (qoldiq: bor, botnet) |
| S-13 | TAMPER.md §4, §6.2, §8 | `register_policy`, `blocked_signers`, `pcr_changed`; `min_confirm_ms` / `confirm_rhythm_ms` standarti server va PANEL-SETTINGS bilan bir xil: **0** (o'chiq) |
| S-14 | README.md | Versiyalash bo'limiga v2 va o'tish bosqichlari; indeks; o'zgarishlar ro'yxati |

### Mijozlar uchun nima o'zgaradi

**Hamma platforma (v1, hozir):**

1. AK shabloni: RSA-2048, restricted sign, `scheme = RSASSA`, `hashAlg = SHA256`. Boshqa sxema bilan ro'yxat `422 ak_invalid`. `keys.json -> ak_scheme_cases` testi qo'shiladi (V09).
2. Xato katalogiga 6 kod qo'shildi: lokallashtirilgan matn va harakat (`reconnect`, `none`, `retry_check`) kerak (V11). Noma'lum kod qoidasi o'zgarmagan.
3. `register/begin` ga ixtiyoriy `app_attest` (`bin_sha256`, `code_sig`, `signer`, `flags`) yuborish tavsiya (server `register_policy`; v1 da `flag`, v2 bilan `reject`).
4. Avtomatik yangilanish (PROTOCOL §4.5): `update/check` -> `update/file/{token}` -> tekshiruvlar (manifest `dk-release-2` + rollout + versiya pasaytirish taqiqi + SHA-256 + OS imzosi + imzolovchi build pinida) -> `update/report`. Diagnostika kodlari `E-UP-1..5`.
5. `hb_ack.proto_warn {v1_sunset}` (ixtiyoriy): ko'rsatish mumkin ("ilovani yangilang"), e'tiborsiz qoldirish ham to'g'ri.

**Hamma platforma (v2 build):**

1. WS: `Sec-WebSocket-Protocol: ob-dk.v2, ob-dk.v1`, `X-DK-Proto: 2`; challenge `kc` ni build'dagi ROOT (`ShokirjonMK-root-*`, prod; `MKdev-root-*`, dev) bilan tekshirish (`E-KC-1..6`), X25519 + HKDF + AES-256-GCM sessiya, `hc` zanjiri, rekey, presence birinchi shifrlangan hb'dan keyin; yopish 4421/4422 xulqi.
2. Ovoz: offer `dk-vote-offer-2` (60 s, `conn`, `eb`), intent shifrlangan WS ichida (`intent` / `intent_result`), `POST /vote/intent/{token}` ishlatilmaydi.
3. REST: so'rov imzosi v2 (`v, a, s, k`), javob imzosi (`X-DK-Resp-Sig`) majburiy tekshiruv; imzolangan `/api/desktop/v2/time` (`E-TM-1`), KRL `/api/desktop/v2/krl`.
4. Pasaytirish taqiqi: v2 ko'rgan ilova `ob-dk.v1` ga qaytmaydi (`E-DG-1`), faqat imzolangan `protocol.max = 1` istisno; holat diskda.
5. Ro'yxat: `proto = 2`, `protos = [1, 2]`; `begin_response.srv` imzosini ActivateCredential'dan oldin tekshirish.
6. Mahalliy port: v2 sessiyada `link_result {v: 2, ...}`, imzo `M(L/link, {device_id, ch, ts, conn, origin})`.
7. Ixtiyoriy `user_presence = click | hello` (config) bo'lsa intentdan oldin tray tasdig'i va `intent.presence`.
8. Conformance: V20-V26 bayt-bayt, E60-E80; v1 V01-V13 yashil qoladi.

**Windows (C#):** AK/DSK xom TPM2 yo'li (TBS, SRK `0x81000001`, AK `0x00050472` RSASSA-SHA256) normativ deb yozildi: PCP AIK / SHA-1 kodi kerak emas (W-1 "SHA-1 yo'li" bekor), ActivateCredential, Certify, Quote xom TPM2 bilan. v2: X25519 CNG (`BCRYPT_ECC_CURVE_25519`, bayt tartibini `v2-session.json -> prod.shared_hex` bilan tekshirish), AES-GCM CNG, HKDF managed `HMACSHA256`; updater Authenticode `WinVerifyTrust` + imzolovchi pini (`E-UP-3/4`).

**Linux (Rust):** AK shabloni SHA-256 (tss-esapi) o'zgarmaydi, `ak_scheme_cases` testi. v2: `ring` X25519 / HKDF / AES-256-GCM, `Zeroizing`; updater apt/rpm GPG imzosi + barmoq izi `signers[]` va build pinida.

**macOS (Swift):** v1 da hali ro'yxat yo'q (`apple_se` rad); v2 protokol qatlami CryptoKit bilan (`Curve25519.KeyAgreement`, `HKDF<SHA256>`, `AES.GCM`, `Curve25519.Signing`) V20-V26 vektorlari bilan tayyorlanadi; release `signers[]` = Team ID.

### Qo'llanmagan / ochiq

- `desktop.vote.offer_ttl` (v1) standarti 120 s qoldirildi (04 §4: "60 tavsiya"); 60 ga tushirish egasi qarori (v2 da 60 s `desktop.v2.offer_ttl`).
- `desktop.vote.user_presence` standarti `none` (egasi qarori kutilmoqda).
- `min_confirm_ms` / `confirm_rhythm_ms` standarti 0 ga moslashtirildi (server va PANEL-SETTINGS bilan bir xil); egasi boshqacha qaror qilsa TAMPER §6.2 va PANEL-SETTINGS §14 birga o'zgartiriladi.
- `sync-spec` (Windows `spec/`, Linux `spec-vectors/`, server `Protocol/schemas/`) bu ishda yurgizilmadi (ilova va server papkalariga tegilmadi).
