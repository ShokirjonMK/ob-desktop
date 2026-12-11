# CONFORMANCE: har ilova va server o'tishi shart bo'lgan tekshiruvlar (v1)

Sana: 2026-11-26 (yangilangan 2026-11-30: V27 `client-rules.json`, E-CALLER-*, E-REG-HOLD-*, E-RETRY-1, E-WS-REJ-*, E-CFG-1, E-INTENT-RETRY-1, E-POLICY-1, P08-P10; yangilangan 2026-11-27 (5): AK faqat SHA-256 (V09, E-AK-1), protokol v2 vektorlari V20-V26 va salbiy E60-E80, yangi xato kodlari). Holat: **v1 qoralama, normativ**; v2 qatorlari **v2** (o'tish davrida v1 va v2 parallel: ikkalasi ham yashil bo'lishi SHART). Uch ilova (Windows C#, macOS Swift, Linux Rust) va server (`src/Modules/Desktop` + gateway) **bir xil** ro'yxatdan o'tadi. Reliz sharti: shu hujjatdagi barcha `SHART` qatorlar yashil, natija CI artefakti sifatida saqlanadi.

## 1. Tekshiruv darajalari

| Daraja | Nima | Qayerda |
|---|---|---|
| **V** (vektor) | `test-vectors/*.json` ga bayt-bayt moslik | har tilda unit test (CI) |
| **S** (sxema) | `schemas/*.json` (JSON Schema 2020-12) | har tilda yoki umumiy validator |
| **E** (E2E) | haqiqiy/emulyatsiya qilingan TPM, test server, test EK CA | laboratoriya stendi (PoC-A apparatlari + VM'lar) |
| **X** (o'zaro) | A ilova <-> server, B ilova <-> server | har relizda matritsa |

Referens: `node tools/gen_vectors.mjs --check` (v1 va v2 vektorlari o'zgarmaganini tasdiqlaydi; v2 qismi `tools/gen_vectors_v2.mjs` dan) va `python -I tools/check_vectors.py` (ikkinchi, mustaqil implementatsiya). Ikkalasi yashil bo'lmasa vektor fayllari ishonchli emas.

## 2. Vektor testlari (V)

| ID | Fayl | Ilova | Server | Tekshiruv |
|---|---|---|---|---|
| V01 | `canonical.json` | SHART | SHART | har `input` -> qat'iy parse -> OB-CJ1; `expect` satri yoki aynan shu `error` kodi; `expect_sha256` |
| V02 | `normalization.json` | SHART | SHART | `text_cases` (`display`, `text`), `hash_cases` (`normalized`, `hash`) |
| V03 | `fingerprint.json` | SHART | SHART | `raw -> wire` (bayt-bayt kanonik teng), `projections`, `components`, `fp_all`, `fp_hard` (standart ro'yxat); `wire` sxemaga mos |
| V04 | `drift.json` | TAVSIYA (ilova jurnali uchun) | SHART | `expect` aynan (ro'yxatlar tartibi bilan) |
| V05 | `reg_number.json` | SHART: `validity` | SHART: hammasi | `fingerprint`, `device_id`, `reg_number`; validatsiya |
| V06 | `credential.json` | SHART: test EK maxfiy kaliti bilan dasturiy ActivateCredential `secret` ni qaytaradi; `negative` integrity xatosi | SHART: `inputs` dan `credential_blob`, `encrypted_secret` va barcha `intermediate` | MakeCredential/ActivateCredential matematikasi |
| V07 | `signatures.json` | SHART: `message_hex` ni qura oladi; test DSK bilan RS256 `sig_b64u` bayt-bayt; Ed25519 server hujjatlarini tekshiradi; `negative` rad | SHART: RS256 tekshiruvi, Ed25519 imzolash bayt-bayt (deterministik), `negative` rad | domen xabari, imzo |
| V08 | `attestation.json` | TAVSIYA: `parsed_reg_quote` ni parse qiladi | SHART: har `quotes`/`certify` holati uchun aynan `expect` natijasi | Quote/Certify tekshiruvi |
| V09 | `keys.json` | SHART | SHART | TPMT_PUBLIC parse, `tpm_name_hex`, `attr_rules`, SPKI DER (`spki_der_b64u`, `key_hash`); `ak_scheme_cases` (2026-11-27 (5)): ilova o'zi yaratgan AK shabloni `ok` holatlardan biriga (Windows: `windows_raw_tpm2_ak`) bayt-bayt mos (modulusdan tashqari), server har holat uchun aynan `expect` + `reason` (SHA-1 / NULL / RSAPSS sxema = `ak_invalid`) |
| V10 | `misc.json` | SHART | SHART | versiya solishtirish, versiya siyosati (`version_policy`, PROTOCOL §4.3), soat oynasi, Origin/Host (ilova) |
| V11 | `errors.json` | SHART: har `code` uchun lokallashtirilgan matn va `app_action` (2026-11-27 (5) dan yangi: `aead_failed`, `rekey_required`, `entry_required`, `session_unbound`, `update_unavailable`, `update_token_gone`; harakat `retry_check`) | SHART: HTTP status va WS yopish kodi aynan | xato katalogi |
| V12 | `tamper.json` | SHART: `signed` (tamper bilan hb/intent xabari va RS256 bayt-bayt), `negative` sxema/tartib | SHART: `signed` tekshiruvi, `negative` (`bad_schema`/`bad_signature`), `policy`, `hb_rhythm`, `vote_speed` aynan | TAMPER.md |
| V13 | `link.json` (2026-11-27 (4)) | SHART: `url_parse` (aynan `expect`), `url.b` (base tag), `claim` (xabar va RS256 bayt-bayt, freym sxemasi) | SHART: `claim` tekshiruvi, `negative` = `bad_signature`, `decisions` (tartib va `link_status` aynan), `status`/`acks` sxemaga mos | PROTOCOL §4.4, LOCAL-PORT §8 |

| V20 | `v2-kcert.json` (**v2**) | SHART: `cases` (kcert tekshiruvi, prod/dev ajratish, aynan `expect` = `ok` yoki `E-KC-*`), `krl_cases`, `kch` | SHART: kcert/KRL ni yuklash va prod'da `MKdev`/`env=dev` rad, kalit tanlash (`nb/na/overlap`) | CRYPTO-v2 §3 |
| V21 | `v2-time-resp.json` (**v2**) | SHART: `time_cases` (offset yoki `E-TM-1`), `rest_request` (xabar va RS256 bayt-bayt), `rest_response` tekshiruvi va salbiylari (`ignore`) | SHART: `/time` va javob imzosi Ed25519 bayt-bayt; `rest_request_negative` = `bad_signature` | CRYPTO-v2 §5, §11 |
| V22 | `v2-negotiation.json` (**v2**) | SHART: `app` (`E-DG-1`), sunset ogohlantirishi | SHART: `cases` (`min_eff`, tanlov, `config_protocol`, REST), `hello` (pasaytirish) | PROTOCOL §11 |
| V23 | `v2-session.json` (**v2**) | SHART: challenge va `kc` tekshiruvi, `chh`, hello RS256 bayt-bayt, `TH`, `shared`, `PRK`, `S_0`, `S_1`, epoch kalitlari (prod **va** dev yorliqlari), `low_order` rad, `link_v2` imzosi | SHART: hammasi (server tomoni challenge imzosi Ed25519 bayt-bayt) | CRYPTO-v2 §7, LOCAL-PORT §5 |
| V24 | `v2-frames.json` (**v2**) | SHART: `hb_chain` (`hc` va RS256 bayt-bayt), `frames` (nonce, AAD, shifrlangan matn bayt-bayt, ikki yo'nalish, rekey), `negative` aynan `expect` | SHART: shu | CRYPTO-v2 §8, §9 |
| V25 | `v2-intent.json` (**v2**) | SHART: offer-2 tekshiruvi, `eb`, intent xabari va RS256 bayt-bayt, quote `extraData`, shifrlangan intent freymi | SHART: offer-2 imzolash bayt-bayt, `decisions` (tartib va kod aynan) | CRYPTO-v2 §10 |
| V26 | `v2-release.json` (**v2**) | SHART: manifest/rollout tekshiruvi, `update` qarorlari aynan (`E-UP-*`), fayl xeshi | SHART: `buckets`, `check` qarorlari, manifest/rollout sxemasi | CRYPTO-v2 §12, PROTOCOL §4.5 |
| V28 | `config-seq.json` (2026-12-02) | SHART: imzolangan config `held` (seq 13) ga nisbatan har holat uchun aynan `expect` (`accept` / `stale_seq` / `seq_conflict`) va `expires_at_after` (CRYPTO §8.2) | - (server teng `seq` bilan qayta imzolaydi) | CRYPTO §8.2, E-CFG-1 |
| V27 | `client-rules.json` (2026-11-30) | SHART: `registration_wait` (4xx pol 5 daqiqa, `Retry-After` <= 3600 s, jitter `floor(u*0.2*ms)`), `registration_paused` (15 daqiqa..6 soat), `retry_after_wait`, `config_refresh` (3 soat), `intent_retry` (<= 2 qayta, 300/1000 ms), `ws_upgrade_reject` (`X-DK-Error`, `ws_unavailable`, aynan `fail`/`action`/`dk`), `caller_windows` (qaror jadvali; Linux/macOS: OS faktlari vektorlanmaydi, E-CALLER-* bilan tekshiriladi) | - (mijoz qoidalari; server `X-DK-Error`/`Retry-After` ni WS upgrade rad javobiga qo'yadi: E-WS-REJ-*) | PROTOCOL §2.7, LOCAL-PORT §3.1 |

Qoida: implementatsiya vektor fayllarini **o'qib** testlaydi (qiymatlarni koddan nusxa olmaydi). Yangi vektor qo'shilsa eski testlar o'zgarishsiz o'tishi kerak.

## 3. Sxema testlari (S)

| ID | Kim | Tekshiruv |
|---|---|---|
| S01 | ilova | yuboradigan har so'rov/freym tegishli sxemaga mos (CI'da yozib olingan trafik bilan) |
| S02 | server | qaytaradigan har javob/freym sxemaga mos (`data` ichi) |
| S03 | server | sxemaga mos kelmagan so'rov `422 bad_schema` (`details.path`), noma'lum maydon rad |
| S04 | server | X-sinf maydon (`hostname`, `ssid` va h.k.) bo'lgan inventar `inventory_invalid` |
| S05 | ilova | server javobidagi noma'lum maydonlar e'tiborsiz (xato emas) |

## 4. E2E ssenariylar (E)

Har ssenariy: dastlabki holat, qadamlar, kutilgan natija (kod, holat, jurnal). "Ilova" ustuni har uch platforma uchun (macOS v1 da faqat E07).

| ID | Ssenariy | Kutilgan natija | Ilova | Server |
|---|---|---|---|---|
| E01 | Yangi ro'yxat, diskret TPM (Infineon/STM/Nuvoton), Win11 | `201`, `created: true`, `trust_level: desktop_attested`, `reg_number` formati va nazorat belgisi to'g'ri, imzolangan `config`; registr qatori + jurnal `registered` | SHART | SHART |
| E02 | Takror ro'yxat (o'sha EK, ilova qayta o'rnatilgan) | `200`, `created: false`, **o'sha** `device_id`/`reg_number`; yangi DSK `desktop_keys` da, eskisi bekor; eski DSK bilan `hello` -> 4401 | SHART | SHART |
| E03 | Intel PTT / AMD fTPM, NV'da EK sertifikati yo'q | server sertifikatni ruxsat etilgan hostdan oladi -> `201`; host javob bermasa `403 ek_cert_missing` (retry); mijoz bergan URL hech qachon chaqirilmaydi | SHART | SHART |
| E04 | TPM yo'q / BIOS'da o'chiq / TPM 1.2 | ilova `TPM_MISSING` holati va yo'riqnoma; serverga so'rov yuborilmaydi; majburlab yuborilsa `403 tpm_required` | SHART | SHART |
| E05 | Dasturiy TPM (swtpm), Hyper-V/VMware/QEMU vTPM | `403 tpm_untrusted` (ildiz/ishlab chiqaruvchi ro'yxatda yo'q) va/yoki `vm_detected` | SHART | SHART |
| E06 | VM ichida, haqiqiy TPM passthrough, hypervisor bit = 1 | `403 vm_detected` (`desktop.vm.policy = reject`) | SHART | SHART |
| E07 | macOS ilovasi `attestation.kind = apple_se`, panelda `desktop.attestation.apple_se = reject` (standart) | `403 attestation_kind_unsupported`; `allow` bo'lsa APPLE.md bo'yicha tekshiruv (2026-12-11 tuzatildi: avval "panel qiymatidan qat'i nazar" deyilgan edi) | SHART (macOS) | SHART |
| E08 | Noto'g'ri `secret`; `finish` ni ikki marta yuborish; muddati o'tgan sessiya | `403 credential_mismatch`; ikkinchisi `410 reg_session_gone`; `410 reg_session_gone` | - | SHART |
| E09 | Quote: boshqa nonce / PCR qiymati o'zgartirilgan / boshqa kalit imzosi / Certify o'rniga Quote | `403 quote_invalid` + `details.reason` (`nonce_mismatch`, `pcr_digest`, `bad_signature`, `bad_type`) | - | SHART |
| E10 | Soft drift: RAM qo'shildi, GPU almashtirildi | `active`, `drift.soft = [gpu, ram]`, jurnal `soft_change`, ovoz ishlaydi | SHART | SHART |
| E11 | Hard drift: anakart (UUID bilan) almashtirildi | `quarantined`, WS `revoke(quarantined)` + 4030, sayt `DESKTOP_QUARANTINED`, ochiq offer/path bekor, ovoz yo'q; panel karantin kartasida "nima o'zgardi" | SHART | SHART |
| E12 | Klon: boshqa EK, lekin `fp_hard` mavjud qurilmaniki bilan bir xil | `403 device_clone_suspect`, ikkala qurilma `quarantined` (`quarantine_both`) | - | SHART |
| E13 | Soft burst: 24 soatda 4 soft o'zgarish (`soft_burst = 3`) | `quarantined`, sabab `soft_burst` | - | SHART |
| E14 | Ulash: sayt `link/begin` -> mahalliy port (tasodifiy) -> ilova challenge'ni imzolaydi -> `link/finish` | `linked`; port faqat shu sessiya manzilidan ulangan kompyuterlarga beriladi; noto'g'ri imzo `bad_signature`, boshqa sessiya/eski challenge `link_gone` | SHART (imzolaydi, Origin tekshiradi) | SHART |
| E15 | Port tashqaridan skanerlanadi (Origin yo'q / boshqa Origin / noto'g'ri Host) | `403`, hech narsa qaytmaydi; ilova oynasiz | SHART | - |
| E16 | Limitlar: 6-hisobni bir kompyuterga ulash; 2-kompyuterni bir hisobga ulash | `409 device_account_limit`; `409 account_device_limit` | - | SHART |
| E17 | Yuklash tokeni: ikki marta ishlatish; boshqa brauzerga ko'chirish; muddati o'tgan | ikkinchisi `410 download_token_gone`; ko'chirilgan token birinchi foydalanishda ishlaydi (fayl umumiy) va reyestrda **asl** user yozuviga sarflanadi, keyin 410; muddati o'tgan 410 | - | SHART |
| E18 | Ovoz: to'liq yo'l (status -> ulash -> start -> offer -> avtomatik intent -> path -> vote) | kvitansiya; `vote_device_votes` +1; offer/intent/path o'chirilgan; jurnalda hisob+tashabbus birga yo'q | SHART | SHART |
| E19 | Aloqa uzildi: (a) `start` dan oldin; (b) offer ko'rsatilganda; (c) path berilgandan keyin, vote'dan oldin | (a) `DESKTOP_OFFLINE`, offer yaratilmaydi; (b) `offer_cancel(offline)`, intent `403 device_offline`; (c) vote iste'molda `403 device_offline` (`grace = 0`), path sarflangan | SHART | SHART |
| E20 | Intent replay: bir xil tana ikki marta; boshqa offer URL'iga; boshqa qurilmaning DSK'si bilan | 1) ikkinchisi oldingi natija (`offer_used`, yangi ovoz yo'q); 2) `403 offer_mismatch`; 3) `401 bad_signature` | - | SHART |
| E21 | Front orqali aylanish: path'siz POST; boshqa sessiyaning path'i; ilova ack'isiz path so'rash | hammasi rad (path yo'q / `consume` qator topmaydi); jurnal | - | SHART |
| E22 | Qurilma mavsum limiti: shu kompyuterdan 6-hisobning ovozi | desktop yo'lida `409 device_account_limit` (link/finish, link_claim_ack, desktop/start; `vote.registry.max.desktop_attested` = `desktop.vote.accounts_per_device_season`, standart 5; E16 bilan bir xil); sayt/mobil yo'lida `403 device_limit` qoladi | - | SHART |
| E23 | Fuqaro holati: boshqa qurilmadan allaqachon ovoz bergan | `start` va intent `403 vote_not_allowed` (`details.state = ALREADY_VOTED`) | - | SHART |
| E25 | Panel: qurilmani revoke qilish | WS imzolangan `revoke` + 4003; ilova `REVOKED`, qayta ulanmaydi; keyingi barcha so'rov `403 device_revoked`; qayta o'rnatish ham (o'sha EK) `device_revoked` | SHART | SHART |
| E26 | Majburiy yangilash: `min_version` ko'tarildi | `426 app_outdated`, WS 4026/`update_required`; ilova imzolangan manifest (`release_doc`), rasmiy host, `sha256` va OS imzosini (Authenticode/notarization/GPG) tekshirib yangilaydi; manifest imzosi buzuq bo'lsa yangilamaydi | SHART | SHART |
| E27 | Kill-switch yoqildi | barcha endpoint `503 desktop_disabled`, WS 4050, sayt `DESKTOP_DISABLED`; o'chirilgach tiklanadi | SHART | SHART |
| E28 | Soat: ilova soati +10 daqiqa | ilova `GET /time` offset bilan ishlaydi, imzolar o'tadi; offset'siz yuborilgan `ts` -> `401 clock_skew` + `details.server_time` | SHART | SHART |
| E29 | HTTP nonce replay (bir xil `X-DK-Nonce`) | `401 nonce_replayed` | - | SHART |
| E30 | WS: heartbeat zanjirida eski `n`; imzosiz hb (`sign_every = 1`); `hello` 10 s dan kech | 4401; 4401; yopish | SHART | SHART |
| E31 | Ikkinchi ilova nusxasi (o'sha qurilma) ulandi | birinchisi `bye(replaced)` + 4009; presence bitta | SHART | SHART |
| E32 | TLS pin: korporativ proksi (ishonchli CA bilan MITM) | ilova ulanmaydi, pinsiz zaxira yo'q, diagnostika kodi | SHART | - |
| E33 | Mahalliy port: begona Origin; `Host: evil.com`; Safari | `403`; `403`; sayt mahalliy kanalni sinamaydi, `url_scheme` rejimi (E-LINK-URL-*; 2026-11-27 (4)) | SHART | sayt: SHART |
| E34 | Telefon brauzeri ovoz sahifasida | `APP_ONLY`, mobil ilovaga yo'naltirish; desktop endpointlari ham `APP_ONLY` | - | SHART |
| E35 | Redis/registr javob bermaydi | `503 registry_unavailable`; ovoz, offer, path yo'q (fail-closed) | SHART (backoff) | SHART |
| E36 | Inventar: `fp` noto'g'ri; X-sinf maydon; ikkita `system: true` disk; eski `seq` | `422 inventory_fp_mismatch`; `422 inventory_invalid`; `422 inventory_invalid`; `401 nonce_replayed` | SHART | SHART |
| E37 | OS ro'yxatda emas (Windows 10 21H2 build 19044; Debian 13) | `403 os_unsupported` | SHART | SHART |
| E38 | TPM soati orqaga (`resetCount`/`clock` kamaydi) | `403 quote_replay` | - | SHART |
| E39 | Inventar eskirgan holda intent (`fp_all` farq) | `403 offer_mismatch` (`details.reason = inventory_stale`); ilova inventar yuborib qayta urinadi (yangi offer) | SHART | SHART |
| E40 | Bulut ASN'dan ulanish | `403 vm_detected` yoki alohida jurnal (`desktop.cloud_asn.policy`) | - | SHART |
| E41 | Versiya siyosati yo'q platforma (masalan `macos/arm64` yoki `pilot` kanali panelda yo'q) | `GET /version` va `register/begin`: `403 os_unsupported` | SHART | SHART |
| E42 | Panelda versiya bloklandi (`blocked_versions`) / `min_version` ko'tarildi, ilova ulangan | keyingi so'rov `426 app_version_blocked` / `426 app_outdated` (`details.min_version`); WS `update_required` + yopish 4027 / 4026; sayt `DESKTOP_OUTDATED`; ovoz yo'q | SHART | SHART |
| E43 | `force_update = true`, ilova `latest` dan past (lekin `min_version` dan yuqori) | samarali minimum = `latest`: `app_outdated`, darhol yangilash | SHART | SHART |
| E44 | Panelda versiyani pasaytirish (yumshatish) | faqat superadmin, step-up; kritik audit + incident; boshqa xodim 403 | - | SHART |
| E45 | Windows 10 22H2 ilovasi, `desktop.tls.min_version = 1.3` | TLS handshake o'tmaydi (SChannel'da 1.3 yo'q); panel 1.2 ga tushirgach ulanadi | SHART (Windows) | SHART (gateway/edge) |
| E46 | `tamper` siz heartbeat/intent (eski ilova) | `report_missing`: standart `block_vote`; `start`/intent `403 tamper_blocked` | - | SHART |
| E47 | Debugger ulangan ilova (Windows: `IsDebuggerPresent`; Linux: `TracerPid`) | `hb.tamper.flags` da `debugger`; server `quarantine` (4030, revoke) | SHART | SHART |
| E48 | RDP / SSH X11 forwarding / masofaviy boshqaruv dasturi ishlayapti | `remote_session` / `remote_control`; `hb_ack.vote_block`, intent `403 tamper_blocked`; ilova matni yo'riqnoma bilan | SHART | SHART |
| E49 | Panelda ro'yxatda yo'q binar (patch qilingan exe) yoki boshqa versiyaning xeshi | `bin_unknown` -> `block_vote`; panelda xesh qo'shilgach tiklanadi (`block_hold` o'tgach) | SHART (xeshni to'g'ri yuboradi) | SHART |
| E50 | Windows: imzosiz / dev o'z-imzo / ro'yxatda yo'q imzolovchi | `code_sig` -> `block_vote`; `dev_signing = allow` + dev imzolovchi ro'yxatda bo'lsa o'tadi | SHART | SHART |
| E51 | Tasdiq tugmasi `SendInput`/UI Automation bilan bosildi (Windows) | intent `tamper.flags` da `injected_input`; `403 tamper_blocked` | SHART (Windows) | SHART |
| E52 | Heartbeatlar qat'iy taymer bilan (jitter yo'q) | 20 oraliqdan keyin `hb_rhythm` -> `block_vote` | SHART (jitter yuboradi) | SHART |
| E53 | Offer kelgach 1 s ichida intent; 3 ta bir xil ritmli tasdiq | `vote_speed`; `vote_rhythm` | - | SHART |
| E54 | Bir IP'dan 11-kompyuter intenti (soat ichida); daqiqada 6-intent | `ip_crowd`; `ip_burst` (faqat oshgan qurilma) | - | SHART |
| E-BASE-1 | Imzosiz / buzilgan config'da boshqa `base` | ilova base'ni o'zgartirmaydi (`bad_signature`) | SHART | SHART (imzolaydi) |
| E-BASE-2 | `base.url` = `http://...` yoki shaxsiy/IP manzil yoki noto'g'ri shakl | e'tiborsiz (`bad_url`): downgrade taqiqi | SHART | SHART (e'lon qilmaydi) |
| E-BASE-3 | `next` e'lon qilingan: sana kelmagan / keldi va yangi manzil `time`+`version` ni (pin bilan) o'tkazdi / o'tkazmadi | kutadi / o'tadi (`switch`) / eskisida qoladi (`probe_failed`) | SHART | SHART |
| E-BASE-4 | Pin yangilash: bir xil manzil, 1 pin saqlangan / hech biri saqlanmagan; 1 ta pin | qabul / `pin_no_overlap` / `few_pins` | SHART | SHART |
| E-BASE-5 | Ko'chgan base bilan ketma-ket 3 ulanish xatosi | bootstrap base'ga qaytadi; bootstrap o'chirilmaydi | SHART | - |
| E-BASE-7 | `desktop.client.allow_http = true`, dev/LAN: `base = http://172.28.83.82:8090`, pins bo'sh; WS `ws://172.28.83.82:8090/api/desktop/v1/ws` | ilova o'tadi (avval `time`+`version` sinovi); `allow_http = false` yoki prod build: e'tiborsiz (`not_https`) | SHART | SHART |
| E-BASE-6 | `https://localhost` (dev) / `https://localhost` (prod) / `/api/desktop/v1/time`, `/version`, `/ws` bitta origin'da | dev'da ishlaydi / prodda `host_forbidden`; barcha yo'llar bir origin'da (WS `101`) | SHART | SHART (edge) |
| E-CONSENT-1 | `site` rejimi: consent'siz `download/token`; eski versiya; consent bilan | `bad_schema $.consent`; yozuv reyestrda (versiya, til, vaqt) | - | SHART |
| E-CONSENT-2 | `site` rejimi: rozilikli yuklash yozuvi yo'q hisob `link/begin` | `bad_schema $.consent` (ulash berilmaydi) | - | SHART |
| E-CONSENT-3 | `app_short`/`app_full`: `register/begin` consent'siz yoki eski versiyada | `bad_schema $.consent`; ilova oynani ko'rsatadi | SHART | SHART |
| E-CONSENT-4 | `site` / `off`: ilova rozilik oynasini ko'rsatmaydi; `register/begin` consent'siz o'tadi | o'tadi | SHART | SHART |
| E-LINK-URL-1 | `url_scheme` muvaffaqiyat (Safari yoki `prefer = url_scheme`): `link/begin` -> sayt `obvote://link?...` ni ochadi -> ilova (onlayn, bir IP) `link_claim` -> server | `link_claim_ack linked`; `link/status` -> `linked` + `reg_number`; `desktop_links` yozuvi; keyin `desktop/start` -> `vote_offer` -> E18 kabi kvitansiya; brauzerga ilovadan hech narsa qaytmaydi, mahalliy port ishlatilmaydi | SHART (URL qoidasi `link.json -> url_parse`, imzo `link.json -> claim` bayt-bayt) | SHART (`link.json -> decisions`) |
| E-LINK-URL-2 | Muddati o'tgan link: ilova `desktop.link.ttl` dan keyin da'vo qiladi; yoki hech da'vo qilmaydi (o'rnatilmagan / URL ochilmadi) | `link_claim_ack failed link_gone` (`reason = expired`); `link/status` -> `failed {link_gone, expired}`; sayt "ilova javob bermadi" + qayta urinish | SHART | SHART |
| E-LINK-URL-3 | Ilova WSS ulanishi boshqa ommaviy IP'dan (VPN/proksi yoki fishing "teskari ulash") | `failed link_gone` (`reason = ip_mismatch`), link sarflangan, ulash yo'q; `desktop.link.require_same_ip = false` bo'lsa `link/begin` `url_scheme` bermaydi (`mode = local_port`) | - | SHART |
| E-LINK-URL-4 | Noto'g'ri imzo: imzodan keyin `challenge` o'zgargan; `ob.dk.link.v1` yorlig'i bilan; AK bilan; `t` imzo ichida; boshqa qurilmaning `reg` | `failed bad_signature` (oxirgisi `reason = reg_mismatch`), link sarflangan; WS ulanishi yopilmaydi | SHART (`link.json -> negative`) | SHART |
| E-LINK-URL-5 | Takror da'vo: o'sha `link_id` ikkinchi marta (o'sha yoki boshqa kompyuter); bir vaqtda ikki URL | ikkinchisi `failed link_gone` (`reason = used`), birinchi ulash o'zgarmaydi; ilova bir vaqtda bitta `link_claim` yuboradi (oxirgi URL) | SHART | SHART |
| E-LINK-URL-6 | Oflayn: (a) ilova ishlamayapti, URL uni ishga tushiradi; (b) ilova serverga ulana olmaydi; (c) presence ovozga yaroqsiz (inventar eskirgan) | (a) `ready` dan keyin `link_claim`, TTL ichida bo'lsa `linked`; (b) da'vo yo'q -> `link/status` `failed {link_gone, expired}`; (c) `failed device_offline`, link sarflangan | SHART | SHART |
| E-LINK-URL-7 | Orqaga moslik: tanasiz `link/begin`; `settings.link_url_scheme` yo'q (eski server) config'ida `obvote://link` keldi; `obvote://pair`, begona sxema/parametr | `local_port` javobi (o'zgarmagan, `mode` siz bo'lishi mumkin); ilova `link_claim` yubormaydi; e'tiborsiz (`bad_host` / `link.json -> url_parse`) | SHART | SHART |
| E-AK-1 | AK shabloni: (a) Windows xom TPM2 SHA-256 AK (SRK `0x81000001` ostida); (b) PCP AIK (RSASSA + SHA-1) yoki NULL / RSAPSS sxemali AK bilan `register/begin` (2026-11-27 (5)) | (a) haqiqiy Intel PTT / AMD fTPM / diskret TPM'da `201`, Certify va Quote SHA-256 bilan o'tadi; (b) `422 ak_invalid`, SHA-1 tekshiruv yo'li umuman yo'q | SHART (Windows: (a)) | SHART |
| E60 | **v2**: shifrlangan freym tegi buzilgan | yopish 4421 `aead_failed`, presence o'chadi, ilova yangi handshake (backoff) | SHART | SHART |
| E61 | **v2**: `q` takrorlangan (replay) | 4421 | SHART | SHART |
| E62 | **v2**: `q` sakragan (freym tushib qolgan / qo'shilgan) | 4421 | SHART | SHART |
| E63 | **v2**: rekey'dan keyin eski epoch freymi | 4421 | SHART | SHART |
| E64 | **v2**: `dir` almashgan freym (s2c freymi c2s sifatida qaytarildi) yoki boshqa (dev) yorliq kalitlari | 4421 | SHART | SHART |
| E65 | **v2**: past tartibli X25519 `eph` (natija 0^32) | yopish 4401, kalit hosil qilinmaydi | SHART | SHART |
| E66 | **v2**: handshake'dan keyin ochiq matnli freym; 2^20 freymdan keyin rekey'ga javob yo'q | 4400; 4422 `rekey_required` | SHART | SHART |
| E67 | **v2**: prod build'da `MKdev-*` kid / `env = dev` kcert (yoki dev build'da prod) | ilova ulanmaydi, `E-KC-2`; prod server bunday kalit bilan ishga tushmaydi (preflight) | SHART | SHART |
| E68 | **v2**: muddati o'tgan / hali boshlanmagan / umri > 30 kun kcert | `E-KC-3`, hujjat e'tiborsiz | SHART | SHART |
| E69 | **v2**: KRL'dagi kid bilan imzolangan hujjat; eski `seq` li KRL | `E-KC-4`; `E-KC-6` | SHART | SHART |
| E70 | **v2**: pinlanmagan ROOT / ROOT imzosi buzilgan / `srv` kaliti imzolagan kcert; `rel` kaliti bilan config | `E-KC-1`; `E-KC-5` | SHART | SHART |
| E71 | **v2**: MITM sarlavhadan `ob-dk.v2` ni o'chiradi (`hello.versions = [1, 2]`, `proto = 1`); `versions` taklifga teng emas | 4400 `proto_unsupported` | SHART | SHART |
| E72 | **v2**: v2 ni ko'rgan (yoki imzolangan config `protocol.max = 2`) ilovaga server `ob-dk.v1` ni tanlaydi; `protocol.max = 1` config bilan | ulanmaydi `E-DG-1`; ulanadi | SHART | SHART |
| E73 | **v2**: boshqa WS ulanishining offer'iga intent | `intent_result rejected session_unbound` (`conn`) | SHART | SHART |
| E74 | **v2**: intent `th` boshqa sessiya transkripti | `session_unbound` (`th`) | SHART | SHART |
| E75 | **v2**: intent `hc` oxirgi heartbeat zanjiri emas | `session_unbound` (`hc`) | SHART | SHART |
| E76 | VoteEntry ochilmagan sessiyada `desktop/start` (v1 va v2); **v2** intent `eb` boshqa VoteEntry; offer 60 s dan keyin | `403 entry_required`; `offer_mismatch` (`entry`); `offer_gone` (`expired`) | SHART (v2) | SHART |
| E77 | **v2**: imzolanmagan / boshqa `n` / RTT > 5 s `/time` javobi | offset qo'llanmaydi, `E-TM-1`, eski offset bilan ishlaydi | SHART | SHART |
| E78 | **v2**: REST javob tanasi/statusi almashtirilgan yoki boshqa so'rovning javob imzosi; so'rovda `X-DK-App` imzodan keyin o'zgartirilgan | ilova javobni e'tiborsiz qoldiradi; server `401 bad_signature` | SHART | SHART |
| E79 | Avtomatik yangilanish: versiya pasaytirish; rollout `halted` / boshqa qurilmaniki; `rollout_percent = 0`; token ikkinchi marta | `E-UP-5` (o'rnatmaydi, `update/report`); kutadi; `404 update_unavailable`; `410 update_token_gone` | SHART | SHART |
| E80 | Avtomatik yangilanish: manifest imzosi buzilgan yoki ONLINE kalit bilan imzolangan; fayl xeshi boshqa; OS imzosi yaroqsiz; imzolovchi manifestda yoki build pinlarida yo'q | `E-UP-1`; `E-UP-2`; `E-UP-3`; `E-UP-4` (hammasida o'rnatmaydi va hisobot) | SHART | SHART |
| E-LINK-URL-8 | Zaxira: Chrome/Edge'da LNA ruxsati rad etildi yoki siyosat bloklagan; `ports` bo'sh | sayt bir marta `link/begin {prefer: url_scheme}` qiladi (eski challenge yoqiladi) va E-LINK-URL-1 oqimi; `error no_tpm` da zaxira yo'q | - | sayt: SHART |
| E-CALLER-1 | Haqiqiy brauzer (Chrome/Edge/Firefox/Brave/Opera/Vivaldi/Yandex; Windows: imzolangan, Linux: tizim egaligidagi yo'l, macOS: ruxsat etilgan Team ID) sayt tugmasi bilan mahalliy portga ulanadi (2026-11-30) | `Origin`/`Host` tekshiruvidan o'tadi, `hello` -> `link_result`; E2E (LOCAL-PORT §6) bajariladi | SHART | - |
| E-CALLER-2 | Mahalliy begona jarayon (masalan `curl`, `python`, `node`; yoki brauzer nomli lekin imzosiz / foydalanuvchi yoza oladigan joydagi / boshqa Team ID li nusxa) portga ulanib `Origin: https://openbudget.uz` va to'g'ri `Host` yozadi | `403 Forbidden` (tanasiz), WebSocket ochilmaydi, hech narsa imzolanmaydi, `hello`/`link` o'qilmaydi; jurnalda `caller_not_browser` / `caller_unsigned` / `caller_signer` (PII yo'q); vektor: `client-rules.json -> caller_windows` | SHART | - |
| E-CALLER-3 | Fail-closed: aniqlovchi ishlamaydi (OS chaqiruvi xato / ruxsat yo'q / jadvalda mijoz portidan satr topilmadi / bir xil to'rtlik ikki egada / platforma aniqlovchisi sozlanmagan) | `403`, imzo yo'q (`caller_unverified` / `caller_unknown` / `caller_error`); sayt ulanish xatosini ko'rib `url_scheme` ga tushadi (LOCAL-PORT §8.1-2), `no_tpm` bilan adashtirilmaydi | SHART | sayt: SHART |
| E-CALLER-4 | Begona jarayondan `OPTIONS /ob-local/v1` (PNA preflight) | `403` tanasiz: `Access-Control-Allow-*` sarlavhalari YO'Q (ruxsat etilgan Origin yozilgan bo'lsa ham) | SHART | - |
| E-REG-HOLD-1 | `register/begin` yoki `finish` 4xx bilan rad etildi (masalan `403 quote_replay`); ilova soniyalar ichida qayta urinishga undaladi ("Qayta ulash" bosildi, yangi tarmoq, taymer) | keyingi `register/begin` kamida 300 s dan keyin (backoff va `Retry-After` kichik bo'lsa 300..360 s, jitter +0..20%), shu vaqtgacha "Qayta ulash" `begin` yubormaydi; server hisoblagichi 1 urinishdan ortmaydi; vektor `registration_wait` | SHART | server: urinish sanagichi (A02) |
| E-REG-HOLD-2 | `429 rate_limited` + `Retry-After: 7200`; keyin `500` / tarmoq uzilishi | 429: kutish 3600 s + 0..20% jitter; 5xx/status 0: pol yo'q, oddiy backoff (`Retry-After` bo'lsa u bilan); `registration_paused` `Retry-After` 60 / 7200 / 30000: 900 / 7200 / 21600 s | SHART | - |
| E-RETRY-1 | Server REST xatosida `Retry-After: 86400` (yoki `error.retry_after = 86400`) | kutish 3600 s (+ jitter bilan <= 4320 s) dan oshmaydi; HTTP-sana ko'rinishidagi `Retry-After` e'tiborsiz (= berilmagan); vektor `retry_after_wait` | SHART | - |
| E-WS-REJ-1 | WS upgrade'ga `502` / `503` / `504` (server qayta ishga tushmoqda; `Retry-After` bo'lsa ham) | `ws_unavailable`, foydalanuvchiga `DK-SRV-2` ("server band"), `DK-NET-5` EMAS; oddiy backoff; javobsiz uzilish/taym-aut = `ws_timeout`/`ws_blocked` (`DK-NET-*`) | SHART | - |
| E-WS-REJ-2 | WS upgrade `400` + `X-DK-Error: proto_unsupported`, tana BO'SH; `429` + `Retry-After: 120`, tana bo'sh | birinchisi terminal "yangilash kerak" (`DK-VER-1`), qayta urinish yo'q; ikkinchisi `rate_limited` va kutish >= 120 s (`DK-SRV-2`) | SHART | SHART (sarlavhani beradi) |
| E-WS-REJ-3 | WS upgrade `403` + `X-DK-Error: device_revoked` / `device_quarantined` / `desktop_disabled` (tana bo'sh) | `Revoked` (qayta ulanmaydi) / karantin / 5 daqiqa kutish; noto'g'ri shakldagi sarlavha (katta harf, > 64 belgi) e'tiborsiz | SHART | SHART |
| E-CFG-1 | ONLINE, imzolangan config `expires_at` ga 3 soatdan kam qoldi, server `config` push qilmayapti (`seq` o'zgarmagan) | <= 5 daqiqada ilova `GET /config` (imzolangan REST) qiladi va yangi config'ni qabul qiladi; xato = holat o'zgarmaydi, keyingi tekshiruvda qayta; muddati o'tmagan config bilan `obvote://` qabul qilinaveradi | SHART | SHART (yangi muddatli config beradi) |
| E-INTENT-RETRY-1 | v1 intent `POST`: (a) 502, 502, 200; (b) 502 x 3; (c) birinchi javobdan keyin offer muddati o'tdi / bekor qilindi; (d) 403 `tamper_blocked` | (a) bir xil tana 3 marta (REST imzosi har safar yangi), bitta ovoz, oxirgi javob oldingi natija bilan mos; (b) 3 yuborishdan keyin to'xtaydi, `error/...` holati; (c) qayta yuborilmaydi; (d) qayta urinish yo'q; vektor `intent_retry` | SHART (v1) | SHART (idempotent) |
| E-POLICY-1 | Imzolangan config `local_origins` bilan Chrome/Edge siyosati yoziladi (LOCAL-PORT §4.1); keyin config'da ro'yxat o'zgaradi / ilova o'chiriladi | faqat `local_origins` dagi tekshirilgan Origin'lar yoziladi (<= 20, regex), korporativ yozuvlar saqlanadi; o'zgarishda yangilanadi; o'chirishda bizniki olib tashlanadi; yozilmasa ilova ishlaydi | TAVSIYA (Windows: amalda; Linux/macOS: bajarilsa SHART) | - |

## 5. Platformaga xos talablar

| ID | Platforma | Talab |
|---|---|---|
| P01 | Windows | x64 build; Win10 22H2 (19045) va Win11 da E01-E40; standart foydalanuvchi + xizmat (`LocalSystem`); SmartScreen va Defender ogohlantirishsiz (EV imzo, vazirlik nomida) |
| P02 | Windows | AK va DSK: TBS orqali **xom TPM2** (`TPM2_Create` SRK `0x81000001` ostida, AK restricted RSASSA-**SHA256**, `0x00050472`; CRYPTO §5.3), ActivateCredential, `TPM2_Certify`, `TPM2_Quote` (SHA-256): Infineon, STM, Nuvoton, Intel PTT (tasdiqlangan 2026-11-27), AMD fTPM da. PCP AIK (SHA-1) yo'li ishlatilmaydi |
| P03 | Linux | Ubuntu 22.04/24.04, Debian 12, Kali rolling, RHEL 9; `systemd` xizmati, `/dev/tpmrm0`, `tss` guruhi; deb/rpm GPG imzosi |
| P04 | macOS | v1: faqat E07 (rad etilishi) va UI xabari; Secure Enclave yo'li alohida qaror |
| P05 | Hammasi | rozilik matni (uz/oz/ru/kp) birinchi ishga tushishda; rad etilsa ilova ishlamaydi |
| P06 | Hammasi | tray belgisi + holat oynasi: holat, reg_number, oxirgi aloqa, "Ovoz berasizmi?" oynasi, diagnostika |
| P07 | Hammasi | jurnalda sir yo'q (CRYPTO §11): CI'da jurnal fayllari regex bilan tekshiriladi (`sig`, `secret`, `token`, xom seriya naqshlari) |
| P08 | Windows | Mahalliy port chaqiruvchisi: `GetExtendedTcpTable` (IPv4+IPv6) -> PID -> `QueryFullProcessImageNameW` + `ProcessIdToSessionId` + `WinVerifyTrust` + leaf `O=` (LOCAL-PORT §3.1); E-CALLER-1..4 |
| P09 | Linux | Mahalliy port chaqiruvchisi: `/proc/net/tcp{,6}` inode -> `/proc/<pid>/fd` -> `/proc/<pid>/exe`; yo'l tizim egaligida va ruxsat etilgan ildizlarda (`~/.local`, `/tmp`, `/home` = rad); mijoz uid = ilova uid; Flatpak/Snap alohida (LOCAL-PORT §3.1); E-CALLER-1..4 |
| P10 | macOS | Mahalliy port chaqiruvchisi: `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` -> PID -> `SecCode` + Team ID talabi (brauzer yordamchi jarayonlari bilan) (LOCAL-PORT §3.1); E-CALLER-1..4 |

## 6. Server audit talablari

| ID | Talab |
|---|---|
| A01 | Har ro'yxat, drift, karantin, revoke, juftlash, uzish: registr jurnali (`vote_device_registry_audit`, zanjirli) yoki `audit_log` (`vote.desktop.*`) |
| A02 | Har rad etilgan attestatsiya: xavfsizlik hodisasi (`SecurityEvents`), sabab kodi bilan, sirsiz |
| A03 | `vote:audit` / `devices:verify` desktop kanalida: path'i bor, lekin intent'i yo'q ovoz = topilma |
| A04 | Presence va offer jurnali ovoz mazmunisiz; hisob + tashabbus bir yozuvda yo'q |

## 7. Test infratuzilmasi (tayyorlanadi)

1. **Test EK CA**: o'z ildiz + oraliq, swtpm EK'lari uchun sertifikat chiqaradi; faqat test serverning `desktop.ek.roots` ida (production'da hech qachon).
2. **TPM stendi**: PoC-A ro'yxatidagi 10-20 kompyuter (diskret va fTPM, x64), VM'lar (Hyper-V, VMware, QEMU+swtpm) salbiy testlar uchun.
3. **Mock server** (`desktop-app/tools/mock-server` g'oyasi): vektorlar va sxemalar bilan javob beradi; ilovalar CI'da unga qarshi E-ssenariylarning TPM'siz qismini o'tadi.
4. **Trafik yozuvi**: har ilova CI'da so'rov/freymlarni yozadi, S01 shu yozuv bilan.
