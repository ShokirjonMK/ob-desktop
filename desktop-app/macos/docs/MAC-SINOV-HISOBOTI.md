# Open Budjet macOS sinov hisoboti

Qurilma (1–5 va 8-sinov): Apple Silicon (Mac16,12), macOS 15.7.4, Xcode 26.2 (SDK 26.2), Swift 6.2.3. 6–7 va 9-sinov: Apple M4, macOS 27.0.1; 7 va 9-sinovda Xcode 27.2 (macOS 27.2 SDK). Versiya 1.1.8 (build 10).
Qurilma identifikatorlari va xom diagnostika hisobotga kiritilmadi.

## 9-sinov — 2026-12-03, ikkinchi Mac (Apple M4, macOS 27.0.1, Xcode 27.2), 8-sinovdan keyin

| Tekshiruv | Natija | Dalil / izoh |
|---|---|---|
| Git | Sinxron | `git pull --ff-only`: 68c631b → 438483e (birinchi Mac’ning 6 ta commiti). `MAC27-KEYINGI-QADAMLAR.md` o‘qildi. |
| Xcode Team V845339WXU | Yo‘q | Xcode’da Apple hisobi kiritilmagan (`IDE.Identifiers.Prod` bo‘sh), kod imzolash sertifikati 0 ta, provisioning profile yo‘q. |
| `swift test` (Mac) | 268/268, skip yo‘q | `Executed 268 tests, with 0 failures`, ~104 s. |
| Python testlari | 63/63 | `scripts/test_*.py`, 8 ta fayl, `-X dev -W error::ResourceWarning` bilan ham o‘tdi. |
| `check-release.py` ResourceWarning | Tuzatildi | `RELEASED-BUILDS.txt` `open()` bilan ochilib yopilmasdi (215-qator). Endi `with open(...)`. `-X dev -W error` bilan `check-release: OK (Dev)`. Xuddi shunday: `set_dev_base.py` `urlopen` javobi (va HTTPError) endi yopiladi. |
| `build_diag.py toolchain` | O‘tdi | `toolchain OK`, macOS SDK 27.2 (XcodeGen `~/.local/bin` PATH’da bo‘lsa). |
| `build-dev-signed.sh` | Bloklangan | `build_diag` sababni aniq ko‘rsatdi: Xcode’da Apple hisobi yo‘q va `uz.openbudget.desktop` uchun profil yo‘q. Ikkalasi ham egasi hisob kiritgach hal bo‘ladi (`-allowProvisioningUpdates`). Imzo va profil tekshiruvi (`verify_signed_app.py`) shuning uchun haqiqiy yig‘mada hali sinalmadi. |
| `build-local.sh` (ad-hoc, imzosiz) | O‘tdi | TARQATILMAYDI. Package.resolved yangi himoya bilan tiklandi (git holati toza). |
| `--selfcheck=attest` (imzosiz yig‘ma) | `verdict: fail`, to‘siq `keychain` (kutilgan) | Secure Enclave va imzo true, SIP enabled, VM/Rosetta yo‘q, `keychain_rw` false (profilsiz). Yangi yig‘madan keyingi **birinchi** ishga tushishda `app_attest_supported` false chiqdi; keyingi 3 ta ishga tushishda true va `app_attest_generate_key` true. Bir martalik holat (ehtimol yangi ad-hoc binar uchun tizim xizmati tayyorlanishi), imzolangan yig‘mada qayta kuzatiladi. |
| Dev server | LAN ishlaydi, tunnel yo‘q | `base_url` (LAN): tcp, `/time` 200; `alt_bases[0]` tunnel: tcp yo‘q (DNS). `server_reachable_via = base_url`. |
| Ilova menyusi | Bajarilmadi | Imzosiz yig‘ma Keychain’siz ishlaydi, menyuni ko‘z bilan tekshirish uchun Claude’da Screen Recording ruxsati yo‘q. Imzolangan yig‘mada bajariladi. |
| Ro‘yxat / Safari va Chrome bog‘lash | Bajarilmadi | Imzolangan yig‘ma va serverda `macos/arm64/stable` 1.1.8 qatori kerak. Imzosiz yig‘ma serverga yuborilmadi. |

## 8-sinov — 2026-12-03, birinchi Mac (macOS 15.7.4, Xcode 26.2): yig‘ma skriptlari, Apple hisobisiz lokal ishlar

| Tekshiruv | Natija | Dalil / izoh |
|---|---|---|
| Git | Sinxron | `origin/main` 68c631b gacha fast-forward (ikkinchi Mac’ning 6–7-sinov commitlari). |
| `build-dev-signed.sh` entitlement tekshiruvi | Tuzatildi | Eski `grep -q "$TEAM.$BUNDLE"` keychain guruhini matn sifatida qidirardi: `…desktop.evil`, qo‘shimcha guruh yoki boshqa kalitdagi shu satr ham o‘tardi. Endi `scripts/verify_signed_app.py` (plistlib): Identifier, TeamIdentifier, birinchi Authority = Apple Development, CodeDirectory runtime biti (0x10000), `appattest-environment` aynan `development`, `keychain-access-groups` aynan `["V845339WXU.uz.openbudget.desktop"]`, application/team identifier, ruxsat etilgan kalitlar, `embedded.provisionprofile` (jamoa, aniq App ID, muddat, OSX, App Attest muhiti, keychain ruxsati, imzolovchi sertifikat profilda, development turi va shu Mac qurilmalar ro‘yxatida). 14 ta test, eski grep o‘tkazgan holatlar rad etiladi. Haqiqiy imzolangan yig‘mada hali sinalmagan (Apple hisobi yo‘q); ad-hoc yig‘mada 8 ta aniq xato chiqardi. |
| Package.resolved | Tuzatildi | `git checkout -- Package.resolved` foydalanuvchining commit qilinmagan o‘zgarishini o‘chirardi va yig‘ma xato bilan to‘xtasa ishlamasdi. Endi `scripts/lib-resolved.sh`: yig‘ishdan oldingi holat nusxalanadi, chiqishda (`trap EXIT`, xatoda ham) tiklanadi. `build-local.sh` da sinaldi: Package.resolved ga qo‘lda qo‘shilgan qator yig‘madan keyin saqlandi. 4 ta test. |
| Dev/Release konfiguratsiya xatolari | Tuzatildi | `scripts/build_diag.py`: yig‘ishdan oldin Xcode tanlangani va macOS SDK ≥ 27; xcodebuild xatosida jurnaldan sabab va yechim (hisob yo‘q, Team yo‘q, App Attest capability, profil, App ID band, qurilma, sertifikat, keychain qulfi, muddat, Apple ID sessiyasi). Release (`build-mac.sh`): yig‘ishdan oldin Developer ID Application/Installer sertifikatlari va `OB_PROFILE` (Developer ID turi, App ID, muddat, App Attest muhiti) tekshiriladi; export’dan keyin strukturaviy imzo tekshiruvi (mavjud tekshiruvlar saqlandi). Shu Mac’da: `OB_CHECK_ONLY=1 build-dev-signed.sh` va `build-mac.sh` “macOS SDK 26.2 (< 27)” deb aniq to‘xtadi; preflight 3 ta aniq xato (sertifikatlar va profil yo‘q). 5 ta test. |
| Installer | Tuzatildi | `installer/scripts/postinstall` va `uninstall.sh` git’da 100644 edi: Installer bajarilmaydigan postinstall’da o‘rnatishni xato bilan to‘xtatadi. Endi 100755, `build-mac.sh` pkgbuild’ga 0755 nusxa beradi (`pkgbuild --nopayload` sinovida skript `-rwxr-xr-x`). Statik testlar (9): `bash -n` barcha skriptlar, shebang, postinstall `set -e`siz va `exit 0` bilan, tarmoqsiz, absolute yo‘llar; uninstall root talabi; distribution.xml tuzilmasi; plist/entitlement fayllari; Python kompilyatsiyasi. `shellcheck` o‘rnatilmagan. |
| `swift test` | 268/268, skip yo‘q | `Executed 268 tests, with 0 failures`, ~111 s. Mock gateway E2E (ro‘yxat, ovoz, bog‘lash, rozilik, config seq), menyu va 5 til matnlari, diagnostika, qayta ulanish (`testReconnectAfterServerClose`, `testFailedProbeIsRetriedInLiveSessionThenReconnects`) shu to‘plamda. |
| Python | 63/63 | build_diag 5, check_bootstrap 9, check_release 11, installer_static 9, resolved_guard 4, set_dev_base 7, verify_gzip_vectors 4, verify_signed_app 14. |
| Spec | Mos | `gen_vectors --check`, `check_vectors.py` (mustaqil Python). `check-release.py` OK (Dev, Release). |
| `build-local.sh` + `--selfcheck` | O‘tdi / `fail` kutilgan | Yig‘ma OK. To‘siqlar: `app_attest_unsupported` (macOS 15), `keychain` (profilsiz), `server_unreachable` (tunnel DNS’da yo‘q, LAN bu Mac’dan ochilmaydi). |
| Menyu (ko‘z bilan) | Bajarilmadi | Bu Mac’da ilovani ishga tushirish login item yoqadi; menyu matnlari testlarda tekshirilgan. |

## 7-sinov — 2026-12-03, shu Mac, Xcode 27.2 (27B52) o‘rnatilgach

| Tekshiruv | Natija | Dalil / izoh |
|---|---|---|
| `swift test` (Mac) | 268/268, skip yo‘q | `Executed 268 tests, with 0 failures`, ~107 s. |
| Kompilyator ogohlantirishi | Tuzatildi | Swift 6.4: `main.swift` `onStatus` yopilmasi `self` ni kuchli ushlardi, ichki `[weak self]` ta’sirsiz edi. Tashqi yopilmaga `[weak self]` qo‘shildi; Dev yig‘ma ogohlantirishsiz. |
| XcodeGen | 2.49.0 | Homebrew’siz, rasmiy manbadan (`yonaskolb/XcodeGen` 2.49.0 tegi) `make install PREFIX=~/.local`. |
| `OB_CHECK_ONLY=1 build-dev-signed.sh` | O‘tdi | `uz.openbudget.desktop`, `V845339WXU`, Automatic, Apple Development, `ObOvoz-Dev.entitlements`, hardened runtime YES, `OB_DEV`. |
| `build-dev-signed.sh` | Bloklangan | `No Accounts`: Xcode’ga Team V845339WXU hisobi hali kiritilmagan (egasi kiritadi). |
| `build-local.sh` (ad-hoc, imzosiz) | O‘tdi | `BUILD SUCCEEDED`, ogohlantirishsiz. TARQATILMAYDI. |
| `--selfcheck=attest` (imzosiz yig‘ma) | `verdict: fail`, to‘siq faqat `keychain` (kutilgan) | macOS 27.0.1 arm64; `app_attest_supported` true, `app_attest_generate_key` true; `secure_enclave` true, `secure_enclave_sign` true; `sip` enabled; VM/Rosetta yo‘q; `keychain_rw` false (profilsiz entitlement yo‘q). Ogohlantirish: `team_id_unset`. |
| Dev server | LAN ishlaydi, tunnel yo‘q | `base_url` (LAN): tcp, `/time` 200 (Mac shu tarmoqda); `alt_bases[0]` tunnel: DNS yo‘q. `server_reachable_via = base_url`. |
| Ro‘yxat / ovoz / bog‘lash | Bajarilmadi | Imzolangan yig‘ma kerak (App Attest entitlement + Keychain). Imzosiz yig‘ma serverga yuborilmadi. |

## 6-sinov — 2026-12-03, macOS 27 Mac (Apple M4, macOS 27.0.1), Xcode hali o‘rnatilmagan

Bu Mac’da faqat Command Line Tools (Swift 6.4, macOS 27.0 SDK) bor; Xcode 27 yo‘q. Shuning uchun Mac’da `swift test` (XCTest), xcodegen, imzolangan yig‘ma va `--selfcheck` hali bajarilmadi.

| Tekshiruv | Natija | Dalil / izoh |
|---|---|---|
| Python | 31/31 | check_bootstrap 9, check_release 11, verify_gzip_vectors 4, set_dev_base 7. |
| `swift test` (Mac, CLT) | Bajarilmadi | `unable to resolve module dependency: 'XCTest'` — XCTest faqat Xcode bilan keladi. Kutubxonalar (ObCore, ObTestKit, mock-gw) CLT bilan kompilyatsiya qilindi. |
| Linux Docker (`test-core-linux.sh`, swift:6.1-jammy) | 268/268 (tuzatishdan keyin, ketma-ket 2 marta) | Birinchi ishga tushirishda 1 ta, ikkinchisida boshqa 1 ta test yiqildi — ikkalasi test ichidagi poyga (kod xatosi emas), pastga qarang. |
| `ParityE2ETests.testRegistrationRefusalWaitsFloorAndNudgeDoesNotBypass` | Tuzatildi (faqat test) | `reconnectAttempt >= 1` da to‘liq-jitter backoff 2–4 s gacha, test poli 1.8 s: backoff poldan katta chiqsa pol “qo‘llanmaydi” va `registration_refusal_floor` stat yozilmaydi. Test backoff’ni 1 s bilan chekladi. Tuzatishdan oldin 3/3 yiqildi, keyin 5/5 o‘tdi. |
| `ConsentE2ETests.testVersionBumpReasksWhileOnline` | Tuzatildi (faqat test) | Engine rozilikni avval saqlaydi, so‘rovni `defer` da keyin tozalaydi; test saqlanganini ko‘rib darhol `consentRequest == nil` ni tekshirardi. Endi ikkalasini kutadi. 6/6 o‘tdi. |
| Dev tunnel (`alt_bases[0]`) | Ishlamaydi | `usa-buzz-reaction-because.trycloudflare.com` DNS’da topilmadi (quick tunnel muddati tugagan). Yangi manzil server sessiyasidan kerak, keyin `set_dev_base.py`. LAN `base_url` bu Mac’dan ochilmaydi (kutilgan). |
| Imzolash identifikatorlari | Yo‘q | `security find-identity -p codesigning`: 0 ta. Xcode’da Team V845339WXU hisobi ulangach avtomatik imzolash yaratadi. |

## 5-sinov — 2026-12-02, MAC-JAVOBLAR-2 (5 javob)

| Tekshiruv | Natija | Dalil / izoh |
|---|---|---|
| `swift test` | 266/266, skip yo‘q | Yangi: `ConfigSeqVectorTests` (6 holat), `ClientRulesEngineTests` (E-CFG-1: teng seq qayta imzo qabul, muddat uzaydi; teng seq + boshqa settings = `config_seq_conflict`, sessiya uzilmaydi), `ProtoWarnTests` (5 til, hb_ack -> menyu, tozalanadi), `ConsentPolicyTests` (consent.json 16 holat), `ConsentE2ETests` (site/off oynasiz; app_short/app_full: rozilikgacha `register/begin` 0, rad = kutadi, qabul = joriy versiya; versiya oshishi onlayn holatda qayta so‘raydi; `bad_schema $.consent` = qayta so‘rash), `Stage0E2ETests.testAttestInvalidOnFinish` (acl / key_reused / bundle_version: bitta begin + bitta finish, kalit tashlandi). |
| Python | 31/31 | check_bootstrap 9, check_release 11 (build raqami monotonligi), verify_gzip_vectors 4, set_dev_base 7 (ildiz pin qoidasi). |
| Spec vektorlari | Yashil | `node tools/gen_vectors.mjs --check`: faqat yangi `config-seq.json` qo‘shildi, qolgani o‘zgarmagan; `check_vectors.py` (mustaqil Python) “all vectors agree”. |
| `set_dev_base.py` | O‘tdi | Joriy tunnel: CA pinlari mos, o‘zgarish yo‘q. example.com (SSL.com zanjiri): bitta `--root` = TO‘XTADI; ikki `--root` = tizim omboridan ildiz pinlari (SSL.com ildiz pini zanjirdagi bilan bir xil). |
| Xcode mahalliy yig‘ma + `--selfcheck` | O‘tdi | `server_reachable_via = alt_bases[0]`; to‘siqlar faqat `app_attest_unsupported`, `keychain` (macOS 15, profilsiz — kutilgan). |
| Rozilik oynasi (ko‘z bilan) | Tekshirilmadi | Dev/prod rejimi `site` (oyna chiqmaydi); oyna faqat mock E2E mantiqi bilan sinaldi. |

## 4-sinov — 2026-12-02, 1-bosqichga tayyorgarlik (MAC-JAVOBLAR 3)

| Tekshiruv | Natija | Dalil / izoh |
|---|---|---|
| `swift test` | 254/254, skip yo‘q | `Executed 254 tests, with 0 failures`. `Bootstrap115Tests` endi URL qiymatini emas, qoidani tekshiradi. |
| Python | 25/25 | check_bootstrap 9, check_release 9, verify_gzip_vectors 4, set_dev_base 3. |
| `set_dev_base.py` | O‘tdi | Joriy tunnel: CA zanjiri (GTS WE1 + GTS Root R4) joriy pinlar bilan mos, `/time` 200, qayta yozilganda fayl baytma-bayt o‘zgarmadi. Begona CA (example.com, SSL.com zanjiri): TO‘XTADI. `http://` URL: rad etildi. |
| `field-test.sh` | O‘tdi (verdict FAIL — macOS 15, kutilgan) | `--base` siz bootstrap’dan tunnelni topdi: `server_http 200`. `sfltool` osilishi tuzatildi (10 s cheklov). |
| `build-dev-signed.sh` | Faqat sozlamalar | `OB_CHECK_ONLY=1`: `PRODUCT_BUNDLE_IDENTIFIER = uz.openbudget.desktop`, `DEVELOPMENT_TEAM = V845339WXU`, `CODE_SIGN_STYLE = Automatic`, `CODE_SIGN_IDENTITY = Apple Development`, `CODE_SIGN_ENTITLEMENTS = Resources/ObOvoz-Dev.entitlements`, hardened runtime YES. To‘liq yig‘ma macOS 27 Mac’da (profil yaratish egasining hisobida). |

## 3-sinov — 2026-12-02, 0-bosqich (MAC-JAVOBLAR bo‘yicha)

| Tekshiruv | Natija | Dalil / izoh |
|---|---|---|
| `swift test` | 254 tadan 254 o‘tdi, 0 skip | `Executed 254 tests, with 0 failures`. Yangi: `UnsupportedGateTests`, `ServerErrorUITests`, `Stage0E2ETests`, `SelfCheckBasesTests`, `ClientRulesVectorTests`, `ClientRulesEngineTests`, `VectorBuildersTests`. |
| Gzip vektorlari | O‘tdi (skip yo‘q) | `testWriteGzipVectorsForPython` doim yozadi va `scripts/verify_gzip_vectors.py` ni chaqiradi: “gzip vektorlari: OK”. |
| Python | 22 tadan 22 o‘tdi | check_bootstrap 9, check_release 9, verify_gzip_vectors 4. `check-release.py` Dev va Release: OK. |
| macOS 15 da ro‘yxat so‘rovi | Ketmaydi | Unit/E2E: `registerBeginCalls == 0`, `report.count == 0` (OS 15, hamda OS 27 + isSupported false). Jonli: `open` dan 6 s keyin `lsof -i -c ObOvoz` — tarmoq ulanishi yo‘q. |
| UNSUPPORTED menyu matni | Testda o‘tdi, ko‘z bilan tekshirilmadi | 5 tilda “macOS 27” matni va `os_update` bandi (`MenuModel.osUpdate`). Ekran qulflangan edi, menyuni egasi ko‘rib tasdiqlashi kerak. |
| `--selfcheck` bazalar | O‘tdi | `base_url` (LAN): tcp yo‘q; `alt_bases[0]` (tunnel): tcp, HTTP 200 (ilova transporti, pinlar bilan); `server_reachable_via = alt_bases[0]`. Qolgan to‘siqlar: `app_attest_unsupported`, `keychain` (profilsiz yig‘ma). |
| Server xato kodlari | Har biri uchun holat + test | `attestation_kind_unsupported`, `apple_attest_invalid` (spec’dagi 20 sabab + `key_reused`, `binding`, `identity`, `dsk`, `not_configured`), `apple_assertion_invalid/replay`, `apple_sip_off`, `apple_vm`, `apple_unsupported_hw`, `apple_os_too_old`, `os_unsupported`, `app_outdated`, `rate_limited` (Retry-After 600 s hurmat qilinadi), `registry_unavailable` (5xx: backoff, pol yo‘q). |
| Mock oqimlar | O‘tdi | Ro‘yxat, hb + assertion counter, intent + assertion, link_claim, mahalliy port Origin/Host, qayta ulanish, tamper bloki, diagnostika, unregister: mavjud E2E/Audit testlari (SPEC-QOSHIMCHA §18 jadvali). |
| Login item tozalash | O‘tdi | `scripts/cleanup-local.sh` → `--uninstall` (SMAppService unregister), ObOvoz to‘xtatildi. |
| Package.resolved hook | O‘tdi | Ishchi nusxada o‘chsa qaytaradi; commit’da o‘chirilsa commit to‘xtaydi (ikkala holat sinaldi). |
| Linux Docker | Bajarilmadi | colima ishlamayapti; `parse-mac-sources.sh` ham Docker talab qiladi (haqiqiy Xcode yig‘ma o‘tdi). |

Mahalliy artefakt (TARQATILMAYDI): `dist/local/ObOvoz-1.1.8-macOS-dev-local-UNSIGNED.zip`, 740 KB, SHA-256 `a7279161f411e97c9c0f42014d22abaf078db0ddfc7ab6b534cc5f1aff0b2b4d`.

## 2-sinov — 2026-12-02, asosiy repo (`ob-desktop`, kod 2c4ce59 ustida)

Avvalgi ish nusxasidagi 78e1d21 va 2c4ce59 commitlari asosiy `main` ga `--ff-only` bilan olib o‘tildi.

| Tekshiruv | Natija | Izoh |
|---|---|---|
| Lokal port (127.0.0.1:0) | O‘tdi | Shu terminalda bind/listen ishladi. Avvalgi EPERM sinov muhiti cheklovi bo‘lgan. |
| Swift sinovlari (`swift test`) | 224 tadan 223 o‘tdi, 0 yiqildi, 1 tashlab ketildi | Mock server testlarining hammasi o‘tdi. Tashlab ketilgani `testWriteGzipVectorsForPython` (faqat `OB_GZIP_OUT` berilganda ishlaydi). Kodga tuzatish kerak bo‘lmadi. |
| Python sinovlari | 18 tadan 18 o‘tdi | `check-bootstrap.py`, `check-release.py` testlari (`unittest`). |
| Linux Docker testlari | Bajarilmadi | Docker daemon (colima) ishlamayapti. Mac’dagi `swift test` shu yadroni qamradi. |
| XcodeGen + xcodebuild Debug | O‘tdi | `BUILD SUCCEEDED`, ad-hoc imzo. |
| xcodebuild Dev (OB_DEV) | O‘tdi | `BUILD SUCCEEDED`. Mahalliy nusxa `dist/local/ObOvoz.app` ga ko‘chirildi. |
| Imzo | Faqat mahalliy | Ad-hoc + hardened runtime, `codesign --verify --strict` OK. App Attest va keychain-access-groups entitlement’lari olib tashlangan: bu Mac’da `uz.openbudget.desktop` uchun macOS provisioning profili yo‘q. Gatekeeper (`spctl`) — rejected (kutilgan). |
| Ilovani ochish (`open`) | O‘tdi | Jarayon ishga tushdi. Menyu satrida qizil holat belgisi paydo bo‘ldi, ilova yopilganda yo‘qoldi (skrinshot bilan solishtirildi). |
| Menyuni ochish (belgini bosish) | O‘tdi (egasi qo‘lda) | Egasi menyu satridagi belgini bosdi: menyu ochildi, bandlar ko‘rindi. Terminaldan sintetik bosish Accessibility ruxsati yo‘qligi sababli o‘tmagan. Har bir band matni alohida tekshirilmadi. Menyu modeli (DK-OS-1 matni 5 tilda) unit testda o‘tgan. |
| `--selfcheck` | Kutilganidek yiqildi (chiqish kodi 1) | Apple Silicon, Secure Enclave, SE imzosi, SIP yoqilgan, VM/Rosetta yo‘q, LSUIElement, obvote sxemasi — OK. To‘siqlar: `app_attest_unsupported` (macOS 15), `keychain` (profil yo‘qligi sababli entitlement yo‘q), `server_unreachable` (selfcheck faqat LAN `base_url` ni tekshiradi). |
| Dev server tunneli | Javob berdi | `alt_bases` dagi https tunnel `/api/desktop/v1/time` ga HTTP 200 qaytardi. LAN manzil bu Mac’dan ochilmaydi. |
| Hisobni bog‘lash | Bloklangan | macOS 15 da App Attest yo‘q. Ilova kalit yaratishdan oldin to‘xtaydi va “macOS 27 kerak” deb ko‘rsatadi. Spec (`APPLE.md` Q1, CONFORMANCE E07) eski macOS uchun boshqa usul bermaydi. Savol: [SPEC-SAVOL.md](SPEC-SAVOL.md). |
| Test muhitida ovoz berish | Bloklangan | Ro‘yxatdan o‘tish bo‘lmagani sababli ovoz niyati yuborilmaydi. |
| Developer ID, notarizatsiya, .pkg | Bajarilmadi | Keychain’da faqat Apple Development / Apple Distribution sertifikatlari bor. Developer ID Application/Installer, macOS provisioning profili va `ob-notary` notarytool profili yo‘q. |
| P-01/05/14/19, login item, uninstall, tamper, diagnostika | Kutilmoqda | Ro‘yxatdan o‘tish va macOS 27 qurilma talab qilinadi. |

Mahalliy artefakt (TARQATILMAYDI, faqat shu Mac’da sinov uchun): `dist/local/ObOvoz-1.1.8-macOS-dev-local-UNSIGNED.zip`, 720 KB,
SHA-256 `80a215ff82b0f0a7deec6c514b68e9245e309c014af7317f15c323710084efda`. `dist/` gitga kirmaydi.

## 1-sinov — 2026-12-02, avvalgi ish nusxasi (tuzatish 78e1d21)

| Tekshiruv | Natija | Izoh |
|---|---|---|
| Swift sintaksisi | O‘tdi | ObMac va ObOvozApp uchun 15 ta fayl. |
| SwiftPM Dev | O‘tdi | ObCore, ObMac va ObOvozApp arm64 uchun kompilyatsiya qilindi. |
| Swift sinovlari | 142 o‘tdi, 82 yiqildi | 82 holatda mock server bind bosqichida EPERM oldi (sinov muhiti cheklovi; 2-sinovda hammasi o‘tdi). |
| Menyu modeli | O‘tdi | macOS 15 uchun DK-OS-1 va ovoz berish talabi besh tilda. |
| Python tekshiruvlari | O‘tdi | 18 ta test. |
| Haqiqiy menyu | Tasdiqlanmadi | LaunchServices -10827. |
