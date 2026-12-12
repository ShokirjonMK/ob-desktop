# macOS 1.1.11 (build 13): sertifikat kelguncha tayyorgarlik

Maxfiy qiymat yo'q: faqat nomlar va ochiq identifikatorlar. Sertifikat, profil, notarytool va ASC parollari Mac keychain'ida.

## 1. Bitta buyruqli yig'ish: `scripts/release-all.sh`
| Rejim | Nima qiladi |
|---|---|
| `preflight` (standart) | Tarmoqsiz: keychain'da sertifikatlar, profil (App ID, macOS, App Attest, muddat), notarytool profili, Xcode/SDK, `check-release all`. Yetishmaganini aniq ro'yxat qiladi, hech narsa yig'maydi. |
| `devid` | preflight, `build-mac.sh` (Release, imzo, notarizatsiya, staple), `stapler validate`, `spctl` = Notarized Developer ID, `pkgutil` Team V845339WXU, pkg sha256/hajm. |
| `mas` | preflight, `build-appstore.sh` (TestFlight/demo; `OB_STORE_FINAL=1` = Store). Yuklamaydi. |
| `testflight` | `mas` + `altool --upload-package`. Faqat `OB_CONFIRM_UPLOAD=yes` va `OB_ASC_USER`/`OB_ASC_KEYCHAIN_ITEM` bilan; egasining aniq buyrug'isiz ishga tushirilmaydi. |
| `all` | `devid` + `mas` (yuklashsiz). |

Kerakli o'zgaruvchilar (nomlar): `OB_PROFILE` (Developer ID profil), `OB_PROFILE_MAS`, `OB_NOTARY_PROFILE` (standart `ob-notary`, `xcrun notarytool store-credentials ob-notary ...` bilan bir marta saqlanadi).
Hozirgi `preflight` (2026-12-12): Apple Distribution va Mac Installer Distribution bor; Developer ID Application/Installer, `OB_PROFILE`, `OB_PROFILE_MAS`, notarytool profili YO'Q.

Tartib: `OB_PROFILE=... OB_PROFILE_MAS=... bash scripts/release-all.sh preflight` -> `devid` -> natija: `dist/ObOvoz-1.1.11.pkg`, `dist/release-bins.txt` (bin_sha256), `dist/SHA256SUMS`. Keyin pkg joylash: `docs/DIST-PKG.md`.

## 2. macOS 15.7.4 da App Attest sinov rejasi (demo server: demo.openbudget.uz)
Old shart: imzolangan Dev build (`bash scripts/build-dev-signed.sh`, App Attest `development`), macOS 15.7.4, Apple Silicon, SIP yoqilgan. **Haqiqiy ovoz YO'Q**: intent faqat sinov tashabbusida va tasdiqlanmaydi.

| # | Qadam | Kutilgan natija | Xato kodlari va ma'nosi |
|---|---|---|---|
| 0 | `dist/dev/ObOvoz.app/Contents/MacOS/ObOvoz --selfcheck=attest` | JSON: `appattest_supported=true`, `se=true`, `sip=true`, os 15.7.4 | `isSupported=false` = profil/entitlement yo'q (build_diag) |
| 1 | `GET /time`, `GET /version` | 200; `/version` 200 (macos/arm64/stable qatori), `dk-rel` imzosi mos | `os_unsupported` (403): serverda qator yo'q; `bad_signature`: kalit pini |
| 2 | register/begin+finish (`apple_se`, Developer ID kanali) | `device_id`, `reg_number`; holat "Faol" | `apple_attest_invalid` (restart_registration), `apple_sip_off`, `apple_unsupported_hw`, `apple_vm`, `apple_os_too_old` (min_os 15.0), `attestation_kind_unsupported`, `clock_skew` (resync_time), `nonce_replayed` |
| 3 | presence: WS handshake + heartbeat | holat online; `hb` zanjiri o'sadi; assertion har `apple_assert_every` da | `apple_assertion_invalid/replay` (reregister), `device_unknown`, `clock_skew`, `desktop_disabled` (503, wait) |
| 4 | link: brauzerdagi `obvote://` bog'lash, challenge imzosi | sayt qurilmani ko'radi, link `ok` | `bad_signature` (reregister), `device_revoked/blocked` |
| 5 | intent: sinov tashabbusi, imzolangan so'rov (faqat ko'rsatish, TASDIQLANMAYDI) | intent qabul, `dk-vote-offer-1` imzosi mos | `bad_canonical`/`bad_schema` (fix_client), `app_outdated`/`app_version_blocked` (426) |
| 6 | yangilash: "Yangilanishni tekshirish" | `latest` > 1.1.11 bo'lsa taklif; sha256+hajm+`pkgutil` Team+`spctl` notarization | `E-UP-1` kanal mos emas; sha256/hajm mos emas; imzo/Team mos emas: o'rnatilmaydi |
| 7 | salbiy: SIP o'chiq (faqat sinov Mac'ida, tegmaymiz); noma'lum SIP = `reduced` | server `apple_sip_off` | ilova "Mos emas" |

Store (TestFlight) kanali alohida, sandbox App Attest + DeviceCheck: `desktop.apple.store` va `.p8` serverda sozlangach: `apple_attest_invalid/devicecheck` (yangi token bilan qayta), `registry_unavailable` (`retry_after`), `device_blocked`, `store_not_configured` ("Mos emas").
Hisobot: hamma qadam uchun PASS/FAIL + xato kodi + vaqt; ildiz sabab bo'lmasa xom log yuborilmaydi.

## 3. CRYPTO-v2 majburiy qoidalar (2026-12-11) ilovada
- **§3.5.7 (test kalitlari prodga tushmaydi):** `scripts/check-release.py` Release va `AppStore --final` da `Resources/bootstrap.prod.json` dagi `srv_keys`/`rel_keys` KALIT BAYTLARINI `spec/test-vectors/*.json` dagi barcha 32 baytli qiymatlar (ochiq kalit va seed, hex va base64url) bilan solishtiradi, kid nomidan qat'i nazar; mos kelsa yoki `spec/test-vectors` yo'q bo'lsa build to'xtaydi (fail-closed). `-dev` kid qoidasi ham saqlanadi. Test: `test_final_rejects_test_vector_keys_by_bytes`. ROOT kalitlari bu ilovada pinlanmaydi (v2 ROOT zanjiri hali ilovada yo'q).
- **§12.2.6 (kanal):** `ReleaseRules.evaluate(... channel:)` hujjatda `channel` bo'lib ilova kanaliga teng bo'lmasa (yoki satr bo'lmasa) `E-UP-1` bilan rad etadi; Engine uch joyda `cfg.app.channel` beradi. Hujjatda kanal yo'q (v1 `dk-release-1`) = tekshirilmaydi. Test: `ReleaseChannelTests`.
- **v2 yangilanish (1.1.12 tayyorgarlik):** `ObCore/ReleaseV2.swift` (kcert, KRL, `dk-release-2`/`dk-rollout-2` qarori; spec vektorlari o'tadi), `EngineUpdate.swift` (update/check, update/file, update/report, KRL), bootstrap `update` bo'limi. Qarang CHANGELOG 2026-12-12. Ilova bootstrap `update` yoqilmagan bo'lsa v1 `/version` bilan ishlaydi.

## 4. App Store Connect: 1.1.10 -> 1.1.11 moslashuvi (RO'YXAT, o'zgartirilmagan)
1. **Versiya/build:** 1.1.11 (build 13) yangi versiya yaratish; build 13 yuklangach tanlanadi.
2. **Maxfiylik siyosati sahifasi** (`docs/app-store/public/privacy`, `PRIVACY-POLICY.md`): hozir "apparat identifikatorlarining xeshlari (seriya, UUID, disk, MAC, USB)" deydi. Store 1.1.11 ularni O'QIMAYDI: matn Store uchun yangilanishi kerak (Secure Enclave ochiq kaliti, App Attest kaliti, Apple DeviceCheck tokeni). Developer ID yig'masi xeshlarni hamon yuboradi, shuning uchun matn kanalga bo'lib yoziladi. Sahifani joylash egasi qarori.
3. **App Privacy javoblari:** Device ID hamon yig'iladi (DeviceCheck/kalit), linked, App Functionality, Tracking yo'q. `PrivacyInfo.xcprivacy` deklaratsiyasini saqlash/olib tashlash egasi va review qarori.
4. **Review Notes:** (a) Store 27+ talab (App Attest), (b) qurilma App Attest + DeviceCheck bilan ro'yxatdan o'tadi, apparat ID o'qilmaydi, (c) demo server va sinov rejimi, (d) "Yangilanish" Store'da `macappstore://` havolasi, (e) demo hisob kerak bo'lsa (parol chatga yozilmaydi).
5. **What's New (uz/en):** Store ro'yxatdan o'tishi apparat identifikatorlarisiz, yangilash tekshiruvi, barqarorlik.
6. **Minimal OS:** Store build 27.0 (App Attest 27+); egasi qarori macOS 15 (Developer ID). ASC "Platform availability / min OS" shunga mosligini tekshirish.
7. **Skrinshotlar:** (uz-UZ, en-GB, 3 tadan) menyu o'zgarmagan bo'lsa qayta yuklash shart emas; Store menyusida "Yangilash" qatori boshqacha bo'lsa 03-about ni qayta olish.
8. **Export compliance / Content Rights / yosh reytingi / hududlar:** o'zgarmaydi (1.1.10 da saqlangan).
9. **Support/Privacy URL:** o'zgarmaydi, lekin 2-band matni joylangach sahifa jonli bo'lishi shart.
