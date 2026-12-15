# macOS 1.1.11 (build 13) uchun tarqatish holati

Ushbu hujjatda sertifikat va profil nomlari hamda ochiq identifikatorlar keltirilgan. Parollarni faqat Mac’da kiriting.

## 1. Bitta buyruqli yig'ish: `scripts/release-all.sh`
| Rejim | Nima qiladi |
|---|---|
| `preflight` (standart) | Imzo, profil, Xcode va sozlamalarni tekshiradi. `notarytool history` bilan hisobni tekshiradi. Buning uchun tarmoq kerak. Hech narsa yig‘maydi yoki yuklamaydi. |
| `devid` | preflight, `build-mac.sh` (Release, imzo, notarizatsiya, staple), `stapler validate`, `spctl` = Notarized Developer ID, `pkgutil` Team V845339WXU, pkg sha256/hajm. |
| `mas` | preflight, `build-appstore.sh` (TestFlight/demo; `OB_STORE_FINAL=1` = Store). Yuklamaydi. |
| `testflight` | `mas` + `altool --upload-package`. Faqat `OB_CONFIRM_UPLOAD=yes` va `OB_ASC_USER`/`OB_ASC_KEYCHAIN_ITEM` bilan; egasining aniq buyrug'isiz ishga tushirilmaydi. |
| `all` | `devid` + `mas` (yuklashsiz). |

Standart qiymatlar `OB_PROFILE="ObOvoz Developer ID"`, `OB_PROFILE_MAS="ObOvoz Mac App Store"` va `OB_NOTARY_PROFILE=ob-notary`. `bash scripts/release-all.sh preflight` avval Xcode’dagi profillarni tekshiradi. Kerak bo‘lsa Downloads’dan mos fayllarni oladi. Boshqa fayllar uchun `OB_PROFILE_FILE` yoki `OB_PROFILE_MAS_FILE` ga to‘liq yo‘l bering. Skript CMS imzosini, profil turini va imzo kalitini tekshiradi. Vaqtinchalik papka faqat shu jarayon uchun ishlaydi. Tizim profil papkasi va Keychain o‘zgarmaydi.

### 2026-12-15 kuni tekshirilgan imzo fayllari

Avval mavjud fayllar va Keychain’dagi kalitlarni solishtiring. Quyidagi tekshiruv Davron Bazarov jamoasi (`V845339WXU`) va `uz.openbudget.desktop` uchun bajarilgan.

- `~/Downloads/OpenBudget_Desktop_macOS_Dev_-_mk_MacBook.provisionprofile` aynan `dist/mac-ulanish/ObOvoz.app` ichidagi profil. Mac ro‘yxatda, Apple Development kaliti mos, imzo `codesign --verify --strict` tekshiruvidan o‘tdi. Profil 2027-12-12 gacha, undagi sertifikat 2027-09-28 gacha amal qiladi.
- `~/Downloads/developerID_installer.cer` Keychain’dagi Developer ID Installer kalitiga mos. Bu sayt uchun tarqatiladigan `.pkg` imzosi. Qayta so‘ramang.
- `~/Downloads/ObOvoz_Mac_App_Store.provisionprofile` Apple Distribution kalitiga mos. Mac App Store uchun o‘rnatuvchi kaliti ham mavjud. App Attest muhiti profilda alohida berilmagan. Mahalliy release tekshiruvi `production` talab qiladi. Bu natija App ID’da App Attest o‘chiqligini ko‘rsatmaydi. Avval imzodagi ruxsatlar va tarqatish kanalini tekshiring.
- `~/Downloads/developerID_application.cer` 2028-01-11 gacha amal qiladi. Keychain’da Developer ID Application kaliti ishladi. Kichik sinov dasturi imzolandi, `codesign --verify --strict` tekshiruvi o‘tdi va imzodan ajratilgan sertifikat yuklangan faylga baytma-bayt mos keldi. Sertifikat yoki CSR qayta so‘ralmasin.
- Mac egasining Terminal sessiyasida `ob-notary` (`V845339WXU`) tasdiqlandi va Keychain’da saqlandi. `xcrun notarytool history --keychain-profile ob-notary --output-format json >/dev/null && echo NOTARY_OK` natijasi `NOTARY_OK` bo‘ldi. Cheklangan agent sessiyasida yozuv ko‘rinmadi (69). Profilni qayta yaratmang. Yig‘ish uchun profilni o‘qiy oladigan Terminal sessiyasidan foydalaning. Bu sinov faqat autentifikatsiyani tekshiradi.

### Developer ID bo‘yicha tasdiqlangan natija

2026-12-15 soat 09:38:28 UTC da macOS 27.2.1 tizimida Developer ID bilan imzolangan alohida sinov dasturi Apple’dan bitta tasdiq oldi. Dastur ObOvoz’ning Team ID, imzo identifikatori, Developer ID sertifikati, profili va Release ruxsatlaridan foydalandi. U bitta yangi sinov kaliti yaratdi. Mavjud ObOvoz kalitlari o‘zgarmadi. Sinovni takrorlash kerak emas.

| Tekshiruv | Natija |
| --- | --- |
| App Attest va kalit yaratish | Ikkalasi ham muvaffaqiyatli |
| Apple javobidagi muhit va kategoriya | `production`, `6` (Developer ID) |
| Apple App Attestation Root CA gacha sertifikat zanjiri | Tasdiqlandi |
| Sertifikatdagi ochiq kalit, credential ID va App ID | Mos |
| Nonce, hisoblagich va macOS xavfsizlik siyosati | Xato topilmadi |

`~/Downloads/ObOvoz_Developer_ID (1).provisionprofile` ichidagi nom `ObOvoz Developer ID`. Profil 2044-12-10 gacha, imzolash sertifikati 2028-01-11 gacha amal qiladi. Yig‘ishda vaqtinchalik Xcode profil papkasi ishlatildi. Shu sinov uchun yangi profil yoki sertifikat so‘ralmaydi.

### Amaldagi server va sinov chegarasi

Loyiha egasi hozirgi ishchi manzil sifatida `https://demo.openbudget.uz` ni belgiladi. Yuklangan `bootstrap.prod.json` va loyihadagi `Resources/bootstrap.prod-demo.json` baytma-bayt teng. Ikkala mahalliy yig‘ma ham shu sozlamalardan, HTTPS va pin tekshiruvlaridan foydalanadi. Fayldagi `prod-demo` nomi va `-dev` bilan tugaydigan kalit identifikatorlari o‘zgartirilmadi. `check-bootstrap.py` tekshiruvi o‘tdi. Shu fayl vaqtinchalik nusxada `Resources/bootstrap.prod.json` sifatida tekshirilganda `Release` va `AppStore --final` tarqatish tekshiruvlari `srv_keys`, `rel_keys` va `update.roots` dagi sinov kaliti identifikatorlarini rad etdi. [Backend uchun topshiriq](BACKEND-2026-12-15-MAC-BOOTSTRAP-PROD.md) amaldagi domenni saqlaydi.

Mahalliy tekshiruvda Xcode SwiftPM paketini cheklangan sessiyada ocha olmagani uchun vaqtinchalik loyiha ObCore va ObMac manbalarini statik kutubxona sifatida yig‘di. Asosiy `project.yml` o‘zgarmadi. Imzolar vaqt tamg‘asisiz. Bu nusxalar faqat mahalliy tekshiruv uchun. Notarizatsiya qilinmadi va Apple’ga ilova yuklanmadi.

2026-12-15 kuni Release va AppStore yig‘malari yakunlandi. Ikkalasi ham `codesign --verify --deep --strict` va profil tekshiruvidan o‘tdi. 338 ta Swift va 104 ta Python testi o‘tdi. [Ikkala imzo, profil, preflight va xeshlar](CLAUDE-2026-12-15-MAC-IMZO.md).

Alohida sinov dasturi Open Budget serveriga ulanmaydi. Yangi yig‘mada `register/finish`, WebSocket orqali `DK-OK-0`, brauzerdagi `site/link/finish` va Store kanalidagi DeviceCheck hali alohida tekshirilishi kerak. Ovoz yuborilmadi.

### Xcode versiyalarini bir xil sharoitda tekshirish

`scripts/check_attest_xcode.py` har bir kanal uchun mahalliy sinov dasturini vaqtincha yig‘adi. U dasturni ishga tushirmaydi, Apple’ga yubormaydi, tizimdagi Xcode tanlovini almashtirmaydi. Bir xil imzo sertifikati ishlatilganini profilga solishtiradi va ichki profilni asl fayl bilan baytma-bayt tekshiradi. Natija haqiqiy ObOvoz attestatsiyasi va server sinovidan alohida baholanadi.

| Xcode / macOS SDK | Kanal | Manba | Profil | .xcent | Imzo |
| --- | --- | --- | --- | --- | --- |
| 26.2 / 26.2 | Developer ID | production | yo‘q | yo‘q | yo‘q |
| 26.2 / 26.2 | Mac App Store | production | yo‘q | yo‘q | yo‘q |
| 27.3 / 27.3 | Developer ID | production | yo‘q | yo‘q | yo‘q |
| 27.3 / 27.3 | Mac App Store | production | yo‘q | yo‘q | yo‘q |

Loyihadagi ruxsatlar faylida `production` talab qilinadi. Native macOS tarqatish profilida va imzoda maydon bir vaqtda yo‘q bo‘lsa, tekshiruvchi bu holatni alohida bildiradi. Faqat bitta joyda yo‘q bo‘lsa yoki qiymat mos kelmasa, tekshiruv o‘tmaydi. Imzolovchi sertifikat, App ID, Team ID, profil turi, amal muddati, Keychain guruhlari, hardened runtime va Store sandbox talablari saqlanadi.

Ilova ro‘yxatdan o‘tishda Apple javobidan production AAGUID, App ID va kanal kategoriyasini tekshiradi. Developer ID uchun 6, Store uchun 4 va TestFlight uchun 2 ajratiladi. Yakuniy ruxsatni server o‘z siyosati bo‘yicha beradi. Mac App Store uchun haqiqiy Apple tasdig‘i bu sinovda olinmadi.

Quyidagi buyruqlar faqat imzoni tekshiradi. App Attest kaliti yaratmaydi.

```bash
python3 -I -B scripts/check_attest_xcode.py --require-27 "$HOME/Downloads/ObOvoz_Developer_ID (1).provisionprofile"
python3 -I -B scripts/check_attest_xcode.py --require-27 --identity app-store "$HOME/Downloads/ObOvoz_Mac_App_Store.provisionprofile"
```

Chiqish kodi 0 imzo va profil loyiha mezonlaridan o‘tganini, 1 mezon bajarilmaganini, 2 esa sinovni tugatib bo‘lmaganini bildiradi. `--require-27` boshqa SDK bilan natija olishning oldini oladi. Taqqoslash uchun boshlang‘ich natija ushbu bayroqsiz olingan.

## 2. App Attest va demo server bilan sinov

2026-12-12 qarori bo‘yicha Mac ro‘yxatdan o‘tishda App Attest talab qiladi. Serverdagi `desktop.apple.min_os = 15.0` faqat versiyani tekshiradi. Apple native macOS uchun App Attest qo‘llovini 27-versiyadan boshlab e’lon qilgan. [Apple WWDC26, Availability](https://developer.apple.com/videos/play/wwdc2026/201/?time=244)

Shu Mac’da (Apple Silicon, macOS 15.7.4) SwiftPM orqali yig‘ilgan 1.1.11 Dev ilovasi ad-hoc imzo bilan ishga tushdi. `codesign --verify --strict` muvaffaqiyatli, `--selfcheck=attest` natijasi `bundle_id_ok=true`, `sip=enabled`, `app_attest_supported=false` bo‘ldi. Bu App Store imzosi bilan bajarilgan sinov emas. Oldingi mac-pair topshirig‘i yopilgan. Eski Mac uchun mahsulot egasiga taklif — ilova holat va yordamni ko‘rsatadi, ovoz berish esa amaldagi tasdiqlangan qurilmada bajariladi. macOS 15 orqali ovoz berish shart bo‘lsa, backend va mahsulot egasi alohida ishonch modeli hamda qabul mezonlarini tasdiqlashi kerak.

2026-12-12 kuni mk MacBook’da macOS 27.2.1 va ObOvoz 1.1.11 bilan development sinovi o‘tdi. Ilovaga shu Mac uchun chiqarilgan profil qo‘yildi. Imzolovchi sertifikat profil ichidagi sertifikat bilan mos, `codesign --verify --strict` muvaffaqiyatli. Foydalanuvchi sessiyasidan LaunchServices orqali ochilganda `app_attest_supported`, `app_attest_generate_key`, `secure_enclave_sign` va `keychain_rw` qiymatlari `true` chiqdi. Profil va imzoda App Attest muhiti alohida ko‘rsatilmagan. [Apple hujjatiga](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.devicecheck.appattest-environment) ko‘ra development sinovida standart muhit sandbox bo‘ladi. Bu natija faqat qurilmadagi sinovga tegishli. Demo serverda ro‘yxatdan o‘tish va ovoz oqimini alohida tekshirish kerak.

Quyidagi sinov uchun Apple Silicon, macOS 27+, SIP yoqilgan va Dev profil bilan imzolangan ilova kerak. Avval `bash scripts/build-dev-signed.sh` orqali imzo va profilni tekshiring. Faqat demo tashabbusidan foydalaning.

| # | Qadam | Kutilgan natija | Xato kodlari va ma’nosi |
|---|---|---|---|
| 0 | Mac foydalanuvchisi Terminalida `out=$(mktemp) && open -n -W --stdout "$out" -a "$PWD/dist/dev/ObOvoz.app" --args --selfcheck=attest && cat "$out"` | `app_attest_supported`, `app_attest_generate_key`, `secure_enclave_sign` rost | macOS 27+ da false chiqsa, profil, entitlement va imzoni tekshiring. Ro‘yxatdan o‘tishni faqat tekshiruv muvaffaqiyatli bo‘lgach sinang. |
| 1 | `GET /time`, `GET /version` | 200; `/version` 200 (macos/arm64/stable qatori), `dk-rel` imzosi mos | `os_unsupported` (403): serverda qator yo'q; `bad_signature`: kalit pini |
| 2 | register/begin+finish (`apple_se`, Developer ID kanali) | `device_id`, `reg_number`; holat "Faol" | `apple_attest_invalid` (restart_registration), `apple_sip_off`, `apple_unsupported_hw`, `apple_vm`, `apple_os_too_old` (min_os 15.0), `attestation_kind_unsupported`, `clock_skew` (resync_time), `nonce_replayed` |
| 3 | presence: WS handshake + heartbeat | holat online; `hb` zanjiri o'sadi; assertion har `apple_assert_every` da | `apple_assertion_invalid/replay` (reregister), `device_unknown`, `clock_skew`, `desktop_disabled` (503, wait) |
| 4 | link: brauzerdagi `obvote://` bog'lash, challenge imzosi | sayt qurilmani ko'radi, link `ok` | `bad_signature` (reregister), `device_revoked/blocked` |
| 5 | intent: sinov tashabbusi, imzolangan so'rov (faqat ko'rsatish, TASDIQLANMAYDI) | intent qabul, `dk-vote-offer-1` imzosi mos | `bad_canonical`/`bad_schema` (fix_client), `app_outdated`/`app_version_blocked` (426) |
| 6 | yangilash: "Yangilanishni tekshirish" | `latest` > 1.1.11 bo'lsa taklif; sha256+hajm+`pkgutil` Team+`spctl` notarization | `E-UP-1` kanal mos emas; sha256/hajm mos emas; imzo/Team mos emas: o'rnatilmaydi |
| 7 | salbiy: SIP o'chiq (faqat sinov Mac'ida, tegmaymiz); noma'lum SIP = `reduced` | server `apple_sip_off` | ilova "Mos emas" |

Store (TestFlight) kanali alohida, production App Attest va DeviceCheck bilan ishlaydi. `desktop.apple.store` va `.p8` serverda sozlangach: `apple_attest_invalid/devicecheck` (yangi token bilan qayta), `registry_unavailable` (`retry_after`), `device_blocked`, `store_not_configured` ("Mos emas").
Hisobot: hamma qadam uchun PASS/FAIL + xato kodi + vaqt; ildiz sabab bo'lmasa xom log yuborilmaydi.

### Mahalliy Store sinovi

1.1.11 da identifikatorlardan iborat inventar bo‘limi filtrlashdan keyin bo‘sh obyektga aylangan edi. OB-CJ1 buni rad etgani uchun ro‘yxatdan o‘tish so‘rovi servergacha yetmagan. Ilova shunday bo‘limlarda APPLE §4.7 ga muvofiq maydonlarga `null` qo‘yadi. `testStoreRegistrationRestartAndVoteIntent` sinov serverida haqiqiy mijoz kodini bajaradi. Apple xizmatlari va Keychain sinovdagi o‘rinbosarlar orqali ishlaydi. Sinov ro‘yxatdan o‘tish, holatni tiklash, mahalliy portsiz bog‘lash va bitta imzolangan sinov so‘rovining qabul qilinishini tekshiradi.

### Backend va macOS 27 sinovining qabul mezonlari

- Demo muhitida DeviceCheck uchun Apple Key ID va Team ID `V845339WXU` ni sozlang. DeviceCheck shaxsiy kalitini serverning maxfiy qiymatlar omborida `DESKTOP_DEVICECHECK_KEY` yoki `DESKTOP_DEVICECHECK_KEY_FILE` orqali ulang. Kalitni faqat serverda saqlang.
- Apple bilan token tekshiruvi sozlangach demo boshqaruv panelida `desktop.apple.store = allow` ni yoqing. Sozlanmagan muhitda `403 attestation_kind_unsupported` va `details.reason = store_not_configured` kutiladi. Qurilma ro‘yxati va ovoz berish uchun to‘liq Apple tekshiruvi talab qilinadi.
- macOS 27+ Apple Silicon Mac’da App Attest ruxsatli profil bilan imzolangan 1.1.11 ni sinang. Ro‘yxat raqamini yozib oling, ilovani qayta oching, tarmoqni uzib qayta ulang. Xuddi shu qurilma raqami qaytishi va sayt `obvote://` orqali bog‘lanishni tasdiqlashi kerak.
- Alohida demo tashabbusi va test akkauntida bitta tasdiqlangan sinov ovozini tekshiring. Serverdagi saqlangan yozuv, kvitansiya va qayta ulanishdan keyingi ovozlar soni mosligini qayd eting. Haqiqiy fuqaro nomidan ovoz berilmaydi.

## 3. CRYPTO-v2 majburiy qoidalar (2026-12-11) ilovada
- **§3.5.7 (test kalitlari prodga tushmaydi):** `scripts/check-release.py` Release va `AppStore --final` da `Resources/bootstrap.prod.json` dagi `srv_keys`/`rel_keys` KALIT BAYTLARINI `spec/test-vectors/*.json` dagi barcha 32 baytli qiymatlar (ochiq kalit va seed, hex va base64url) bilan solishtiradi, kid nomidan qat'i nazar; mos kelsa yoki `spec/test-vectors` yo'q bo'lsa build to'xtaydi (fail-closed). `-dev` kid qoidasi ham saqlanadi. Test: `test_final_rejects_test_vector_keys_by_bytes`. Bu tekshiruv v1 pinlariga tegishli. V2 yangilanishlari yoqilganda ilova bootstrap orqali berilgan ROOT pinlaridan foydalanadi.
- **§12.2.6 (kanal):** `ReleaseRules.evaluate(... channel:)` hujjatda `channel` bo'lib ilova kanaliga teng bo'lmasa (yoki satr bo'lmasa) `E-UP-1` bilan rad etadi; Engine uch joyda `cfg.app.channel` beradi. Hujjatda kanal yo'q (v1 `dk-release-1`) = tekshirilmaydi. Test: `ReleaseChannelTests`.
- **v2 yangilanish (1.1.12 tayyorgarlik):** `ObCore/ReleaseV2.swift` (kcert, KRL, `dk-release-2`/`dk-rollout-2` qarori; spec vektorlari o'tadi), `EngineUpdate.swift` (update/check, update/file, update/report, KRL), bootstrap `update` bo'limi. Qarang CHANGELOG 2026-12-12. Ilova bootstrap `update` yoqilmagan bo'lsa v1 `/version` bilan ishlaydi.

2026-12-12 demo tekshiruvida `GET /api/desktop/v2/krl` javobi HTTP 404, `update_unavailable`, sabab `krl` bo‘ldi. `GET /api/desktop/v1/time` HTTP 200 qaytardi. Birinchi ROOT imzoli ro‘yxat e’lon qilingach, seq va ilovada imzo tekshiruvi bilan jonli sinov o‘tkaziladi.

## 4. App Store Connect: 1.1.10 -> 1.1.11 moslashuvi (RO'YXAT, o'zgartirilmagan)
1. **Versiya/build:** 1.1.11 (build 13) yangi versiya yaratish; build 13 yuklangach tanlanadi.
2. **Maxfiylik va yordam sahifalari.** Repodagi inglizcha va o‘zbekcha matn 1.1.11 uchun yangilandi. Store ro‘yxati App Attest va DeviceCheck orqali, brauzer bilan bog‘lanish `obvote://` orqali bajariladi. Ommaviy saytga joylash va URL orqali tekshirish kutilmoqda.
3. **App Privacy javoblari:** Device ID hamon yig'iladi (DeviceCheck/kalit), linked, App Functionality, Tracking yo'q. `PrivacyInfo.xcprivacy` deklaratsiyasini saqlash/olib tashlash egasi va review qarori.
4. **Review Notes:** (a) Store 27+ talab (App Attest), (b) qurilma App Attest + DeviceCheck bilan ro'yxatdan o'tadi, apparat ID o'qilmaydi, (c) demo server va sinov rejimi, (d) "Yangilanish" Store'da `macappstore://` havolasi, (e) demo hisob kerak bo'lsa (parol chatga yozilmaydi).
5. **What's New (uz/en):** Store ro'yxatdan o'tishi apparat identifikatorlarisiz, yangilash tekshiruvi, barqarorlik.
6. **Minimal OS:** Store build 27.0 (App Attest 27+); egasi qarori macOS 15 (Developer ID). ASC "Platform availability / min OS" shunga mosligini tekshirish.
7. **Skrinshotlar:** (uz-UZ, en-GB, 3 tadan) menyu o'zgarmagan bo'lsa qayta yuklash shart emas; Store menyusida "Yangilash" qatori boshqacha bo'lsa 03-about ni qayta olish.
8. **Export compliance / Content Rights / yosh reytingi / hududlar:** o'zgarmaydi (1.1.10 da saqlangan).
9. **Support/Privacy URL:** o'zgarmaydi, lekin 2-band matni joylangach sahifa jonli bo'lishi shart.
