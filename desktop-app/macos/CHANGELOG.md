# macOS ilova (ObOvoz) — o'zgarishlar tarixi

Doimiy qoida (egasi talabi, 2026-12-01): har versiya o'zgarishi shu yerga yoziladi (versiya, sana, commit, foydalanuvchi tilida 2-5 qator, holat). Windows ilovasining `desktop-app/windows/CHANGELOG.md` shakli bilan bir xil.
Holat belgilari: **Linux testlari** = `scripts/test-core-linux.sh` (ObCore + mock gateway, Docker). **Mac'da** = haqiqiy Mac'da kompilyatsiya/imzo/notarizatsiya/jonli sinov. 2026-12-02 kungi dastlabki Mac kompilyatsiyasi va sinovlari quyida keltirilgan.
Hashlar `git log -- desktop-app/macos` dan. 1.0.0..1.0.1 oralig'idagi bir nechta commit (audit, paritet) versiya o'zgartirmagan: ular 1.0.0 qatorida.

## 2026-12-14 (1.1.11: apple_assertion_invalid da qayta-ro'yxat yo'q)
- WS `4401` + `error apple_assertion_invalid`: ilova yangi App Attest kaliti yaratib qayta ro'yxatdan o'tmaydi (kalit/deviceId saqlanadi), `assertionInvalidHoldMs` (15 daqiqa) kutadi. Sabab: 10:55–10:56 UTC da sikl `desktop.rate.register_ek_day` (5/kun) ni tugatdi. Boshqa 4401 sabablarida (3 ketma-ket) eski xatti-harakat. Test: `testAssertionInvalidDoesNotReregister`.

## 2026-12-12 (1.1.12 tayyorgarlik: v2 yangilanish)
- `ObCore/ReleaseV2.swift`: CRYPTO-v2 §3.4 kcert zanjiri (E-KC-1..5), KRL (E-KC-6), `kch`, `dk-release-2` / `dk-rollout-2` qarori (E-UP-1..5, `wait`: halted/rollout_invalid), §12.2.6 kanal. Windows `ReleaseV2.cs` bilan bir xil tartib.
- Testlar `ReleaseV2Tests`: v2-kcert.json (18 kcert + 5 KRL) va v2-release.json update (11 holat) vektorlari o'tadi; manifest `kch` bog'lanishi; kanal mos kelmasa E-UP-1.
- Bootstrap: prodda `channel` majburiy (bo'sh bo'lsa yaroqsiz).
- 2-bosqich: `Engine.updateOfferV2` (POST `update/check`, DSK imzoli), `fetchUpdateFile` (DSK imzoli GET `update/file/<token>`), `finishUpdate` (SHA-256/hajm E-UP-2, OS imzosi E-UP-3, imzolovchi pini E-UP-4), `reportUpdate` (`update/report`), KRL (`GET /api/desktop/v2/krl`, `krlSeq`/`krlRevoked` holatda saqlanadi, kichik seq rad).
- Bootstrap `update` bo'limi (Windows/Linux bilan bir xil): `{enabled, roots[{kid,pub}], signers[Team ID]}`; `UpdateConfig.parse`: rol root, bitta kanal, noto'g'ri = bootstrap yaroqsiz, bo'sh = v2 o'chiq (v1 `/version` qoladi). Demo bootstrap'da dev ROOT `MKdev-root-2026` va signer `V845339WXU`; prod ROOT kalit marosimidan keyin.
- `UpdateInstaller.downloadAndVerifyV2`: pkgutil + spctl natijasi (Team ID) `UpdatePolicy`ga beriladi; `install` bo'lmasa fayl o'chiriladi. Menyu: bootstrap `update` yoqilgan bo'lsa v2, aks holda v1. Store build yangilamaydi (o'zgarmagan).
- `check-release.py` va `check-bootstrap.py`: `update.roots` da MKdev-* yoki test-vectors kalit baytlari prod/Store final'da rad (§3.5.7); prod profilda MKdev ROOT yo'q.
- `installed` hisoboti (Windows `upd_pending` bilan bir xil): Installer ochilishidan oldin holatga `updPending`; keyingi ishga tushishda (shu run'da ochilmagan bo'lsa) joriy versiya >= pending bo'lsa `installed`, aks holda `failed/pkg_not_applied`; hisobot yetsagina pending o'chiriladi. Foydalanuvchi "Yuklash"ni rad etsa `postponed`.
- Installer ochilishidan oldin tekshirilgan pkg SHA-256 qayta solishtiriladi (v1 va v2); mos kelmasa fayl o'chiriladi, `E-UP-2`.
- Ochiq: jonli test demo serverga qarshi imzolangan build bilan; server `GET /api/desktop/v2/krl` hali yo'q (ilova xatoda saqlangan ro'yxatni ushlaydi).

## 2026-12-12 (1.1.11 build 13: sertifikat kelguncha tayyorgarlik)
- `scripts/release-all.sh`: preflight/devid/mas/testflight/all; sertifikat, profil, notarytool tekshiruvi, Developer ID build-notarize-staple, MAS arxiv; yuklash faqat `OB_CONFIRM_UPLOAD=yes` bilan. Maxfiy qiymat yo'q.
- CRYPTO-v2 §3.5.7: `check-release.py` prod bootstrap kalit BAYTLARINI test-vectors bilan solishtiradi (kid nomidan qat'i nazar), mos kelsa build to'xtaydi.
- CRYPTO-v2 §12.2.6: release hujjatidagi `channel` ilova kanaliga mos bo'lmasa `E-UP-1` (`ReleaseRules.evaluate(channel:)`); testlar `ReleaseChannelTests`.
- `docs/RELEASE-1.1.11.md`: 15.7.4 App Attest sinov rejasi (kutilgan natija va xato kodlari), ASC 1.1.10 -> 1.1.11 moslashuv ro'yxati.

## 2026-12-11 (1.1.11 build 13: tartiblash)
- Versiya 1.1.11 (13). Hujjat izohlari yangilandi (README macOS 15+, APP-STORE.md §2 darvoza, PrivacyInfo, main.swift). `macos/spec` nusxasi kanonik spec bilan sinxronlandi (PROTOCOL, TAMPER, base.json). Imzolangan yig'ma hali yo'q.
- Yangilash: `spctl -a -t install` notarizatsiya tekshiruvi (E-UP-3); imzosiz/notarizatsiyasiz pkg o'rnatilmaydi.
- Posture: SIP o'qib bo'lmasa `sip=false`, `security="reduced"` yuboriladi (avval true/full taxmin qilinardi; server `apple_sip_off` bilan rad etadi).
- DSK yaratish qarori `ObCore.DSKKeyPolicy` (sof mantiq, testlangan): blob buzilgan/SE ocholmadi = yangi kalit; Keychain xatosi (errSecItemNotFound emas) = `keychain_unavailable`, yangi kalit yaratilmaydi.
- Store yig'masi ikki rejim: standart = TestFlight/demo (`bootstrap.prod-demo.json`, -dev kalitlar), `OB_STORE_FINAL=1` = Store'ga yuborish (`bootstrap.prod.json`, `check-release.py AppStore --final` hech bir `-dev` kalit ID'ga ruxsat bermaydi). Release'da ham `bootstrap.prod.json` -dev kalit bilan rad. Prod bootstrap kalit marosimidan keyin.

## 2026-12-09 (Mac App Store yig'masi, APPLE.md §4.7)
- Store yig'masi apparat identifikatorini o'qimaydi va yubormaydi: seriya/UUID, disk/USB/displey seriyalari va MAC manzillar o'qilmaydi (`MacPlatform.readsHardwareIds = false`), inventardan barcha `*_h` maydon olib tashlanadi (fp shundan hisoblanadi). begin: `apple_se.channel = "store"`.
- Har ro'yxatda yangi `DCDevice.generateToken()`; clientData `ob.dk.apple.attest.store.v1` (`dc` = SHA-256(token)); finish: `channel`, `devicecheck_token`, `serial_hash`/`uuid_hash` yo'q.
- `apple_attest_invalid/devicecheck` terminal emas (yangi token bilan qayta uriniladi); `registry_unavailable` retry_after dan keyin; `device_blocked` = Bloklangan; `attestation_kind_unsupported/store_not_configured` = Mos emas.
- `AppStoreChannel.identityContractConfirmed = true` (vektor `registration_store` testi o'tdi, 308/308). Server `desktop.apple.store` hozircha reject: jonli Store ro'yxati DeviceCheck kaliti (.p8) qo'yilguncha "Mos emas" oladi. Haqiqiy Store build/TestFlight'da sinalmagan.

## 2026-12-09 (1.1.11, Store'dan tashqari kanal)
- Ilova ichidan yangilash, 1-bosqich: menyuda "Yangilanishni tekshirish" (5 til; Store'da yo'q). GET /version (dk-rel imzosi) -> yangi versiya taklifi (https, FAQAT bootstrap hosti, .pkg, sha256, hajm) -> yuklash -> hajm + sha256 + `pkgutil --check-signature` (Developer ID Installer, Team V845339WXU) -> macOS Installer ochiladi (admin so'rovini macOS o'zi chiqaradi). Hech biri o'tmasa o'rnatilmaydi (E-UP-2/3/4). Privileged helper YO'Q.
- Fon rejimida tekshirish (Store'dan tashqari): ishga tushgandan 60 s keyin va har 1 soatda; FAQAT menyu qatori "Yangi versiya bor (X) — Yangilash", o'rnatish foydalanuvchi tasdig'i bilan. Yuklangan paket rad etilsa menyuda o'chirilgan qator `E-UP-*`.
- WS `update_required` min_version <= o'z versiyasi bo'lsa app_outdated qilinmaydi (min_version yo'q/yaroqsiz = eski fail-closed xatti-harakat).

## 2026-12-07 (1.1.10)
- Egasi qarori: ilova macOS 15.7.4 da ham ishlaydi. `Preflight.minimumVotingOSMajor` 27 -> 15 (Dev/Release); server `desktop.apple.min_os` faqat oshira oladi; App Attest mavjudligi (`isSupported`) fail-closed qoladi. Store yig'masi o'zgarmadi (min 27). Dev SDK talabi 27 -> 26 (Xcode 26.x). Selfcheck ogohlantirishi `macos_below_floor`.

### 1.1.10 (build 12) — 2026-12-04, Mac App Store tayyorgarligi, login item rozilik bilan

- Login item endi faqat foydalanuvchi roziligi bilan yoqiladi. Menyuga 5 tilda "Kompyuter yoqilganda ishga tushirish" bandi qo‘shildi. 1.1.9 va undan oldingi versiyalar login item'ni so‘ramasdan yoqqan edi, yangilanishdan keyin u o‘chadi va menyudan qayta yoqiladi. macOS ruxsat kutayotganda menyuda izoh qatori chiqadi va rozilikni bekor qilish mumkin. Xato jim yutilmaydi.
- Mac App Store uchun alohida yig‘ma tayyorlandi:
  - `AppStore` konfiguratsiyasi va `ObOvoz-AppStore` scheme;
  - minimal sandbox entitlements, macOS 27+, arm64, `uz.openbudget.desktop`;
  - `scripts/build-appstore.sh`: arxiv va imzo tekshiruvi, hech narsa yuklamaydi;
  - `check-release.py AppStore`.

  Store yig‘masi server bilan fingerprintsiz kontrakt kelishilmaguncha yopiq. U serverga hech narsa yubormaydi va apparat seriyalarini o‘qimaydi (holat `Mos emas`, `DK-CFG-1`). "Yangilash" faqat App Store sahifasiga (id6842790469) olib boradi. `--uninstall` va pkg yangilash kuzatuvi Store'da yo‘q.
- Menyu tavsiyalari tuzatildi (DK kodlari o‘zgarmadi). Server `os_unsupported` qaytarsa, "macOS'ni yangilang" o‘rniga "server bu Mac kanalini hozircha qo‘llamaydi, yordamga murojaat qiling" chiqadi (DK-OS-1). Store'da `store_identity_pending` uchun "App Store orqali ulash hali mavjud emas" chiqadi. Store yig‘masi hech qaysi holatda saytdan o‘rnatishni taklif qilmaydi, o‘rniga "App Store orqali qayta o‘rnating". `macos_old`, `os_too_old` va bootstrap tavsiyalari o‘zgarmadi.
- Ilova ikonkasi qo‘shildi: Windows va Linux belgisi asosida, `scripts/make-app-icon.swift`. Privacy manifest `PrivacyInfo.xcprivacy` haqiqiy ma'lumot oqimiga mos yozildi.
- `--selfcheck` va `field-test.sh` dagi `/time` tekshiruvi endi `data.server_time` JSON'ini ham tekshiradi: proksining 200 HTML sahifasi OK emas (alohida commit `e99fd24`).
- Hujjatlar:
  - `docs/APP-STORE.md`: App Store mosligi, ma'lumot oqimi, backend talablari, M4 bosqichlari;
  - `docs/app-store/` da Support va Privacy Policy qoralamalari, o‘zbek va ingliz tilida. Ochiq savollar belgilangan, matnlar internetga joylanmagan.
- Demo: `/time` 200. `/version` 1.1.9 va 1.1.10 uchun 403 `os_unsupported`, chunki backend'da `macos/arm64/stable` versiya qatori yo‘q.

  Holat: Swift va Python testlari, `check-release` (Release, Dev, AppStore) va lokal Dev yig‘ma bu Mac'da o‘tdi. Imzolangan yig‘malar Apple profillarini kutmoqda.

### 1.1.9 (build 11) — 2026-12-04, demo domen (tayyorgarlik; imzolangan reliz Developer ID kelgach)

- Ilova endi asosan `https://demo.openbudget.uz` orqali ishlaydi. Zaxira: Cloudflare tunnel (yangi manzil), dev yig‘mada LAN ham. TLS pinlari Let’s Encrypt zanjiriga qo‘yildi: YE2, Root YE, ISRG Root X1/X2, Root YR. Server sertifikati yangilansa ham ulanish uzilmaydi; leaf pin qilinmagan.
- Pin tekshiruvi butun zanjirni (ildizgacha) ko‘rishi ilovaning o‘z kodi bilan tasdiqlandi. Pinlarni jonli server bilan solishtiradigan `scripts/check_pins_live.py` qo‘shildi.
- Yangi o‘rnatish yoki yangilanishdan keyin App Attest bir lahza "qo‘llab-quvvatlanmaydi" deb javob bersa, ilova endi darhol "mos emas" demaydi: 15 soniya ichida qayta tekshiradi. Bu vaqtda serverga hech narsa yuborilmaydi.
- Server ortidagi tizim ishlamay 502 yoki 504 qaytarsa (`Retry-After`'siz: na sarlavhada, na javob tanasida), ilova endi shu manzilda qolib ketmaydi: ketma-ket 2 ta shunday javobdan keyin zaxira manzilga o‘tadi (S9). 503 o‘zgarmadi.
- Tekshirildi: ilovaning har bir POST so‘rovi (ro‘yxat, inventar, ovoz, bekor qilish, diagnostika) JSON tanasi va aniq `Content-Type` bilan ketadi. Demo perimetridagi WAF bunday so‘rovni kesmaydi. Regressiya testi qo‘shildi.
- Release uchun demo namunasi `Resources/bootstrap.prod-demo.json` (dev kalitlar to‘plami, faqat https). Testlar: Swift 272/272, Python 9 fayl o‘tdi. Holat: lokal dev yig‘ma va `--selfcheck` bu Mac’da (macOS 15); demo backend hali 502, imzolangan yig‘ma Apple hisobi va Developer ID kutmoqda.

### 1.1.8 (build 10) — 2026-12-03, macOS 27 Mac’da 9-sinov (versiya oshirilmadi)

- Mac’da `swift test` 268/268, Python testlari 63/63 o‘tdi.
- `check-release.py` va `set_dev_base.py` da yopilmay qolgan fayl/tarmoq ulanishi (ResourceWarning) tuzatildi. Ilova kodi o‘zgarmadi.
- Imzolangan Dev yig‘ma hali ham Xcode’ga jamoa hisobi kiritilishini kutmoqda. Dev server LAN orqali javob beradi. [Sinov hisoboti](docs/MAC-SINOV-HISOBOTI.md)

### 1.1.8 (build 10) — 2026-12-03, Xcode 27.2 bilan 7-sinov (versiya oshirilmadi)

- Mac’da `swift test` 268/268 o‘tdi. Swift 6.4 dagi bitta ogohlantirish (`self` ni ushlash) tuzatildi.
- Imzosiz mahalliy yig‘mada `--selfcheck`: App Attest qo‘llab-quvvatlanadi va kalit yaratiladi, Secure Enclave imzosi ishlaydi, SIP yoqilgan. Keychain faqat imzolangan yig‘mada (kutilgan).
- Imzolangan Dev yig‘ma Xcode’ga jamoa hisobi kiritilishini kutmoqda. Dev server LAN orqali javob beradi. [Sinov hisoboti](docs/MAC-SINOV-HISOBOTI.md)

### 1.1.8 (build 10) — 2026-12-03, macOS 27 Mac’da 6-sinov (versiya oshirilmadi)

- Yangi Mac (Apple M4, macOS 27.0.1) da Python testlari 31/31, Linux Docker’da Swift yadro testlari 268/268 o‘tdi. Mac’da `swift test` va imzolangan yig‘ma Xcode 27 o‘rnatilgach bajariladi (hozir faqat Command Line Tools).
- Ikkita test ba’zan tasodifan yiqilardi (backoff jitter va rozilik so‘rovini tozalash tartibi). Testlar tuzatildi, ilova kodi o‘zgarmadi.
- Dev tunnel manzili endi ishlamaydi (DNS yo‘q): yangisi server sessiyasidan kerak. [Sinov hisoboti](docs/MAC-SINOV-HISOBOTI.md)

### 1.1.8 (build 10) — 2026-12-03, yig‘ma skriptlari (ilova kodi o‘zgarmagan)

- `build-dev-signed.sh`: imzo va entitlement’lar endi matn qidiruvi bilan emas, tuzilma bo‘yicha (plistlib) tekshiriladi: keychain guruhi aynan bitta kutilgan qiymat, hardened runtime biti, Apple Development sertifikati, App Attest `development`, provisioning profile mosligi. Eski tekshiruv noto‘g‘ri qiymatni ham o‘tkazishi mumkin edi.
- Yig‘ma skriptlari foydalanuvchining Package.resolved o‘zgarishini endi o‘chirmaydi: yig‘ishdan oldingi holat tiklanadi, xato bo‘lsa ham.
- Dev va Release yig‘masi sozlama xatosida aniq sabab va yechim bilan to‘xtaydi (eski Xcode/SDK, Apple hisobi yo‘q, App Attest yoqilmagan, profil yoki sertifikat yo‘q). Release yig‘ishdan oldin sertifikat va profilni tekshiradi.
- Installer: postinstall bajariladigan qilindi (avval o‘rnatish xato bilan to‘xtashi mumkin edi); installer statik tekshiruvlari qo‘shildi. Testlar: Swift 268/268, Python 63/63.

### 1.1.8 (build 10) — 2026-12-02, S6–S8 javoblari

- Ro‘yxatdan oldingi xatoda menyuda “Sabab kodini nusxalash” bandi paydo bo‘ladi. U DK kodi, xato kodi, vaqt (UTC) va versiyani nusxalaydi; qurilma identifikatori va kalitlar yo‘q. Foydalanuvchi shuni qo‘llab-quvvatlashga beradi, server o‘z jurnalidan topadi (imzosiz diagnostika kanali yo‘q, S6).
- Spec: server `settings.consent` ni config’da doim yuboradi; “yo‘q = app_full” faqat zaxira qoida (S7). docs/14 dagi `DK-CFG-2` ta’rifi va 5 tildagi matni rozilik rejimlariga moslandi (S8). Menyudagi rozilik matni ikkala oyna turiga mos qilib qisqartirildi.

### 1.1.8 (build 10) — 2026-12-02, server javoblari (MAC-JAVOBLAR-2) bo‘yicha

- Server config’ni har kuni o‘sha `seq` bilan qayta imzolaydi. Endi ilova bunday yangilangan config’ni qabul qiladi (avval 24 soatdan keyin eskirgan config bilan qolardi). `seq` bir xil, lekin sozlamalari boshqa bo‘lsa, config rad etiladi va jurnalga yoziladi. Spec (CRYPTO §8.2) va yangi `config-seq.json` vektori ham shunga moslandi.
- Rozilik: panelda `app_short` yoki `app_full` yoqilsa, ilova ro‘yxatdan oldin rozilik oynasini ko‘rsatadi va rozilikdan keyingina ro‘yxatdan o‘tadi. Versiya oshsa, rozilik qayta so‘raladi. Standart `site` va `off` rejimlarida oyna chiqmaydi.
- Server protokol v1 ni yopish sanasini e’lon qilsa, menyuda “Ilovani yangilang” ogohlantirishi chiqadi.
- Attestatsiya `bundle_version` sababli rad etilsa: “Yangilash kerak”. Boshqa sabablarda xato holati ko‘rsatiladi. Ikkala holatda ham avtomatik qayta urinish yo‘q. Build raqami har relizda oshishi `check-release.py` bilan tekshiriladi.
- Nomli tunnelga o‘tishda `set_dev_base.py` kamida ikkita ildiz pin talab qiladi. Testlar: Swift 266/266 (skip yo‘q), Python 31/31.

### 1.1.8 (build 10) — 2026-12-02, 1-bosqichga tayyorgarlik (MAC-JAVOBLAR 3)

- Dev server manzili endi faqat bitta faylda (`bootstrap.dev.json`). Tunnel almashsa `scripts/set_dev_base.py` bilan bitta buyruqda yangilanadi. Pinlar tekshiriladi, boshqa CA bo‘lsa skript to‘xtaydi.
- Testlar va `field-test.sh` endi manzilni qattiq yozmaydi. `field-test.sh` dagi `sfltool` osilishi (administrator so‘rovi) 10 soniyalik cheklov bilan tuzatildi.
- Ikkinchi (macOS 27) Mac uchun yo‘riqnoma `docs/MAC27-SOZLASH.md` va Apple Development imzosi uchun `scripts/build-dev-signed.sh` qo‘shildi. Bu Mac’da faqat sozlamalari tekshirildi (profil yaratilmadi).

### 1.1.8 (build 10) — 2026-12-02, 0-bosqich (server javobi bo‘yicha; versiya oshirilmadi)

- macOS 27 dan past yoki App Attest yo‘q bo‘lsa ilova ro‘yxatdan o‘tishni umuman boshlamaydi. Menyuda 5 tilda “Ovoz berish uchun macOS 27 yoki yangiroq versiya kerak” va “macOS’ni yangilash” bandi chiqadi (System Settings > Software Update). Server `apple_os_too_old` qaytarsa ham shu holat ko‘rsatiladi.
- `--selfcheck` bootstrap’dagi hamma manzillarni alohida tekshiradi va qaysi biri ishlaganini yozadi (bu Mac’da LAN ishlamaydi, tunnel ishlaydi).
- Kutish va qayta urinish qoidalari spec vektorlariga (client-rules.json, 54 holat) to‘liq moslandi: ro‘yxat rad etilganda kutish, `registration_paused`, intent qayta yuborish (300/1000 ms), WS rad javobi, config’ni muddatidan oldin yangilash.
- Har server xato kodi uchun aniq menyu holati va test bor. SIP/Full Security sababli attestatsiya rad etilsa DK-MAC-2 ko‘rsatiladi.
- Testlar: Swift 254/254 (skip yo‘q), Python 22/22. Mahalliy yig‘ma uchun alohida entitlement fayli, Package.resolved pre-commit tekshiruvi va login item tozalash skripti. [Sinov hisoboti](docs/MAC-SINOV-HISOBOTI.md)

### 1.1.8 (build 10) — 2026-12-02, Mac’da 2-sinov (asosiy repo)

- Shu Mac’da lokal port ochildi: Swift sinovlaridan 223 tasi o‘tdi, 0 yiqildi (1 tasi muhit o‘zgaruvchisi kerakligi uchun tashlab ketildi). 18 ta Python sinovi ham o‘tdi.
- Dev ilova Xcode bilan yig‘ildi va ochildi, menyu satrida holat belgisi paydo bo‘ldi. Bu imzosiz, faqat mahalliy sinov uchun yig‘ma. Egasi belgini bosganda menyu ochildi va bandlar ko‘rindi.
- macOS 15 da App Attest yo‘q, shuning uchun hisobni bog‘lash va ovoz berish bloklangan (spec bo‘yicha). Serverga savol: [SPEC-SAVOL](docs/SPEC-SAVOL.md).
- Developer ID va notarizatsiya profili yo‘q: tarqatiladigan .pkg yig‘ilmadi. [Sinov hisoboti](docs/MAC-SINOV-HISOBOTI.md)

### 1.1.8 (build 10) — 2026-12-02, mahalliy sinov (78e1d21)

- Swift kompilyatori displey ma’lumotlarini va ilovaning asosiy oqimda ishga tushishini qabul qildi.
- macOS 15 da ilova qurilma kalitini yaratishdan oldin ovoz berish uchun zarur tizim versiyasini menyu modeliga chiqaradi. Matn besh tilda tekshirildi.
- Apple Silicon Mac’da 224 Swift sinovidan 142 tasi o‘tdi. 82 ta sinovda mock server portni ocha olmadi. Reliz kutilmoqda. [Sinov hisoboti](docs/MAC-SINOV-HISOBOTI.md)

### 1.1.8 — 2026-12-01 (commit 3c498498)
- **Tasdiq oynasida hisob oxiri:** `obvote://` havolasi kelganda ilova avval serverdan "qaysi hisob?" deb so'raydi (`link_preview`); menyu avval "tekshirilmoqda..." deydi, so'ng "Bu kompyuterni hisob …1234 ga ulaysizmi?" + Tasdiqlash / Rad etish (5 tilda).
- Server 2 soniyada javob bermasa (eski server) yoki ko'rsatkich bermasa — avvalgidek ko'rsatkichsiz tasdiq. Havola yo'q/ishlatilgan/eskirgan bo'lsa so'rov yopiladi (DK-LINK-2). Tasdiq muddati `min(60 s, server muddati)`.
- Hisob oxiri hech qayerga yozilmaydi (jurnal, diagnostika, mahalliy port, hisoblagich, disk) va tasdiq/rad/muddat/almashtirishdan keyin xotiradan o'chadi.
- Holat: Linux testlari ✅ (223 swift + 18 python), Mac'da ❌ (menyu matni va tugmalar haqiqiy menyuda ko'rilmagan).

### 1.1.7 — 2026-12-01 (bf748d81)
- **Menyuda tasdiq (egasi qarori):** `obvote://` havolasi kelganda ilova darhol ulamaydi; menyuda "Ulash so'rovi — Tasdiqlash / Rad etish", 60 soniyada bosilmasa yo'qoladi. Oyna yo'q, belgida `!`.
- **Xavfsizlik tekshiruvi:** virtual mashinadan ovoz yo'q belgilari to'g'ri yuboriladi; mahalliy port Origin ro'yxati faqat serverdan imzolangan sozlamadan; yangi base manzilini sinash jonli sessiyada ham qayta uriniladi.
- Release yig'ish tekshiruvi (`check-release.py`): notarizatsiyani chetlab o'tish yo'q, prodda http yo'q.
- Holat: Linux testlari ✅ (206), Mac'da ❌.

### 1.1.6 — 2026-12-01 (ad2f5883)
- **`obvote://` havolasi tunnel manzilida ham ishlaydi:** `b` belgisi ilovaning barcha ishonchli manzillariga qarshi tekshiriladi (avval faqat joriy manzilga — havola jim tashlanardi).
- Rad etilgan havola endi jim emas: menyuda "(DK-LINK-1)" (manzil mos emas) yoki "(DK-LINK-2)" (yaroqsiz/eskirgan).
- Holat: Linux testlari ✅ (184), Mac'da ❌.

### 1.1.5 — 2026-11-30 (7eb294bd)
- Sinov (dev) sozlamasiga haqiqiy zaxira manzillar va ularning pinlari qo'shildi; yig'ish skripti sozlamani tekshiradi (Windows bilan bir xilligi).
- Spec yangi vektorlariga moslandi.
- Holat: Linux testlari ✅, Mac'da ❌.

### 1.1.4 — 2026-11-30 (7eb58524)
- **Zaxira manzillar halqasi spec bo'yicha:** server manzili ishlamasa 2 xatodan keyin keyingisiga o'tadi (ko'pi bilan 4 ta zaxira), Cloudflare 520..530 xatolari tarmoq xatosi hisoblanadi.
- Holat: Linux testlari ✅, Mac'da ❌.

### 1.1.3 — 2026-11-30 (b26e6572)
- **"O'lik qulf" tuzatildi (E-BASE-5):** manzil almashtirilgandan keyin bootstrap'ga yetib bo'lmasa ilova bir joyda qotib qolmaydi, zaxira manzillarga o'tadi.
- Menyuda "Serverga ulanib bo'lmadi (DK-NET-x)" va keyingi urinish vaqti (5 til).
- Holat: Linux testlari ✅, Mac'da ❌.

### 1.1.2 — 2026-11-30 (6abd8bdd)
- **Ovoz cheklangani sababi menyuda (DK-VOTE-1)**, 5 tilda: nima yopish kerakligi va qachongacha (signal nomi ko'rsatilmaydi).
- Signal matnlari tozalanadi, diagnostika gzip tekshiruvi, tayyorlik jadvali.
- Holat: Linux testlari ✅, Mac'da ❌.

### 1.1.1 — 2026-11-30 (f0477b99)
- **Diagnostika yuborish serverga mos:** shifrlangan konvert server sinov vektori bilan bayt-ma-bayt mos; haqiqiy serverning 202 javobida yuborish xato ko'rinmaydi (tuzatildi); 409/429/503/413 javoblari to'g'ri ishlanadi.
- Holat: Linux testlari ✅ (150), Mac'da ❌.

### 1.1.0 — 2026-11-30 (d2a4fd8e)
- Menyu satrida ulanish bosqichlari ("Qurilma tekshiruvi / Ro'yxatdan o'tish / Ulanish") va "juda ko'p urinish — N daqiqadan keyin" matni; oyna yo'q.
- Himoya: xotiradagi himoyalangan jurnal, ilova fayli o'zgargan yoki nosozlik tuzatuvchi ulangan bo'lsa belgi (release); shifrlangan "Diagnostikani yuborish".
- Uyqu/tarmoq hodisalari, kam CPU; notarizatsiya majburiy yig'ish skripti; o'chirish (uninstall) skripti.
- Holat: Linux testlari ✅ (146), Mac'da ❌.

### 1.0.1 — 2026-11-30 (98173d6c)
- **Audit tuzatmalari (11 band):** pin to'plami birlashmasi, serverning 4xx javobida "Qayta ulash" uzmaydi, Retry-After chegarasi, ovoz yuborishni qayta urinish, "bekor qilingan" holatni qayta tekshirish, ortiqcha brauzer jarayonlari olib tashlandi, listener qayta ishga tushishi.
- Shu oraliqda (versiya o'zgarmagan, e5444765): Windows 1.0.4-1.0.15 bilan tenglik — mahalliy port chaqiruvchisini tekshirish, ro'yxatdan o'tish rad etilsa 5 daqiqa kutish, menyuda versiya/til/"Ilova haqida", masofaviy sessiya.
- Holat: Linux testlari ✅ (89), Mac'da ❌.

### 1.0.0 — 2026-11-27 (b77e338c)
- Birinchi macOS ilovasi: Apple Silicon + App Attest + Secure Enclave kaliti, menyu satri, `obvote://` (Safari) va mahalliy port (Chrome/Firefox/Edge), ovoz taklifi va imzo.
- Keyingi kunlarda (11-28, versiya o'zgarmagan): App Attest imzolari bitta navbatda (e6c96fae), DK-MAC-1/2 va `device_account_limit` sabab kodlari (ef0ee433, c681dbcb), senior audit tuzatmalari (1c5a1e62).
- Holat: Linux testlari ✅ (32 -> 68), Mac'da ❌.
