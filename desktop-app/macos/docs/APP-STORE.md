# macOS: Mac App Store kanali (1.1.10, build 12)

Holat (2026-12-04): Store yig'masi uchun konfiguratsiya, imzo va arxiv tekshiruvi tayyor. Yig'ma **fail-closed**: server bilan fingerprintsiz identifikatsiya kontrakti kelishilmaguncha u serverga hech narsa yubormaydi va review'ga topshirilmaydi.
Developer ID (`Release`, `scripts/build-mac.sh`) va Dev (`Dev`, `scripts/build-local.sh`) yo'llari o'zgarmagan.

App Store Connect holati (egasi xabari, 2026-12-04): 1.1.10 versiyasi saqlangan. Content Rights va 4+ reyting saqlangan. Hududlar: 174 ta, O'zbekiston bilan. Privacy draft va review notes saqlangan. Review'ga **topshirilmagan**.

## 1. Konfiguratsiya

| Narsa | Store (`AppStore`) | Developer ID (`Release`) | Dev |
|---|---|---|---|
| Scheme (Archive) | `ObOvoz-AppStore` (hamma amal AppStore) | `ObOvoz` (Archive = Release) | `ObOvoz` |
| Imzo | Apple Distribution + Mac App Store profili | Developer ID Application | Developer ID / ad-hoc lokal |
| Sandbox | **ha** | yo'q | yo'q |
| Entitlements | `ObOvoz-AppStore.entitlements`: sandbox, `network.client`, App Attest `production`, keychain group | `ObOvoz.entitlements` | `ObOvoz-Dev.entitlements` |
| Bundle ID | `uz.openbudget.desktop` (qat'iy, `AppStoreChannel.bundleID`) | shu | shu |
| Minimal macOS / arch | **27.0** (App Attest faqat 27+), arm64 | 14.0, arm64 (eski Mac'da "Mos emas" diagnostikasi) | 14.0, arm64 |
| Kompilyatsiya sharti | `OB_MAS` | yo'q | `OB_DEV` |
| Bootstrap | `bootstrap.prod-demo.json` (repoda, aniq tanlov; demo bosqichi) | `bootstrap.prod.json` (egasining fayli, gitignore) | `bootstrap.dev.json` |
| Notarizatsiya | yo'q (Apple qayta imzolaydi) | majburiy | majburiy |

Tekshiruvlar:
- `python3 -I scripts/check-release.py AppStore` statik tekshiruv. Talablar:
  - entitlements aynan minimal to'plam;
  - Apple Distribution;
  - `OB_MAS`;
  - bundle ID, 27.0, arm64;
  - scheme;
  - `AppStoreChannel` yopiq;
  - `build-appstore.sh` hech narsa yuklamaydi.
- `test_check_release.py` buzilish holatlarini (salbiy) sinaydi.
- `bash scripts/build-appstore.sh` arxiv qiladi va arxivni tekshiradi:
  - imzo: `Authority=Apple Distribution`, `TeamIdentifier`, `Identifier=uz.openbudget.desktop`;
  - entitlements;
  - `LSMinimumSystemVersion` = 27.0, faqat arm64;
  - ATS yo'qligi;
  - `PrivacyInfo.xcprivacy`, `Assets.car` + `CFBundleIconName`, `embedded.provisionprofile`.

  Keyin export `app-store-connect`, `destination=export` bilan **faqat mahalliy** `.pkg` qiladi. Upload yo'q.
- `--check` faqat statik tekshiruvni bajaradi.

## 2. Store yig'masining xatti-harakati

**Ikki rejim.** `scripts/build-appstore.sh` standart: TestFlight/demo (`bootstrap.prod-demo.json`, demo domen, `dk-*-dev` kalitlar, Store'ga yuborish uchun YARAMAYDI). `OB_STORE_FINAL=1`: Store'ga yuborish yig'masi, `Resources/bootstrap.prod.json` shart va `check-release.py AppStore --final` hech bir `-dev` kalit ID'ni o'tkazmaydi (prod kalit marosimidan keyin).

**Fail-closed darvoza** (`ObCore.AppStoreChannel.gate`, `main.swift`).

Darvoza dvigatel, Secure Enclave kaliti, App Attest va mahalliy port tinglovchisidan **oldin** ishlaydi. 2026-12-09 dan `identityContractConfirmed = true` (APPLE.md §4.7 kontrakti server bilan kelishilgan, `registration_store` vektor testi o'tadi), shuning uchun darvoza faqat bundle ID tekshiradi:
- bundle ID boshqa bo'lsa sabab `store_bundle_id`, kod `DK-CFG-1`, "Mos emas";
- Store yig'masi apparat identifikatorini **o'qimaydi** (platforma seriya/UUID, disk, USB, displey seriyalari, MAC), inventardan barcha `*_h` olib tashlanadi; qurilma = App Attest kaliti, qayta o'rnatishni DeviceCheck biladi;
- ro'yxat `apple_se.channel = "store"`, clientData `ob.dk.apple.attest.store.v1`; server `desktop.apple.store = reject` bo'lsa ro'yxat `attestation_kind_unsupported/store_not_configured` = "Mos emas".

Eski tartib (kontrakt tasdiqlanguncha): `identityContractConfirmed = false` -> `store_identity_pending`. `check-release` endi `true` qiymatini talab qiladi.

**Login item.** Hamma kanalda faqat rozilik bilan yoqiladi (`ObCore.LoginItemPolicy`). Menyuda "Kompyuter yoqilganda ishga tushirish" bandi bor, 5 tilda.
- Ishga tushishda ilova login item'ni hech qachon o'zi yoqmaydi.
- Rozilik yo'q bo'lsa login item o'chiriladi. 1.1.9 va undan oldingi versiyalar uni so'ramasdan yoqqan edi; yangilangandan keyin u o'chadi va foydalanuvchi menyudan qayta yoqadi.
- macOS ruxsat kutayotganda (`requiresApproval`) menyuda `mixed` belgi va "Tizim sozlamalarida ruxsat bering" qatori chiqadi. Qatorni bossangiz Login Items ochiladi. Bandni yana bossangiz rozilik bekor bo'ladi.
- register/unregister xatosi jim yutilmaydi: menyuda "sozlanmadi" degan matn chiqadi va dev jurnaliga yoziladi.
  - register xatosida rozilik saqlanmaydi;
  - unregister xatosida rozilik baribir bekor bo'ladi, keyingi ishga tushishda yana o'chirishga uriniladi.

**Yangilash (updater).**
- Store kanalida `startStaleWatch` (diskdagi pkg versiyasini kuzatib `/bin/sh` + `open` bilan qayta ishga tushirish) **yo'q**.
- Menyudagi "Versiya" va `proto_warn` qatorlari server bergan tashqi `.pkg` sahifasiga emas, faqat `macappstore://apps.apple.com/app/id6842790469` (App Store ID 6842790469) ga olib boradi.
- Server `release_doc.download_page` Store kanalida e'tiborga olinmaydi.
- Developer ID kanalida `.pkg` va rasmiy sahifa avvalgidek ishlaydi.
- Avtomatik yangilashni faqat Mac App Store qiladi (App Store > Settings > Automatic Updates). Ilovada yuklovchi yoki tashqi updater yo'q.
- Store menyusida, "Versiya" qatoridan keyin, ikkita band bor (5 tilda, faqat `OB_MAS`):
  - o'chirilgan yordam qatori: "Automatic updates: App Store > Settings > Automatic Updates";
  - "Open updates in App Store": `macappstore://showUpdatesPage` (`AppStoreChannel.updatesURL`) ochiladi.
  Mahsulot sahifasi (`updateURL`) "Versiya" qatorida qoladi va takrorlanmaydi.
- Ochiq savol: Store fonda yangilaganda ishlab turgan nusxa eski kodda qoladi, chunki Store'da `startStaleWatch` yo'q. Yangi kod ilova qayta ochilganda yoki kompyuter qayta yoqilganda ishga tushadi.

**Backend va Origin (demo bosqichi, 2026-12-05).**
- Dev va Store yig'malarida backend va brauzer Origin faqat `https://demo.openbudget.uz`. LAN (http) va tunnel `alt_bases` olib tashlandi.
- Ikkala fayl prod qoidasidan o'tadi: https, kamida 2 SPKI pin (`check-bootstrap.py prod`, `Bootstrap115Tests`).
- TLS pin, server imzosi va App Attest qoidalari o'zgarmagan.
- Prodga o'tish: alohida o'zgarish (bootstrap + server kalitlari + test).

**Imzo talabi (TamperProbe, `OB_MAS`).**
- Talab: `anchor apple generic and (certificate leaf[field.1.2.840.113635.100.6.1.9] exists or certificate leaf[field.1.2.840.113635.100.6.1.25.1] exists) and identifier "uz.openbudget.desktop"`. 6.1.9 = Apple Store qayta imzosi, 6.1.25.1 = TestFlight Beta Distribution (build 16 dan).
- TestFlight build 15 (2026-12-18): faqat 6.1.9 talab qilingani uchun `code_sig = untrusted_root` -> `integrity_fail` -> serverda `block_vote`. O'rnatilgan TestFlight nusxasida `codesign -d -r-` = `certificate leaf[field.1.2.840.113635.100.6.1.25.1]`; yangi talab `codesign --verify -R` bilan TestFlight'da o'tdi, Developer ID nusxada rad etildi.
- Pre-review Apple Distribution imzosi bu talabga mos kelmaydi, shuning uchun `code_sig = untrusted_root` bo'ladi. Bu fail-closed.
- [T] Store'dan o'rnatilgan nusxada `codesign -d -r-` bilan M4'da tasdiqlanadi.
- Developer ID va Dev talablari o'zgarmagan.

## 3. App Attest va Secure Enclave bilan moslik (baholash; protokol O'ZGARTIRILMAGAN)

| Qism | App Store'da | Izoh |
|---|---|---|
| App Attest | Mos | Store ilovasi uchun mo'ljallangan. RP ID = `V845339WXU.uz.openbudget.desktop` (o'zgarmaydi). Muhit `production`. |
| App Attest validation category | **Server sozlamasi kerak** | Store = 4, TestFlight = 2. Server `desktop.apple.validation_categories` standarti `[6]` (Developer ID), APPLE.md §6.1 #14. |
| App Attest sandbox ichida | **[T] tekshirish kerak** | 09 M8 da sandbox'li ilovada `isSupported=false` kuzatilgan (profilsiz sinov). M4'da Mac App Store profili bilan imzolangan arxivda yoki TestFlight'da tekshiriladi. |
| Secure Enclave (CryptoKit) va data-protection Keychain | Mos | Sandbox to'xtatmaydi. Keychain group `$(AppIdentifierPrefix)uz.openbudget.desktop`. |
| Brauzerda bog‘lash | `obvote://` | Store ilovasi server bilan chiquvchi ulanish orqali ishlaydi. |
| Qurilma identifikatsiyasi | **MOS EMAS (joriy kontrakt)** | APPLE.md §4: `serial_hash = H(IOPlatformSerialNumber)`, `uuid_hash = H(IOPlatformUUID)`, `reg_input`. Inventarda disk, MAC, USB, displey seriyalari xeshi bor. Bular kalitsiz domen ajratilgan SHA-256: baribir doimiy apparat identifikatori. App Store qoidalari (5.1.1, 5.1.2) va privacy talablariga zid bo'lishi xavfi yuqori. |
| Qayta o'rnatishdan keyin `revoked/blocked` saqlanishi | Joriy usul seriya xeshiga tayanadi | Fingerprintsiz muqobili quyida. |

**Taklif** (server tasdiqlamaguncha amalga oshirilmaydi):
1. Store kanali uchun alohida ro'yxat shakli. Inventarda seriya, UUID, MAC, disk, USB va displey seriyasi xeshlari **yo'q**. Faqat model, OS, chip, RAM, chassis, `virt`.
2. Identifikatsiya App Attest kaliti (attested) va Secure Enclave DSK orqali bo'ladi.
3. Qayta o'rnatishga chidamlilik Apple'ning rasmiy **DeviceCheck** (`DCDevice`) bilan:
   - qurilma uchun 2 bit (masalan "bloklangan");
   - server bitlarni Apple serveridan o'qiydi;
   - apparat identifikatori server yoki ilovaga kelmaydi.

**Backend talablari** (kelishuv uchun):
- (a) yangi `attestation.kind` yoki `apple_se` profili (masalan `channel: appstore`): `serial_hash`/`uuid_hash`siz `reg_source`, va `fp` komponentlari;
- (b) DeviceCheck tokenini qabul qilish va Apple DeviceCheck API bilan 2 bitni boshqarish;
- (c) `desktop.apple.validation_categories` ga 4 (va TestFlight uchun 2);
- (d) Store yig'masining imzo siyosati (`code_sig`, `bin_sha256`): Apple qayta imzolagani uchun binar xeshi reliz paytida App Store'dan olingan nusxadan olinadi;
- (e) `GET /version` uchun Store qatori (kanal nomi kelishiladi), `download_page` shart emas;
- (f) spec (APPLE.md, INVENTORY.md, PROTOCOL.md) va vektorlarni yangilash.

Xavfsizlik farqi: identifikatsiya apparatga emas, Apple attestatsiyasiga bog'lanadi. Ferma qurilmalarga qarshi akkaunt limitlari va DeviceCheck bitlari saqlanadi. Mavjud Developer ID kanali himoyasi susaytirilmaydi.

## 4. Ma'lumot oqimi (haqiqiy kod bo'yicha; Developer ID / Dev kanali)

Hozir Store kanalida bu oqimlarning hech biri ishlamaydi (§2).

| Qayerga | Nima | Qachon | Kod |
|---|---|---|---|
| Server `POST /api/desktop/v1/register/*` | `install_id`, ilova versiyasi va platformasi, Secure Enclave ochiq kaliti, App Attest attestatsiyasi | Birinchi ishga tushishda (rozilik rejimiga ko'ra) | `Engine.register` |
| shu | Inventar (dk-inv-1), uch guruh | shu | `Inventory.toWire`, `MacInventory` |
| shu, `GET /time`, `/version`, `/config` | posture (SIP, VM, Rosetta, OS) | ishga tushish, heartbeat | `MacSystem` |
| `POST /inventory`, WS `hb` | inventar yangilanishi, tamper hisoboti (`bin_sha256`, `code_sig`, signallar), heartbeat | server so'raganda, davriy | `Engine`, `TamperProbe` |
| `POST <intent_url>` | ovoz tasdig'i: `initiative_id`, `season_id`, `approve`, `fp_all`, imzo | foydalanuvchi saytda ovoz berganda | `Engine` |
| `obvote://link`, WS `link_claim` | sayt hisobini kompyuterga ulash | foydalanuvchi menyuda tasdiqlaganda | `Engine`, `StatusMenu` |
| `POST /api/desktop/v1/diag` | shifrlangan diagnostika (jurnal, hisoblagichlar) | faqat menyudan bosilganda | `Engine.sendDiagnostics` |
| Mahalliy: Keychain | `device_id`, Secure Enclave kalit blobi, App Attest `keyId` | doim | `KeychainStore` |
| Mahalliy: UserDefaults | til tanlovi (`lang`), login item roziligi (`login_item`) | foydalanuvchi tanlaganda | `StatusMenu`, `LoginItem` |
| Brauzer → obvote:// | sayt bog‘lash so‘rovini ilovaga uzatadi | foydalanuvchi saytda bog‘lashni tanlaganda | URL handler |

Inventar guruhlari:
- **xeshlangan identifikatorlar:** apparat seriyasi, platforma UUID, disk seriyasi va WWN, tarmoq MAC, USB va displey seriyalari;
- **ochiq matn:** model, chip, yadrolar, RAM, OS, displey o'lchami, adapter turi;
- **virtualizatsiya belgilari.**

Uchinchi tomon SDK, reklama, analitika va kuzatuv **yo'q**. `PrivacyInfo.xcprivacy` shu jadvalga mos:
- `DeviceID` + `OtherDiagnosticData` + `OtherDataTypes`;
- hammasi linked, maqsad App Functionality;
- Tracking = false;
- Required reason API: UserDefaults `CA92.1`.

## 5. Demo server tekshiruvi (2026-12-04, ilova sarlavhalari bilan)

So'rov sarlavhalari: `X-DK-Proto: 1`, `X-DK-App: macos/arm64/<v>/stable`, `Accept: application/json`.

| So'rov | 1.1.9 | 1.1.10 |
|---|---|---|
| `GET /api/desktop/v1/time` | 200, `{"data":{"server_time":…}}` | 200, shu |
| `GET /api/desktop/v1/version?platform=macos&arch=arm64&channel=stable&v=…` | **403 `os_unsupported`** | **403 `os_unsupported`** |

**Backend talabi.** Demo panelda `desktop_versions` ga `platform=macos`, `arch=arm64`, `channel=stable` qatori kerak (PROTOCOL §4.3: qator yo'q = `os_unsupported`):
- `min_version` ≤ 1.1.9, `latest` = 1.1.10, `force_update` = false;
- `dk-rel-1-dev` kaliti bilan imzolangan `release_doc`;
- OS ro'yxatida macOS 27.

Usiz ilova `/version` da `UNSUPPORTED (os_unsupported)` holatida qoladi. Imzolangan `.pkg` sha256 Developer ID yig'masidan keyin beriladi.

## 6. M4 Mac'da imzolangan sinov bosqichlari

Oldindan kerak: Apple Developer hisobi Xcode'ga kiritilgan. Maxfiy ma'lumot chatga yozilmaydi.
1. Apple Development bilan Dev yo'li (bu bosqichda Developer ID **shart emas**):
   - App ID `uz.openbudget.desktop` + App Attest capability (development);
   - `bash scripts/build-dev-signed.sh`;
   - `dist/dev/ObOvoz.app/Contents/MacOS/ObOvoz --selfcheck=attest`;
   - `bash scripts/field-test.sh`: `/time` endi `ok <ms>` bo'lishi shart.

   Developer ID (`OB_PROFILE=... OB_CONFIG=Dev bash scripts/build-mac.sh`) keyin, tarqatish uchun kerak bo'ladi.
2. Login item:
   - ilovani ishga tushiring, menyuda band belgisiz bo'lishi kerak;
   - bosing: Login Items'da paydo bo'ladi;
   - System Settings'da o'chiring: belgi yo'qoladi, ilova qayta yoqmaydi;
   - `requiresApproval` holatida bandni bosing: rozilik bekor bo'ladi.
3. Store yo'li:
   - Mac App Store provisioning profile (App Attest bilan);
   - bootstrap avtomatik `Resources/bootstrap.prod-demo.json` (project.yml AppStore `OB_BOOTSTRAP_FILE`); `bootstrap.prod.json` kerak emas;
   - `OB_PROFILE_MAS=... bash scripts/build-appstore.sh`: arxiv va tekshiruvlar o'tishi kerak, `.pkg` faqat mahalliy.
4. Store arxivini ishga tushirish:
   - holat `Mos emas (DK-CFG-1)` bo'lishi kerak;
   - tarmoq so'rovi bo'lmasligi kerak: Little Snitch yoki `nettop`, yoki `log stream --predicate 'process == "ObOvoz"'`;
   - "Versiya" bandi App Store sahifasini ochadi.
5. [T] Sandbox ichida App Attest `isSupported`:
   - darvozani faqat mahalliy sinov uchun ochib, alohida tarmoqda sinang (commit qilmang);
   - yoki kelishuvdan keyin TestFlight orqali.
6. [T] Store'dan o'rnatilgan nusxada `codesign -d -r- /Applications/ObOvoz.app`: `6.1.9` OID va identifier.

## 7. Qolgan bloklar

- Fingerprintsiz identifikatsiya kontrakti (§3): server, spec va egasi qarori. Usiz review'ga topshirib bo'lmaydi.
- Demo `/version` qatori (§5).
- Apple: Mac App Store va Developer ID profillari, App Attest capability, M4'da imzo.
- Support va Privacy Policy matnlari: [`app-store/SUPPORT.md`](app-store/SUPPORT.md), [`app-store/PRIVACY-POLICY.md`](app-store/PRIVACY-POLICY.md). Bular qoralama. Yuridik shaxs, kontakt, saqlash muddati va prod domeni ochiq savol, internetga joylanmagan.
- Ommaviy statik sahifalar (2026-12-05, EN/UZ, tashqi resurssiz): [`app-store/public/privacy/index.html`](app-store/public/privacy/index.html), [`app-store/public/support/index.html`](app-store/public/support/index.html).
  - Joriy release candidate 1.1.10 (12) va demo konfiguratsiyasini tasvirlaydi; saqlash muddatlari PANEL-SETTINGS §11 bo'yicha.
  - Kontakt: ochiq portal va telefon. Operator yoki qonun nomi yozilmagan.
  - Tekshiruv: `scripts/test_app_store_public.py`. Serverga joylashni egasi alohida qiladi.
- Eksport nazorati (`ITSAppUsesNonExemptEncryption`): standart kriptografiya (TLS, CryptoKit). Qiymat egasi yoki yurist bilan aniqlanadi, Info.plist'ga hali qo'yilmagan.
