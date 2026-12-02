# macOS ilova: muammolar va ochiq savollar

2026-12-02 · 1.1.8 (build 10) · Mac: Apple Silicon (Mac16,12), macOS 15.7.4, Xcode 26.2.
Batafsil sinov natijalari: [MAC-SINOV-HISOBOTI.md](MAC-SINOV-HISOBOTI.md). Serverga savol: [SPEC-SAVOL.md](SPEC-SAVOL.md).

## Hozir nima ishlaydi

- Kod shu Mac’da kompilyatsiya bo‘ladi (Debug va Dev). Swift 223/224, Python 18/18 test o‘tdi.
- Ilova ochiladi, menyu satrida belgi chiqadi, menyu ochiladi (egasi tasdiqladi).
- Secure Enclave kaliti va imzosi ishlaydi. Dev server tunneli javob beradi.

## Muammolar

### 1. macOS 15 da App Attest yo‘q — eng katta to‘siq
- Spec (`APPLE.md` Q1) Mac uchun **macOS 27+ va App Attest** ni majburiy qiladi.
- Shu sababli bu Mac’da **hisobni bog‘lash va ovoz berish ishlamaydi**. Server ham qabul qilmaydi:
  - `register/begin`: `attestation_kind_unsupported` (panel `reject`) yoki `apple_os_too_old` (`min_os = 27.0`, panel uni pasaytirishga ruxsat bermaydi).
  - `register/finish`: App Attest dalili yo‘q → `apple_attest_invalid`.
  - Ovoz intent: assertion yo‘q → `apple_assertion_invalid` (`missing`).
- Secure Enclave imzosi alohida isbot emas: soxta mijoz ham shunday imzo yasay oladi.

### 2. Imzolash va tarqatish uchun kerakli narsalar yo‘q
- Keychain’da **Developer ID Application** va **Developer ID Installer** sertifikatlari yo‘q (faqat Apple Development / Distribution bor).
- `uz.openbudget.desktop` uchun **macOS provisioning profili** (App Attest capability bilan) yo‘q. Mavjud profillar boshqa iOS ilovalarniki.
- **Notarizatsiya profili** (`ob-notary`) saqlanmagan.
- Natija: tarqatiladigan `.pkg` yig‘ilmaydi. Hozirgi yig‘ma ad-hoc imzoli, Gatekeeper uni rad etadi — faqat shu Mac’da sinov uchun.

### 3. Profil yo‘qligi sababli Keychain ishlamaydi
- Mahalliy yig‘mada `keychain-access-groups` entitlement’i olib tashlandi (profilsiz macOS ilovani ishga tushirmaydi).
- `--selfcheck` `keychain_rw = false` ko‘rsatadi. Haqiqiy ishda holat va kalit Keychain’da saqlanadi, demak profil kerak.

### 4. LAN serverga Mac’dan ulanib bo‘lmaydi
- `bootstrap.dev.json` dagi asosiy manzil `http://172.28.83.82:8090` — bu Mac’dan ochilmaydi.
- Zaxira **trycloudflare tunneli** ishlaydi, lekin vaqtinchalik: manzil o‘zgarsa bootstrap’ni yangilash kerak.
- `--selfcheck` faqat LAN manzilni tekshiradi, shuning uchun “server ulanmaydi” deydi (tunnelni hisobga olmaydi).

### 5. Backend kodi bu Mac’da yo‘q
- Server kodi Gitea monoreposida, Mac unga kira olmaydi. Server xatti-harakati faqat spec va mock server orqali tekshirildi.
- Jonli dev server so‘rovni spec’dagidan boshqa tartibda tekshiradi: avval sxema (`bad_canonical`, `bad_schema`), keyin `apple_se` ruxsati (spec’da teskarisi). Dev panelda `apple_se` hozir `reject` yoki `allow` ekani noma’lum.
- `APPLE.md` da “`src/Modules/Desktop/Apple/` hali RegistrationService’ga ulanmagan” deyilgan — hozir ulanganmi, noma’lum.

### 6. Avtomatik tekshiruvlardagi bo‘shliqlar
- Terminalda Accessibility ruxsati yo‘q: menyuni avtomatik bosib bo‘lmaydi, menyu bandlari matnini avtomatik o‘qib bo‘lmaydi.
- Docker (colima) ishlamayapti: Linux yadro testlari Mac’da yurmadi (Mac’dagi `swift test` ularni qamraydi).
- 1 Swift test (`testWriteGzipVectorsForPython`) `OB_GZIP_OUT` berilmagani uchun tashlab ketiladi.

### 7. Hali sinalmagan qismlar
- Safari `obvote://` havolasi va menyuda “Ulash so‘rovi / Tasdiqlash / Rad etish”.
- Chrome bilan mahalliy port (127.0.0.1) orqali bog‘lash, Origin/Host himoyasi.
- Ulanish uzilishi/tiklanishi (DK-NET), tamper bloki matni, Diagnostika yuborish.
- Login item (SMAppService), qayta ishga tushish, o‘chirish (`--uninstall`, `installer/uninstall.sh`).
- Paritet matritsasidagi P-01/05/14/19.
- Bularning ko‘pi ro‘yxatdan o‘tishni talab qiladi, ya’ni 1-muammo hal bo‘lishi kerak.

### 8. Kichik eslatmalar
- macOS’da SwiftPM `Package.resolved` ni o‘chirib yuboradi (Linux uchun kerak) — commit qilishdan oldin qaytarish kerak.
- Mahalliy ilova ochilganda o‘zini login item sifatida qo‘shishga urinadi; sinovdan keyin olib tashlash kerak.

## Savollar

### Egasiga (qaror kerak)
1. **macOS 15 bo‘yicha asosiy qaror:** quyidagilardan qaysi biri?
   - (a) macOS 15 Mac’lar uchun App Attest’siz, faqat Secure Enclave kaliti va seriya/UUID xeshiga tayangan, **pastroq ishonch darajasidagi** yangi ro‘yxat turi qo‘shilsin (server + spec o‘zgaradi, xavf yuqoriroq);
   - (b) spec o‘zgarmaydi: macOS 15 da ilova faqat “macOS 27 kerak” holatini ko‘rsatadi, bog‘lash va ovoz macOS 27 qurilmada sinaladi.
2. **macOS 27 qurilma bormi?** (b) tanlansa, bog‘lash va ovozni sinash uchun macOS 27 o‘rnatilgan Apple Silicon Mac kerak. Bu Mac’ni yangilash mumkinmi?
3. **Developer ID sertifikatlari** qachon Keychain’ga qo‘yiladi? (Application + Installer, Team V845339WXU.)
4. **App ID va profil:** `uz.openbudget.desktop` uchun App Attest yoqilgan macOS profilini kim yaratadi? Siz qilasizmi yoki menga Xcode orqali avtomatik yaratishga ruxsat berasizmi?
5. **Notarizatsiya:** `xcrun notarytool store-credentials ob-notary` ni o‘zingiz bajarasizmi? (Parolni chatga yozmang.)
6. **Accessibility ruxsati:** menyuni avtomatik sinash uchun terminalga ruxsat berasizmi?
7. **Test hisobi:** ovoz sinovi uchun test hisobi va test tashabbusi (initiative) qaysi?

### Server jamoasiga / asosiy sessiyaga
8. Dev panelda `desktop.attestation.apple_se` hozir qanday qiymatda va `desktop.apple.*` (team_id, root_pem, environment = development) to‘ldirilganmi?
9. `src/Modules/Desktop/Apple/` RegistrationService’ga ulanganmi (`INTEGRATION.md` qadamlari bajarilganmi)?
10. `register/begin` da tekshiruv tartibi: jonli server sxemani `apple_se` ruxsatidan oldin tekshiradi, spec esa teskarisini aytadi. Qaysi biri to‘g‘ri — spec yangilanadimi yoki server?
11. (1-savolda (a) tanlansa) yangi tur uchun: `attestation.kind` nomi, ishonch darajasi, panel kaliti (standart `reject`), kvota, ovoz intent’ida assertion o‘rniga nima (faqat DSK imzosimi), CONFORMANCE vektorlari.
12. Doimiy test manzili: trycloudflare tunneli o‘rniga Mac’dan ochiladigan barqaror dev https manzil (pinlar bilan) beriladimi?
