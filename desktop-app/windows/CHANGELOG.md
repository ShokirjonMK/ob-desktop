# Windows ilova (ObOvoz) — o'zgarishlar tarixi

Doimiy qoida (egasi talabi, 2026-12-01): har versiya o'zgarishi shu yerga yoziladi (versiya, sana, commit, foydalanuvchi tilida 2-5 qator, holat: allowlist / kanal / jonli sinov). Reliz xabarida "TARIX:" bo'limi ham main sessiyaga yuboriladi (ob-docs/desktop-ilova/VERSIYALAR-TARIXI.md). Allowlist xeshi = MSI ichidagi o'rnatiladigan exe (`dist/RELEASE-<flavor>.json -> installed_exe_sha256`).

### 1.0.35 — 2026-12-12 (demo; yig'ildi, serverga hali chiqarilmagan)
- Server config'ni o'sha `seq` bilan qayta imzolaganda ilova endi qabul qiladi (avval rad etib, 24 soatdan keyin eskirgan config bilan qolardi).
- Yangilanish: sertifikat bekor qilinganligi tekshiriladi; boshqa kanal (pilot/stable) buildi o'rnatilmaydi.
- Prod build test kalitlarini va pinlanmagan imzolovchi sertifikatni rad etadi.
- **Boot jurnali endi haqiqatan yuboriladi (2026-12-12):** 1.0.28 dan beri ro'yxatda TCG boot jurnali yuborilishi kerak edi, lekin ilovaning TPM qatlami (`RawAttestorAdapter`) jurnal manbai sifatida ulanmagan edi va jurnal hech qachon ketmagan (demo: 12-07 dagi Intel/AMD qayta ro'yxatlari `tcg_missing`). Testlar soxta TPM bilan o'tgani uchun sezilmagan. Tuzatildi, regressiya testi qo'shildi (`TcgLogSourceTests`). Shu reliz chiqmaguncha serverdagi VM boot-jurnal tekshiruvi Windows'da ishlamaydi; `desktop.vm.tcg_log=require` ni yoqmang.

- Holat: allowlist ⏳ (demo exe `9ba9298c…`), kanal ⏳, jonli sinov ⏳ (egasi ruxsatini kutadi).

### 1.0.34 — 2026-12-09 (demo; commit bilan)
- **Yangilanish hisoboti:** yangi o'rnatilgan versiya natijani (update/report installed) 5 soniyada yuboradi va jurnalga yozadi (yuborildi / server javobi). Avvalgi versiyada hisobot serverga yetmagan edi.
- 1.0.31 → 1.0.33 avtomatik yangilanishi egasi kompyuterida UAC'siz muvaffaqiyatli o'tdi (sabab: serverda yangilanish sertifikati yo'q edi, tuzatildi).
- Holat: allowlist ✅ (demo exe `1e025507…`), kanal ✅, jonli sinov ✅ (1.0.33 → 1.0.34 avtomatik o'rnatildi, UAC'siz; update/report installed → ok).

### 1.0.33 — 2026-12-09 (demo; commit bilan)
- Versiya faqat avto-yangilash jonli sinovi uchun (1.0.32 → 1.0.33): kod 1.0.32 bilan bir xil; bosqichma-bosqich yangilanish jurnali tekshiriladi.
- Holat: allowlist ✅ (demo exe `56e63e02…`), kanal ✅, jonli sinov ✅ (1.0.31 → 1.0.33 avtomatik o'rnatildi, UAC'siz).

### 1.0.32 — 2026-12-09 (demo; commit bilan)
- **Yangilash tugmasi:** tray menyusida "Yangilanishni tekshirish" (5 til). Bosilganda ilova darhol tekshiradi; yangi versiya bo'lsa "Yangilash: 1.0.xx" ko'rinadi va bosilganda xizmat o'zi (UAC'siz) yuklab o'rnatadi. Jarayon va xato kodi (E-UP-...) menyuda ko'rinadi. Tekshiruv: ishga tushganda, so'ng har soatda; tugma 5 daqiqada ko'pi bilan bir marta serverga boradi.
- **Yangilanish jurnali:** har bosqich (taklif, qaror, yuklash, imzo, o'rnatish) fayl jurnaliga yoziladi; rad/xato serverga E-UP kodi bilan hisobot qilinadi, jim to'xtamaydi. Takroriy tekshiruvlar 60 soniyada bittadan oshmaydi.
- **Himoya:** server majburiy bo'lmagan "update_required" yuborsa (talab qilinayotgan versiya joriydan past/teng), ilova bloklanmaydi.
- Holat: allowlist ✅ (demo exe `3989ecb4…`), kanal ✅ (importlangan), jonli sinov: bevosita o'rnatilmadi (1.0.33 ga o'tildi).

### 1.0.31 — 2026-12-09 (demo; commit bilan)
- **Xavfsizlik (audit 2026-12-09):** xizmat bilan aloqa kanaliga (pipe) faqat shu o'rnatilgan ObOvoz.exe ulana oladi — boshqa dastur tasdiqlarni yubora olmaydi. Brauzer tuzatish (debug) rejimida ishga tushirilgan bo'lsa (buyruq qatori yoki DevToolsActivePort) ovoz ulanishi rad etiladi.
- **Demo:** zaxira tunnel manzili olib tashlandi (faqat demo.openbudget.uz). Fayl jurnali demo build'da yoqildi (C:\ProgramData\ObOvoz\logs, 7 kun, faqat SYSTEM/Administrators o'qiydi); haqiqiy prod va LAN'da yo'q.
- **Build:** versiya manbada (windows/VERSION); haqiqiy prod build dev kalit/ildiz, dev o'z-imzo va EV imzolovchi pinsiz yangilanishni rad etadi (prod shabloni: build/bootstrap.prod.example.json).
- Holat: allowlist ✅ (demo exe `f1a83cda…`), kanal ✅, jonli sinov ✅ (egasi kompyuterida o'rnatildi: DK-OK-0, blok yo'q; avto-yangilash 1.0.30 → 1.0.31 o'zi o'rnatilmadi, sababi 1.0.32 jurnalidan aniqlanadi).

### 1.0.30 — 2026-12-04 (commit egasi ruxsatini kutadi; asos 8687156a)
- **Demo server tushsa zaxiraga o'tish (S9):** asosiy manzil Retry-After'siz 502/504 qaytarsa (proksi serverga yetolmadi), ilova 2 urinishdan keyin zaxira manzilga (tunnel) o'tadi. 503 ("keyinroq") va Retry-After'li javoblarda shu manzilda kutadi.
- 1.0.29 dagi demo domen va pinlar o'zgarmagan; 1.0.29 o'rniga shu versiya berilsin.
- Holat: allowlist ❌ (demo exe `7461b48a…`, LAN exe `0afcaa6f…`), kanal ❌, jonli sinov ❌.

### 1.0.29 — 2026-12-04 (commit egasi ruxsatini kutadi; asos 8687156a)
- **Demo domen:** yangi `demo` build asosiy manzil sifatida `https://demo.openbudget.uz` ga ulanadi (Let's Encrypt). Pinlar sertifikatning o'ziga emas, ildizlarga (ISRG Root X1 + X2, LE Gen Y: Root YE + YE2): sertifikat avtomatik yangilanganda ilova uzilmaydi.
- Zaxira manzil: joriy Cloudflare tunneli (vaqtincha; tunnel o'zgarsa config orqali yangilanadi). LAN sinov build'i alohida (`-lan`), tunnel manzili yangilandi.
- Demo build TLS bo'yicha prod darajasida qat'iy (http va o'z-imzoli sertifikat yo'q, pin majburiy); faqat kalit kanali dev (`key_channel=dev`). Haqiqiy prod build bu bayroqni rad etadi.
- Holat: 1.0.30 bilan almashtirildi (allowlist'ga qo'shilmasin).

### 1.0.28 — 2026-12-01 (87cf280d)
- **Hisob ko'rsatkichi tray tasdig'ida:** `obvote://` havolasi kelganda ilova serverdan `link_preview` so'raydi; tray menyusida "Tasdiqlash: hisob …1234 ga ulash". Javob 2 s ichida kelmasa — ko'rsatkichsiz tasdiq.
- **TPM boot jurnali:** ro'yxatda o'lchangan yuklanish jurnali (`Tbsi_Get_TCG_Log`) yuboriladi — server VM'ni apparat isboti bilan aniqlaydi.
- Holat: allowlist ✅ (exe `5d66c6a4…`, MSI `b237a151…`), kanal ❌, jonli sinov ❌.

### 1.0.27 — 2026-12-01 (0579b218)
- **obvote:// tray tasdig'i (egasi qarori):** havola kelganda darhol ulamaydi; tray'da "Ulash so'rovi — Tasdiqlash / Rad etish", 60 s da bosilmasa yo'qoladi. Modal oyna yo'q.
- Reliz xeshi endi MSI ichidagi o'rnatiladigan exe'dan olinadi (W1); prod build dev sozlamalarini rad etadi (W6); lokal port Origin/Host testlari (W3).
- Holat: allowlist ✅ (exe `f0a57b54…`), kanal ❌, jonli sinov ❌.

### 1.0.26 — 2026-12-01 (3b2dd34e)
- **Yangi manzilga darhol o'tish:** server yangi base e'lon qilsa, ilova uni darhol sinaydi va qayta ulanadi (avval faqat keyingi ulanishda — yangi o'rnatilgan ilova LAN'da qolib, sayt ulay olmasdi).
- VM belgilari (`hv_root_partition`, `hypervisor_vendor`) har doim yuboriladi.
- Holat: allowlist ✅ (exe `12c9faaf…`), kanal ❌.

### 1.0.25 — 2026-12-01 (67124cfb)
- **Yangilashda fayl o'chib ketishi tuzatildi:** MSI'da exe versiyasi (File.Version) yo'q edi — eski versiya ustidan o'rnatilganda dastur fayllari va xizmat yo'qolardi.
- Holat: allowlist ✅, **kanal ✅ (saytdan yuklanadi)**, uchala sinov kompyuterida ishlayapti, kompyuter orqali birinchi ovozlar shu versiyada o'tdi.

### 1.0.24 — 2026-12-01 (bec84855) — ⚠️ BERILMASIN
- Har build uchun yangi komponent GUID'lari, `upgrade-regression.ps1`. Asosiy xato (File.Version) tuzatilmagan.

### 1.0.23 — 2026-12-01 (0cbbbddd) — ⚠️ yangilashda buziladi
- `obvote://` b tegi ishonchli manzillar to'plami bo'yicha; rad etilgan havola tray bildirishnomasida (DK-LINK-1/2).

### 1.0.22 — 2026-11-30 (86db4a05)
- Zaxira manzillar (`alt_bases`) halqasi — E-BASE-5 qulfi (ilova ulana olmay qolishi) yo'q; ulanish xabari, diag navbati.

### 1.0.21 — 2026-11-30 — blok sababi tartibi server bilan bir xil.
### 1.0.20 — 2026-11-30 — tamper bloki sababi oddiy tilda + qolgan vaqt (5 til).
### 1.0.19 — 2026-11-30 — `automation_tool` faqat 20 s davomli ko'rinsa; jarayon nomi jurnalga.
### 1.0.18 — 2026-11-30 — shifrlangan diagnostika (X25519 + AES-256-GCM, "Diagnostikani yuborish").
### 1.0.17 — 2026-11-30 — `browser_debug`, `integrity_fail`; TPM yo'qligida BIOS yo'riqnomasi.
### 1.0.16 — 2026-11-30 — audit W1–W13: fon inventar, WS sarlavhalari, intent qayta yuborish, NoTpm qayta tekshiruv.
### 1.0.15 — 2026-11-30 — ro'yxat rad etilsa keyingi urinish ≥ 5 daqiqa.
### 1.0.14 — 2026-11-30 — MSI'dan o'z exe'sini ishga tushiruvchi amallar olib tashlandi (1721 xatosi).
### 1.0.13 — 2026-11-30 — o'rnatish ishonchliligi, tray nazoratchisi har 30 s.
### 1.0.11–1.0.12 — 2026-11-30 — xizmat eski tray'ni almashtiradi; Chrome/Edge siyosatlari (lokal tarmoq ruxsati).
### 1.0.10 — 2026-11-30 — tray belgisi vazifalar paneliga chiqariladi (Windows 11).
### 1.0.8 — 2026-11-30 — tray'da til tanlash (5 til), "Ilova haqida".
### 1.0.7 — 2026-11-30 — tray'da versiya holati (joriy / yangisi bor / majburiy).
### 1.0.6 — 2026-11-28 — DK-LIM-1 (kompyuterdagi hisoblar limiti).
### 1.0.5 — 2026-11-28 — `device_account_limit` xato katalogi.
### 1.0.4 — 2026-11-28 — audit P1: brauzer chaqiruvchisi tekshiruvi, WPAD yo'q, pipe SYSTEM egasi, ProgramData himoyasi, RDP aniqlash.
### 1.0.2–1.0.3 — 2026-11-28 — MSI codepage, `RemoveExistingProducts 1401`, Microsoft imzoli modullar begona emas.
### 1.0.1 — 2026-11-27 — EK zanjiri NV oraliqlari, to'liq inventar, sabab kodlari (DK-*), proksi.
### 1.0.0 — 2026-11-27 — ObOvozSvc xizmati (LocalSystem) + tray, xom TPM2 qatlami, per-machine MSI, shifrlangan holat.
