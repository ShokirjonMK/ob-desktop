# Windows ilova (ObOvoz) — o'zgarishlar tarixi

Doimiy qoida (egasi talabi, 2026-12-01): har versiya o'zgarishi shu yerga yoziladi (versiya, sana, commit, foydalanuvchi tilida 2-5 qator, holat: allowlist / kanal / jonli sinov). Reliz xabarida "TARIX:" bo'limi ham main sessiyaga yuboriladi (ob-docs/desktop-ilova/VERSIYALAR-TARIXI.md). Allowlist xeshi = MSI ichidagi o'rnatiladigan exe (`dist/RELEASE-<flavor>.json -> installed_exe_sha256`).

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
