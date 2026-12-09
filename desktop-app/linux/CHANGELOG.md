# Linux ilova (ob-companion) — o'zgarishlar tarixi

Doimiy qoida (egasi talabi, 2026-12-01): har versiya o'zgarishi shu yerga yoziladi (versiya, sana, commit, foydalanuvchi tilida 2-5 qator, holat). Windows `desktop-app/windows/CHANGELOG.md` va macOS `desktop-app/macos/CHANGELOG.md` shakli bilan bir xil.
Holat belgilari: **Testlar** = `scripts/test.sh` (fmt, clippy, unit + spec vektorlari, swtpm, E2E: ilova + mock server + swtpm, Docker). **Jonli** = haqiqiy server bilan sinov. **Allowlist** = server ruxsat ro'yxatida binar xeshi.
Hashlar `git log -- desktop-app/linux` dan. Fayl 1.0.7 da yaratildi; oldingi qatorlar git tarixidan qisqa tiklangan.

### 1.0.8 — 2026-12-04 (commit egasi ruxsatini kutadi; asos da336937, 1.0.7 ustiga)
- **Zaxira manzilga o'tish tuzatildi:** demo server o'chganda nginx `502` qaytaradi (Cloudflare 52x emas) va ilova asosiy manzilda qotib qolardi. Endi `Retry-After`'siz 502/504 ham transport xatosi: ketma-ket 2 tasidan keyin zaxira manzilga o'tadi (spec S9, PROTOCOL §2.4 6-band).
- `503` va `Retry-After`'li 502/504 (server ataylab "keyinroq" deydi) avvalgidek: ilova shu manzilda kutadi. Sanash `time`, ro'yxat, `config` so'rovlari va WebSocket ulanishida bir xil.
- **Config yangilanishi tuzatildi (CRYPTO §8.2, V28):** server config'ni `seq` ni o'zgartirmay yangi muddat bilan qayta imzolaganda Linux uni rad etardi (faqat bayt-bayt bir xilini qabul qilardi) va config muddati o'tib ketardi. Endi bir xil sozlamalar + yangiroq `issued_at` = qabul; bir xil `seq` da boshqa sozlamalar = rad (`seq_conflict`, jurnalda).
- Holat: Testlar ✅, Allowlist ❌, Jonli ❌.

### 1.0.7 — 2026-12-04 (commit egasi ruxsatini kutadi; asos da336937)
- **Demo domen:** asosiy paket endi `https://demo.openbudget.uz` ga ulanadi (Let's Encrypt). Pinlar sertifikatning o'ziga emas, ildiz/oraliq kalitlariga (ISRG Root X2, X1, Root YE, YE2): sertifikat avtomatik yangilanganda ilova uzilmaydi.
- **Zaxira manzil (alt_bases):** asosiy manzilga ketma-ket 2 marta ulanib bo'lmasa ilova Cloudflare tunneliga o'tadi (vaqtincha), keyin yana navbat bilan sinaydi (PROTOCOL §2.4 6-band, Windows 1.0.22 bilan bir xil).
- **Pin tekshiruvi tuzatildi:** endi pin tekshirilgan zanjirdagi istalgan kalitga, ishonch omboridagi ildizga ham mos kelishi mumkin (avval faqat server yuborgan sertifikatlar — ildiz pini hech qachon ishlamasdi).
- TLS prod darajasida (http, o'z-imzoli sertifikat, pinsiz ulanish yo'q); kalitlar hozircha dev to'plami. LAN paketi (`-lan`) o'zgarmagan.
- Holat: Testlar ✅, Allowlist ❌, Jonli ❌ (demo domen hali ochilmagan).

### 1.0.6 — 2026-11-30 (19bd60f3)
- Ilova o'zgartirilgan bo'lsa (`integrity_fail`, paketdagi `binary.sha256` manifesti) va brauzer debug rejimida ochilgan bo'lsa (`browser_debug`) serverga xabar beradi; hukm serverda.
- Holat: Testlar ✅ (102 E2E), distro sinovi ✅.

### 1.0.5 — 2026-11-30 (d54b5a93)
- Windows 1.0.16 bilan tenglik: "kuting" matni, server rad etganda to'g'ri kutish, config muddatidan oldin yangilanadi, ovoz qayta yuboriladi.
- Holat: Testlar ✅ (96 E2E).

### 1.0.4 — 2026-11-30 (e71684b0)
- Mahalliy portdan faqat brauzer foydalanadi; ro'yxat rad etilsa 5 daqiqa kutish; menyuda versiya, til, "Ilova haqida"; proksi; DK sabab kodlari.
- Holat: Testlar ✅, distro sinovi 4/4 ✅.

### 1.0.3 — 2026-11-28 (d650463b)
- "Bu kompyuterga hisoblar limiti" (`device_account_limit`) xabari.

### 1.0.2 — 2026-11-28 (98608c96)
- Audit tuzatmalari: release'da TPM simulyatoriga ulanib bo'lmaydi, faqat `/dev/tpmrm0` + setgid `tss`; server protokolni rad etsa "yangilang".

### 1.0.1 — 2026-11-28 (395921b5)
- TPM EK zanjiri NV oraliq sertifikatlari bilan; Rocky/Alma `rhel` deb ko'rsatiladi.

### 1.0.0 — 2026-11-27 (eead66c8)
- Birinchi Linux ilovasi: Rust, faqat tray, TPM 2.0 bilan ro'yxat, tasodifiy mahalliy port, `obvote://`, deb/rpm, LAN build.
