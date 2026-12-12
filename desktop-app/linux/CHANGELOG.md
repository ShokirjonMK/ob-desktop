# Linux ilova (ob-companion) — o'zgarishlar tarixi

Doimiy qoida (egasi talabi, 2026-12-01): har versiya o'zgarishi shu yerga yoziladi (versiya, sana, commit, foydalanuvchi tilida 2-5 qator, holat). Windows `desktop-app/windows/CHANGELOG.md` va macOS `desktop-app/macos/CHANGELOG.md` shakli bilan bir xil.
Holat belgilari: **Testlar** = `scripts/test.sh` (fmt, clippy, unit + spec vektorlari, swtpm, E2E: ilova + mock server + swtpm, Docker). **Jonli** = haqiqiy server bilan sinov. **Allowlist** = server ruxsat ro'yxatida binar xeshi.
Hashlar `git log -- desktop-app/linux` dan. Fayl 1.0.7 da yaratildi; oldingi qatorlar git tarixidan qisqa tiklangan.

### 1.0.11 — 2026-12-12 (tarmoq `fix/linux-1011`, asos f1bedaac, 1.0.10 ustiga; review tuzatmalari H1, H2, M1-M3, L1-L4)
- **Production reliz himoyasi (H1):** `OB_PROD_FINAL=1` bilan yig'ilganda dastur ichidagi kalitlar tekshiriladi: dev/test kalit (`-dev`, `MKdev-`), DEV yangilanish imzo kaliti yoki spec test-vektorlaridagi istalgan kalit (baytlari bo'yicha) bo'lsa build to'xtaydi. Oddiy build ishlaydi, lekin "DEMO build" deb ogohlantiradi. Prod kalitlari hali yo'q: hozirgi paketlar demo.
- **Ro'yxatda TPM yuklash jurnali yuboriladi (H2):** Windows kabi `register/finish.tcg_log` (gzip + base64url, 256 KiB / 96 KiB chegaralari). Kernel jurnalini faqat root o'qiy olgani uchun yangi `ob-companion-tcglog.service` uni har yuklanishda `/run/ob-companion/tcg-log.bin` ga ko'chiradi. Jurnal bo'lmasa ro'yxat usiz davom etadi.
- **OS ro'yxati tuzatildi (M1):** Mint, Pop!_OS, Zorin, elementary endi `ubuntu` qatoriga **asos Ubuntu versiyasi** bilan tushadi (Mint 22.1 -> 24.04). Fedora `rhel` deb ko'rsatilmaydi: panelda `fedora` qatori kerak (README).
- **Yangilash xavfsizroq (M2, M3, L1, L2):** root yordamchi drop box'dagi begona fayllarni o'chiradi, har foydalanuvchiga bitta ish va hajm chegarasi, ekrandagi foydalanuvchining ishi birinchi; KRL'ni o'zi saqlaydi va bekor qilingan kalitni rad etadi; `dpkg -i` dan oldin paket nomi, versiyasi va bog'liqliklarini tekshiradi (`upd_pkg_mismatch`, `upd_deps`). LAN paketining nomi endi `ob-companion-lan`. rpm'da setgid `tss` paketning o'zida.
- Holat: Testlar ✅ (test.sh 2026-12-12: fmt, clippy 3 xil feature, unit + vektorlar V27, `OB_PROD_FINAL=1` demo config'ni 5 sabab bilan rad etdi, E2E 155/155 shu jumladan yangi W, U8, U9), Allowlist ❌, Jonli ❌ (haqiqiy TPM jurnali va haqiqiy server bilan sinalmagan; rpm qismi faqat metadata tekshiruvi).

### 1.0.10 — 2026-12-09 (commit 2026-12-11: dae06c3a + f7582d12; asos da336937, 1.0.9 ustiga)
- **Ilova o'zi yangilanadi:** server yangi versiya taklif qilsa (panel: rollout foizi, to'xtatish, majburiylik) ilova uni 6 soatda bir tekshiradi, bir martalik havoladan yuklaydi, tekshiradi va o'rnatadi (Ubuntu/Debian/Kali: `dpkg -i`, RHEL: `rpm -U`). Ovoz berish so'rovi ochiq bo'lsa o'rnatmaydi. Birinchi marta o'rnatish uchun hozirgi (1.0.9) o'rnatilgan kompyuterlar paketni qo'lda yangilashi kerak: 1.0.9 da yangilovchi yo'q.
- **Menyuda "Yangilanishni tekshirish" va "Yangilash: X" tugmalari** (5 til). Jarayon (tekshirilmoqda, yuklanmoqda, o'rnatilmoqda) va xato kodi (`E-UP-1..5`, `upd_*`) menyuda ko'rinadi; terminalda `ob-companion update check|apply`. Natija serverga `update/report` bilan yuboriladi.
- **Xavfsizlik (CRYPTO-v2 §12):** manifest oflayn `rel` kaliti bilan imzolangan (ROOT -> kcert -> manifest), oyna, platforma, versiya pasaytirish taqiqi, SHA-256 va hajm, paketning o'z OpenPGP imzosi (deb: `_gpgobv`, rpm: `RSAHEADER`) dasturga qotirilgan kalit bilan, imzolovchi manifestdagi `signers[]` va dastur pinlarida bo'lishi shart. O'rnatuvchi root yordamchi (`ob-companion update-apply`, systemd `ob-companion-update.path`) foydalanuvchiga ishonmaydi: hammasini qayta tekshiradi va tekshirilgan baytlarni root-only faylga yozib o'rnatadi. Imzo uchun `gpg`/`rpm` kerak emas.
- **`update_required` tuzatildi:** serverning `update_required` freymi `min_version` <= bizning versiya bo'lsa (imzolangan manifest bo'yicha) ilovani "eskirgan" deb belgilamaydi, qayta ulanadi.
- Holat: Testlar (test.sh: unit + vektorlar V20/V26 + E2E U), Allowlist ❌, Jonli ❌ (haqiqiy serverdagi `update/check` bilan sinalmagan; paketlar dev GPG kaliti bilan imzolangan).

### 1.0.9 — 2026-12-09 (commit 2026-12-11: dae06c3a + f7582d12; asos da336937, 1.0.8 ustiga)
- **Boshqa Linux (Mint, Astra, Fedora, Rocky...) endi `os_unsupported` olmaydi:** ilova tizim nomini panel qatorlariga moslab yuboradi (Mint/Astra -> `debian`, Fedora/CentOS/Rocky/Alma -> `rhel`; `/etc/os-release` ning `ID` va `ID_LIKE` maydonlaridan). Tanib bo'lmasa `distro` umuman yuborilmaydi va serverning `*` qatori ishlaydi. **1.0.11 tuzatishi:** bu qator noto'g'ri edi: Mint `ID_LIKE=ubuntu` bo'lgani uchun `ubuntu` ga tushadi (versiyasi esa Mint'niki edi, shuning uchun `ubuntu:24.04` qatoriga mos kelmasdi), Fedora'da `ID_LIKE` da `rhel` yo'q va server uni `rhel` deb sanamaydi; 1.0.11 bo'limiga qarang.
- **Server manzili, kalitlar va pinlar endi dasturning ichida (audit L1):** `/etc/ob-companion/config.json` ni root tahrirlasa ham manzil, TLS pinlar, imzo kalitlari, `alt_bases` o'zgarmaydi; faqat til, kutish vaqti, backoff va proxy o'qiladi. Vaqtinchalik tunnel manzili olib tashlandi, faqat `demo.openbudget.uz`. (LAN/dev paketda fayl avvalgidek to'liq o'qiladi.)
- **TPM kerak bo'lmagan buyruqlar `tss` guruhini darhol tashlaydi (audit L2):** `status`, `lang`, `--version`, `--url`, `policy-sync`, `reset` (`--unregister`siz). Faqat ilovaning o'zi (va `reset --unregister`) TPM'ga kira oladi.
- **Reliz manifestida `min_version` bo'lmasa yoki buzuq bo'lsa xato (audit L3):** ilgari `0.0.0` deb olinardi (hamma versiya ruxsat). Endi fail-closed: manifest rad etiladi.
- **Eski imzolangan config'ni qayta yuborib bo'lmaydi (audit L4):** brauzer siyosati yordamchisi har doirada faqat eng yangi (`seq`, `issued_at`) config'ni oladi va ilgari qabul qilinganidan eskisini rad etadi (V28 qoidasi saqlangan: bir xil `seq` + yangiroq `issued_at` = qabul). Xotira: `/var/lib/ob-companion/policy-held.json` (root, 0600).
- Holat: Testlar (test.sh natijasi hisobotda), Allowlist ❌, Jonli ❌.

### 1.0.8 — 2026-12-04 (commit 2026-12-11: dae06c3a + f7582d12; asos da336937, 1.0.7 ustiga)
- **Zaxira manzilga o'tish tuzatildi:** demo server o'chganda nginx `502` qaytaradi (Cloudflare 52x emas) va ilova asosiy manzilda qotib qolardi. Endi `Retry-After`'siz 502/504 ham transport xatosi: ketma-ket 2 tasidan keyin zaxira manzilga o'tadi (spec S9, PROTOCOL §2.4 6-band).
- `503` va `Retry-After`'li 502/504 (server ataylab "keyinroq" deydi) avvalgidek: ilova shu manzilda kutadi. Sanash `time`, ro'yxat, `config` so'rovlari va WebSocket ulanishida bir xil.
- **Config yangilanishi tuzatildi (CRYPTO §8.2, V28):** server config'ni `seq` ni o'zgartirmay yangi muddat bilan qayta imzolaganda Linux uni rad etardi (faqat bayt-bayt bir xilini qabul qilardi) va config muddati o'tib ketardi. Endi bir xil sozlamalar + yangiroq `issued_at` = qabul; bir xil `seq` da boshqa sozlamalar = rad (`seq_conflict`, jurnalda).
- Holat: Testlar ✅, Allowlist ❌, Jonli ❌.

### 1.0.7 — 2026-12-04 (commit 2026-12-11: dae06c3a + f7582d12; asos da336937)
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
