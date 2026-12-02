# macOS: server sessiyasiga savollar

Format: kontekst, aniq savol, tavsiya. Javob kelgan savollar pastda "Hal qilingan" bo'limida.

## Ochiq savollar (2026-12-02, 0-bosqich)

### S1. `GET /config` qayta imzolanganda `seq` oshadimi?
- **Kontekst:** PROTOCOL §2.7.5 bo'yicha ilova ONLINE holatda `expires_at - now < 3 soat` bo'lsa `GET /config` qiladi (0-bosqichda amalga oshirildi). CRYPTO §8.2: "kichik yoki teng `seq` rad, faqat bayt-bayt bir xil bo'lsa jim qabul". Agar server muddatni uzaytirib, `seq` ni o'zgartirmasdan qayta imzolasa, `expires_at`/`issued_at` boshqa bo'ladi va mijoz uni `stale_seq` deb rad etadi. Natijada config muddati tugaydi va ilova eng qattiq standartga qaytadi.
- **Savol:** Server `config` hujjatini qayta imzolaganda (muddat yangilansa) `seq` ni oshiradimi?
- **Tavsiya:** Ha, har qayta imzolashda `seq` oshsin (spec o'zgarmaydi). Agar server buni qilmasa, spec'ga "teng `seq` + yangiroq `expires_at` + bir xil `settings` = qabul" qoidasini qo'shish kerak bo'ladi. Mijoz hozir spec bo'yicha ishlaydi va test bilan qoplangan.

### S2. Protokol v2 (CONFORMANCE V20–V26) macOS relizi uchun shartmi?
- **Kontekst:** CONFORMANCE §0: "barcha SHART qatorlar yashil, v1 va v2 parallel". macOS ilovasi hozir faqat v1 (SPEC-QOSHIMCHA §7 band 5). X25519 sessiya, kcert va imzolangan `/time` amalga oshirilmagan. P04 qatorida (CONFORMANCE) "macOS v1: faqat E07" deyilgan, lekin bu `apple_se` qo'shilishidan oldin yozilgan.
- **Savol:** macOS 1.x relizi uchun v2 majburiymi yoki macOS uchun v1-only istisno (CONFORMANCE/P04 da yozma) qo'yiladimi? Server `desktop.protocol.min_version` qachon 2 ga o'tadi?
- **Tavsiya:** macOS 1.x uchun v1-only istisnoni yozma qayd eting (server `min_version = 1` da qoladi). v2 alohida bosqich sifatida (2-bosqichdan keyin) rejalashtirilsin. Aks holda reliz V20–V26 ni amalga oshirmaguncha bloklanadi.

### S3. Dev serverda `desktop.consent.mode` qiymati
- **Kontekst:** Egasi qarori bo'yicha ilovada oyna yo'q, shu sababli macOS `register/begin` da `consent` maydonini yubormaydi (E-CONSENT-4 mos). Agar server `app_short`/`app_full` rejimida bo'lsa, E-CONSENT-3 bo'yicha `bad_schema $.consent` rad etiladi.
- **Savol:** Dev va prod'da `desktop.consent.mode` qanday (`site`/`off`)? macOS uchun `site`/`off` majburiyligini spec'ga istisno sifatida yozamizmi?
- **Tavsiya:** macOS uchun `site` (rozilik saytda), CONFORMANCE E-CONSENT-3 ga "macOS: faqat site/off" izohi.

### S4. `apple_attest_invalid` + `reason = bundle_version`
- **Kontekst:** APPLE.md §8: barcha `apple_attest_invalid` = `restart_registration`. `bundle_version` (ilova versiyasi `min_bundle_version` dan past) kalitni almashtirish bilan tuzalmaydi. Ilova hozir spec bo'yicha 3 urinishdan keyin `UNSUPPORTED` ga o'tadi (har urinish 5 daqiqalik pol bilan, kunlik kvota yeyiladi).
- **Savol:** `bundle_version` uchun ilova harakati `update` (holat "Yangilash kerak", qayta urinishsiz) bo'lishi kerakmi?
- **Tavsiya:** Ha. Spec §8 ga `reason = bundle_version` uchun `update_required` istisnosini qo'shing. Tasdiq kelguncha ilova spec'dagidek ishlaydi.

### S5. Quick tunnel uchun SPKI pinlar
- **Kontekst:** Server javobi (MAC-JAVOBLAR §12): "quick tunnel manzili uchun SPKI pin qo'ymang: sertifikat aylanadi". PROTOCOL §2.4 band 6 va `check-bootstrap.py` esa https `alt_bases` uchun kamida 1 pinni talab qiladi. Hozirgi `bootstrap.dev.json` dagi pinlar oraliq va ildiz CA SPKI (leaf emas). `--selfcheck` 2026-12-02 da tunnelga ilova transporti orqali pin bilan muvaffaqiyatli ulandi (HTTP 200).
- **Savol:** CA (oraliq+ildiz) pinlarini qoldiramizmi? Spec'da pinsiz https `alt_bases` ruxsat etilmaydi.
- **Tavsiya:** CA pinlari qolsin (spec'ga mos, leaf aylanishiga chidamli). Cloudflare CA zanjiri o'zgarsa bootstrap yangilanadi. Nomli tunnelga o'tilganda yangi pinlar beriladi.

## Server tomoniga eslatma (savol emas)
- `desktop_versions` ga `macos/arm64/stable` (1.1.8) qatori 1-bosqichdan oldin kerak (usiz `os_unsupported`). Mac 1-bosqichga yetganda alohida xabar beriladi.

## Hal qilingan

- **macOS 15 uchun App Attest'siz tur (2026-12-02):** qabul qilinmaydi, spec o'zgarmaydi ((b) varianti). macOS < 27 da ilova `UNSUPPORTED` holatini ko'rsatadi va ro'yxat so'rovi yubormaydi (Preflight.gate, Stage0Tests).
- **Dev panel:** `apple_se = allow`, Team `V845339WXU`, RP ID `V845339WXU.uz.openbudget.desktop`, `environment = development`, `min_os = 27.0`; Apple moduli ulangan (APPLE.md 3-qator yangilandi).
- **Tekshiruv tartibi:** server spec bo'yicha; `bad_canonical`/`bad_schema` transport/sxema bosqichi (APPLE.md §4.2 ga izoh qo'shildi).
