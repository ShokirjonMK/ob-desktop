# macOS: server sessiyasiga savollar

Format: kontekst, aniq savol, tavsiya. Javob kelgan savollar pastda "Hal qilingan" bo'limida.

## Ochiq savollar (2026-12-02, MAC-JAVOBLAR-2 dan keyin)

### S6. Ro'yxatdan oldingi xato uchun Diagnostika
- **Kontekst:** MAC-JAVOBLAR-2 §4: `apple_attest_invalid` (bundle_version'dan boshqa) = "xato holati va Diagnostika". `POST /api/desktop/v1/diag` imzolangan qurilma so'rovi (`device_id` + DSK) va config'dagi `diag_pubkey` talab qiladi. Attestatsiya `register/finish` da rad etilganda qurilma ro'yxatda yo'q, config yo'q — diagnostikani serverga yuborib bo'lmaydi.
- **Savol:** Ro'yxatdan oldingi xatolar uchun imzosiz (rate-limit bilan) diagnostika kanali bormi yoki rejalashtirilganmi?
- **Tavsiya:** Hozircha yo'q deb hisoblaymiz: ilova sabab kodini menyu holat qatorida ko'rsatadi (`apple_attest_invalid:<reason>`, DK-MAC-1/2) va mahalliy diagnostika yozuviga (`recentErrors`) qo'shadi; foydalanuvchi qo'llab-quvvatlashga shu kodni aytadi. Kanal kerak bo'lsa spec'ga alohida band.

### S7. Config'da `settings.consent` yo'q bo'lsa
- **Kontekst:** server-docs.json va PROTOCOL §2.5: `settings.consent` yo'q = `app_full`. MAC-JAVOBLAR-2 §3: standart `site`. Ilova spec bo'yicha ishlaydi: config'da consent bo'lmasa (ro'yxatdan keyin) ommaviy `GET /consent` dan rejim va matnni olib, `app_*` bo'lsagina so'raydi.
- **Savol:** Server imzolangan config'ga `settings.consent {mode, version}` ni har doim qo'yadimi?
- **Tavsiya:** Ha, har doim (shunda ilova ommaviy endpointga qo'shimcha murojaat qilmaydi va eski "yo'q = app_full" qoidasi ishga tushmaydi).

### S8. docs/14 `DK-CFG-2` matni
- **Kontekst:** docs/14 da `DK-CFG-2` = "ilovada oyna yo'q, rozilik saytda". Endi macOS `app_short`/`app_full` da rozilik oynasini ko'rsatadi; menyu matni: "Rozilik kerak: oynada matnni o'qib, «Roziman» tugmasini bosing" (5 tilda).
- **Savol:** docs/14 dagi `DK-CFG-2` ta'rifi va 5 tildagi matnni yangilaysizmi (desktop-app/docs asosiy sessiya sohasi)?
- **Tavsiya:** Ta'rif: "rozilik kutilmoqda (app_short/app_full)", matn: yuqoridagi.

## Server tomoniga eslatma (savol emas)
- `desktop_versions` ga `macos/arm64/stable` (1.1.8) qatori 1-bosqichdan oldin kerak (usiz `os_unsupported`). Mac 1-bosqichga yetganda alohida xabar beriladi.

## Hal qilingan

- **S1 config `seq` (MAC-JAVOBLAR-2 §1):** server `seq` ni faqat settings o'zgarganda oshiradi. CRYPTO §8.2 tuzatildi (teng seq + bir xil settings + kattaroq issued_at = qabul; farqli settings = `seq_conflict` + jurnal), vektor `config-seq.json` (V28), macOS amalga oshirdi.
- **S2 protokol v2:** shart emas, macOS v1 da chiqadi; `hb_ack.proto_warn` menyuda ko'rsatiladi.
- **S3 consent:** dev va prod `site`; ilova config/ommaviy endpoint bo'yicha site/app_short/app_full/off ni qo'llaydi, versiya oshsa qayta so'raydi.
- **S4 bundle_version:** "Yangilash kerak" (DK-VER-1), qayta urinish yo'q; boshqa sabablar terminal xato holati. CFBundleVersion monotonligi `check-release.py` + `RELEASED-BUILDS.txt` bilan.
- **S5 pinlar:** WE1 + GTS Root R4 qoladi; nomli tunnelda `set_dev_base.py --accept-new-pins` kamida 2 ta ildiz (`--root`) talab qiladi.
- **macOS 15 uchun App Attest'siz tur (2026-12-02):** qabul qilinmaydi, spec o'zgarmaydi ((b) varianti). macOS < 27 da ilova `UNSUPPORTED` holatini ko'rsatadi va ro'yxat so'rovi yubormaydi (Preflight.gate, Stage0Tests).
- **Dev panel:** `apple_se = allow`, Team `V845339WXU`, RP ID `V845339WXU.uz.openbudget.desktop`, `environment = development`, `min_os = 27.0`; Apple moduli ulangan (APPLE.md 3-qator yangilandi).
- **Tekshiruv tartibi:** server spec bo'yicha; `bad_canonical`/`bad_schema` transport/sxema bosqichi (APPLE.md §4.2 ga izoh qo'shildi).
