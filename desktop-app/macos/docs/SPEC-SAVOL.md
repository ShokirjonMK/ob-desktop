# macOS: server sessiyasiga savollar

Format: kontekst, aniq savol, tavsiya. Javob kelgan savollar pastda "Hal qilingan" bo'limida.

## Ochiq savollar

- **S10 Mac App Store: fingerprintsiz qurilma identifikatsiyasi (2026-12-04).**
  - Kontekst: joriy APPLE.md §4 identifikatsiyasi `serial_hash`/`uuid_hash`/`reg_input` ga tayanadi. Inventarda apparat seriyalari va MAC xeshlari bor. Bu App Store qoidalari (5.1.1, 5.1.2) va privacy talablariga zid bo'lishi xavfi yuqori. Store yig'masi (1.1.10) shu sababli fail-closed: serverga hech narsa yubormaydi.
  - Savol: Store kanali uchun quyidagilar qabul qilinadimi?
    - seriya, UUID va MAC xeshlarisiz ro'yxat shakli;
    - identifikatsiya App Attest kaliti va Secure Enclave DSK orqali;
    - qayta o'rnatishga chidamlilik Apple DeviceCheck 2-bit orqali;
    - `desktop.apple.validation_categories` ga 4 (va TestFlight uchun 2);
    - Store imzo siyosati;
    - `/version` Store qatori.
  - Tavsiya: [docs/APP-STORE.md](APP-STORE.md) §3 dagi (a)–(f). Spec va vektorlar server tomonidan yozilsin. Macos `AppStoreChannel.identityContractConfirmed` faqat shundan keyin `true` bo'ladi.

## Server tomoniga eslatma (savol emas)
- `desktop_versions` ga `macos/arm64/stable` qatori kerak. Demo 2026-12-04: `GET /version?platform=macos&arch=arm64&channel=stable&v=1.1.9|1.1.10` = **403 `os_unsupported`**, `/time` = 200. Qator: `min_version` <= 1.1.9, `latest` 1.1.10 (build 12), `force_update` false, `release_doc` `dk-rel-1-dev` bilan. sha256 imzolangan yig'madan keyin alohida beriladi.

## Hal qilingan

- **S9 edge 502/504 (2026-12-04, koordinator qarori):** spec'ga kirdi (PROTOCOL §2.4 band 6): 502/504 `Retry-After`'siz (sarlavha yoki tana `error.retry_after` > 0 yo'q; HTTP-sana = yo'q) = transport xatosi (`edge_unavailable`, DK-SRV-2): ketma-ket 2 ta = halqadagi keyingi pinlangan base. 503 va `Retry-After` bilan kelgan 502/504 o'zgarmaydi. Vektor `base.json` `transport_failure.retry_after_s` sinxron bilan keladi: `VectorTests` ikkala formatni qo'llaydi. macOS: `BaseRotation.isTransportFailure(status:retryAfterS:)`, `isEdgeUnavailable`, `Base113Tests`. WS upgrade'dagi 502 hozircha `ws_unavailable` (REST `/time` oldin keladi va halqani aylantiradi).
- **S6 ro'yxatdan oldingi diagnostika (2026-12-02):** imzosiz kanal YO'Q (hujum yuzasi). Server rad etilgan registratsiyani `desktop_events` jurnalida sabab kodi bilan saqlaydi. Ilova menyusida "Sabab kodini nusxalash": DK kodi, xato kodi, UTC vaqt, versiya (maxfiy qiymatsiz; `ObCore.ReasonCopy`, `ReasonCopyTests`).
- **S7 `settings.consent`:** server imzolangan config'ga doim qo'yadi (ConfigService). "Yo'q = `app_full`" faqat fail-closed zaxira; PROTOCOL §2.5 va server-docs.json tavsifi yangilandi.
- **S8 docs/14 `DK-CFG-2`:** rozilik qayerda olinishi panelga bog'liq (site / app_short, app_full / off); ta'rif va 5 tildagi matn yangilandi.
- **S1 config `seq` (MAC-JAVOBLAR-2 §1):** server `seq` ni faqat settings o'zgarganda oshiradi. CRYPTO §8.2 tuzatildi (teng seq + bir xil settings + kattaroq issued_at = qabul; farqli settings = `seq_conflict` + jurnal), vektor `config-seq.json` (V28), macOS amalga oshirdi.
- **S2 protokol v2:** shart emas, macOS v1 da chiqadi; `hb_ack.proto_warn` menyuda ko'rsatiladi.
- **S3 consent:** dev va prod `site`; ilova config/ommaviy endpoint bo'yicha site/app_short/app_full/off ni qo'llaydi, versiya oshsa qayta so'raydi.
- **S4 bundle_version:** "Yangilash kerak" (DK-VER-1), qayta urinish yo'q; boshqa sabablar terminal xato holati. CFBundleVersion monotonligi `check-release.py` + `RELEASED-BUILDS.txt` bilan.
- **S5 pinlar:** WE1 + GTS Root R4 qoladi; nomli tunnelda `set_dev_base.py --accept-new-pins` kamida 2 ta ildiz (`--root`) talab qiladi.
- **macOS 15 uchun App Attest'siz tur (2026-12-02):** qabul qilinmaydi, spec o'zgarmaydi ((b) varianti). macOS < 27 da ilova `UNSUPPORTED` holatini ko'rsatadi va ro'yxat so'rovi yubormaydi (Preflight.gate, Stage0Tests).
- **Dev panel:** `apple_se = allow`, Team `V845339WXU`, RP ID `V845339WXU.uz.openbudget.desktop`, `environment = development`, `min_os = 27.0`; Apple moduli ulangan (APPLE.md 3-qator yangilandi).
- **Tekshiruv tartibi:** server spec bo'yicha; `bad_canonical`/`bad_schema` transport/sxema bosqichi (APPLE.md §4.2 ga izoh qo'shildi).
