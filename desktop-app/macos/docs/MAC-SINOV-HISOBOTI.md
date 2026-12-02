# Open Budjet macOS sinov hisoboti

Qurilma: Apple Silicon (Mac16,12), macOS 15.7.4, Xcode 26.2 (SDK 26.2), Swift 6.2.3. Versiya 1.1.8 (build 10).
Qurilma identifikatorlari va xom diagnostika hisobotga kiritilmadi.

## 2-sinov — 2026-12-02, asosiy repo (`ob-desktop`, kod 2c4ce59 ustida)

Avvalgi ish nusxasidagi 78e1d21 va 2c4ce59 commitlari asosiy `main` ga `--ff-only` bilan olib o‘tildi.

| Tekshiruv | Natija | Izoh |
|---|---|---|
| Lokal port (127.0.0.1:0) | O‘tdi | Shu terminalda bind/listen ishladi. Avvalgi EPERM sinov muhiti cheklovi bo‘lgan. |
| Swift sinovlari (`swift test`) | 224 tadan 223 o‘tdi, 0 yiqildi, 1 tashlab ketildi | Mock server testlarining hammasi o‘tdi. Tashlab ketilgani `testWriteGzipVectorsForPython` (faqat `OB_GZIP_OUT` berilganda ishlaydi). Kodga tuzatish kerak bo‘lmadi. |
| Python sinovlari | 18 tadan 18 o‘tdi | `check-bootstrap.py`, `check-release.py` testlari (`unittest`). |
| Linux Docker testlari | Bajarilmadi | Docker daemon (colima) ishlamayapti. Mac’dagi `swift test` shu yadroni qamradi. |
| XcodeGen + xcodebuild Debug | O‘tdi | `BUILD SUCCEEDED`, ad-hoc imzo. |
| xcodebuild Dev (OB_DEV) | O‘tdi | `BUILD SUCCEEDED`. Mahalliy nusxa `dist/local/ObOvoz.app` ga ko‘chirildi. |
| Imzo | Faqat mahalliy | Ad-hoc + hardened runtime, `codesign --verify --strict` OK. App Attest va keychain-access-groups entitlement’lari olib tashlangan: bu Mac’da `uz.openbudget.desktop` uchun macOS provisioning profili yo‘q. Gatekeeper (`spctl`) — rejected (kutilgan). |
| Ilovani ochish (`open`) | O‘tdi | Jarayon ishga tushdi. Menyu satrida qizil holat belgisi paydo bo‘ldi, ilova yopilganda yo‘qoldi (skrinshot bilan solishtirildi). |
| Menyuni ochish (belgini bosish) | O‘tdi (egasi qo‘lda) | Egasi menyu satridagi belgini bosdi: menyu ochildi, bandlar ko‘rindi. Terminaldan sintetik bosish Accessibility ruxsati yo‘qligi sababli o‘tmagan. Har bir band matni alohida tekshirilmadi. Menyu modeli (DK-OS-1 matni 5 tilda) unit testda o‘tgan. |
| `--selfcheck` | Kutilganidek yiqildi (chiqish kodi 1) | Apple Silicon, Secure Enclave, SE imzosi, SIP yoqilgan, VM/Rosetta yo‘q, LSUIElement, obvote sxemasi — OK. To‘siqlar: `app_attest_unsupported` (macOS 15), `keychain` (profil yo‘qligi sababli entitlement yo‘q), `server_unreachable` (selfcheck faqat LAN `base_url` ni tekshiradi). |
| Dev server tunneli | Javob berdi | `alt_bases` dagi https tunnel `/api/desktop/v1/time` ga HTTP 200 qaytardi. LAN manzil bu Mac’dan ochilmaydi. |
| Hisobni bog‘lash | Bloklangan | macOS 15 da App Attest yo‘q. Ilova kalit yaratishdan oldin to‘xtaydi va “macOS 27 kerak” deb ko‘rsatadi. Spec (`APPLE.md` Q1, CONFORMANCE E07) eski macOS uchun boshqa usul bermaydi. Savol: [SPEC-SAVOL.md](SPEC-SAVOL.md). |
| Test muhitida ovoz berish | Bloklangan | Ro‘yxatdan o‘tish bo‘lmagani sababli ovoz niyati yuborilmaydi. |
| Developer ID, notarizatsiya, .pkg | Bajarilmadi | Keychain’da faqat Apple Development / Apple Distribution sertifikatlari bor. Developer ID Application/Installer, macOS provisioning profili va `ob-notary` notarytool profili yo‘q. |
| P-01/05/14/19, login item, uninstall, tamper, diagnostika | Kutilmoqda | Ro‘yxatdan o‘tish va macOS 27 qurilma talab qilinadi. |

Mahalliy artefakt (TARQATILMAYDI, faqat shu Mac’da sinov uchun): `dist/local/ObOvoz-1.1.8-macOS-dev-local-UNSIGNED.zip`, 720 KB,
SHA-256 `80a215ff82b0f0a7deec6c514b68e9245e309c014af7317f15c323710084efda`. `dist/` gitga kirmaydi.

## 1-sinov — 2026-12-02, avvalgi ish nusxasi (tuzatish 78e1d21)

| Tekshiruv | Natija | Izoh |
|---|---|---|
| Swift sintaksisi | O‘tdi | ObMac va ObOvozApp uchun 15 ta fayl. |
| SwiftPM Dev | O‘tdi | ObCore, ObMac va ObOvozApp arm64 uchun kompilyatsiya qilindi. |
| Swift sinovlari | 142 o‘tdi, 82 yiqildi | 82 holatda mock server bind bosqichida EPERM oldi (sinov muhiti cheklovi; 2-sinovda hammasi o‘tdi). |
| Menyu modeli | O‘tdi | macOS 15 uchun DK-OS-1 va ovoz berish talabi besh tilda. |
| Python tekshiruvlari | O‘tdi | 18 ta test. |
| Haqiqiy menyu | Tasdiqlanmadi | LaunchServices -10827. |
