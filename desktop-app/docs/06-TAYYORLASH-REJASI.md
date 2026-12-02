# 06. Tayyorlash rejasi: kompyuter ilovasini yaratish

Sana: 2026-11-25. TADQIQOT/REJA. Belgilar: **[F]** tashqi manba, **[K]** repo, **[T]** taxmin. Mehnat taxminlari 01-hujjatdagi jadvalga mos.

## 1. Texnologiya variantlari

### 1.1. Qatlamlar

Ilova ikki qismdan iborat: (1) **yadro/agent** (fon xizmati: TPM, kanal, parametrlar, yangilash), (2) **kichik oyna** (UI: reg holati, "Ovoz berasizmi?", diagnostika). Yadro xavfsizlik uchun muhim; UI ikkinchi darajali.

### 1.2. Taqqoslash

| Variant | O'lcham/xotira | Xavfsizlik | TPM kutubxonasi | Kamchilik |
|---|---|---|---|---|
| **Rust yadro + Tauri UI** | Tauri hello-world ~3 MB; real ilovalar 12-18 MB (Linux deb 17, macOS dmg 18, Windows 12); xotira ~40-80 MB [F] tech-insider.org/tauri-vs-electron-2026 ; dev.to/gethopp/tauri-vs-electron-performance-bundle-size-and-the-real-trade-offs-1el4 ; pkgpulse.com/guides/electron-vs-tauri-2026 | xotira xavfsizligi (Rust), kichik hujum yuzasi | `tss-esapi` 7.7.0 (tpm2-tss ustida, MSRV 1.85; hujjatlarda Linux/macOS, Windows haqida ma'lumot yo'q) [F] docs.rs/crate/tss-esapi/7.7.0 ; Windows uchun `windows-rs` + CNG/PCP [T] | Windows TPM yo'li yetuk emas; UI tizim WebView'iga tayanadi (OS bo'yicha xulq farqi) |
| **Go yadro (+ Wails/native UI)** | Go ikkilik ~10-20 MB [T]; xotira kichik | xotira xavfsiz (GC), kichik hujum yuzasi | `google/go-attestation`: TPM 2.0, `NewAK`, `ActivateCredential` bor; EK sertifikati; Windows qo'llab-quvvatlashi Linuxdan kam yetuk; **macOS yo'q** [F] github.com/google/go-attestation ; sources.debian.org/.../0.5.1-2/README.md ; `go-tpm-tools` v0.4.8 (2026-03-13) [F] pkg.go.dev/github.com/google/go-tpm-tools ; fork smallstep/go-attestation [F] | go-attestation rasmiy Google mahsuloti emas; oxirgi push 2024-11 (ecosyste.ms) => qo'llab-quvvatlash xavfi; fork kerak bo'lishi mumkin |
| **C# / .NET** | self-contained ~60-80 MB [T] (NativeAOT kichikroq) | boshqariladigan xotira | `Microsoft.TSS` (TSS.MSR) NuGet 2.1.1, cross-platform, TPM 2.0 buyruqlar [F] nuget.org/packages/microsoft.tss ; CNG PCP `System.Security.Cryptography` orqali [T, manba topilmadi] | macOS/Linux UI (MAUI/Avalonia) murakkab; Windows'da eng yaxshi, boshqa OS'da past |
| **Electron** | o'rnatuvchi ~85 MB (hello-world), real ilovalar 201-290 MB; xotira 150-400 MB [F] (yuqoridagi manbalar) | katta hujum yuzasi (Chromium+Node) | TPM uchun native modul kerak (node-addon) | og'ir, yangilanishlar ko'p, xavfsizlik yuzasi katta: **tavsiya etilmaydi** |
| **Swift (macOS) alohida** | kichik | Secure Enclave `CryptoKit.SecureEnclave.P256` (faqat P-256) [F] developer.apple.com/forums/thread/824947 | App Attest macOS 27+ qo'llab-quvvatlanadi, faqat asosiy ilova bundle'ida (extension/daemon'da emas) [F] developer.apple.com/videos/play/wwdc2026/201 ; developer.apple.com/forums/thread/831492 | faqat macOS |

### 1.3. Tavsiya

**Rust yadro + Tauri UI** (3 OS uchun bitta kod bazasi, kichik hajm, xotira xavfsizligi), Windows uchun TPM bilan `windows-rs` (TBS/CNG-PCP) va Linux uchun `tss-esapi`; macOS uchun Swift modul (Secure Enclave + App Attest) Rust'ga FFI orqali. **Muqobil:** Go yadro, agar jamoada Go tajribasi kuchli bo'lsa (go-attestation Linux/Windows uchun tayyor, lekin qo'llab-quvvatlash xavfini hisobga olib forklash). Qaror 2-4 haftalik PoC'dan keyin (Windows'da EK sertifikati + ActivateCredential + Quote ishlashi har ikki stack'da sinaladi).

Gateway (server): **Go** (WebSocket/epoll tajribasi, Centrifugo o'lchovlari Go'da [F]), PHP monolitga integratsiya REST/Redis orqali; attestatsiya tekshiruvchisi (EK zanjiri, quote) gateway yoki alohida Go servisida (go-attestation/go-tpm kutubxonalari server tomonida platformadan mustaqil) [T].

## 2. Epiklar va vazifalar (qabul mezonlari bilan)

| Epik | Vazifa | Qabul mezoni |
|---|---|---|
| **E0 PoC** (3-4 hafta) | Windows: EK public + sertifikat o'qish, AK, ActivateCredential, Quote; Linux: tpm2-tss; 10-20 xil real kompyuter namunasi bo'yicha EK sertifikati mavjudligi statistikasi | hisobot: nechta modelda EK sertifikati bor/yo'q, ActivateCredential ishlaydi; stack tanlandi |
| **E1 Yadro** | konfiguratsiya, log (PII siz), mahalliy server, kanal mijozi (backoff+jitter), yangilash mijozi | kanal 24 soat uzilib-ulanishsiz ishlaydi; reconnect jitter testi |
| **E2 Windows** | TBS/PCP, EK/AK, MSIX+MSI, xizmat/foydalanuvchi sessiyasi, Windows Hello tasdig'i | Windows 10/11 (TPM 2.0), reg va ovoz ack ishlaydi; TPM'siz holat aniq xabar bilan |
| **E3 macOS** | Secure Enclave, Keychain, notarizatsiya, Intel+Apple Silicon universal | notarizatsiyadan o'tgan; reg `desktop_soft`; Touch ID tasdig'i |
| **E4 Linux** | tpm2-tss, deb/rpm/AppImage, `tss` guruhi yo'riqnomasi | Ubuntu LTS, Debian, Fedora'da reg |
| **E5 Attestatsiya** | server tekshiruvchi: EK zanjir, ishlab chiqaruvchi CA allowlist (panel), credential activation, quote/PCR siyosati, VM aniqlash | emulyator (swtpm) rad etiladi; haqiqiy TPM qabul; allowlist paneldan yangilanadi |
| **E6 Mahalliy protokol** | WS 127.0.0.1, Origin/Host/token, port tanlash, sayt JS SDK, deep link | Chrome/Edge/Firefox'da avto-juftlash; Safari'da deep link + kod; noma'lum Origin rad |
| **E7 Gateway** | wss kanal, presence (Redis), nonce, drain, kuzatuv (Prometheus), kill/revoke buyruqlari | 250 k ulanish/tugun yuklama sinovida; uzilishdan keyin presence TTL ichida o'chadi |
| **E8 PHP integratsiya** | `DeviceRegistry` desktop kanali, migratsiya, `VotePaths` ack sharti, `VoteChannelPolicy` yangi rejim, `DeviceGuard` presence, `vote:audit` desktop tekshiruvi | e2e: ack yo'q = ovoz yo'q; presence yo'q = ovoz yo'q; limit 5 ishlaydi |
| **E9 Panel** | sozlamalar, qurilmalar ro'yxati, bekor qilish, kill-switch, statistika; qo'llanma yangilanishi | har sozlama auditli; yumshatish faqat superadmin |
| **E10 Sayt front** | desktop holati, o'rnatish ko'rsatmasi, kod/deep link, 5 til matnlari | holatlar: offline/unpaired/ready; ekran o'quvchi |
| **E11 Tarqatish** | imzolash konveyeri, reproduktiv build, yangilash serveri (imzolangan manifest), rasmiy sayt sahifasi, hash | sertifikatsiz ilova ishlamaydi; manifest imzosi tekshiriladi |
| **E12 Test** | avtomatik (unit/integration), VM+TPM stend, e2e, yuklama (1 mln ulanish simulyatsiyasi), chaos (uzilish) | 7-bo'limdagi matritsa yashil |
| **E13 Xavfsizlik** | modellashtirish, ichki tekshiruv, tashqi pentest (ikki marta), bug bounty (pilotda) | kritik topilmalar yopilgan |
| **E14 Hujjat/qo'llab-quvvatlash** | fuqaro qo'llanmasi, IT admin hujjati, diagnostika, qo'ng'iroq markazi skriptlari | sinovdan o'tgan qo'llanma |

## 3. Tarqatish

| Mavzu | Qaror [T] / manba |
|---|---|
| Windows imzolash | Microsoft Artifact Signing ($9,99/oy) yoki OV/EV sertifikat ($150-700/yil); O'zbekiston tashkiloti uchun Artifact Signing mavjudligi tasdiqlanmagan: **OV/EV zaxira rejasi** [F] azure.microsoft.com/pricing/details/artifact-signing/ ; learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options |
| Sertifikat yangilash | muddat 460 kun (2026-03-01 dan) => yiliga ~1 marta yangilash jarayoni va kalendar [F] cabforum.org/2025/11/17/ballot-csc-31-maximum-validity-reduction |
| Paket turi | Windows: MSIX (Store) + MSI (korporativ); macOS: notarizatsiyalangan .dmg/.pkg; Linux: .deb, .rpm, AppImage (Flatpak 2-bosqich) |
| macOS | Apple Developer Program $99/yil, Developer ID + `notarytool` + staple [F] developer.apple.com/support/compare-memberships |
| Microsoft Store | individual hisob bepul (tanlangan bozorlarda), kompaniya to'lovi 2026-05'da olib tashlangan; O'zbekistonda mavjudligi tekshirilmagan [F] blogs.windows.com/windowsdeveloper/2026/05/07/... |
| Rasmiy sayt | `openbudget.uz/app` (HTTPS), har reliz uchun SHA-256 va imzo ko'rsatiladi; "faqat shu manzildan yuklang" ogohlantirishi |
| Yangilash | ilova `update/check` (imzolangan manifest, alohida imzo kaliti HSM); bosqichma-bosqich kohortalar; rollback taqiqi; `min_app_version` |
| Kalit boshqaruvi | imzo kaliti HSM; ikki kishilik tasdiq; rotatsiya rejasi |

## 4. Server tomonda qilinadigan ishlar (backend vazifalari)

1. **Migratsiya:** `vote_device_registry.channel` ga `windows|macos|linux`; `trust_level` ga `desktop_tpm|desktop_key|desktop_soft`; yangi jadvallar: `desktop_pairings` (hisob<->qurilma), `desktop_sessions` (ulanish jurnali), `desktop_ek_roots` (CA allowlist), `desktop_versions` (min versiya, manifest).
2. **Gateway servisi:** wss, challenge/auth, heartbeat, presence Redis, `vote_ack`, `revoke`, `update_required`, `bye`, metrikalar, drain.
3. **Attestatsiya tekshiruvchi:** EK zanjir tekshiruvi (CA allowlist, CRL/OCSP yoki yangilanadigan ro'yxat), credential activation, quote/PCR siyosati, VM belgilari.
4. **PHP:** `DeviceRegistry::registerDesktop`, `DesktopPairing`, `VotePaths` ack sharti, `DeviceGuard`/`DeviceGate` presence fakti, `VoteChannelPolicy` rejim `desktop_app`, `PhoneGate` bilan o'zaro tartib (telefon tasdig'i avval/keyin), `vote:audit` desktop qoidalari (ack yo'q ovoz).
5. **Sayt:** holat/so'rov endpointlari, sessiya<->qurilma bog'lash, kod yaratish.
6. **Panel:** yangi bo'lim "Kompyuter ilovasi" (ro'yxat, filtr, bekor, kill, statistika, CA allowlist, versiyalar) va sozlamalar tabi (`DeviceRegistryLimits` ga o'xshash `DesktopLimits`).
7. **Kuzatuv:** metrikalar (ulanishlar, reconnect tezligi, reg tezligi, offline sabablari), ogohlantirishlar.
8. **Testlar:** unit (imzo/nonce), integration (PG/Redis), e2e (ack yo'q => ovoz yo'q; uzilish => ovoz yo'q), yuklama.

## 5. Paneldan boshqariladigan sozlamalar (barcha limitlar paneldan)

| Kalit (shartli) | Standart | Izoh |
|---|---|---|
| `desktop.mode` | `off` -> pilotda `desktop_app` | kompyuterda ovoz rejimi: `web` / `app_qr` / `desktop_app` / `off` |
| `desktop.heartbeat_interval` | 30 s | 10-120 |
| `desktop.presence_ttl` | 75 s | >= 2 x heartbeat |
| `desktop.offline_grace` | 10 s | 0-60; 0 = qat'iy |
| `desktop.vote_ack_ttl` | 60 s | |
| `desktop.nonce_ttl` | 60 s | |
| `desktop.pair_code_ttl` | 300 s | |
| `desktop.trust.required` | `desktop_tpm` | minimal trust darajasi (past qiymat = yumshatish, superadmin) |
| `desktop.cap.<trust>` | tpm 5 / key 3 / soft 1 | trust bo'yicha ovoz kvotasi (mavjud `DeviceRegistryLimits` tuzilishiga mos [K]) |
| `desktop.drift.action` | `flag` / `quarantine` | hard parametr o'zgarsa |
| `desktop.vm.action` | `reject` | VM belgisi |
| `desktop.ek.roots` | ro'yxat | ishlab chiqaruvchi CA allowlist |
| `desktop.min_version` | reliz bo'yicha | eski ilova rad |
| `desktop.kill` | false | desktop kanalini darhol o'chirish |
| `desktop.reg.rate` | IP/ASN bo'yicha soatiga N | reg bo'roni |
| `desktop.reconnect.rate` | tugun bo'yicha handshake/s | himoya |
| `desktop.max_channels_per_account` | 1 | |
| `desktop.remote_session.action` | `flag` / `deny` | RDP signali |

Qoidalar: har bir yumshatish `critical` audit va faqat superadmin; saqlash step-up talab qiladi (mavjud uslub [K]); superadmin cheklovsiz ko'radi.

## 6. Test strategiyasi

| Daraja | Mazmun |
|---|---|
| Unit/integration | imzo formatlari, nonce, ack, presence mantiqi, registry |
| OS matritsasi | Windows 10 (TPM 2.0 / TPM yo'q), Windows 11, macOS 13-15 (Intel + Apple Silicon), Ubuntu LTS, Debian, Fedora |
| TPM matritsasi | Infineon, STM, Nuvoton diskret; Intel PTT, AMD fTPM; EK sertifikati bor/yo'q modellar (10-20 real kompyuter) |
| VM/emulyator | VMware, Hyper-V, VirtualBox, QEMU+swtpm: har biri **rad etilishi** kerak (yoki `desktop_soft`) |
| Brauzer matritsasi | Chrome, Edge, Firefox, Safari, Brave; LNA ruxsati berilgan/rad/korporativ blok; deep link |
| Tarmoq | NAT bo'sh turish, proksi, firewall, Wi-Fi uzilishi (chaos), 5 daqiqa uzilish |
| Yuklama | 1 mln ulanish simulyatsiyasi (k6/custom), reconnect bo'roni, gateway tuguni o'ldirish |
| Xavfsizlik | pentest (ilova, gateway, attestatsiya), fuzzing, supply chain tekshiruvi |
| Foydalanuvchi | keksa/nogiron foydalanuvchilar bilan UX sinov (10-20 kishi), ekran o'quvchi |

## 7. Pilot reja (bosqichma-bosqich)

| Bosqich | Muddat [T] | Kimlar | Mezon |
|---|---|---|---|
| P0 PoC | 3-4 hafta | ichki | EK sertifikati statistikasi, stack tanlandi |
| P1 Ichki alfa | 4 hafta | xodimlar (50-100) | reg/ovoz/uzilish ishlaydi |
| P2 Yopiq beta | 4-6 hafta | ko'ngillilar (1-5 ming), Windows | reg muvaffaqiyati >= 70 %, qo'llab-quvvatlash savollari ro'yxati |
| P3 Ochiq beta | 4 hafta | 50-100 ming (kompyuter ovozi ixtiyoriy) | gateway yuklama, qo'ng'iroq markazi, audit #1 natijalari yopilgan |
| P4 Ommaviy | mavsum | hamma | 5 % ssenariy sig'imi (3 gateway tugun), kill-switch tayyor |

Chiqish mezonlari: 0 kritik xavfsizlik topilmasi; EK allowlist 95 %+ haqiqiy kompyuterlarni qamrab oladi; reconnect bo'roni sinovi o'tdi.

## 8. Fuqaro uchun o'rnatish qo'llanmasi: sarlavhalar

1. Nima bu va nima uchun kerak (kompyuterdan ovoz berish uchun)
2. Tizim talablari (Windows 11 yoki TPM 2.0'li Windows 10, macOS, Linux)
3. Rasmiy manzildan yuklab olish (soxta ilovadan ehtiyot bo'ling, hash tekshirish)
4. O'rnatish (Windows / macOS / Linux, ekran suratlari)
5. SmartScreen/Gatekeeper ogohlantirishi chiqsa nima qilish
6. Birinchi ishga tushirish va rozilik (qanday ma'lumot o'qiladi, nima saqlanmaydi)
7. Kompyuterni ro'yxatdan o'tkazish (reg raqami)
8. Hisobga ulash (sayt kodi)
9. Ovoz berish (qadamma-qadam)
10. "Ilova onlayn emas" / ulanish uzildi: nima qilish
11. TPM yo'q yoki o'chirilgan: BIOS'da yoqish yoki telefon ilovasi
12. Oilada bir kompyuter: limit va qoidalar
13. Kompyuter almashtirilsa / Windows qayta o'rnatilsa
14. Ilovani o'chirish va ma'lumotni o'chirish
15. Muammolar va qo'llab-quvvatlash (diagnostika tugmasi)
16. Maxfiylik va xavfsizlik (OneID parolini ilova so'ramaydi)

Qo'shimcha: IT administratorlar uchun hujjat (domenlar, portlar, imzo, siyosatlar) va panel xodimlari uchun qo'llanma (paneldagi har o'zgarishda panel qo'llanmasi yangilanadi [M] qaror).

## 9. Egasi uchun qaror kutayotgan savollar

1. Kompyuter ilovasi **majburiy** (kompyuterdan ovoz faqat ilova bilan) yoki **ixtiyoriy** (veb attestatsiya yo'li ham qoladi)?
2. TPMsiz/Windows 10 eski kompyuterlar: rad etish yoki `desktop_soft` (kvota 1-2, qo'shimcha tasdiq)?
3. Telefon 2FA kompyuter ovozida ham majburiy qoladimi? (tavsiya: ha)
4. macOS va Linux: 1-relizda bormi yoki faqat Windows (MVP) va keyin?
5. Rezident (fon xizmati) yoki sessiya rejimi (ilova ovoz paytida ishga tushadi)? (tavsiya: sessiya)
6. Grace (uzilishda kechirim): 0 (qat'iy) yoki 10-15 s?
7. Bulut/VM'dan ovoz: umuman taqiqmi? (tavsiya: ha)
8. Kod imzolash: Microsoft Artifact Signing yoki OV/EV; yuridik shaxs hisobi kim nomida?
9. Tashqi pentest byudjeti ($20-60k) va bug bounty.
10. Qaysi yurist shaxsiy ma'lumot (EK/qurilma xeshi) rozilik matnini tasdiqlaydi?
11. Muddat: pilot qaysi mavsumga yetishi kerak (5-6 oy MVP, 8-10 oy to'liq)?

## Manbalar

- Texnologiyalar: https://github.com/google/go-attestation ; https://sources.debian.org/src/golang-github-google-go-attestation/0.5.1-2/README.md ; https://pkg.go.dev/github.com/google/go-tpm-tools ; https://github.com/smallstep/go-attestation ; https://docs.rs/crate/tss-esapi/7.7.0/source/Cargo.toml ; https://lib.rs/crates/tss-esapi ; https://www.nuget.org/packages/microsoft.tss ; https://github.com/microsoft/TSS.MSR
- Apple: https://developer.apple.com/forums/thread/824947 ; https://developer.apple.com/videos/play/wwdc2026/201 ; https://developer.apple.com/forums/thread/831492
- Tauri/Electron: https://tech-insider.org/tauri-vs-electron-2026/ ; https://dev.to/gethopp/tauri-vs-electron-performance-bundle-size-and-the-real-trade-offs-1el4 ; https://www.pkgpulse.com/guides/electron-vs-tauri-2026 ; https://betterstack.com/community/guides/scaling-nodejs/tauri-vs-electron-vs-deno-vs-electrobun/
- Imzolash: https://azure.microsoft.com/pricing/details/artifact-signing/ ; https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options ; https://cabforum.org/2025/11/17/ballot-csc-31-maximum-validity-reduction ; https://developer.apple.com/support/compare-memberships
- Repo [K]: `DeviceRegistryLimits.php`, `DeviceRegistry.php`, `VotePaths.php`, `VoteChannelPolicy.php`, `src/Modules/Vote/Phone/*`; panel qo'llanma qoidasi (memory).

## Taxminlar

1. Rust/Go ikkilik o'lchamlari, .NET self-contained hajmi: umumiy taxmin; Tauri/Electron raqamlari blog va vendor-yaqin manbalardan, standart benchmark emas.
2. `go-attestation` Windows/macOS yetukligi va oxirgi commit sanasi to'g'ridan-to'g'ri tekshirilmagan; `tss-esapi` Windows qo'llab-quvvatlashi hujjatda ko'rinmaydi.
3. CNG PCP orqali .NET'da attestatsiya yo'li uchun manba topilmadi.
4. Pilot muddatlari, mezonlar (70 % reg muvaffaqiyati): taxmin.
5. Sozlama nomlari/standartlari shartli; mavjud `DeviceRegistryLimits` tuzilishiga moslashtiriladi.
6. O'zbekistonda Artifact Signing / Microsoft Store mavjudligi tekshirilmagan.
