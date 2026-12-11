# Open Budget: macOS ilovasi (ObOvoz, Swift)

Versiya: **1.1.8** (W5 2-bosqich: tasdiq menyusida hisob oxiri `link_preview` orqali "Bu kompyuterni hisob …1234 ga ulaysizmi?", 2 s javob bermasa ko'rsatkichsiz, hisob oxiri hech qayerga yozilmaydi: `ob-docs/hisobot/2026-12-01-desktop-macos-118.md`; versiyalar tarixi: `CHANGELOG.md`; 1.1.7: server xavfsizlik tekshiruvi 2026-12-01: VM'dan ovoz yo'q inventari, Release/Dev sozlamalarining statik tekshiruvi, mahalliy port Origin/Host qattiqlashuvi, base probe, obvote:// havolasi menyuda tasdiqlanadi: `ob-docs/hisobot/2026-12-01-desktop-macos-117.md`; 1.1.6: obvote:// `b` tegi ishonchli manzillar to'plami bo'yicha, rad etilgan havola menyuda DK-LINK-1/2: `ob-docs/hisobot/2026-12-01-desktop-macos-116.md`; 1.1.5: dev bootstrap'ga haqiqiy `alt_bases` pinlari, `build-mac.sh` da `alt_bases` tekshiruvi, spec 3e721c6 vektorlari: `ob-docs/hisobot/2026-11-30-desktop-macos-115.md`; 1.1.4: zaxira manzillar halqasi spec bo'yicha, PROTOCOL §2.4 band 6: `ob-docs/hisobot/2026-11-30-desktop-macos-114.md`; 1.1.3: E-BASE-5 o'lik qulf tuzatmasi: `ob-docs/hisobot/2026-11-30-desktop-macos-113.md`; `project.yml` MARKETING_VERSION -> Info.plist; audit-2 tuzatishlari M1..M11: `ob-docs/hisobot/2026-11-30-desktop-macos-audit2.md`; 1.1.2 tayyorlik: `ob-docs/hisobot/2026-11-30-desktop-macos-112.md`).

Kompyuterdan ovoz faqat ilova orqali. macOS'da TPM yo'q: ishonch = **Apple Silicon + macOS 15+ (Store yig'masi 27+) + App Attest + `IOPlatformSerialNumber`/`IOPlatformUUID` xeshi (Store yig'masida seriya/UUID yo'q, DeviceCheck)**, imzo kaliti (DSK) = **Secure Enclave P-256** (ES256). Spetsifikatsiya: `desktop-app/spec` (asosan `APPLE.md`, `PROTOCOL.md` §4.4, `LOCAL-PORT.md`), nusxasi `spec/` (`scripts/sync-spec.sh`). Spec'ga taklif qilingan qo'shimchalar: `docs/SPEC-QOSHIMCHA.md`. Hisobot: `docs/HISOBOT-2026-11-27.md`.

Egasi qarorlari (kodda shunday): ilova o'rnatilgach **o'zi** serverda ro'yxatdan o'tadi; telefon bilan aloqa, saytga kod/kalit kiritish, rozilik oynasi, ovoz tasdiq oynasi, bildirishnoma **yo'q**. Ilovada faqat menyu satri belgisi (rangi = holat) va menyu: **Holat / Qayta ulash / Chiqish**. Holat saytda ko'rsatiladi. Release'da jurnal yo'q; muammo bo'lsa menyudan "Diagnostikani saqlash" (foydalanuvchi tanlagan faylga qisqa JSON: holat, DK kod, versiya, soat og'ishi, oxirgi xato kodlari; identifikator/kalit/manzil yo'q, serverga yuborilmaydi). Intel, VM, Rosetta, SIP o'chiq: ilova signal yuboradi, qarorni server (App Attest `aclBlob`, posture) qiladi; App Attest umuman yo'q bo'lsa (Intel, macOS < 27) serverga hech narsa yuborilmaydi.

## Tuzilma

```
macos/
  Package.swift                 SwiftPM: ObCore (+ macOS'da ObMac, ObOvozApp); Linux'da swift-crypto, Mac'da CryptoKit (hajm)
  Sources/ObCore/               platformadan mustaqil yadro (Linux'da quriladi va testlanadi, Swift 6 qat'iy concurrency)
    JSON.swift                  OB-CJ1 kanonik JSON + qat'iy parser (takror kalit, float, -0)
    Crypto.swift, Encoding.swift  SHA-256/HMAC/Ed25519/ES256, base64url (qat'iy), DeviceSigner interfeysi
    Inventory.swift             normalizatsiya, H-xesh, raw -> dk-inv-1, 22 komponent, fingerprint, drift
    Rules.swift                 reg_number, versiya/siyosat, Origin/Host, base_url qoidalari va almashtirish (§2.4)
    ServerDocs.swift            Ed25519 hujjatlar (config/offer/revoke/release), kalit halqasi + next_keys, xato katalogi
    Protocol.swift              hello/hb/intent/link freymlari, imzolangan so'rov, tamper (dk-tamper-1), apple_se bog'lovchilari,
                                soat, backoff + hb jitter, server anomaliya qoidalari (mock/vektor uchun)
    AppAttest.swift             qat'iy CBOR, App Attest attestatsiya/authData/assertion tahlili (o'z-tekshiruv), assertion tekshiruvi
    WebSocket.swift, LocalPort.swift  RFC 6455 freymlash, mahalliy port sessiyasi (Origin/Host/subprotocol, 2 KiB, 5 s hello, PNA)
    CallerPolicy.swift          P-01: mahalliy port chaqiruvchisi (brauzer Team ID/identifikator ro'yxati, fail-closed qaror, manbalar sharhda)
    Parity.swift                paritet 1.0.4-1.0.15 sof mantiq: RegistrationRefusal (P-17), VersionText/UpdatePage (P-09), LanguageChoice/AboutText (P-10),
                                RemoteSessions (P-05), AuthChallengePolicy (P-02), InstancePolicy/StalePolicy (P-14)
    AppState.swift              holat mashinasi, yopish kodlari siyosati, obvote://link URL qoidasi (LOCAL-PORT §8.3)
    Transport.swift, Engine.swift  dvigatel (actor): ro'yxat, WSS presence, vote_offer -> intent, link_claim, config/base/revoke
  Sources/ObMac/                FAQAT macOS (Mac'da Xcode bilan quriladi; bu yerda faqat sintaksis tekshiruvi)
    SecureEnclaveSigner.swift   CryptoKit SecureEnclave.P256.Signing (DSK), blob data-protection Keychain'da
    AppAttestService.swift      DCAppAttestService (generateKey / attestKey / generateAssertion), DCError xaritasi
    KeychainStore.swift         holat (data-protection Keychain, ThisDeviceOnly)
    MacSystem.swift             sysctl, IOKit, posture (hw.model, os, SIP csr_get_active_config, kern.hv_vmm_present, proc_translated)
    MacInventory.swift          IOKit/sysctl/SystemConfiguration/CoreGraphics/IOUSBHostDevice -> dk-inv-1 xom inventar
    TamperProbe.swift           debugger (P_TRACED), DYLD_*, SSH, masofaviy boshqaruv/avtomatlashtirish jarayonlari, dyld modullar,
                                SecStaticCode (Developer ID + Team), bin_sha256, PT_DENY_ATTACH
    MacNetwork.swift            URLSession + URLSessionWebSocketTask, SPKI pin (pinsiz zaxira yo'q), http faqat dev yig'mada
    CallerVerifier.swift        P-01: libproc soket jadvali -> PID/uid/yo'l, SecCode (dinamik) -> Team ID + identifikator (LocalCallerVerifier)
    LocalListener.swift         NWListener 127.0.0.1:0 (tasodifiy port) -> har ulanishda CallerPolicy (403 caller_*) -> ObCore.LocalPortSession
    StatusMenu.swift            NSStatusItem (rangli nuqta) + menyu: Holat (+DK kod), Keyingi urinish (4xx hold, M3), Versiya (P-09), Til (UserDefaults `lang`, P-10), Ilova haqida, Diagnostikani saqlash (M8), Qayta ulash,
                                Chiqish; 5 til (uz/oz/ru/en/kp); SMAppService.mainApp login item
    SystemEvents.swift          uyqudan uyg'onish (qayta ulanish) va tarmoq qaytishi (NWPathMonitor -> backoff'ni to'xtatish)
    BuildConfig.swift           bundle'dagi bootstrap.json (base_url, pinlar, dk-srv/dk-rel kalitlari), log siyosati
  Sources/ObOvozApp/main.swift  kirish nuqtasi (LSUIElement), obvote:// (kAEGetURL), --uninstall
  Tests/ObCoreTests/            spec vektorlari, birlik testlari, E2E (mock gateway bilan)
  tools/mock-gw/                FAQAT TEST: POSIX transport, soxta App Attest, mock gateway (windows/linux mock'lari g'oyasi), ob-mock-gw
  project.yml                   XcodeGen: ObOvoz.app (arm64, hardened runtime, Debug/Dev/Release)
  Resources/                    Info.plist (+ Info-Dev.plist: LAN http uchun ATS), entitlements (appattest production/development),
                                bootstrap.dev.json (1.1.9: https://demo.openbudget.uz; zaxira: tunnel, LAN http), bootstrap.prod.json.example
  installer/                    distribution.xml, scripts/postinstall (ilovani ishga tushiradi), uninstall.sh
  scripts/                      test-core-linux.sh, parse-mac-sources.sh, sync-spec.sh, build-mac.sh (Mac: archive, imzo, pkg, notarize)
```

## Linux'da (Docker) yadro testlari

Kompyuterga hech narsa o'rnatilmaydi; rasmiy `swift:6.1-jammy` rasmi, konteyner `obmac-test` (`--cpus 4 --memory 3g`, `--rm`), SwiftPM keshi `obmac-build` volume'da.

```
bash scripts/test-core-linux.sh                    # swift build + swift test (vektorlar, birlik, E2E, audit va audit-2 regressiyalari: `Tests/ObCoreTests/Audit2Tests.swift`)
bash scripts/test-core-linux.sh --filter E2ETests  # faqat E2E
bash scripts/parse-mac-sources.sh                  # ObMac / ObOvozApp sintaksis tekshiruvi (swiftc -parse)
bash scripts/sync-spec.sh                          # spec yangilansa nusxani yangilash, keyin testlar
```

## Mac'da qurish (egasi)

Talablar: **Apple Silicon Mac**, **macOS 15+** (Store yig'masi 27+), **Xcode 26+** (macOS 26 SDK yoki yangiroq), `brew install xcodegen`, Apple Developer **tashkilot** hisobi.

1. **Apple Developer portal** (Team ID bilan):
   - App ID (explicit): `uz.openbudget.desktop`, capability **App Attest** yoqilgan.
   - Sertifikatlar: **Developer ID Application**, **Developer ID Installer** (Mac keychain'iga; repoga emas).
   - Provisioning profile: **Developer ID**, App ID `uz.openbudget.desktop` (App Attest entitlement shu profil bilan keladi). Debug uchun ixtiyoriy "Mac Development" profili.
   - Notarizatsiya: `xcrun notarytool store-credentials ob-notary --apple-id <id> --team-id <TEAM> --password <app-specific>`.
2. **Server** (dev): panelda `desktop.attestation.apple_se = allow`, `desktop.apple.team_id = <TEAM>`, `desktop.apple.bundle_id = uz.openbudget.desktop`, `desktop.apple.environment = development` (Dev yig'ma) yoki `production` (Release), `desktop.apple.root_pem` (Apple App Attestation Root CA), versiya siyosati qatori `macos/arm64/stable/*`, `desktop.link.url_scheme = true` (Safari). Release'dan keyin `dist/release-bins.txt` dagi `bin_sha256` -> panel "Ruxsat etilgan binar xeshlari" (`os=macos`).
3. **Dev yig'ma** — 1.1.9 dan asosiy manzil `https://demo.openbudget.uz` (zaxira: tunnel, LAN `http://172.28.83.82:8090`), development App Attest:
   ```
   cd desktop-app/macos
   OB_TEAM_ID=V845339WXU OB_PROFILE="ObOvoz Developer ID" OB_CONFIG=Dev bash scripts/build-mac.sh   # notarizatsiyasiz lokal sinov
   ```
   yoki Xcode'da: `OB_TEAM_ID=... OB_PROFILE=... xcodegen generate && open ObOvoz.xcodeproj` -> sxema ObOvoz, Debug/Dev.
4. **Prod yig'ma**: `Resources/bootstrap.prod.json` ni namunadan to'ldiring (https base, >= 2 SPKI pin, dk-srv va dk-rel kalitlari, 2 tadan), keyin
   ```
   OB_TEAM_ID=... OB_PROFILE="ObOvoz Developer ID" OB_APP_CERT="Developer ID Application: ... (TEAM)" \
   OB_PKG_CERT="Developer ID Installer: ... (TEAM)" OB_NOTARY_PROFILE=ob-notary OB_CONFIG=Release bash scripts/build-mac.sh
   ```
   Natija: `dist/ObOvoz-<ver>.pkg` (imzolangan, notarizatsiyalangan, staple), `SHA256SUMS`, `SIZES.txt` (maqsad: .app va .pkg < 3 MB), `release-bins.txt`.

O'rnatish: `.pkg` ni ikki marta bosing -> `/Applications/ObOvoz.app`, postinstall ilovani ishga tushiradi. Login item (1.1.10) faqat foydalanuvchi menyuda "Kompyuter yoqilganda ishga tushirish" ni yoqsa qo'shiladi (System Settings -> General -> Login Items'da ko'rinadi). Mac App Store yig'masi: [`docs/APP-STORE.md`](docs/APP-STORE.md) (`scripts/build-appstore.sh`, hozircha fail-closed). O'chirish: `sudo bash installer/uninstall.sh` (serverga revoke `reason=uninstall`, login item va Keychain tozalanadi). Qayta o'rnatishda **reg (device_id) o'sha** (seriya/UUID xeshi).

## O'z-o'zini tekshirish va maydon sinovi

- `ObOvoz.app/Contents/MacOS/ObOvoz --selfcheck` (yoki `--selfcheck=attest`: App Attest kaliti ham yaratib ko'riladi, serverga yuborilmaydi) **faqat Debug/Dev** yig'mada (`OB_DEV`; `Sources/ObOvozApp/SelfCheck.swift`), Release'da yo'q. Bitta JSON: macOS versiyasi, arxitektura, Rosetta/VM, SIP, App Attest `isSupported`, Secure Enclave (imzo sinovi), serial/UUID bor-yo'qligi + 8 hex xesh (xom emas), Keychain yozish/o'qish/o'chirish, bundle ID, Team ID, `obvote` plist, base_url TCP va `/api/desktop/v1/time` HTTP kodi. `verdict`: `ok` (chiqish 0) / `warn` (2) / `fail` (1).
- `bash scripts/field-test.sh [--app ...] [--base ...] [--json]`: Mac'da o'qiydi (macOS/arch/SIP, o'rnatilgan ilova, imzo, login item, `obvote://` Launch Services'da, `--selfcheck` natijasi, server aloqasi), maxfiy qiymatsiz.
- Variantlar (Mac, bulut Mac, CI, VM): `desktop-app/docs/13-TEST-VARIANTLARI.md`.
- Eslatma: bu fayllar Windows/Linux'da kompilyatsiya qilinmagan, faqat `swiftc -parse` darajasida; birinchi haqiqiy kompilyatsiya Mac'da.

## Haqiqiy sinov ro'yxati (Mac'da; bu yerda sinab bo'lmaydi)

| # | Holat | Kutilgan |
|---|---|---|
| 1 | Apple Silicon, macOS 27.x, SIP yoqiq, Full Security, Dev yig'ma + dev server | belgi sariq -> yashil; panelda qurilma `apple_se`, `reg_number` menyuda; serverda attestatsiya `acl_ok = true`, kategoriya 6 (Developer ID) yoki dev'da 3 |
| 2 | `isSupported` LSUIElement + login item jarayonida | `true` (09 M8 farazi) — `false` bo'lsa holat `Mos emas (app_attest)` |
| 3 | Chrome / Firefox / Edge: saytda ovoz | mahalliy port (LNA ruxsati so'raladi) -> `link_result` (assertion bilan) -> ovoz; ilovada oyna yo'q |
| 4 | Safari: saytda ovoz | `obvote://link?l=&c=&b=` -> "ObOvoz'ni ochish" so'rovi -> ilova `link_claim` -> sayt `linked` -> ovoz |
| 5 | Wi-Fi o'chirish | 2 x hb_s ichida belgi sariq ("Offline — ulanishni kutyapti"), saytda `DESKTOP_OFFLINE`; yoqilganda o'zi ulanadi |
| 6 | Ekran qulflangan / uyqu | qulfda hb davom etadi (SE kaliti AfterFirstUnlock); uyqudan keyin qayta ulanish |
| 7 | Qayta o'rnatish (uninstall.sh + pkg), yangi macOS foydalanuvchisi | o'sha `reg_number`, yangi App Attest kaliti (`registrations` +1) |
| 8 | SIP o'chiq (Recovery: `csrutil disable`) | serverda `apple_attest_invalid/acl` yoki `apple_sip_off`; menyuda `Mos emas` |
| 9 | UTM/Parallels macOS 27 mehmon | `isSupported=false` yoki `apple_vm`; serverga ro'yxat o'tmaydi |
| 10 | Intel Mac (T2) | ilova ishga tushmaydi (arm64-only) yoki `Mos emas (intel)` |
| 11 | Rosetta (`arch -x86_64`) | arm64-only binar: ishga tushmaydi; `translated` signali |
| 12 | Debugger (lldb attach) | release'da PT_DENY_ATTACH; allaqachon kuzatilayotgan jarayonda `debugger` signali + ovoz imzolash to'xtaydi (DK-VOTE-1), crash yo'q; dev'da o'chirilgan |
| 13 | Screen Sharing / AnyDesk ishlayotgan | `remote_control` -> server `block_vote` (saytda `DESKTOP_TAMPER`) |
| 14 | Korporativ TLS-inspeksiya proksi (prod) | ulanmaydi (pin), belgi sariq |
| 15 | Panelda revoke / karantin | belgi qizil, qayta ulanmaydi (karantinda "Qayta ulash" = bitta urinish) |
| 16 | Hajm | `dist/SIZES.txt`: .app < 3 MB, .pkg < 3 MB |
| 17 | (P-01) Chrome/Edge/Firefox/Brave/Opera/Vivaldi/Arc dan ovoz; `codesign -dv --verbose=4 <ilova>` bilan Team ID ro'yxatini (`CallerPolicy.browsers`) solishtirish | brauzer o'tadi (yordamchi jarayon identifikatori ham: `com.google.Chrome.helper`, Firefox socket jarayoni); jurnalda `caller_*` yo'q |
| 18 | (P-01) `curl`/Python/`websocat` bilan `Origin` soxtalashtirib `ws://127.0.0.1:<port>/ob-local/v1` ulanish | 403 (`caller_signer`/`caller_not_browser`), imzo yo'q |
| 19 | (P-01) boshqa foydalanuvchi (fast user switching) brauzeri; Safari | boshqa foydalanuvchi: rad (`caller_unknown`); Safari: faqat `obvote://` (mahalliy port ishlatmaydi) |
| 20 | (P-02) korporativ proksi (Basic/NTLM so'raydi) | ulanmaydi, `Holat: ... (DK-NET-3)`, hech qanday credential ketmaydi (proksi jurnalida login yo'q) |
| 21 | (P-05) boshqa Mac'dan `ssh`; Screen Sharing/VNC ulanishi | `remote_session` bayrog'i (hb tamper), serverda `block_vote`; ulanish tugagach 30 s ichida bayroq yo'qoladi |
| 22 | (P-09/P-10) menyu: versiya qatori (oxirgi / yangi bor / majburiy), Til submenyusi, Ilova haqida | til tanlovi qayta ishga tushganda saqlanadi; "yangi versiya bor" bosilsa rasmiy sahifa ochiladi |
| 23 | (P-14) `.pkg` ustidan yangilash (versiya o'zgargan) va qo'lda `open -n` | bitta nusxa qoladi (eng yangisi); eskirgan nusxa <= 60 s da o'zi chiqib yangisini ochadi |
| 24 | (P-19) serverni qayta yig'ish paytida (502) | `Holat: ... (DK-SRV-2)`, "bloklangan" (DK-NET-5) emas; server qaytgach o'zi ulanadi |
| 25 | (1.1.7 M4) Safari: saytda ovoz, `obvote://` ochiladi | menyuda "Ulash so'rovi" + belgida `!`; "Tasdiqlash" bosilmaguncha sayt `linked` bo'lmaydi; 60 s o'tsa band yo'qoladi |
| 26 | (1.1.7 M2) `build-mac.sh` OB_CONFIG=Release | `check-release.py` OK; `appattest-environment = production`; `spctl` Notarized Developer ID; Release'da `OB_ALLOW_UNNOTARIZED=1` bilan build to'xtaydi |
| 27 | (1.1.8 W5) Safari: `obvote://` ochiladi (yangi server) | menyuda avval "tekshirilmoqda...", so'ng "Bu kompyuterni hisob …1234 ga ulaysizmi?" + Tasdiqlash/Rad etish; hisob oxiri Console/diagnostikada ko'rinmaydi |
| 28 | (1.1.8 W5) eski server (link_preview'ga javob yo'q) | ~2 s dan keyin ko'rsatkichsiz "Ulash so'rovi" (1.1.7 xulqi) |

## Ma'lum cheklovlar

`docs/HISOBOT-2026-11-27.md` -> "Faqat Mac'da sinaladi" va "Xavflar"; audit (2026-11-28): `ob-docs/hisobot/2026-11-28-desktop-macos-audit.md`.

## 1.1.8 (2026-12-01): W5 2-bosqich, tasdiq menyusida hisob oxiri (link_preview)

Spec: `d0254109` (PROTOCOL §4.4 "link_preview" MUST'lari, `ws-frames.json` `link_preview`/`link_preview_ack`, `test-vectors/link.json` -> `preview`) + Windows 1.0.28 (`87cf280d`, `CompanionEngine.MaybePreviewAsync/OnPreviewAck`). Hisobot: `ob-docs/hisobot/2026-12-01-desktop-macos-118.md`. Versiyalar tarixi: `CHANGELOG.md` (doimiy qoida).
- **Oqim** (`Engine.handleURL` -> `sendPreviewIfPossible` -> `onPreviewAck`, `ObCore/LinkPreview.swift`): havola tekshiruvdan o'tgach (b ishonchli to'plam, `link_url_scheme`) tasdiq tugmalaridan OLDIN autentifikatsiyalangan WS'da `{"t":"link_preview","link_id"}` (imzosiz, bir `link_id` ga BITTA, qayta urinish yo'q; ulanish tiklanganda ham qayta yuborilmaydi). Menyu "tekshirilmoqda..." holatida (tugmalarsiz, `LinkAskPhase.checking`).
- **Ack**: `acct_hint` (`^[0-9A-Za-z]{1,6}$`) XOR `error`; `expires_in` 0..600. Hint -> "Bu kompyuterni hisob …1234 ga ulaysizmi?" + Tasdiqlash/Rad etish (5 til), tasdiq oynasi = `min(60 s, expires_in)` (`expires_in` = 0 yopadi). 2 s (`linkPreviewWaitMs`) javob yo'q (eski server) -> ko'rsatkichsiz tasdiq. `link_gone/link_used/link_expired` -> so'rov yopiladi, DK-LINK-2. `rate_limited` (limit YOKI hisobda manba yo'q) -> ko'rsatkichsiz tasdiq. Noto'g'ri ack (sxemaga mos emas, ortiqcha kalit, hint+error, noto'g'ri belgi/uzunlik, `expires_in` oralig'idan tashqari, noma'lum xato) -> ko'rsatkichsiz. Begona/kechikkan/so'ralmagan `link_id` ack'i va `checking` bosqichidan keyin kelgan ack e'tiborsiz (`link_preview_ack_ignored`).
- **Maxfiylik**: `acct_hint` jurnal (log sink, xavfsiz jurnal), diagnostika (JSON va shifrlangan konvert matni), mahalliy port holati, hisoblagichlar, diskdagi holatga YOZILMAYDI; faqat menyu surati (`LinkRequestView`, chop etilganda yashiriladi) va `LinkBox`/`Engine` bayt massivida turadi; tasdiq/rad/muddat/almashtirish/yopilish/`shutdown` da nollanadi (taymer qisqartirilgan muddatda ham ishlaydi).
- Menyu (`StatusMenu`, faqat sintaksis): `linkRequest` endi `LinkRequestView?` qaytaradi; `checking` = faqat sarlavha, `ask` = sarlavha + tugmalar; so'rov yopilganda bandlar matni bo'shatiladi (hint NSMenuItem'da qolmaydi).
- Mock gateway: `previewMode` (`silent/oldServer/hint/error/custom`), `previewDelayMs`, `previewCounts/previewFrames`; server qoidasi (>2 so'rov = `rate_limited`) va so'rov sxemasi tekshiruvi (`link_preview_schema`).
- Testlar: `Tests/ObCoreTests/Link118Tests.swift` (5 vektor/birlik + 12 E2E). Barcha ilgari `approveLink()` chaqiradigan testlar `approveReady()` bilan (tugmalar chiqquncha kutadi).

## 1.1.7 (2026-12-01): server xavfsizlik tekshiruvi (M1..M5)

Hisobot: `ob-docs/hisobot/2026-12-01-desktop-macos-117.md`. Windows 1.0.23..1.0.26 va server commit 6717aa82 / 74321415 bilan bir xil ma'no.
- **M1 (VM'dan ovoz yo'q).** Server: `virt.hypervisor_bit = true` va `hv_root_partition !== true` = `vm_guest`; `hypervisor_vendor` bo'sh emas va `Microsoft Hv` dan farqli = `vm_hypervisor`; har ovoz bosqichida oxirgi inventar qayta tekshiriladi, inventar yo'q = rad. macOS: `hypervisor_bit` = `sysctlbyname("kern.hv_vmm_present")` (yoki `VirtualMac` modeli) o'zgarmadi; `hypervisor_vendor` xom qiymati endi **doim `""`** (avval `nil` -> wire.da `null` edi; `Inventory.virtRaw` yagona quruvchi, `.vendor` wire qoidasi). Fingerprint/drift o'zgarmaydi. Haqiqiy Apple Silicon Mac (bit=false) serverning VM qoidasi bilan rad etilmasligi `Security117VmTests` da isbotlangan (oracle).
- **M2 (prod imzo).** `scripts/check-release.py` (Linux'da ishlaydi, `test-core-linux.sh` va `build-mac.sh` chaqiradi): Release = production App Attest entitlement, Developer ID, hardened runtime (`--options runtime --timestamp`), `OB_DEV`/`DEBUG` yo'q, ATS istisnosi yo'q, bootstrap.prod; Dev = development. `build-mac.sh`: Release'da `OB_ALLOW_UNNOTARIZED` ISHLAMAYDI, `.app` Info.plist'ida ATS yo'qligi, `spctl` "Notarized Developer ID" tekshiruvi. **Mac'da bajarilmagan** (imzo/notarizatsiya faqat Mac'da).
- **M3 (mahalliy port).** Origin FAQAT imzolangan config `local_origins` dan (bootstrap `local_origins` endi ruxsat ro'yxati emas; config kelguncha va bo'sh ro'yxat = hech kim); `null`/bo'sh/ro'yxatda "null" ham rad; ro'yxat a'zosi Origin shaklida bo'lishi shart. Host aynan `127.0.0.1:<port>` | `localhost:<port>` | `[::1]:<port>` (spec §3-2). HTTP parser: obs-fold va nomida bo'shliq (`Host : x`) = 400. Upgrade va OPTIONS bir xil qoidalar.
- **M4 (menyuda tasdiq).** `obvote://link` kelganda `link_claim` DARHOL yuborilmaydi: menyuda "Ulash so'rovi / Tasdiqlash / Rad etish" (+ belgida `!`); `Engine.approveLink()` dan keyingina yuboriladi; muddat (60 s) o'tsa jim yo'qoladi; Rad = hech narsa; yangi havola eskisini almashtiradi. Dialog/oyna yo'q. `app_confirm` sozlamasi alohida (o'zgarmagan).
- **M5 (base).** Prod'da http/ws base config, bootstrap, `alt_bases` va DISKDAGI holat (held/lastGood) uchun ham rad (`Engine.baseUsable`); yangi base e'lon qilinganda (config freymi) darhol sinov -> o'tsa darhol qayta ulanish (avvaldan bor); sinov o'tmasa jonli sessiyada har `baseProbeRetryMs` (60 s) qayta sinaydi va o'tsa o'zi ko'chadi (Windows 1.0.26 `BaseProbeRetryMs`).
- Testlar: `Tests/ObCoreTests/Security117Tests.swift`, `scripts/test_check_release.py`.

## 1.1.6 (2026-12-01): obvote:// `b` tegi ishonchli to'plam bo'yicha, havola rad etilsa jim qolmaydi (DK-LINK-1/2)

Jonli xato: server `b` tegiga doim LAN base'ni yozardi, ilova esa tunnelda edi -> `base_mismatch`, havola jimgina tashlanardi (server tuzatildi; ilova ham to'g'rilandi). Windows 1.0.23 (0cbbbddd) bilan bir xil ma'no.
- **`URLScheme.parse(url, trusted:)`**: `b` ishonchli to'plamning ISTALGAN a'zosiga mos kelsa qabul; hech biriga mos kelmasa `base_mismatch`. To'plam (`Engine.trustedBases()`) = halqa (bootstrap, `alt_bases`, lastGood) + joriy (held) + imzolangan config `base.url` va `base.next.url`. `b` yo'q bo'lsa to'plam tekshirilmaydi. Eski `parse(url, baseURL:)` = bitta elementli to'plam.
- **Jim emas**: rad etilsa menyuda ogohlantirish qatori (`⚠ <matn> (DK-LINK-x)`, 120 s, status belgisi izohida ham), 5 til (uz/oz/ru/en/kp), URL/qiymat/IP ko'rsatilmaydi. `base_mismatch` = **DK-LINK-1**; `bad_param`/`missing_param`/`too_long`/muddat (60 s) tugashi/`link_url_scheme` o'chiq (boshqa rad sabablari ham) = **DK-LINK-2**. Kodlar `docs/14` da (Windows 1.0.23, 0cbbbddd) bor; mahalliy port `status.dk` ga ta'sir qilmaydi. Oyna/tizim bildirishnomasi yo'q (egasi qarori): faqat menyu.
- Testlar: `Tests/ObCoreTests/Link116Tests.swift` (5 birlik + 3 E2E), `VectorTests.testLinkURLScheme` ishonchli to'plam bilan. Hisobot: `ob-docs/hisobot/2026-12-01-desktop-macos-116.md`.

## 1.1.5 (2026-11-30): dev bootstrap pinlari, build tekshiruvi, spec 3e721c6 vektorlari

- **Dev/LAN bootstrap** (`Resources/bootstrap.dev.json`, `project.yml` Debug/Dev -> `OB_BOOTSTRAP_FILE`): http LAN base saqlandi + `alt_bases` (Cloudflare tunnel https, 2 SPKI pin: GTS WE1 oraliq + GTS Root R4) Windows `desktop-app/windows/build/bootstrap.lan.json` dan AYNAN ko'chirilgan. **Tunnel hostnomi (`*.trycloudflare.com`) vaqtinchalik quick-tunnel: o'zgarishi mumkin**; pinlar CA SPKI, shuning uchun hostnom o'zgarsa faqat `base_url` yangilanadi (pinlar amal qiladi). Pinlar ochiq (maxfiy emas). Prod bootstrap'ga ular qo'yilmagan (`bootstrap.prod.json.example` joy ushlagichlar).
- **`scripts/build-mac.sh`** endi Release (`bootstrap.prod.json`) VA Dev (`bootstrap.dev.json`) uchun `scripts/check-bootstrap.py` ni (python3 -I, Linux'da sinaladi) chaqiradi; qoidalar ObCore bilan bir xil: `alt_bases` massiv, <= 4 xom yozuv, har biri obyekt + `base_url` (`BaseURL.check`), https >= 1 yaroqli pin (`sha256/` + 43 belgi base64url), http faqat Dev; takror jim tashlanadi. Noto'g'ri = build to'xtaydi (xabarda faqat indeks/qoida, pin/url qiymati yo'q). Asosiy prod `pins` >= 2 o'zgarishsiz (skript yaroqli noyob pinlarni sanaydi).
- **Spec 3e721c6** (`base.json`: `alt_bases` 10 holat, `transport_failure`, `ring_rotation`, `ring_sequences`, `rotate_after`, `max_alt_bases`): `VectorTests.testBase` ularni o'tkazadi; eski `fallback` (E-BASE-5, 3 xato) vektori va `BaseURL.fallback` olib tashlandi (`BaseRotation.isTransportFailure`, `BaseRotation.decide` yangi).
- Testlar: `Tests/ObCoreTests/Bootstrap115Tests.swift` (haqiqiy dev fayl), `scripts/test_check_bootstrap.py` (`test-core-linux.sh` oxirida ishlaydi). Hisobot: `ob-docs/hisobot/2026-11-30-desktop-macos-115.md`.

## 1.1.4 (2026-11-30): zaxira manzillar halqasi (PROTOCOL §2.4 band 6)

Spec yakuniy (Windows 1.0.22, commit 86db4a0); macOS unga aynan moslandi (1.1.3 dagi taxminiy `fallbacks`/`bases` OLIB TASHLANDI).
- `bootstrap.json`: ixtiyoriy `alt_bases: [{"base_url": "https://...", "tls_pins": ["sha256/..."]}]`, ko'pi bilan 4; https bo'lsa >= 1 pin; prodda http yo'q (dev: http, pinsiz). Noto'g'ri element = bootstrap to'liq emas (Windows `Bootstrap.Parse` kabi: ilova `unsupported:bootstrap`); takror url (tekshiruvdan keyin) jim tashlanadi; **4 dan ortiq XOM yozuv = butun bootstrap yaroqsiz** (1.1.5: spec 3e721c6; 1.1.4 da birinchi 4 ta olinardi). Config `alt_bases` talab qilmaydi.
- Halqa = [bootstrap, alt_bases..., oxirgi ishlagan (config bilan ko'chgan) base]. Joriy manzilga ketma-ket **2** transport xatosi (tarmoq/TLS/pin, Cloudflare 520..530 ham) = halqadagi KEYINGI manzil (oxirgidan keyin yana bootstrap), backoff qayta boshlanadi. Config `seq` qulfi (ikki bosqichli, 1.1.3) faqat config'ning eski base'iga qaytmaslik uchun; halqani to'xtatmaydi.
- **Qaysi pinlar:** ommaviy https zaxira manzil uchun barg (leaf) emas, **oraliq CA + ildiz CA SPKI** pinlari (sertifikat yangilansa ham ishlaydi; Windows `bootstrap.lan.json` -> `alt_bases`da GTS WE1 + GTS Root R4 shunday). Qiymatlar zaxira manzilning haqiqiy zanjiridan olinadi (`openssl s_client -showcerts` + SPKI SHA-256 base64url, `sha256/` prefiksi bilan); namunada faqat joy ushlagichlar, qiymatlar o'ylab topilmagan.
- Asosiy `pins` macOS prodda hamon >= 2 (spec bootstrap uchun >= 1 desa ham, `BuildConfig`/`build-mac.sh` qattiqroq; o'zgartirilmadi).
- Testlar: `Tests/ObCoreTests/Base113Tests.swift` (nomi tarixiy), hisobot `ob-docs/hisobot/2026-11-30-desktop-macos-114.md`.

## 1.1.3 (2026-11-30): base almashtirish o'lik qulfi, bootstrap zaxira ro'yxati, "Serverga ulanib bo'lmadi"

- **M-A (critical).** Windows topgan E-BASE-5 o'lik qulfi macOS yadrosida ham bor edi: ko'chirilgan base 3 marta yetib bo'lmasa bootstrap'ga qaytilib, `bootstrapLockSeq` darhol o'rnatilardi; bootstrap LAN bo'lib Mac LAN'ga yetmasa config yangilanmasdi va qulf abadiy edi. Endi qulf faqat bootstrap HAQIQATAN javob bergach (`noteAnswered`: imzolangan config yoki WS `ready`) o'rnatiladi (`pendingLockSeq` -> `bootstrapLockSeq`); bootstrap yetib bo'lmasa har 3 xatodan keyin keyingi ma'lum manzilga aylanma o'tiladi (bootstrap, zaxira ro'yxat, `lastGood` = oxirgi javob bergan base) backoff bilan.
- **M-B.** (1.1.4 da spec bo'yicha almashtirildi: `alt_bases`, 2 xato; yuqoriga qarang.) Dastlab taxminiy `fallbacks`.
- **M-C.** Server yetib bo'lmasa (DK-NET-*) menyu: "Serverga ulanib bo'lmadi (DK-NET-x)" + "Keyingi urinish: HH:mm" (5 til). URL/IP/kalit ko'rsatilmaydi.
- Testlar: `Tests/ObCoreTests/Base113Tests.swift`; mock gateway: `baseBlock`, `bumpConfig()`.

## 1.1.2 (2026-11-30): ovoz bloki sababi menyuda, yakuniy stabilizatsiya

Server ovozni tamper/tezlik signali sababli bloklaganda (`hb_ack.vote_block {until, signals?}` yoki `403 tamper_blocked` `details.signals/until`) menyuda (oyna yo'q) 3 qator: holat `(DK-VOTE-1)`, **yechim** (masalan "Masofaviy boshqaruv dasturini yoping.") va **"HH:MM gacha (qoldi m:ss)"**; 5 til (uz/oz/ru/en/kp). Signal nomi foydalanuvchiga ko'rsatilmaydi (hujumchiga yo'l-yo'riq bermaslik), noma'lum signal = umumiy matn, blok muddati o'tgan bo'lsa vaqt qatori yo'q. Mantiq: `ObCore/VoteBlock.swift` (sof, testlangan), `MenuModel.build(..., voteBlock:)`, `LinkBox.voteBlock`. mock gateway: `MockGateway.voteBlockDoc`. Tayyorlik: `catalogV1` = spec `client_flags` (10 nom, test), gzip (RFC 1952) Python `gzip.decompress` bilan mustaqil tekshirildi.

## 1.1.1 (2026-11-30)

Diagnostika konverti server KAT'iga (4c399ce) aynan mos; `/diag` 202 o'ramsiz `{"stored":true}` qabul qilinadi; 429/503/413 da qayta urinmaslik (hold); mock gateway'da xato taqlidi. Batafsil: `ob-docs/hisobot/2026-11-30-desktop-macos-111.md`.

## 1.1.0: o'rnatish, himoya, log, optimallashtirish (2026-11-30)

**Menyu-satri bosqichlari (oyna yo'q).** Birinchi ishga tushishda menyuda `✓/…/·/✗ 1/3 Qurilma tekshiruvi`, `2/3 Ro'yxatdan o'tish`, `3/3 Ulanish` qatorlari
(ObCore `BootProgress`), har bosqichda taymaut (standart 15/180/60 s; panel `boot_timeout_s`); taymautdan keyin ilova o'zi qayta urinadi va qator "uzoq kutildi" deydi.
Pre-flight (Apple Silicon, macOS 15+, Secure Enclave, App Attest) mahalliy: aniq sabab + DK kodi (`DK-MAC-1`, `DK-OS-1`) + "keyingi qadam" matni (5 til).
Server 4xx/429 dan keyin holat qatori: "Juda ko'p urinish bo'ldi, ilova HH:mm dan keyin o'zi qayta urinadi. (DK-SRV-2)" (`hold_wait`, docs/14 §2.1).

**Upgrade-in-place.** Keychain'dagi holat (device_id, Secure Enclave blobi, App Attest keyId) yangilashda saqlanadi: `PersistedState` endi eski yozuvlarni (yangi maydonlarsiz) ham o'qiydi;
Keychain vaqtincha yopiq bo'lsa YANGI SE kaliti yaratilmaydi (15 s da qayta uriniladi, 8 marta). pkg postinstall idempotent, eski nusxa to'liq chiqquncha kutadi.
LaunchAgent ATAYLAB yo'q: login item `SMAppService.mainApp` (App Attest faqat to'liq ilova jarayonida).

**Himoya (hujum narxini oshiradi, mutlaq kafolat EMAS).** Release: `-Osize`, strip, dSYM bundle ichida emas (`dist/symbols/`), hardened runtime + notarizatsiya majburiy (`scripts/build-mac.sh`).
Runtime: ishga tushganda va har hb/offerda `SecStaticCodeCheckValidity` + `SecCodeCheckValidity` (o'z imzosi) va `P_TRACED`; buzilsa `tamper.flags`ga `integrity_fail` / `debugger` (hello + hb + intent),
ovoz imzolash to'xtaydi (holat `DK-VOTE-1`), presence davom etadi, crash yo'q. Kuzatilayotgan jarayonda `PT_DENY_ATTACH` chaqirilmaydi (yadro jarayonni o'ldirardi). Debug/Dev yig'mada hammasi o'chirilgan.
Binarda maxfiy kalit yo'q: imzo kaliti Secure Enclave ichida, origin/pinlar maxfiy emas.

**Log.** Release'da diskka HECH NARSA yozilmaydi (os_log ham yo'q). Xotirada ring-buffer (`SecureLog`, 96 yozuv): faqat hodisa kodi + bosqich + vaqt; har yozuv HMAC-SHA256 va xesh-zanjir
(o'chirish/qayta tartiblash/o'zgartirish/oxirdan kesish aniqlanadi); HMAC kaliti jarayon xotirasida. `LogFilter` PII/token/nonce/imzo/IP/xesh naqshlarini "redacted" qiladi.
**Diagnostikani yuborish**: server kontrakti (`ob-docs/spec/desktop-diag-endpoint.md`): gzip(JSON) -> X25519+HKDF+AES-256-GCM konvert -> imzolangan POST `/api/desktop/v1/diag`;
config'da `diag_pubkey`/`diag_kid` yo'q bo'lsa menyu bandi YASHIRIN. Mahalliy "Diagnostikani saqlash" (ochiq JSON fayl) **olib tashlandi**: egasi qarori "log va ma'lumotlarni hech kim ololmasin" ochiq faylga zid; shifrlangan faylni
faqat server ocha olgani uchun u foydalanuvchiga ham foydasiz, oflayn ehtiyoj uchun menyudagi DK kodi va keyingi qadam matni yetarli.

**Rost cheklov.** Runtime xotirani qurilma egasi dump qila oladi (jurnal, HMAC kaliti, jarayon holati ko'rinadi); anti-debug va imzo tekshiruvi bunga to'liq to'sqinlik qilmaydi, faqat narxini oshiradi.
Shuning uchun jurnalda va binarda sirli hech narsa yo'q, haqiqiy himoya serverda (har ovoz qayta tekshiriladi) va Secure Enclave/App Attest'da.

**Optimizatsiya.** Kutish sikli 250 ms o'rniga 1 s (idle uyg'onishlar 4x kam), `netstat` 60 s da bir, binar xeshi/imzo tekshiruvi fonda oldindan (tez birinchi hb),
App Nap faqat faol ulanishda o'chiriladi (`PowerActivity`, tizim uyqusi ruxsat), oflayn holatda "Offline — ulanishni kutyapti" va jitterli backoff.

## 0-bosqich (2026-12-02): dev manzil bitta joyda, 1-bosqich yo'riqnomasi

- **Dev server manzili faqat `Resources/bootstrap.dev.json` da** (1.1.9: `base_url` = `https://demo.openbudget.uz`, `alt_bases[0]` = Cloudflare tunnel, `alt_bases[1]` = LAN http). Ilova, `--selfcheck` (har bazani alohida tekshiradi), testlar (`Bootstrap115Tests` endi qiymatni emas, qoidani tekshiradi) va `field-test.sh` (`--base` berilmasa bootstrap'dan oladi) shu fayldan o'qiydi.
- Pinlarni jonli zanjir bilan tekshirish: `python3 -I scripts/check_pins_live.py Resources/bootstrap.dev.json` (domen yoki sertifikat beruvchi almashganda, reliz oldidan).
- Tunnel almashsa: `python3 -I scripts/set_dev_base.py https://<host> [--dry-run]` (faqat `alt_bases[0]`; LAN yozuvi saqlanadi). CA pinlarini (oraliq+ildiz) zanjirdan tekshiradi; boshqa CA bo'lsa to'xtaydi (`--accept-new-pins`); `check-bootstrap.py dev` dan o'tmasa yozmaydi.
- Mahalliy (profilsiz) yig'ma: `scripts/build-local.sh` (`Resources/ObOvoz-Local.entitlements`, tarqatilmaydi). macOS 27 Mac'da Apple Development imzosi: `scripts/build-dev-signed.sh` (avtomatik imzolash, `ObOvoz-Dev.entitlements`, imzo va entitlement'lar fail-closed tekshiriladi).
- Yo'riqnoma: [`docs/MAC27-SOZLASH.md`](docs/MAC27-SOZLASH.md). Gigiyena: `scripts/install-hooks.sh` (Package.resolved), `scripts/cleanup-local.sh` (login item).
