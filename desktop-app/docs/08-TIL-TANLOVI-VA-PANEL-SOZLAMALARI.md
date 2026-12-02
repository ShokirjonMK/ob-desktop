# Desktop ilova: til/texnologiya tanlovi va panel sozlamalari (2026-11-26)

Egasi qarorlari (2026-11-26): kompyuter ilovasi **majburiy**; TPMsiz kompyuter **rad etiladi**; hammasi **paneldan boshqariladi**, standart qiymatlar **eng qattiq**; telefondan saytga kirilsa ovoz berish ilovaga yo'naltiriladi. Til tanlovi egasiga qoldirilgan: bu hujjat variantlarni, ustun va kamchiliklarini ko'rsatadi.

Belgilar: [F] manba bilan tasdiqlangan, [T] mening ekspert bahoyim/taxmin (PoC'da tekshiriladi).

## 1. Til tanlash mezonlari (nima uchun aynan shular)

Ilovaning vazifasi: qurilmani **o'qish** (apparat inventari), TPM bilan **isbotlash** (EK, AK, quote, credential activation), serverga **imzolangan** aloqa, saytga mahalliy port. Xavfsizlik asosi mijoz kodining sirliligi emas, **TPM attestatsiyasi va server tekshiruvi** (har qanday mijozni buzish mumkin). Shuning uchun asosiy mezonlar:

1. TPM 2.0 va OS API'lariga kirish sifati (EK, EK sertifikati, AK, ActivateCredential, Quote) va tayyor, tekshirilgan kutubxona mavjudligi.
2. Xotira xavfsizligi (ilova administratorlik darajasida ishlaydigan, tarmoqqa ochiq mahalliy port ushlaydigan dastur).
3. Antivirus/SmartScreen/Gatekeeper bilan muammo (yolg'on ijobiy ehtimoli), imzolash va tarqatish.
4. Hajm, xotira, ishga tushish; ARM64 va x64 qo'llab-quvvatlash.
5. Ishlab chiqish tezligi, mutaxassis topish va qo'llab-quvvatlash (O'zbekiston bozori: [T]).
6. Bitta kod bazasi va uch OS uchun xarajat.

## 2. Windows (10 22H2 / 11, x64 + ARM64)

| Til | Ustun | Kamchilik | Hukm |
|---|---|---|---|
| **C# (.NET 8/9)** | Windows API'ga eng yaqin (P/Invoke, WMI `System.Management`, CNG/NCrypt PCP, xizmat/tray); **Microsoft TSS.MSR/TSS.NET** — rasmiy TPM 2.0 kutubxonasi (C#) [F-taxmin: tekshirish kerak]; MSIX/MSI/WiX asboblari; eng ko'p mutaxassis [T]; tez ishlab chiqish | Boshqariladigan kod: IL osongina dekompilyatsiya qilinadi (AOT yengillashtiradi, to'xtatmaydi); self-contained ~60–70 MB, Native AOT ~10–20 MB [T]; maxfiy qiymatni xotiradan to'liq tozalash qiyinroq (GC); obfuskator antivirusni qo'zg'atadi | **Windows uchun eng tez va xavfsiz MVP yo'li** |
| **Rust (`windows` crate)** | Xotira xavfsiz, runtime yo'q, kichik (~3–6 MB) statik exe [T], yaxshi kriptografiya (`ring`/`rustls`), `zeroize`; **bitta yadro** macOS/Linux bilan umumiy bo'lishi mumkin | TPM uchun tayyor Windows kutubxona yo'q: TBS buyruqlarini o'zimiz marshal qilamiz (eng xavfli qism, test vektorlari bilan); COM/WMI noqulay; mutaxassis kam [T]; kompilyatsiya sekin | Eng yaxshi uzoq muddatli yadro, lekin TPM qismida xato xavfi yuqori |
| **C++ (Win32/WinRT)** | Eng past qatlam, TBS to'g'ridan-to'g'ri, kichik exe, MS'ning C++ TSS misollari | Xotira xavfsiz emas: ommaviy mahalliy port + admin huquqi = zaiflik xavfi; sekin ishlab chiqish; MSVC kerak | Tavsiya etilmaydi (xavfsizlik xarajati) |
| **Go** | Tez ishlab chiqish, statik exe, **google/go-attestation** + go-tpm: Windows va Linux'da EK/AK/ActivateCredential/Quote uchun yetuk kutubxona [F-taxmin: tekshirish kerak] | GC tufayli xotirani nol qilish qiyin; exe ~10–15 MB; Go zararli dasturlarda ko'p ishlatilgani sababli antivirus yolg'on ijobiysi ko'proq [T]; WMI/COM noqulay | TPM kutubxonasi jihatidan kuchli, antivirus xavfi bor |
| Electron/Node, Python, Delphi, Java | — | katta, sekin, osongina o'zgartiriladi yoki tarqatish murakkab | Rad etiladi |

## 3. macOS (Intel T2 + Apple Silicon)

| Til | Ustun | Kamchilik | Hukm |
|---|---|---|---|
| **Swift** | Apple'ning birinchi darajali tili: CryptoKit/Security (Secure Enclave kalitlari), **DeviceCheck App Attest** (`DCAppAttestService`), IOKit, `SMAppService` (login item/agent), notarization; universal binary | Faqat Apple; boshqa OS bilan kod bo'lishmaydi; mutaxassis kam [T] | **macOS uchun yagona oqilona tanlov** |
| Objective-C | Barcha API bor | Eskirgan, xotira xavfsiz emas | Rad etiladi |
| Rust (+ Swift shim) | Umumiy yadro | Secure Enclave/App Attest uchun baribir Swift/Objective-C ko'prigi (FFI) kerak, murakkablik | Faqat umumiy yadro tanlansa |
| Electron/Tauri | — | TPM/Secure Enclave kirishi yo'q/noqulay, katta | Rad etiladi |

**Muhim:** macOS'da TPM yo'q. "TPMsiz rad" qoidasi macOS'ni butunlay rad etadi, agar Secure Enclave/App Attest ekvivalent deb sanalmasa (qaror savoli 3).

## 4. Linux (Debian/Ubuntu/RHEL/Fedora/Arch; `/dev/tpmrm0`)

| Til | Ustun | Kamchilik | Hukm |
|---|---|---|---|
| **Rust** | Xotira xavfsiz, statik/kichik binar, `tss-esapi` (rasmiy `tpm2-tss` ustidagi qoplama) [F-taxmin], systemd bilan yaxshi | Yangi kutubxona tizim `tpm2-tss` ga bog'liq (distribyutivlar bo'yicha versiya farqi) | **Tavsiya** (uzoq muddat) |
| **Go** | `go-attestation`/go-tpm (Linux+Windows), statik binar, distro'dan mustaqil | GC; antivirus Linux'da kam muammo; xotira nol qilish | Yaxshi muqobil (Windows ham Go bo'lsa bitta TPM kod) |
| C (tpm2-tss to'g'ridan-to'g'ri) | Rasmiy, eng kichik | Xotira xavfsiz emas, ommaviy mahalliy port | Tavsiya etilmaydi |
| Python/Electron | — | tarqatish va tamper | Rad etiladi |

## 5. Arxitektura variantlari (til tanlovidan keyingi asosiy qaror)

| Variant | Tuzilma | Ustun | Kamchilik |
|---|---|---|---|
| **A. Har OS o'z nativ tilida** | Windows=C#, macOS=Swift, Linux=Rust | Har OS uchun eng yaxshi kutubxona/tooling; eng tez MVP (Windows) | Uch kod bazasi, uch mutaxassis; protokol bir xil bo'lishi uchun **umumiy spetsifikatsiya + test vektorlari + server conformance test** shart |
| **B. Bitta Rust yadro + nativ qobiq** | Rust yadro (protokol, imzo, drift, mahalliy server); Windows (C# yoki Rust qobiq), macOS (Swift qobiq, FFI), Linux (Rust) | Protokol/xavfsizlik kodi bitta; xatolar bir joyda tuzatiladi | FFI murakkabligi; Rust mutaxassis kerak; TPM Windows'da o'zimiz yozamiz |
| **C. Hamma OS'da bitta til (Go yoki Rust)** | Bitta kod bazasi | Eng arzon qo'llab-quvvatlash, bitta jamoa | macOS Secure Enclave/App Attest uchun baribir nativ ko'prik; Go: GC va antivirus; Rust: TPM kutubxona yo'q |

**Mening ekspert tavsiyam** [T]: MVP uchun **A varianti, Windows = C#**: eng tez, rasmiy MS TPM kutubxonasi, eng kichik xavf bilan ishlaydigan Windows MVP; macOS = Swift (ikkinchi bosqich); Linux = Rust (uchinchi bosqich). Umumiy kontrakt `05-PROTOKOL-VA-API` + test vektorlari + serverdagi conformance test (har ilova shuni o'tishi shart). Agar bitta jamoa va uzoq muddatli arzonlik muhim bo'lsa — **B varianti** (Rust yadro). Rust yadroning qoralamasi allaqachon boshlangan (`desktop-app/`, ~20 modul, kompilyatsiya qilinmagan); C# tanlansa u unutiladi yoki protokol referensi bo'lib qoladi.

Isbot (qisqa): TPM attestatsiyasi eng murakkab va xato qimmat qism. Tayyor, sinalgan kutubxonasi bor til (C#: TSS.MSR; Go: go-attestation) bu qismni qo'lda yozishdan arzonroq va xavfsizroq. Xotira xavfsizligi muhim lekin ilova ovoz tanlovini ko'rmaydi va maxfiy kalit TPM'da chiqmaydi, shuning uchun xotira buzilishining oqibati cheklangan. Tekshirish kerak (PoC): [F-taxmin] belgilangan kutubxonalar hozirgi versiyada Windows 11 + ARM64'da ishlashi.

## 6. Panel sozlamalari (barchasi dinamik; standart = eng qattiq)

Hammasi Limit registri orqali (`src/Platform/Settings/README.md`), yumshatish = superadmin + step-up + kritik audit + incident, o'zgarish ~2 s da barcha serverda.

| Sozlama | Standart (eng qattiq) | Qiymatlar |
|---|---|---|
| Kompyuterdan ovoz rejimi | `desktop_app_required` | `desktop_app_required` / `web` / `off` |
| Telefon/planshetdan ovoz | `app_only` (saytda ovoz bloki o'rniga ilovaga yo'naltirish: deep link, store havolalari, QR) | `app_only` / `web` / `off` |
| TPM majburiy | **ha, TPMsiz rad** | ha / cheklangan holat (kvota N) |
| VM / bulut / emulyator | rad | rad / flag |
| Mahalliy aloqa (heartbeat) | aloqa uzilsa darhol yopiladi (grace 0 s) | grace 0–60 s, heartbeat intervali, presence TTL |
| Ilovaning minimal versiyasi | majburiy yangilash | min versiya, majburiy yangilash, o'chirish (kill-switch) |
| Ilova yuklash | faqat rasmiy domen, user-bound yuklash tokeni (TTL) | token TTL, urinishlar soni |
| Juftlash kodi | bir martalik, qisqa TTL | TTL, urinish chegarasi |
| Mahalliy port | 127.0.0.1, port diapazoni | diapazon, ruxsat etilgan sayt originlari |
| Qurilma limiti | 5 ovoz/qurilma/mavsum (BLOCK) | N |
| Qurilma o'zgarishi (drift) | hard (TPM EK, anakart, CPU) → **karantin** + ovozlar alohida ro'yxatda; soft (RAM, GPU, disk) → flag | har parametr uchun amal |
| Kompyuter ovozida telefon 2FA | majburiy | ha/yo'q |
| Inventar maydonlari | to'liq (CPU, GPU, RAM, SSD/HDD, anakart, IP, qo'shimcha qurilmalar) | har maydon yoqish/o'chirish, saqlash muddati |
| Qo'llab-quvvatlanadigan OS | Windows 11 (+10 22H2 TPM 2.0 bilan) | OS/build ro'yxati |
| Yuklash reyestri saqlash muddati | uzun | kun |

## 7. Egasi uchun savollar

1. Windows ilovasi tili: **C#** (tavsiya), Rust, Go yoki C++?
2. Arxitektura: **A** (har OS o'z nativ tili), **B** (Rust yadro + nativ qobiq) yoki **C** (bitta til)?
3. macOS'da TPM yo'q: Secure Enclave/App Attest ni TPM ekvivalenti deb qabul qilamizmi, yoki macOS birinchi relizda umuman qo'llab-quvvatlanmaydimi (TPMsiz rad qoidasi bo'yicha)?
4. Linux birinchi relizga kiradimi yoki keyinroqmi? Qaysi distribyutivlar?
5. Ishlab chiquvchilar: o'z jamoangiz (qaysi tillarni biladi) yoki tashqi pudratchi?
6. Windows 10 (TPM 2.0 bor kompyuterlar) qo'llab-quvvatlanadimi yoki faqat Windows 11?
7. ARM64 (Snapdragon noutbuklar) birinchi relizda kerakmi?
8. Ilova foydalanuvchiga oyna ko'rsatadimi (tray belgi, holat, "qurilma ro'yxatdan o'tdi") yoki to'liq orqa fon?
9. O'rnatish: faqat o'zimizning sayt (MSI/PKG) yoki Microsoft Store/Mac App Store ham?
10. Kod imzolash: EV sertifikat (SmartScreen tezroq), yuridik shaxs hisobi kim nomida?

## Manbalar va taxminlar
- Tashqi faktlar `02`, `06` hujjatlarida; kutubxonalar (TSS.MSR, go-attestation, tss-esapi, DCAppAttest) mavjudligi umumiy bilim, [F-taxmin]: PoC'ning birinchi haftasida versiyalar va platforma qo'llab-quvvatlashi tekshiriladi.
- Hajm, antivirus yolg'on ijobiysi, mutaxassis bozori: ekspert bahosi [T].
