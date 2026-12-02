# 09. macOS tahlili: Secure Enclave va App Attest TPM o'rnini bosadimi?

Sana: 2026-11-26. Loyiha: Open Budget (new-open). Holat: **TADQIQOT**. Kod yozilmagan, hech narsa o'lchanmagan, commit yo'q. Bu hujjat 02 §3, 07 A.2/B.3 va 08 §3 ni **aniqlashtiradi**. Ularga zid kelgan joyini shu yerda ochiq aytadi (§0.2).

Belgilar: **[F]** tashqi manba shu seansda ochib o'qilgan (havola yonida); **[F-2]** ikkilamchi manba (matbuot yoki forum, rasmiy emas); **[K]** repoda bor; **[T]** taxmin yoki ekspert bahosi, PoC'da tekshiriladi.

Egasi qarorlari (kirish shartlari): kompyuterdan ovoz **faqat ilova orqali**; **TPMsiz kompyuter rad etiladi**; tillar: Windows = C#, macOS = Swift, Linux = Rust; hamma sozlama panelda, standarti **eng qattiq**.

Savol: "macOS'da TPM yo'q. Secure Enclave va App Attest'ni TPM ekvivalenti deb qabul qilamizmi yoki macOS birinchi relizda umuman bo'lmaydimi?"

---

## 0. Avval javob

### 0.1. Qisqa javob

1. **"To'liq ekvivalent" deb qabul qilib bo'lmaydi, lekin "hech narsa yo'q" ham emas.** Bitta tor segmentda TPM EK'ga yaqin bog'lanish olinadi: **Apple Silicon Mac + macOS 27 yoki yangisi + SIP yoqilgan + to'liq xavfsizlik rejimi**. U yerda App Attest (Apple serveri imzolagan attestatsiya) bilan quyidagilar isbotlanadi: (a) kalit haqiqiy Apple qurilmasining Secure Enclave'ida, (b) bizning imzolangan, o'zgartirilmagan ilovamiz ichida yaratilgan, (c) SIP va to'liq xavfsizlik yoqilgan. Shu ilova o'qigan `IOPlatformSerialNumber` qayta o'rnatishdan keyin ham o'zgarmaydi. Uni App Attest assertion bilan imzolangan so'rovda yuborish **amalda TPM EK'ga eng yaqin** narsa [T, PoC shart].
2. **macOS 27 dan oldin App Attest umuman yo'q edi.** Apple hujjati: Mac'da `isSupported` doim `false` [F]. macOS 27 da qo'llab-quvvatlash qo'shildi [F]. macOS 27 esa **faqat Apple Silicon**'da ishlaydi [F-2]. Demak **Intel Mac'lar (T2 bor yoki yo'qligidan qat'i nazar) App Attest'ni hech qachon olmaydi**. 02 va 07 dagi "T2'li Mac" segmenti amalda TPMsiz Windows bilan bir xil holatda.
3. **Tavsiya: (b) variant.** "apple_se" ishonch darajasi faqat Apple Silicon + macOS 27+ uchun. Panelda alohida sozlama bo'ladi, standarti **o'chiq**. Chegara alohida va kichik (masalan 2 ovoz/qurilma/mavsum, Windows TPM'da 5). Intel (T2 ham) rad etiladi. Birinchi relizda macOS ilovasi **tayyorlanadi va pilotda sinaladi**. Uni yoqish egasining panel qaroriga qoldiriladi.

### 0.2. Oldingi hujjatlarga tuzatishlar

| Hujjat | Oldin | Endi (manba bilan) |
|---|---|---|
| 02 §3, 07 A.2 | "App Attest macOS 11+, ayrim Mac'larda `isSupported=false`" | macOS 27 gacha **barcha** Mac'larda `false` (Apple hujjati) [F]; macOS 27+ da faqat "to'liq Mac ilovasi, foydalanuvchi kontekstida" [F]; daemon, tizim kengaytmasi va boshqa ilova bo'lmagan jarayonlarda **yo'q** [F] |
| 07 B.3 | Fon xizmati `LaunchAgent` | App Attest LaunchAgent/daemon'da ishlamaydi [F]. Attestatsiya **menyu satri ilovasining o'zida** bo'lishi kerak (`SMAppService.mainApp` login item), alohida agentda emas (§3, M8) |
| 07 B.5 | Test matritsasida "Intel T2" | Intel T2: App Attest yo'q (macOS 26 oxirgi) => faqat **rad holati testi** |
| 02 §3 | "SIP holatini admin o'zgartiradi, quote'da ko'rinmaydi" | macOS 27+ App Attest kaliti **SIP + to'liq xavfsizlik siyosati** bilan bog'lanadi; server leaf sertifikatdagi `aclBlob` (OID 1.2.840.113635.100.8.6) qiymatini tekshiradi [F]. SIP o'chirilgan Mac attestatsiyadan o'tmaydi |
| 00 #4 | "macOS'da tayanch yo'q" | Tayanch bor, lekin tor: Apple Silicon + macOS 27+ + App Attest + seriya (§2.4) |

---

## 1. macOS qurilma turlari matritsasi

### 1.1. Asosiy jadval

| Belgi | **Apple Silicon (M1–M4+, A18 Pro "MacBook Neo")** | **Intel + T2 (2018–2020)** | **Intel, T2'siz (2017 va oldin; T1 Touch Bar MBP ham)** |
|---|---|---|---|
| Secure Enclave | **Bor** [F] support.apple.com/guide/security/secf020d1074 | **Bor** (T2 ichida) [F] o'sha manba; T2 ro'yxati: support.apple.com/HT208862 | **Yo'q.** T1 haqida manbalar bir-biriga zid: Apple ro'yxatida bor, eclecticlight "haqiqiy SE emas" deydi [F-2]. Biz uni yo'q deb hisoblaymiz |
| CryptoKit `SecureEnclave.P256` | ishlaydi | ishlaydi [T] | yo'q (faqat dasturiy Keychain kaliti) |
| **App Attest** (`DCAppAttestService.isSupported`) | **macOS 27+ da ha**, faqat to'liq Mac ilovasida, foydalanuvchi kontekstida [F] developer.apple.com/forums/thread/836329 , WWDC26 201. macOS 26 va eskisida **yo'q** [F] Apple `isSupported` hujjati | **Hech qachon.** macOS 27 Intel'ni qo'llamaydi [F-2] macrumors.com/2026/06/03/macos-27-wont-run-on-these-macs/ ; macOS 26 da `isSupported=false` [F] | Hech qachon |
| App Attest cheklovlari | kalit siyosati: **SIP + Full Security** majburiy (`aclBlob` tekshiruvi) [F]; daemon, tizim kengaytmasi, sandbox'li ilova sinovida `false` qaytgan (macOS 27 beta) [F-2] forum 836329; dev imzoli build'da ham production AAGUID qaytishi kuzatilgan [F-2] forum 850096 | - | - |
| DeviceCheck (`DCDevice`, 2 bit) | hujjatda macOS 10.15+ [F] DCDevice hujjati; Mac'da haqiqatan `isSupported=true` ekanligi **tasdiqlanmagan** (2021 T2'da `false`) [F-2] forum 682488 => **PoC** [T] | 2021 yilda `false` [F-2] | yo'q [T] |
| **Managed Device Attestation** (ACME `device-attest-01`) | **macOS 14+, faqat Apple Silicon, faqat MDM bilan** [F] support.apple.com/guide/deployment/dep28afbde6a ; sertifikat zanjiri Apple Enterprise Attestation Root CA'ga boradi; seriya va UDID attestatsiya ichida (User Enrollment'da chiqarib tashlanadi) [F] support.apple.com/guide/security/sec8a37b4cb2 | yo'q | yo'q |
| `IOPlatformUUID` / `IOPlatformSerialNumber` (IOKit `IOPlatformExpertDevice`) | oddiy foydalanuvchi o'qiydi, root kerak emas [T]. Haqiqiy Mac'da SIP yoqilgan bo'lsa dastur orqali o'zgartirilmaydi [T]; o'zgartirish uchun SIP o'chirib kernel/IOKit hook kerak, App Attest esa SIP'siz ishlamaydi [F] | xuddi shunday [T]; T2'da SIP o'chirsa bo'ladi, App Attest yo'q bo'lgani uchun **tekshiruvchi yo'q** | **soxtalashtiriladi** (SIP o'chirish, kext; Hackintosh'da istalgan qiymat) [T] |
| SIP / Secure Boot | standart: SIP yoqilgan, Full Security [F] WWDC26 201. Recovery'da o'chirsa bo'ladi; o'chirilsa App Attest kaliti attestatsiyadan o'tmaydi [F] | Recovery'da o'chiriladi; Secure Boot: T2 Startup Security Utility [T] | SIP bor (10.11+), Secure Boot yo'q [T] |
| Virtualizatsiya | Virtualization.framework (UTM, Parallels, VirtualBuddy): mehmon **faqat Apple Silicon macOS**, model `VirtualMac2,1` [F-2] theapplewiki.com/wiki/VirtualMac2,1. Mehmonda **SE yo'q** => attestatsiya ishlamaydi [F-2] khronokernel.com/macos/2023/08/18/AS-VM-SERIAL.html. Belgilari: `kern.hv_vmm_present=1` [F-2] developer.apple.com/forums/thread/738564, `hw.model` "VirtualMac". Seriya xususiy API orqali beriladi (10 belgi) [F-2] khronokernel | VMware/Parallels Intel'da macOS VM; seriya/UUID istalgancha [T] | Hackintosh, VM [T] |
| Rosetta | x86_64 ilova tarjimada ishlaydi; `sysctl.proc_translated=1` [T]. macOS 27 to'liq Rosetta'li oxirgi versiya, macOS 28 dan faqat tor qism qoladi [F-2] macrumors/wccftech | yo'q (native x86) | yo'q |
| Oxirgi macOS | yangilanib boradi (macOS 27, 2026-09-14 chiqdi) [F-2] macrumors.com/2026/09/10/macos-27-golden-gate-release-date/ | **macOS 26 Tahoe oxirgi**; xavfsizlik yangilanishlari taxminan **2028 kuzigacha** [F-2] engadget, eclecticlight.co/2025/07/04/whats-the-future-for-your-intel-mac/ | aksariyati macOS 26 ni ham olmaydi (Tahoe faqat 4 ta Intel modelini qo'llaydi) [F-2] |
| **Bizning hukm** | **`apple_se` nomzodi** (§4 b) | **Rad** (TPMsiz Windows kabi) | **Rad** |

### 1.2. Bu matritsadan kelib chiqadigan muhim xulosa

- App Attest = macOS 27+, macOS 27 = faqat Apple Silicon. Shuning uchun **"Apple Silicon + T2"** degan segment amalda **"faqat Apple Silicon"**ga aylanadi. Intel T2'da Secure Enclave bor, lekin uni Apple serveri tasdiqlamaydi (App Attest yo'q). Ilova yaratgan SE kalitining haqiqatan SE'da ekanini server **isbotlay olmaydi**: soxta mijoz dasturiy kalit yuborib "SE'da" deb aytishi mumkin. Shuning uchun T2 = TPMsiz Windows bilan teng = **rad**.
- Apple Silicon'da macOS 26 yoki eskisida ishlayotgan foydalanuvchi macOS 27 ga **bepul yangilashi** kerak bo'ladi. Ilova "macOS 27 ga yangilang" yo'riqnomasini ko'rsatadi. Bu o'rnatish voronkasini qisqartiradi [T].

---

## 2. TPM bilan ekvivalentlik tahlili

### 2.1. Uchta mexanizm yonma-yon

| Xususiyat | **TPM EK + ishlab chiqaruvchi sertifikati** (Windows/Linux) | **Secure Enclave kaliti** (ilova yaratadi) | **App Attest** (macOS 27+) |
|---|---|---|---|
| Kalitni kim yaratadi | ishlab chiqaruvchi (EPS'dan), zavodda | ilova, `SecKeyCreateRandomKey` | ilova `generateKey`, SE ichida |
| Uchinchi tomon isboti | ishlab chiqaruvchi CA zanjiri (Infineon, Intel, AMD...) | **yo'q** (server kalit SE'dami yoki dasturiymi, bilmaydi) | **bor**: Apple App Attest Root CA zanjiri [F] apple.com/certificateauthority/private |
| Qurilmaga bog'liq barqaror ID | **ha** (EK public = qurilma) | yo'q | **yo'q**: kalit ilova + qurilma uchun, qurilma identifikatori berilmaydi (maxfiylik) [F] WWDC26 201: "keys are per-device", ID yo'q |
| Qayta o'rnatishdan keyin | **o'zgarmaydi** (TPM Clear ham o'zgartirmaydi [T]) | macOS'da ilovani o'chirish data-protection keychain yozuvini **avtomatik o'chirmaydi** [T]. Lekin yangi macOS foydalanuvchisi, keychain tozalash yoki OS qayta o'rnatish = yangi kalit [T] | **yangi kalit**: "App Attest keys don't survive reinstall, restore, transfer" [F] developer.apple.com/documentation/devicecheck/assessing-fraud-risk |
| Ilova yaxlitligi isboti | yo'q (TPM ilovani bilmaydi; AK/quote faqat boot holati) | yo'q | **bor**: RP ID = Team ID + imzo identifikatori; `apple_validation_category_01` (6 = Developer ID) [F] validating-apps-that-connect-to-your-server |
| OS holati isboti | PCR quote (Secure Boot, measured boot) | yo'q | `aclBlob` = SIP + Full Security [F] |
| Ko'paytirish signali | yo'q | yo'q | **risk metric**: so'nggi 30 kunda shu qurilmada ilovamiz uchun attestatsiya qilingan kalitlar soni (taxminiy) [F] assessing-fraud-risk |
| VM/emulyator | vTPM'da ishlab chiqaruvchi sertifikati yo'q => rad | VM'da SE yo'q [F-2] | VM'da attestatsiya yo'q [F-2] |

### 2.2. Barqaror qurilma identifikatorini qanday olamiz

App Attest qurilma identifikatorini **bermaydi**, bu Apple'ning ataylab qilgan maxfiylik qarori. Variantlar:

| Manba | Qayta o'rnatishdan omon qoladimi | Kim soxtalashtira oladi | Baho |
|---|---|---|---|
| **`IOPlatformSerialNumber` + `IOPlatformUUID`**, ilovamiz o'qiydi, so'rov App Attest assertion bilan imzolanadi | **ha** (apparatga bog'liq) | Server App Attest orqali biladiki so'rovni **bizning o'zgartirilmagan ilovamiz** SIP/Full Security yoqilgan haqiqiy Mac'da yubordi. Hardened runtime va library validation kod in'ektsiyasini to'sadi [T]. Seriyani soxtalashtirish uchun SIP o'chirish kerak, u holda attestatsiya o'tmaydi [F]. Qolgan yo'l: macOS yadrosi zaifligi (Apple darajasidagi exploit) | **asosiy kalit** (TPM EK o'rnida), [T] PoC |
| DeviceCheck 2 bit | **ha**: bitlar Apple serverida, qurilma bo'yicha saqlanadi; ularni qachon tozalashni dasturchi o'zi hal qiladi [F] DCDevice hujjati | token Apple tomonidan tasdiqlanadi | **yordamchi** ("bu qurilma mavsumda ro'yxatdan o'tgan" belgisi), lekin **Mac'da ishlashi tasdiqlanmagan** [T] |
| SE kaliti (keychain'da) | qisman (yuqorida) | yangi macOS foydalanuvchisi = yangi kalit | **imzo kaliti**, ID emas |
| App Attest kaliti | yo'q | - | **sessiya isboti**; risk metric orqali "qayta o'rnatish soni" signali |
| Managed Device Attestation (seriya + UDID, Apple imzosi) | ha | deyarli hech kim | **TPM EK'ning haqiqiy ekvivalenti**, lekin **MDM ro'yxatdan o'tish** talab qiladi (§3, M10) => fuqaro uchun qabul qilinmaydi |

**Asosiy konstruktiv qaror (taklif):** macOS uchun `reg` barmoq izi = `HMAC(pepper, "reg1|desktop|mac|" + sha256(IOPlatformSerialNumber || IOPlatformUUID))`. U faqat **App Attest bilan tasdiqlangan** ro'yxat so'rovidan qabul qilinadi. Qayta o'rnatishda App Attest kaliti yangilanadi, lekin seriya o'sha => **reg o'sha**, limit nolga qaytmaydi. Bu Windows'dagi "reg = EK" prinsipining macOS analogi (02 §6.2).

### 2.3. DeviceCheck bitlaridan foydalanish (agar Mac'da ishlasa)

- `bit0` = "shu mavsumda bizda desktop reg bor", `bit1` = "qurilma bloklangan/karantin" [T].
- Server `query_two_bits` va `update_two_bits` ni ES256 JWT bilan chaqiradi (.p8 kalit) [F] developer.apple.com/documentation/devicecheck/accessing-and-modifying-per-device-data.
- Foyda: seriya qandaydir yo'l bilan almashtirilsa ham Apple'ning qurilma bo'yicha bitlari "bu qurilma allaqachon ishlatilgan" deydi. 2 bit juda kam, shuning uchun bu faqat **ikkinchi qulf**.
- Xavf: Mac'da `DCDevice.isSupported` haqiqatan `true` ekanligi tasdiqlanmagan [F-2]. PoC'ning birinchi haftasida tekshiriladi. Ishlamasa sozlama `desktop.apple.devicecheck.required=false` bo'lib qoladi va `apple_se` qarori seriya + App Attest'ga tayanadi.

### 2.4. Kombinatsiya TPM'ga qanchalik yaqin

| Komponent | Vazifa |
|---|---|
| App Attest attestatsiyasi (Apple Root CA, `aclBlob`, validation category 6, RP ID) | haqiqiy Apple Silicon, SIP va Full Security yoqilgan, bizning o'zgartirilmagan ilovamiz |
| App Attest assertion (har so'rov: ro'yxat, inventar, `vote_ack`) | so'rov shu attestatsiya qilingan kalitdan, `counter` monoton, nonce |
| Seriya + UUID (assertion ichida, xeshlangan) | barqaror reg (qayta o'rnatishdan omon qoladi) |
| SE kaliti (CryptoKit, ixtiyoriy) | kanal imzosi; App Attest kaliti faqat assertion uchun |
| DeviceCheck bitlari (agar ishlasa) | Apple serverida "ishlatilgan qurilma" qulfi |
| Risk metric | bir qurilmada ko'p kalit = qayta o'rnatish yoki firibgarlik signali |

**Baho [T]:** Apple Silicon + macOS 27+ da bu kombinatsiya TPM EK + AK attestatsiyasiga **funksional jihatdan yaqin** (qiyinlik shkalasi 02 bo'yicha 4–4,5; TPM 5). Ikkita farq bor:

1. **Ishonch zanjiri Apple orqali o'tadi.** TPM'da ishlab chiqaruvchi sertifikati qurilmani to'g'ridan-to'g'ri aniqlaydi. Bu yerda esa qurilma ID'si "ishonchli ilova o'qigan seriya". U ilova kodining yaxlitligiga va macOS'ga tayanadi, apparat imzosiga emas.
2. **Apple serveriga bog'liqlik.** Attestatsiya Apple serveri orqali o'tadi, risk metric ham Apple'dan keladi. Apple xizmati ishlamasa ro'yxatdan o'tish to'xtaydi. Ovoz to'xtamaydi, chunki assertion lokal tekshiriladi [T].

### 2.5. Hujumlar va natija

Ustunlar: **TPM** = Windows/Linux `desktop_tpm`; **A** = Apple Silicon + macOS 27+ (`apple_se` to'plami); **T2** = Intel T2; **Eski** = Intel, T2'siz.

| Hujum | TPM | A (`apple_se`) | T2 | Eski |
|---|---|---|---|---|
| Ilovani qayta o'rnatish | reg o'sha (EK) | **reg o'sha** (seriya); App Attest kaliti yangi, risk metric +1 [F] | soxtalashtirish oson (tekshiruvchi yo'q) | oson |
| Yangi macOS foydalanuvchisi / OS qayta o'rnatish | reg o'sha | reg o'sha (seriya apparatda) [T] | oson | oson |
| VM (UTM, Parallels, Virtualization.framework) | vTPM sertifikatsiz => rad | **rad**: VM'da SE yo'q, App Attest yo'q [F-2]; `kern.hv_vmm_present` signali | VM'da istalgan seriya | xuddi shunday |
| Bir Mac'da ko'p OneID hisobi | limit 5/qurilma | limit N/qurilma (seriya bo'yicha) | - | - |
| Seriya/UUID soxtalashtirish | ahamiyatsiz (ID = EK) | SIP o'chirish kerak => attestatsiya o'tmaydi [F]; o'z mijozini yozish => App Attest yo'q => rad | **mumkin** (SIP o'chiriladi, server sezmaydi) | mumkin |
| SIP o'chirish / "jailbreak" | PCR quote orqali qisman ko'rinadi | `aclBlob` mos kelmaydi => **rad** [F] | aniqlanmaydi | aniqlanmaydi |
| Patchlangan ilova (o'z kodimizni o'zgartirish) | TPM imzosi baribir haqiqiy (bitta qurilma) | imzo o'zgaradi => RP ID / validation category mos emas => rad [F] | aniqlanmaydi | aniqlanmaydi |
| Bitta buzilgan Mac ko'p hisobga assertion "xizmat qiladi" | 1 EK = 1 reg | risk metric ko'tariladi [F]; seriya bo'yicha limit | - | - |
| macOS yadro exploit'i (0-day) | TPM'ga ta'sir qilmaydi | **qoldiq xavf** (seriyani soxtalashtirish mumkin bo'lib qoladi) [T] | - | - |
| Haqiqiy Mac'larni ommaviy sotib olish/ijaraga olish (Mac bulut: AWS EC2 Mac, MacStadium) | qoldiq | qoldiq; bulut Mac IP/ASN signali, `kern.hv_vmm_present` EC2'da 0 qaytgan holat bor [F-2] forum 738564 => ASN ro'yxati kerak | - | - |
| RDP/Screen Sharing (boshqaning Mac'i) | qoldiq | qoldiq; telefon 2FA | - | - |
| **Natija** | **5** | **4–4,5** [T] | **1–2 => rad** | **1 => rad** |

---

## 3. Muammolar va yechimlar

| # | Muammo | Tafsilot | Yechim(lar) |
|---|---|---|---|
| M1 | **Apple Developer Program, vazirlik nomida** | Developer ID va notarizatsiya uchun **tashkilot hisobi** kerak. Tashkilotlar odatda D-U-N-S raqami bilan tasdiqlanadi (bepul, 5 ish kunigacha). Hukumat tashkilotlari uchun Apple sahifalarida "majburiy emas / hukumatdan boshqa hammaga majburiy" degan ifodalar uchraydi [F-2] developer.apple.com/support/D-U-N-S/ , developer.apple.com/programs/enroll/. Hukumat uchun to'lovdan ozod qilish (fee waiver) bor, lekin 2018 yilda faqat AQSh uchun edi [F-2] | (1) Hisobni **operator tashkilot** (vazirlik yoki uning IT korxonasi) nomida yuridik shaxs sifatida ochish; imzolash huquqiga ega shaxs; (2) D-U-N-S'ni oldindan olish (Dun & Bradstreet O'zbekiston vakili orqali [T]); (3) $99/yil to'lash, fee waiver'ga tayanmaslik; (4) **2–6 hafta** zaxira [T]; (5) Team ID o'zgarmasligi muhim: App Attest RP ID shunga bog'liq, hisob almashsa barcha macOS reglari "yangi" bo'ladi |
| M2 | **Notarizatsiya, Gatekeeper** | macOS 15 dan Control-click orqali Gatekeeper'ni chetlab o'tish olib tashlangan, faqat Settings'da "Open Anyway" qolgan [F-2] developer.apple.com/forums/thread/768376. Notarizatsiya o'tsa ham staple qilinmagan bo'lsa ogohlantirish chiqadi [F-2] | Developer ID Application + Installer sertifikatlari; hardened runtime; `xcrun notarytool submit --wait`; `xcrun stapler staple` (`.pkg`/`.dmg`); CI'da avtomatik; notarizatsiya qilinmagan build hech qachon tarqatilmaydi |
| M3 | **Build uchun Mac kerak** | Xcode faqat macOS'da ishlaydi; imzo va notarizatsiya ham Mac'da [T] | (a) Egasining Mac'i (Apple Silicon bo'lsa yaxshi: test ham shu yerda); (b) CI: GitHub Actions macOS runner yoki self-hosted Mac mini (M-seriya) [T]; (c) imzo kaliti CI sirlarida emas, alohida Mac'dagi keychain'da yoki HSM'da (yetkazib berish zanjiri xavfi, 04 #14) |
| M4 | **App Attest server tekshiruvi** | Apple tekshiruv endpoint'ini bermaydi, server o'zi tekshiradi [F-2] forum 818677. Qadamlar: x5c zanjiri => App Attest Root CA; nonce (OID 1.2.840.113635.100.8.2); **macOS: `aclBlob` (OID ...100.8.6) aniq qiymatga teng**; kalit xeshi = keyId; RP ID xeshi; counter=0; AAGUID (`appattestdevelop` / `appattest`+7×0x00); `apple_validation_category_01` (6 = Developer ID); `apple_bundle_version_01` [F] validating-apps-that-connect-to-your-server | PHP'da (monolit) yoki alohida kichik xizmatda; tayyor kutubxonalar bor (Rust `appattest`, Swift `AppAttest`) [F-2], lekin **o'z test vektorlarimiz** bilan; Apple namunasidagi qiymatlar bir-biriga mos kelmasligi haqida xabar bor [F-2] forum 842509; macOS'da RP ID bundle ID emas, **imzo identifikatori** [F]; dev va prod kalitlarini aralashtirmaslik |
| M5 | **Receipt va risk metric** | Receipt'ni Apple Root CA G3 bilan tekshirish, 5 daqiqalik yangilik, `data.appattest.apple.com/v1/attestationData`, JWT (APNs uslubi) [F] assessing-fraud-risk. Hujjatdagi prod URL "App Store, TestFlight, Enterprise" deydi, Developer ID aytilmagan [F] => Developer ID uchun qaysi muhit ekani **PoC** [T] | Receipt'ni attestatsiyada saqlash; metric'ni har 24 soatda yangilash (Not Before/Expiration oynasi); bloklash uchun emas, **tergov signali** sifatida (Apple tavsiyasi) [F] WWDC26 201 |
| M6 | **DeviceCheck .p8 kaliti** | ES256 JWT, Key ID + Team ID; `api.devicecheck.apple.com` (dev: `api.development.devicecheck.apple.com`) [T] | Kalit faqat serverda (KMS/HSM, 04 #14); rotatsiya; App Attest receipt va DeviceCheck uchun **bitta** DeviceCheck yoqilgan kalit [F] assessing-fraud-risk |
| M7 | **Tray (menyu satri)** | `NSStatusItem`; Dock'siz ilova (`LSUIElement=YES`) [T] | Menyu satri ilovasi: holat, juftlash kodi, "Ovoz berasizmi?" oynasi |
| M8 | **Login item va App Attest konteksti** | `SMAppService` macOS 13+ (`register()`) [F] developer.apple.com/documentation/servicemanagement/smappservice; App Attest **LaunchAgent/daemon'da yo'q** [F] forum 836329 | **Bitta ilova jarayoni**: menyu satri ilovasining o'zi `SMAppService.mainApp` orqali login item bo'ladi; App Attest va ovoz tasdiqlash shu jarayonda; alohida LaunchAgent yo'q. `LSUIElement` ilova Apple ta'rifidagi "to'liq Mac ilovasi" hisoblanishi **PoC'da tasdiqlanadi** [T]. Sandbox'li ilovada `false` kuzatilgan [F-2] => avval sandbox'siz Developer ID build'ni sinash |
| M9 | **Safari va `ws://127.0.0.1`** | Safari https sahifadan `ws://` localhost'ni bloklaydi [F] bugs.webkit.org/show_bug.cgi?id=171934 (03) | **Server orqali presence** (ilova <-> gateway kanali, 03 tavsiya C) + **custom URL scheme** `obdesk://pair?code=...` (05 §3.3) + 6 xonali kod. macOS'da mahalliy port **umuman ochilmaydi** (hujum yuzasi kichrayadi). Ixtiyoriy: Universal Links (Associated Domains) orqali `https://<domen>/app/...` => ilova [T] |
| M10 | **MDM bo'lmagan qurilmalar** | Managed Device Attestation faqat MDM bilan ishlaydi [F]; fuqaroning shaxsiy Mac'ini davlat MDM'iga ulash = masofaviy boshqaruv imkoniyati, maxfiylik va ishonch muammosi [T] | **Ishlatmaymiz** (fuqaro uchun). Faqat davlat xizmatchilari Mac'lari uchun kelajakdagi ixtiyoriy kanal [T]. Asosiy yo'l: App Attest (MDM shart emas) |
| M11 | **Intel T2 va T2'siz Mac'lar** | App Attest yo'q (§1.2) | **Rad** + aniq xabar: "Bu Mac kompyuterdan ovoz berish uchun mos emas. Telefon ilovasidan foydalaning." Panelda `desktop.macos.intel.mode = reject` (standart). Kelajakda o'zgartirish imkoniyati yo'q, chunki Intel macOS 27 olmaydi |
| M12 | **macOS 27 dan eski Apple Silicon** | App Attest yo'q | Ilova o'rnatiladi, lekin "macOS 27 ga yangilang" deydi; ro'yxatdan o'tmaydi |
| M13 | **Rosetta ostida ishga tushish** | universal binary'da x86 qismi Rosetta'da ishlashi mumkin | Faqat **arm64** build (Intel baribir rad); `sysctl.proc_translated=1` => rad |
| M14 | **Apple xizmatiga bog'liqlik** | attestatsiya va metric Apple serverida | Ro'yxat vaqtida Apple ishlamasa: qayta urinish (fail-closed: reg yo'q); ovoz vaqtida assertion lokal tekshiriladi, Apple'ga murojaat yo'q [T] |
| M15 | **Huquqiy: seriya xeshi** | seriya + PINFL bog'lanishi = shaxsiy ma'lumot (02 §7, 07 C.5) | Faqat HMAC; xom seriya serverga yetmaydi (V1); rozilik matnida "Mac seriya raqami xeshi" aniq ko'rsatiladi |
| M16 | **Apple siyosati o'zgarishi** | App Attest macOS'da yangi (2026); xatti-harakati, cheklovlari o'zgarishi mumkin (beta va 27.0.1 da g'alati holatlar) [F-2] | Kill-switch `desktop.macos.enabled`; ilova versiyasi bo'yicha minimal; har macOS yangilanishida regressiya testi |

---

## 4. Variantlar va tavsiya (qaror egasida)

### 4.1. O'zbekistonda macOS ulushi

StatCounter (desktop, O'zbekiston) oylar bo'yicha keskin farq qiladi. 2026 iyun: macOS + OS X ≈ 9,7 %; iyul ≈ 26 % (aniq og'ish); sentyabr ≈ 15 % [F-2] gs.statcounter.com/os-market-share/desktop/uzbekistan. Bu **veb-trafik** ulushi, kompyuterlar soni emas. Toshkent va yuqori daromadli foydalanuvchilar ko'proq ko'rinadi.

**Taxmin [T]:** fuqarolar kompyuterlari orasida Mac 5–12 %. Ulardan Apple Silicon 55–75 % (2020 dan beri sotilgan va Intel'lar eskirmoqda). macOS 27 ga yangilangani 2027 bahorigacha 50–70 %, keyin ko'proq. Amaldagi `apple_se` qamrovi **kompyuterdan ovoz beruvchilarning ~3–8 %** i [T].

### 4.2. Variantlar

| Variant | Mazmuni | Qamrov (macOS foydalanuvchilaridan) | Xavf | Ish hajmi |
|---|---|---|---|---|
| **(a) macOS 1-relizda yo'q** | TPMsiz = rad qoidasi to'liq qo'llanadi; Mac egalari telefon ilovasidan ovoz beradi | 0 % | eng past (yangi hujum yuzasi yo'q); siyosiy/UX: "Mac'dan ovoz berolmayman" shikoyatlari, ayniqsa qamrov 10–15 % bo'lsa | 0 (lekin keyinroq baribir kerak) |
| **(b) `apple_se`: faqat Apple Silicon + macOS 27+**, App Attest + seriya + (DeviceCheck) | alohida ishonch darajasi, panelda alohida yoqiladi (**standart o'chiq**), alohida chegara (masalan 2 ovoz/qurilma/mavsum), telefon 2FA majburiy | ~50–70 % (Apple Silicon + 27), o'sib boradi | o'rtacha-past: §2.5 dagi qoldiqlar (OS 0-day, Apple'ga bog'liqlik, yangi API'ning yetilmaganligi); kamroq kvota bilan cheklanadi | Swift ilova + server App Attest: 8–12 odam-hafta (§6.5) |
| **(c) to'liq teng** | `apple_se` = `desktop_tpm` (5 ovoz) | (b) bilan bir xil | (b) dan yuqori: Apple tomonidagi zanjir (seriya ilova orqali) TPM imzosidan zaifroq; buzilgan har Mac 5 ovoz beradi | (b) bilan bir xil |
| (d) T2/eski Intel'ni ham qo'shish (`desktop_soft`) | dasturiy kalit, kvota 1 | +25–45 % | **yuqori**: server tekshira olmaydi; egasining "TPMsiz rad" qaroriga **zid** | - |

### 4.3. Tavsiya: (b), bosqichma-bosqich

1. **Texnik tayyorgarlik 1-relizda, yoqish 1-reliz + pilotda.** Windows MVP bilan parallel ravishda macOS PoC (2–3 hafta) va ilova qilinadi. Panelda `desktop.macos.enabled=false` (standart). Pilotda 50–200 ta real Apple Silicon Mac'da yoqiladi, keyin egasi qaror qiladi.
2. **Nega (a) emas:** (a) xavfsiz, lekin macOS foydalanuvchisi kompyuterdan ovoz bera olmaydi. Egasi "kompyuterdan faqat ilova" deb qaror qilgan, shuning uchun Mac egasi **telefonga majburan o'tadi**. App Attest macOS 27 bilan endi mavjud bo'lgani uchun texnik asos bor.
3. **Nega (c) emas:** ishonch zanjiri TPM'dan bir pog'ona past (§2.4). Yangi API'ning birinchi yilida noma'lum xatti-harakatlar kuzatilgan (forum 836329, 850096). Kichik kvota xavfni cheklaydi. Pilot statistikasi (risk metric taqsimoti, qayta o'rnatishlar, drift) yaxshi bo'lsa, kvotani panelda oshirish mumkin.
4. **Nega bu "TPMsiz rad" qoidasiga zid emas:** qoida mazmunan "apparat ildizli, uchinchi tomon tasdiqlagan attestatsiyasiz rad" deb talqin qilinadi. Apple Silicon + App Attest shu talabga javob beradi (Apple CA zanjiri, SE). T2 va eski Intel javob bermaydi, shuning uchun ular rad etiladi. **Egasi bu talqinni tasdiqlashi kerak** (§7 savol 1).

---

## 5. Panel sozlamalari (macOS), eng qattiq standartlar

Hammasi Limit registri orqali (08 §6). Yumshatish = superadmin + step-up + kritik audit. **Panel qo'llanmasi yangilanadi** (memory qoidasi).

| Kalit (shartli nom) | Standart (eng qattiq) | Qiymatlar | Izoh |
|---|---|---|---|
| `desktop.macos.enabled` | **false** | true/false | asosiy kill-switch |
| `desktop.apple_se.accepted` | **false** | true/false | `apple_se` ishonch darajasini TPM ekvivalenti sifatida qabul qilish |
| `desktop.apple_se.vote_limit` | **2** | 0–5 | ovoz/qurilma/mavsum (Windows TPM: 5) |
| `desktop.apple_se.accounts_per_device` | **2** | 1–5 | bir Mac'ga bog'langan OneID hisoblari |
| `desktop.macos.min_version` | **27.0** | versiya | App Attest uchun pastki chegara |
| `desktop.macos.min_app_version` | joriy | versiya | majburiy yangilash |
| `desktop.macos.arch` | **arm64** | arm64 | Intel (x86_64) rad |
| `desktop.macos.intel.mode` | **reject** | reject | o'zgartirib bo'lmaydi (Intel'da App Attest yo'q); ma'lumot uchun |
| `desktop.macos.rosetta` | **reject** | reject/flag | `sysctl.proc_translated` |
| `desktop.macos.vm` | **reject** | reject/flag | `kern.hv_vmm_present`, `hw.model` VirtualMac, attestatsiya yo'qligi |
| `desktop.apple.app_attest.required` | **true** | true | `apple_se` uchun majburiy (false = macOS umuman yopiq) |
| `desktop.apple.app_attest.env` | **production** | production/development | development faqat staging'da |
| `desktop.apple.app_attest.validation_categories` | **[6]** | ro'yxat | 6 = Developer ID; 3 (dev) faqat staging |
| `desktop.apple.app_attest.acl_blob_strict` | **true** | true | SIP + Full Security majburiy |
| `desktop.apple.risk_metric.flag_threshold` | **3** | 1–20 | 30 kunda kalitlar soni >= N => flag |
| `desktop.apple.risk_metric.quarantine_threshold` | **6** | 2–50 | >= N => karantin (bloklash emas, ko'rib chiqish) |
| `desktop.apple.risk_metric.refresh_hours` | **24** | 1–720 | receipt yangilash |
| `desktop.apple.devicecheck.enabled` | **true** (agar PoC ishlasa) | true/false | 2 bit qulf |
| `desktop.apple.devicecheck.required` | **false** (PoC'gacha) | true/false | ishlamasa reg rad etilmasin |
| `desktop.macos.serial_binding` | **required** | required | reg = seriya+UUID HMAC |
| `desktop.macos.hard_drift` | **serial, uuid, hw.model, chip** => karantin | ro'yxat | Apple Silicon'da RAM/SSD lehimlangan: o'zgarishi = shubha |
| `desktop.macos.reinstall_limit` | **3/mavsum** | N | bir seriyada yangi App Attest kaliti soni; ortig'i => karantin |
| `desktop.macos.phone_2fa` | **majburiy** | ha | 08 §6 bilan bir xil |
| `desktop.macos.cloud_asn_reject` | **true** | true/false | Mac bulut provayderlari (EC2 Mac, MacStadium va h.k.) ASN ro'yxati |
| `desktop.macos.local_port` | **off** | off | macOS'da mahalliy port yo'q, faqat deep link + kod |
| `desktop.macos.remote_session` | **flag** | flag/reject | Screen Sharing/ARD belgisi |

---

## 6. macOS ilovasi texnik rejasi (Swift)

### 6.1. Modullar

```
ob-desktop-mac/                       (Swift 6, Xcode 27, faqat arm64, macOS 27+)
  App/            SwiftUI + NSStatusItem menyu satri ilovasi (LSUIElement), SMAppService.mainApp login item
  Attest/         DCAppAttestService: generateKey, attestKey, generateAssertion; keyId Keychain'da
  DeviceCheck/    DCDevice.generateToken (PoC natijasiga ko'ra)
  Enclave/        CryptoKit SecureEnclave.P256 kanal kaliti (ixtiyoriy, App Attest'dan alohida)
  Inventory/      IOKit (IOPlatformExpertDevice: serial, UUID), sysctl (hw.model, machdep, kern.hv_vmm_present,
                  sysctl.proc_translated), system_profiler JSON (SPHardware, SPNVMe, SPDisplays), getifaddrs
  Posture/        SIP/arch/VM/Rosetta/remote-session signallari (faqat signal; asosiy isbot = aclBlob)
  Channel/        URLSessionWebSocketTask -> gw.<domen> (TLS pinning), heartbeat, presence (05)
  Protocol/       dk-reg-1 / dk-inv-1 (05, 07 C.3) + "attest" bloki; umumiy test vektorlari
  DeepLink/       obdesk:// URL sxemasi (Info.plist CFBundleURLTypes), ixtiyoriy Associated Domains
  Update/         imzolangan manifest (/dk/v1/update/check), yangi .pkg ni yuklab o'rnatish
  UI/             juftlash kodi, "Ovoz berasizmi?" (+ LocalAuthentication: Touch ID / parol), diagnostika
```

`dk-reg-1` ga macOS bloki (taklif): `"apple": {"attestation_b64", "key_id_b64", "assertion_b64", "devicecheck_token_b64"?, "serial_hash", "uuid_hash", "hw_model", "os": "27.1"}`. Inventar va `vote_ack` App Attest **assertion** bilan imzolanadi (`clientData` = kanonik JSON + server nonce).

### 6.2. Kerakli Apple API'lari

| Soha | API |
|---|---|
| Attestatsiya | `DeviceCheck.DCAppAttestService` (`isSupported`, `generateKey`, `attestKey(_:clientDataHash:)`, `generateAssertion`) [F]; entitlement `com.apple.developer.devicecheck.appattest-environment` [F] |
| Qurilma bitlari | `DCDevice.current.generateToken` [F] |
| Kalitlar | `CryptoKit.SecureEnclave.P256.Signing`, `Security` (`SecItemAdd`, data-protection keychain, access group) [T] |
| Inventar | `IOKit` (`IOServiceGetMatchingService`, `IORegistryEntryCreateCFProperty`), `sysctlbyname`, `Process` + `system_profiler -json` [T] |
| Tizim | `ServiceManagement.SMAppService.mainApp.register()` [F]; `AppKit.NSStatusItem` [T]; `LocalAuthentication.LAContext` [T] |
| Tarmoq | `URLSessionWebSocketTask`, `Network.NWPathMonitor` [T] |
| Imzo/tarqatish | `codesign --options runtime`, `productbuild --sign "Developer ID Installer"`, `xcrun notarytool`, `xcrun stapler` [T] |

### 6.3. Imzo va notarizatsiya quvuri

1. Apple Developer (tashkilot) => Team ID; App ID (explicit) + App Attest capability; Developer ID Application va Developer ID Installer sertifikatlari; DeviceCheck kaliti (.p8) faqat serverga.
2. CI (self-hosted Apple Silicon Mac mini yoki egasining Mac'i): `xcodebuild archive` (arm64, Release, hardened runtime, entitlement'lar) => `codesign --verify --strict` => `.pkg` (`productbuild`) => `notarytool submit --wait` => `stapler staple` => `spctl -a -vv -t install` tekshiruvi => SHA-256 => imzolangan yangilash manifesti.
3. Imzo kalitlari: CI sirlarida emas; alohida himoyalangan Mac keychain'ida, chiqarish ikki kishilik tasdiq bilan (04 #14).
4. Server: App Attest tekshiruvchisi (§3 M4) + receipt/metric jobi + DeviceCheck mijozi; conformance test (har ilova build'i staging'da attestatsiyadan o'tishi shart).

### 6.4. Test matritsasi

| Qurilma / holat | Kutilgan natija |
|---|---|
| M1 (2020), M2, M3, M4 (MacBook Air/Pro, iMac, mini), MacBook Neo (A18 Pro) — macOS 27.x | `apple_se` reg, ovoz |
| Apple Silicon, macOS 26 | "yangilang", reg yo'q |
| Apple Silicon, SIP o'chiq yoki Reduced Security | attestatsiya `aclBlob` bo'yicha **rad** |
| Intel T2 (MBP 2019, iMac 2020), macOS 26 | **rad** (`isSupported=false`) |
| Intel T2'siz | **rad** |
| UTM / Parallels / VirtualBuddy (Virtualization.framework) macOS 27 mehmon | **rad** (SE yo'q) |
| Rosetta ostida x86 build (agar kimdir qursa) | **rad** |
| Qayta o'rnatish ×3, yangi macOS foydalanuvchisi, OS'ni toza o'rnatish | reg o'sha; risk metric o'sadi; `reinstall_limit` ishlaydi |
| Bir Mac, 3 OneID hisob | 2 tasi bog'lanadi, 3-si rad |
| Development imzoli build prod serverga | validation category 3 => rad |
| Patchlangan (qayta imzolangan) ilova | RP ID/category mos emas => rad |
| Tarmoq uzilishi, presence TTL, Safari/Chrome/Firefox deep link | 03/05 mezonlari |
| FileVault yoqiq/o'chiq, standart foydalanuvchi (admin emas), MDM ostidagi korporativ Mac | ishlaydi; MDM siyosati login item'ni bloklasa — diagnostika |
| DeviceCheck `isSupported` (PoC) | natija yoziladi; `required` qarori shunga qarab |

### 6.5. Mac kerakligi va muddat bahosi [T]

- **Apparat:** kamida 2 ta Apple Silicon Mac (build/CI + test). Egasining Mac'i boshlash uchun yetarli (agar Apple Silicon va macOS 27 bo'lsa). Test parki: M1 + M3/M4 + 1 ta Intel T2 (rad testi uchun) + VM.
- **Mutaxassis:** 1 Swift dasturchi (macOS tizim API tajribasi bilan) + 0,3 backend (App Attest server tekshiruvi PHP'da) + QA.

| Bosqich | Davomiylik | Natija |
|---|---|---|
| P0: Apple Developer hisob (tashkilot, D-U-N-S) | 2–6 hafta (parallel) | Team ID, sertifikatlar |
| P1: PoC (App Attest macOS 27 Developer ID build'da, `LSUIElement` + login item'da `isSupported`, DeviceCheck Mac'da, seriya o'qish, VM/SIP rad) | 2–3 hafta | go/no-go hisoboti |
| P2: Ilova (modullar 6.1) | 5–7 hafta | beta |
| P3: Server (attest tekshiruvchi, receipt/metric, DeviceCheck, panel sozlamalari) | 2–3 hafta (P2 bilan parallel) | conformance test |
| P4: Imzo/notarizatsiya CI, yangilash | 1 hafta | reliz quvuri |
| P5: Test matritsasi + ichki pentest | 2 hafta | |
| P6: Pilot (50–200 Mac) | 3–4 hafta | metric taqsimoti, kvota qarori |
| **Jami** | **~12–16 hafta kalendar**, **8–12 odam-hafta** dasturlash (01 §: 5/8/12 bilan mos) | |

---

## 7. Xulosa

### 7.1. Eng muhim 5 topilma

1. **App Attest macOS'da faqat macOS 27 dan boshlab ishlaydi** (2026-09-14 chiqqan) [F]. Undan oldin Apple hujjati bo'yicha barcha Mac'larda `false` edi. macOS 27 faqat Apple Silicon'da ishlaydi [F-2], shuning uchun **Intel T2 Mac'lar hech qachon App Attest olmaydi** va TPMsiz Windows bilan teng => rad.
2. **macOS'da App Attest kaliti SIP + Full Security siyosatiga bog'langan.** Server `aclBlob` OID'ni aniq qiymat bilan tekshiradi [F]. SIP'ni o'chirgan yoki xavfsizlikni pasaytirgan Mac attestatsiyadan o'tmaydi. Bu TPM PCR quote'ning qisman analogi.
3. **App Attest qurilma ID'sini bermaydi, kaliti qayta o'rnatishda yangilanadi** [F]. Yechim: reg = **App Attest bilan tasdiqlangan ilova o'qigan `IOPlatformSerialNumber`/UUID xeshi**. U qayta o'rnatishdan omon qoladi va SIP o'chmaguncha soxtalashtirilmaydi [T, PoC]. Risk metric (30 kunda kalitlar soni) qayta o'rnatishni sanaydi [F].
4. **TPM EK'ning haqiqiy ekvivalenti (Managed Device Attestation: Apple imzolagan seriya/UDID) faqat MDM bilan ishlaydi** [F] va fuqaro qurilmasi uchun yaroqsiz. **DeviceCheck 2 bit** reinstalldan omon qoladi [F], lekin Mac'da ishlashi tasdiqlanmagan [F-2] => PoC.
5. **App Attest faqat to'liq ilova jarayonida ishlaydi**, LaunchAgent/daemon'da emas [F]. Arxitektura: bitta menyu satri ilovasi + `SMAppService.mainApp`. Mahalliy port yo'q (Safari), faqat server presence + `obdesk://` + kod.

### 7.2. Tavsiya

**(b) varianti:** `apple_se` = Apple Silicon + macOS 27+ + App Attest (`aclBlob`, Developer ID kategoriyasi) + seriya bilan bog'langan reg + (DeviceCheck, agar ishlasa). Panelda **standart o'chiq**, kvota 2/qurilma/mavsum, telefon 2FA majburiy. Intel (T2 ham) va VM rad. Ilova Windows MVP bilan parallel tayyorlanadi, pilotdan keyin egasi yoqadi. (c) to'liq teng qilish tavsiya etilmaydi. (a) xavfsiz, lekin Mac egalarini (taxminan 10–15 % veb-trafik) telefonga majbur qiladi.

### 7.3. Egasi uchun savollar

1. "TPMsiz rad" qoidasini "apparat ildizli, uchinchi tomon tasdiqlagan attestatsiyasiz rad" deb talqin qilamizmi? Shunda Apple Silicon + App Attest qabul qilinadi.
2. Variant: (a), (b) yoki (c)? (b) bo'lsa `apple_se` kvotasi: 1, 2 yoki 3?
3. Apple Developer hisobi qaysi yuridik shaxs nomida ochiladi (vazirlik yoki IT korxona)? D-U-N-S kim tomonidan olinadi? Team ID keyin o'zgarmasligi kerak.
4. Egasining Mac'i: modeli (Apple Silicon?) va macOS versiyasi? CI uchun alohida Mac mini sotib olinadimi?
5. Rozilik matniga "Mac seriya raqami xeshi va Apple attestatsiya xizmati" qo'shiladimi (Apple serveriga so'rov ketadi)?
6. macOS 27 dan eski Apple Silicon foydalanuvchilariga "yangilang" xabari yetarlimi yoki ularga ham telefon yo'nalishi ko'rsatiladimi?

---

## Manbalar

- App Attest `isSupported` (Mac'da `false` izohi, macOS 11+ mavjudligi): https://developer.apple.com/documentation/devicecheck/dcappattestservice/issupported
- App Attest server tekshiruvi (macOS `aclBlob`, validation category, RP ID = imzo identifikatori): https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
- Risk metric, receipt, reinstall'da yangi kalit: https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk
- WWDC26 201 "Secure your apps with App Attest" (macOS 27+, SIP + Full Security, fraud metric): https://developer.apple.com/videos/play/wwdc2026/201/
- macOS 27 da faqat to'liq ilova / foydalanuvchi konteksti (Apple muhandisi): https://developer.apple.com/forums/thread/836329 ; https://developer.apple.com/forums/thread/831492
- Mac'da App Attest/DeviceCheck tarixi (T2'da `false`, 2026 holati): https://developer.apple.com/forums/thread/682488
- macOS dev build'da production AAGUID: https://developer.apple.com/forums/thread/850096
- Apple namunasidagi nomuvofiqlik: https://developer.apple.com/forums/thread/842509 ; server o'zi tekshiradi: https://developer.apple.com/forums/thread/818677
- DCDevice (macOS 10.15+, 2 bit, reset): https://developer.apple.com/documentation/devicecheck/dcdevice ; https://developer.apple.com/documentation/devicecheck/accessing-and-modifying-per-device-data ; M1'da DeviceCheck: https://developer.apple.com/forums/thread/668255 , https://developer.apple.com/forums/thread/682847
- Managed Device Attestation (macOS 14+, Apple Silicon, MDM, seriya/UDID, Enterprise Attestation Root CA): https://support.apple.com/guide/deployment/dep28afbde6a ; https://support.apple.com/guide/security/sec8a37b4cb2
- Secure Enclave bor Mac'lar: https://support.apple.com/guide/security/secf020d1074 ; T2 ro'yxati: https://support.apple.com/HT208862 ; T1 bahsi: https://eclecticlight.co/2025/08/30/a-brief-history-of-the-secure-enclave/
- macOS 27 chiqishi va mosligi: https://www.macrumors.com/2026/09/10/macos-27-golden-gate-release-date/ ; https://www.macrumors.com/2026/06/03/macos-27-wont-run-on-these-macs/ ; https://appleinsider.com/articles/26/06/08/macos-27-compatibility-list-focuses-entirely-on-apple-silicon
- Intel uchun oxirgi macOS 26, xavfsizlik ~2028, Rosetta: https://eclecticlight.co/2025/07/04/whats-the-future-for-your-intel-mac/ ; https://www.engadget.com/computing/macos-tahoe-is-the-end-of-the-line-for-intel-macs-113036626.html ; https://wccftech.com/macos-tahoe-26-will-be-the-final-intel-compatible-update-as-apple-phases-out-rosetta-2-with-macos-28-ending-support-for-x86-apps/
- VM: SE yo'qligi va seriya: https://khronokernel.com/macos/2023/08/18/AS-VM-SERIAL.html ; VM identifikatori: https://eclecticlight.co/2022/08/24/virtualisation-on-apple-silicon-macs-11-machine-identities/ ; `kern.hv_vmm_present`: https://developer.apple.com/forums/thread/738564 ; `VirtualMac2,1`: https://theapplewiki.com/wiki/VirtualMac2,1 ; VM'da Apple ID: https://developer.apple.com/forums/thread/707682
- SMAppService: https://developer.apple.com/documentation/servicemanagement/smappservice
- Gatekeeper macOS 15: https://developer.apple.com/forums/thread/768376 ; https://mjtsai.com/blog/2024/07/05/sequoia-removes-gatekeeper-contextual-menu-override
- Apple Developer, D-U-N-S, fee waiver: https://developer.apple.com/support/D-U-N-S/ ; https://developer.apple.com/programs/enroll/ ; https://developer.apple.com/support/fee-waiver ; https://developer.apple.com/support/compare-memberships
- Safari `ws://` localhost: https://bugs.webkit.org/show_bug.cgi?id=171934
- O'zbekiston OS ulushi: https://gs.statcounter.com/os-market-share/desktop/uzbekistan
- Repo [K]: `desktop-app/docs/00..08`, `src/Modules/Vote/Device/DeviceRegistry.php`, `VotePaths.php`, `DeviceRegistryLimits.php`.

## Taxminlar

1. Ilova o'qigan seriya/UUID'ni SIP + Full Security + hardened runtime sharoitida soxtalashtirib bo'lmasligi va bu App Attest bilan birga TPM'ga yaqin ekanligi ekspert bahosi [T]. Bu hujjatning **asosiy farazi**, PoC va tashqi pentest bilan tekshiriladi.
2. `LSUIElement` menyu satri ilovasi + `SMAppService.mainApp` App Attest uchun "to'liq Mac ilovasi" hisoblanishi [T]. Sandbox'li ilovada `false` kuzatilgani [F-2] faqat beta davridagi bitta xabar.
3. DeviceCheck (`DCDevice`) Mac'da ishlashi tasdiqlanmagan [T]. 2 bitning reinstalldan omon qolishi Apple server saqlashidan kelib chiqadi [F], lekin Mac uchun alohida tasdiq yo'q.
4. Developer ID ilovalari App Attest production muhitida ishlashi: validation category 6 mavjud [F], receipt URL hujjatida Developer ID nomi yo'q [T].
5. macOS'da ilova o'chirilganda data-protection keychain yozuvi qolishi [T].
6. O'zbekistonda Mac ulushi, Apple Silicon ulushi, macOS 27 ga yangilanish sur'ati: taxmin; StatCounter oylar bo'yicha bir-biriga zid [F-2].
7. Muddat va odam-hafta bahosi [T]; 01 dagi 5/8/12 hafta bilan mos.
8. D-U-N-S hukumat tashkiloti uchun majburiyligi Apple sahifalarida turlicha ifodalangan [F-2]; Apple bilan aniqlashtiriladi.
9. Apple siyosati (App Attest macOS'da 2026 da yangi) o'zgarishi mumkin; hujjat 2026-11-26 holatiga ko'ra.
10. Hech narsa o'lchanmagan, hech bir kod ishga tushirilmagan.
