# 10. Ilovani buzishdan himoya: halol tahlil va qaror

Sana: 2026-11-27. Holat: **qaror + amalga oshirilgan** (spec `desktop-app/spec/TAMPER.md`, server `src/Modules/Desktop`, Windows va Linux ilovalari). Belgilar: **[K]** kodda bor (shu ishda), **[F]** manba bilan, **[T]** taxmin yoki sinalmagan. Oldingi tahlil: `04-XAVF-VA-QARSHILIKLAR.md` (bu hujjat uni to'ldiradi).

Egasi talabi: *"Ilovani buzishni imkonsiz qilish kerak."* Asosiy tahdid: yig'ilgan OneID loginlari bilan ommaviy ovoz (firibgarlar va dasturchilar). Qoida: hamma narsa paneldan, standart ENG QATTIQ.

## 1. Qisqa xulosa (halol)

1. **Ilovani buzib bo'lmaydigan qilish mumkin emas.** Bu muhandislik kamchiligi emas, matematik va fizik fakt (§2 isbot). Kompyuter egasi (yoki uning kompyuterini boshqarayotgan firibgar) ilova kodini, xotirasini, OS yadrosini va kiritish qurilmalarini to'liq boshqaradi. Har qanday "o'zini tekshirish" kodi ham shu kompyuterda ishlaydi va o'chirib qo'yilishi yoki yolg'on javob berishga majburlanishi mumkin.
2. **To'g'ri maqsad boshqa: ilovani buzish hujumchiga FOYDA bermasin.** Ishonch ilovada emas, **serverda va TPM ichida**: kalitlar TPM'dan chiqmaydi, har ovoz TPM AK quote + DSK imzosi bilan, EK sertifikati ishlab chiqaruvchi zanjiriga bog'langan, VM/emulyator rad, klon aniqlanadi, telefon 2FA har ovozda, qurilma limiti (5/mavsum). Buzilgan ilova ham faqat **o'sha bitta haqiqiy kompyuter** nomidan va **o'sha telefon tasdig'i bilan** ishlay oladi.
3. Bu ishda qo'shildi [K]: (a) ilova o'zi ko'rgan **buzish signallarini** (debugger, hook, injeksiya, RDP/masofaviy boshqaruv, avtomatlashtirish dasturi, sun'iy bosish, o'z faylining SHA-256 xeshi, kod imzosi) har heartbeat va har ovoz intentida **TPM kaliti bilan imzolab** yuboradi; (b) **qarorni server** qiladi: har signal uchun panel harakati (karantin / ovozni bloklash / belgi / e'tiborsiz), standart eng qattiq; (c) server **ruxsat etilgan release xeshlari** ro'yxati (panel "Versiyalar"); (d) **server anomaliya qoidalari** (heartbeat ritmi, tasdiq tezligi va bir xil ritm, bir IP'dan ko'p kompyuter, bir IP/ASN'dan to'lqin); (e) **raqam moslash**: ilova oynasida 2 xonali kod, telefonda 3 variantdan tanlanadi.
4. **Qoldiq xavf** (bartaraf etilmaydi): haqiqiy kompyuterlar fermasi + har biriga haqiqiy telefon + odam (yoki telefonni ham avtomatlashtirish); buzilgan ilova yolg'on "toza" signal yuborishi; RDP'ni yashiradigan masofaviy boshqaruv (apparat KVM, HDMI+USB); imzo kaliti/supply chain. Bularning narxi signallar bilan oshadi, lekin nolga tushmaydi (§5).

## 2. Nega mutlaq himoya imkonsiz (isbot)

**Tasdiq 1 (Kerckhoffs / "oq quti" modeli).** Hujumchi o'z kompyuterida ilovaning bajariladigan faylini o'qiy oladi. Shuning uchun ilovadagi har qanday maxfiy qiymat (kalit, algoritm, tekshiruv) unga ma'lum. Ilovada saqlangan maxfiy narsaga tayanadigan himoya **0 xavfsizlik** beradi. Shu sababli bizning protokolda ilovada hech qanday sir yo'q: yagona maxfiy narsa TPM ichidagi kalitlar (eksport qilinmaydi). [K: CRYPTO.md §11]

**Tasdiq 2 (o'zini tekshirish muammosi).** Ilova `f(o'zim) = "toza"` deb tekshirsin. Hujumchi bajariladigan kodni o'zgartira oladi: u `f` ni har doim `"toza"` qaytaradigan `f'` bilan almashtiradi (patch, hook, debugger orqali registrni o'zgartirish yoki tekshiruvni chetlab o'tish). `f'` ni aniqlash uchun `g` kerak, `g` ni ham o'sha hujumchi o'zgartiradi, va hokazo: cheksiz regress. Yagona chiqish yo'li tekshiruvchi **hujumchi nazoratidan tashqarida** bo'lishi: bu bizda **TPM** (alohida chip/firmware, kalitni chiqarmaydi) va **server**. Shuning uchun ilova signallari faqat **maslahat** (narxni oshiradi), qaror serverda.

**Tasdiq 3 (protokolni qayta yozish).** Server ilova bilan faqat tarmoq orqali gaplashadi. Server ko'radigan narsa: baytlar. Agar hujumchi to'g'ri baytlarni (to'g'ri imzo bilan) yubora olsa, server "rasmiy ilova" bilan "o'z mijozini" farqlay olmaydi. Imzo uchun TPM kerak: o'z mijozi ham **o'sha TPM'dan** imzo so'raydi. Demak protokolni teskari muhandislik qilish **apparatni almashtirmaydi**: har bir haqiqiy TPM = bitta registr qatori = 5 ovoz/mavsum + har ovozga telefon tasdig'i.

**Tasdiq 4 (kiritish).** Ovoz tugmasini kim bosganini OS kiritish stekidan bilamiz. Lekin yadro drayveri yoki apparat (USB HID emulyator, Arduino, KVM) kiritishni "haqiqiy klaviatura/sichqoncha" sifatida beradi; user-mode ilova buni farqlay olmaydi [F: learn.microsoft.com, `INPUT_MESSAGE_ORIGIN_ID`]. Shuning uchun "odam bosdimi" savoliga ilova to'liq javob bera olmaydi; javobni **ikkinchi, mustaqil qurilma** (telefon) beradi.

Xulosa: "imkonsiz qilish" o'rniga **"foydasiz va qimmat qilish"** strategiyasi tanlandi. Bu xalqaro amaliyot: anti-cheat (Vanguard, EAC) ham 2025 dan TPM + Secure Boot ga o'tdi, chunki user-mode tekshiruvlar yetarli emas [F: hothardware.com/news/cod-black-ops-7-battlefield-6-require-tpm-20-secure-boot].

## 3. Himoya qatlamlari (kim nimaga kafolat beradi)

| Qatlam | Kafolat | Buzilgan ilova bilan nima o'zgaradi |
|---|---|---|
| TPM EK zanjiri (ishlab chiqaruvchi CA, panel allowlist) | haqiqiy TPM chipi | hech narsa: soxta TPM zanjirni o'tmaydi |
| AK (restricted, TPM'da) + DSK (AK tomonidan Certify) | kalit shu TPM ichida | hech narsa: kalit chiqmaydi, imzo faqat shu kompyuterda |
| Har ovoz: AK quote (PCR 0-7) + DSK imzo + offer `n` | ovoz shu TPM'dan, shu daqiqada, shu offer uchun | hech narsa: boshqa joyda imzolab bo'lmaydi |
| VM/emulyator, bulut ASN, klon (`fp_hard`), drift | virtual va klon kompyuter rad | VM belgilarini yashirish mumkin, lekin vTPM zanjiri o'tmaydi |
| Qurilma limiti 5/mavsum, 1 kompyuter/hisob | 1 apparat = ko'pi bilan 5 ovoz | hech narsa |
| Telefon 2FA + **raqam moslash** [K] | profilga ulangan telefon egasi har ovozni ko'radi | bot ikkinchi qurilmani ham avtomatlashtirishi shart |
| Buzish signallari [K] | debugger, hook, RDP, avtomatlashtirish, sun'iy bosish, noma'lum binar | rasmiy ilova ushlaydi; buzilgan ilova yolg'on "toza" deyishi mumkin (§5) |
| Server anomaliyalari [K] | bot ritmi, juda tez tasdiq, bir IP'dan ferma | ilova bilan bog'liq emas: server o'zi o'lchaydi |

## 4. Hujum ssenariylari jadvali

Baho: **Y** = yopiladi, **Q** = qisman (narx oshadi), **B** = bartaraf etilmaydi (qoldiq xavf). "Signal" ustunidagi nomlar `desktop.tamper.<signal>` panel kalitlari.

| # | Hujum | Nimaga erishadi | Qanday to'xtatiladi | Signal / panel | Baho | Qoldiq xavf |
|---|---|---|---|---|---|---|
| 1 | **Patch qilingan ilova** (tekshiruvlarni o'chirgan) | rasmiy ilova o'rniga o'z kodi | server xeshni tekshiradi: `bin_sha256` ruxsat ro'yxatida bo'lmasa `bin_unknown`; Windows'da Authenticode imzosi buziladi -> `code_sig`; kalitlar baribir TPM'da | `bin_unknown`, `code_sig` -> block_vote | **Q** | patch xeshni ham yolg'on yuborsa (rasmiy xeshni nusxalasa) server bilmaydi; lekin u faqat shu bitta TPM nomidan ishlaydi (5 ovoz) va telefon tasdig'i kerak |
| 2 | **Debugger / hook / DLL injeksiya** | ilova xotirasini o'zgartirish, tasdiq oynasini chetlab o'tish | Windows: `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` (DebugPort/Flags/ObjectHandle), muhim API'larda inline hook naqshi, begona modullar (`EnumProcessModules`), AppInit_DLLs; Linux: `TracerPid`, `LD_PRELOAD`/`LD_AUDIT`/`ld.so.preload`, `/proc/self/maps` begona `.so`, `PR_SET_DUMPABLE=0` | `debugger`, `hook` -> **quarantine**; `preload`, `injected_module` -> block_vote | **Q** | yadro darajasidagi debugger yoki tekshiruvni avval o'chirgan hook ko'rinmaydi |
| 3 | **Ilovani VM'da** ishga tushirish | ko'p "kompyuter" bitta apparatda | vTPM (Hyper-V, VMware, QEMU, bulut) EK zanjiri allowlist'da yo'q -> `tpm_untrusted`; CPUID/SMBIOS -> `vm_detected` | `desktop.vm.policy = reject` | **Y** | fizik TPM'ni VM'ga passthrough: baribir 1 TPM = 1 qurilma |
| 4 | **TPM emulyatori** (swtpm, IBM sim) | soxta TPM bilan cheksiz qurilma | EK sertifikati ishlab chiqaruvchi CA'ga zanjirlanmaydi (`IBM`/`MSFT` ro'yxatda yo'q) | `desktop.ek.roots`, `desktop.ek.manufacturers` | **Y** | allowlist xatosi (operatsion xavf) |
| 5 | **Tasdiqni avtomatlashtirish** (bot tugmani bosadi) | odamsiz ovoz | Windows: tasdiq tugmasida `GetCurrentInputMessageSource` (`IMO_INJECTED`, kirish xabarisiz `BM_CLICK`/UI Automation) [F]; avtomatlashtirish dasturlari ro'yxati; server: tasdiq juda tez (`< 1.5 s`), bir xil ritm; **raqam moslash** telefonda | `injected_input`, `automation_tool`, `vote_speed`, `vote_rhythm` -> block_vote; `desktop.vote.match_code = required` | **Q** | yadro/apparat kiritish emulyatori `IMO_HARDWARE` ko'rinadi; telefon ham avtomatlashtirilsa (ferma) - narx yuqori |
| 6 | **Bitta haqiqiy kompyuterda ko'p hisob** | bitta apparatdan ko'p ovoz | 5 ovoz/qurilma/mavsum (`DeviceGuard`), 5 hisob/kompyuter (`desktop.pair.max_accounts_per_device`) | mavjud limitlar | **Y** | 5 ovozgacha (oila uchun ataylab) |
| 7 | **RDP / masofaviy boshqaruv** (boshqa odam kompyuteri) | birovning kompyuteridan ovoz | `SM_REMOTESESSION`/`SM_REMOTECONTROL`; SSH, X11 forwarding, XRDP; TeamViewer/AnyDesk/RustDesk/VNC jarayonlari; telefon tasdig'i + raqam moslash | `remote_session`, `remote_control` -> block_vote | **Q** | jarayon nomini o'zgartirgan yoki apparat KVM (HDMI+USB) bilan boshqarish ko'rinmaydi |
| 8 | **Ko'p haqiqiy kompyuter (ferma)** | har biri 5 ovoz | bir IP'dan > 10 kompyuter/soat (`ip_crowd`), > 5 intent/daq (`ip_burst`), ASN to'lqini (`asn_burst`), heartbeat ritmi (`hb_rhythm`), bulut ASN rad, ro'yxat tezligi limitlari (IP/ASN/EK) | `ip_crowd`, `ip_burst`, `asn_burst` -> block_vote | **B/Q** | turli IP'lar (mobil proksi) va har kompyuterga haqiqiy telefon bilan ferma iqtisodiy jihatdan qimmat, lekin imkonsiz emas: **asosiy qoldiq xavf** |
| 9 | **Tarmoq MITM / proksi** | trafikni o'qish/o'zgartirish | TLS 1.3 + SPKI pinlar (build + imzolangan config); hujjatlar Ed25519 bilan, so'rovlar DSK bilan imzolangan | - | **Y** | o'z kompyuterida root CA qo'shish pinni o'tmaydi (ilova ulanmaydi) |
| 10 | **Eski (zaif) versiya** | tuzatilgan zaiflikdan foydalanish | versiya siyosati (`min_version`, `blocked_versions`, `force_update`), release xeshi faqat o'z versiyasi uchun | `bin_unknown`, `app_version_blocked` | **Y** | - |
| 11 | **Protokolni teskari muhandislik qilib o'z mijozini yozish** | rasmiy ilovasiz ishlash | imzo uchun baribir TPM kerak (Tasdiq 3); `tamper` hisoboti yo'q -> `report_missing`; qat'iy taymerli heartbeat -> `hb_rhythm`; xesh/imzo yolg'on bo'lishi kerak | `report_missing`, `hb_rhythm` -> block_vote | **Q** | rasmiy ilova xatti-harakatini to'liq nusxalagan mijoz signallarni chetlab o'tadi; TPM + telefon chegarasi qoladi |
| 12 | **Kalitni xotiradan o'g'irlash** | imzoni boshqa joyda qilish | kalitlar TPM'da, eksport qilinmaydi (AK restricted, `fixedTPM`); ilova xotirasida maxfiy qiymat yo'q; Linux `PR_SET_DUMPABLE=0` | - | **Y** | TPM'ning o'zidagi zaiflik (fTPM side-channel, faulTPM [F: arxiv.org/abs/2304.14717]) - laboratoriya hujumi, 1 kompyuter |
| 13 | **Mahalliy portga boshqa sayt/jarayon ulanishi** | juftlash kodini o'g'irlash, soxta taklif | Origin/Host allowlist; mahalliy kanal faqat qulaylik, isbot emas; har amal ilova oynasida tasdiqlanadi va server imzosi bilan | LOCAL-PORT.md | **Y** | boshqa mahalliy jarayon (zararli dastur) foydalanuvchini aldashi mumkin -> telefon tasdig'i |
| 14 | **O'rnatgichni soxtalashtirish / supply chain** | zararli ilova tarqatish | rasmiy host (`desktop.download.host`), EV Authenticode, GPG (deb/rpm), `sha256` manifestda; soxta ilova server kalitisiz ro'yxatdan o'tmaydi; noma'lum xesh -> `bin_unknown` | `bin_unknown`, `code_sig` | **Q** | build serveri yoki imzo kaliti buzilsa: eng og'ir ssenariy (jarayon bilan: HSM, ikki kishilik tasdiq, reproduktiv build, SBOM) |
| 15 | **Yangilanish kanalini buzish** | zararli yangilanish | release manifest alohida Ed25519 kaliti (`dk-rel`, offline), monoton versiya, `sha256` + Authenticode/GPG tekshiruvi, faqat rasmiy host | E26 | **Q** | `dk-rel` kaliti o'g'irlansa (HSM, offline saqlash) |

## 5. Qoldiq xavf (halol ro'yxat)

1. **Buzilgan ilova yolg'on "toza" hisobot yuborishi.** Signal hisoboti TPM kaliti bilan imzolangan, lekin uning **mazmunini** ilova yozadi. Mutaxassis rasmiy xeshni nusxalab, signallarni o'chirib yuborishi mumkin (Tasdiq 2). Natija: bitta haqiqiy kompyuter, 5 ovoz, har biriga telefon tasdig'i va raqam moslash. Ommaviy hujum uchun baribir ko'p apparat + ko'p telefon kerak.
2. **Haqiqiy kompyuter fermasi** (ssenariy 8): asosiy iqtisodiy chegara. Taxminiy narx [T]: 100 000 ovoz = 20 000 TPM'li kompyuter + 20 000 ulangan telefon (yoki telefon avtomatlashtirish) + turli IP'lar. Server qoidalari (bir IP, ritm, tezlik) arzon fermani ushlaydi; qimmat fermani faqat telefon tomoni (mobil ilova attestatsiyasi, `ob-docs` mobil hujjatlari) va OneID tomonidagi signallar ushlaydi.
3. **Apparat darajasidagi kiritish va masofaviy boshqaruv** (KVM, HDMI capture + USB HID): user-mode ilovaga ko'rinmaydi.
4. **TPM zaifliklari** (fTPM side-channel): laboratoriya hujumi, ommaviy emas.
5. **Imzo kalitlari va supply chain** (14, 15): texnik emas, jarayon bilan kamaytiriladi.
6. **Yolg'on ijobiy** (halol xarajat): screen reader / UI Automation bilan ishlaydigan nogironligi bor foydalanuvchi `injected_input` oladi; AutoHotkey ishlatadigan foydalanuvchi uni yopishi kerak; antivirus DLL'lari `mods` da ko'rinadi (panel `desktop.tamper.modules_allowed` ga qo'shiladi); umumiy NAT (maktab, ofis, operator CGNAT) ortidagi ko'p kompyuter `ip_crowd` oladi. Barchasi paneldan yumshatiladi (superadmin + audit).

## 6. Inson tasdig'i: nega raqam moslash

| Variant | Botga qarshi | Qulaylik | Qaror |
|---|---|---|---|
| Tugmalarni tasodifiy joylashtirish / tartib | past: skrinshot + OCR yoki accessibility daraxti bilan topiladi | yomonlashadi (nogironligi bor foydalanuvchilar uchun ayniqsa) | yo'q |
| Ilovada kod terish (CAPTCHA kabi) | o'rtacha: OCR | sekin, xatoga moyil | yo'q |
| **Raqam moslash** (ilova 2 xonali kod ko'rsatadi, telefon 3 variant beradi) | **yuqori**: botdan ikki mustaqil qurilmani (kompyuter oynasi + telefon ilovasi) birga avtomatlashtirishni talab qiladi; telefon tasdig'i allaqachon bor | +~2 soniya, bitta bosish | **tanlandi** (`desktop.vote.match_code = required`) |

Asos: Microsoft Authenticator'da 2023-05-08 dan majburiy (MFA fatigue / push-bombing'ga qarshi) [F: bleepingcomputer.com/news/microsoft/microsoft-enforces-number-matching-to-fight-mfa-fatigue-attacks/]; Okta "number challenge". Cheklov: bu kelishib ishlaydigan hisob egasini (hisobini sotgan odam) to'xtatmaydi, faqat "ko'r-ko'rona tasdiqlash" va bir qurilmali botni to'xtatadi. Kod saytga berilmaydi, jurnalga yozilmaydi; noto'g'ri tanlov = tasdiq rad, offer bekor, `match_fail` (bitta urinish).

## 7. Ilg'or platforma variantlari (tadqiqot, manba bilan)

| Variant | Nima beradi | Talab / mavjudligi | Mustaqil server tekshira oladimi | Tavsiya |
|---|---|---|---|---|
| **VBS enclave** (Windows 11 24H2+, build 26100.2314+) | jarayon ichida gipervizor bilan ajratilgan anklav: kalit va kod hatto admin'dan himoyalangan; `EnclaveGetAttestationReport` | VBS/HVCI yoqilgan; anklav DLL C/C++ (MSVC `/ENCLAVE`), **Trusted Signing "VBS Enclave" profili bilan imzolanishi shart**; Public Trust faqat AQSh, Kanada, EI, UK, Avstraliya, Yangi Zelandiya, Yaponiya, Koreya, Singapur, Shveytsariya, Norvegiya, Isroil tashkilotlariga - **O'zbekiston yo'q**; Windows 10 da yo'q [F: learn.microsoft.com/windows/win32/trusted-execution/vbs-enclaves, learn.microsoft.com/azure/artifact-signing/quickstart] | hisobotni amalda Microsoft Azure Attestation (MAA) tekshiradi (JWT) [F: learn.microsoft.com/azure/attestation/virtualization-based-security-protocol]; o'zimiz to'g'ridan-to'g'ri tekshirish hujjatlanmagan | **hozir amaliy emas** (imzo geografiyasi). Anklav ham foydalanuvchi niyatini isbotlamaydi (bot UI'ni boshqaraveradi). Hamkor yuridik shaxs orqali imzo imkoni paydo bo'lsa qayta ko'rib chiqiladi |
| **Device Health Attestation (DHA)** | Secure Boot, BitLocker, ELAM, kod yaxlitligi hisoboti | faqat MDM (Intune/OMA-DM) orqali; Intune 2027 ga qadar MAA ga o'tmoqda [F: learn.microsoft.com/windows/client-management/mdm/healthattestation-csp] | yo'q (per-user ilova chaqira olmaydi) | **amaliy emas** |
| **MAA TPM attestatsiyasi** (Intune'siz) | o'z siyosatimiz bilan TCG log + quote tekshiruvi, JWT | Microsoft bulutidagi AIK sertifikati kerak; ba'zi Intel PTT/Pluton kompyuterlarida AIK olishda xatolar qayd etilgan [F: learn.microsoft.com/azure/attestation/tpm-attestation-concepts] | ha (MAA orqali) | **pilot** (Azure bog'liqligi, ma'lumotlar joylashuvi) |
| **O'z WBCL (o'lchangan yuklash jurnali) tahlilimiz** | `Tbsi_Get_TCG_Log` + mavjud AK quote PCR 0-7 **va 11-14**; serverda jurnalni PCR'larga qayta hisoblab Secure Boot, test-signing, kernel debug, HVCI, yuklangan drayverlar holatini **kriptografik** olish | Windows 10/11; ochiq parser: Google `go-attestation` (`ParseWinEvents`, `ParseSecurebootState`) [F: pkg.go.dev/github.com/google/go-attestation/attest]; standart foydalanuvchi huquqi bilan o'qilishi [T] sinash kerak | **ha, to'liq o'zimiz** | **tavsiya: keyingi bosqich (v1.1)**. Ilova runtime'ini emas, yuklashni isbotlaydi, lekin test-signing/kernel debug/self-signed drayver (kiritish emulyatori) ni ko'rsatadi |
| **Smart App Control** | Microsoft boshqaradigan App Control: imzosiz kodni bloklaydi | Windows 11 22H2+ toza o'rnatish (2026 buildlarida qayta yoqish haqida xabarlar [T]); holat `HKLM\...\CI\Policy\VerifiedAndReputablePolicyState` (hujjatlanmagan) [F: learn.microsoft.com/windows/security/application-security/application-control/smart-app-control] | yo'q (o'zi haqida ilova aytadi) | **mos bo'lish**: har bir PE faylni imzolash (SAC yoqilgan kompyuterda imzosiz ilova ishlamaydi). Holati past vaznli signal bo'lishi mumkin (v1 da yo'q) |
| **WDAC / App Control for Business** | qaysi kod ishlashi siyosati | admin / MDM / GPO kerak | yo'q | **amaliy emas** (iste'molchi kompyuteri). HVCI holati (`Win32_DeviceGuard`) faqat o'z-o'zidan hisobot; ishonchlisi WBCL dan |
| **Linux IMA/EVM** (PCR 10) | bajarilgan fayllar o'lchovi, quote'da PCR 10 | o'lchov ro'yxati faqat root o'qiydi; distributivlarda standart siyosat yo'q (`ima_policy=tcb` yoki maxsus siyosat kerak); referens tekshiruvchi Keylime [F: kernel.org/doc/Documentation/ABI/testing/ima_policy, keylime.readthedocs.io] | ha (PCR 10 + jurnal) | **ommaviy foydalanuvchi uchun amaliy emas**; ixtiyoriy "yuqori ishonch" pilot (root yordamchi xizmati bilan) |
| **AppArmor / SELinux profili, Yama** | ilovaning o'zini cheklaydi; `PR_SET_DUMPABLE=0` bir xil foydalanuvchi ptrace'ini yopadi [F: docs.kernel.org/admin-guide/LSM/Yama.html] | Ubuntu `ptrace_scope=1`, Debian/Fedora 0 | yo'q | `PR_SET_DUMPABLE=0` qilindi [K]; profil gigiyena sifatida (egasiga qarshi foydasi past) |
| **Authenticode EV / SmartScreen** | nashriyotchi kimligi | 2024 dan EV SmartScreen'ni darhol "ishonchli" qilmaydi: obro' fayl xeshi bo'yicha to'planadi [F: learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation]; Trusted Signing Public Trust O'zbekistonda yo'q | serverda: `desktop.tamper.signers` (leaf SHA-256) [K] | **hozir**: Trusted Root CA dan OV/EV sertifikat (vazirlik nomida, HSM), har PE va MSI imzolanadi, kam va barqaror relizlar |

## 8. .NET obfuskatsiya qarori

| | ConfuserEx (va forklari) | Obfuscar (faqat nom o'zgartirish) | Tijoriy (Dotfuscator, .NET Reactor, Eazfuscator) |
|---|---|---|---|
| Teskari muhandislikka qarshi | ommaviy deobfuskator bor (de4dot-cex) [F: github.com/ViRb3/de4dot-cex] | deyarli yo'q (dnSpy o'qiydi) | kunlar-haftalar sekinlashtiradi |
| Antivirus yolg'on ijobiysi | **yuqori**: zararli .NET dasturlari ko'p ishlatadi, generik/ML aniqlash [F: live.paloaltonetworks.com (VT generic ML)] | past | o'rtacha |
| Davlat ilovasi obro'si | xavfli | neytral | neytral, pullik |

**Qaror: standart o'chiq (obfuskatsiyasiz).** Asos: bizda ilovada sir yo'q (Tasdiq 1), shuning uchun obfuskatsiya himoya qiladigan narsa yo'q; u faqat AV yolg'on ijobiysini va SmartScreen/SAC muammosini oshiradi. Agar egasi baribir xohlasa: faqat tijoriy vosita, faqat nom o'zgartirish + satr shifrlash, packer/anti-debug yo'q, har build VirusTotal va Defender'da sinaladi. Bu `windows/README.md` da hujjatlangan; build skriptida yoqish kaliti yo'q.

## 9. Panel sozlamalari (yangi, standart = eng qattiq)

To'liq ro'yxat: `spec/PANEL-SETTINGS.md §14`, `spec/TAMPER.md §8`. Qisqacha:

- `desktop.tamper.<signal>` (20 ta): `debugger`, `hook` = **quarantine**; qolganlari (`preload`, `remote_session`, `remote_control`, `automation_tool`, `injected_input`, `bin_location`, `report_missing`, `bin_unknown`, `code_sig`, `injected_module`, `unknown_flag`, `hb_rhythm`, `vote_speed`, `vote_rhythm`, `ip_crowd`, `ip_burst`, `asn_burst`, `match_fail`) = **block_vote**.
- `desktop.tamper.block_hold` 3600 s; `desktop.tamper.signers` bo'sh (= hech bir Windows ilovasi o'tmaydi, EV sertifikat qo'shilishi shart); `desktop.tamper.dev_signing` = reject; `desktop.tamper.modules_allowed` bo'sh.
- `desktop.anomaly.hb_window` 20, `.hb_min_jitter_ms` 150, `.min_confirm_ms` 1500, `.confirm_rhythm_ms` 150, `.ip_devices_hour` 10, `.ip_intents_min` 5, `.asn_intents_min` 600.
- `desktop.vote.match_code` = required.
- Panel sahifalari: `/control/desktop/tamper` (signallar va harakatlar, hodisalar jurnali, filtrlar), "Versiyalar" -> "Ruxsat etilgan ilova fayllari (SHA-256)" (qo'shish / bekor qilish, step-up, audit), kompyuter kartasida "Buzishdan himoya" (oxirgi hodisalar, ovoz blokini olib tashlash: sabab + step-up + audit).

## 10. Egasi qarorlari kerak

1. **RDP siyosati**: standart `remote_session = block_vote` (masofaviy ishlaydigan halol foydalanuvchi ham ovoz bera olmaydi). Variant: `flag` (faqat jurnal). Tavsiya: block_vote qolsin.
2. **Umumiy NAT** (maktab, ofis, operator CGNAT): `ip_devices_hour = 10` CGNAT ortidagi foydalanuvchilarni bloklashi mumkin; ishga tushirishdan oldin pilot ma'lumoti bilan sozlash kerak. Shuningdek `asn_burst` hujumchi tomonidan "qo'shni" foydalanuvchilarni bloklash uchun ishlatilishi mumkin (DoS) - ASN ma'lumoti ulanmaguncha qoida ishlamaydi.
3. **Obfuskatsiya**: tavsiya - yo'q (§8).
4. **VBS enclave**: hozir yo'q (imzo geografiyasi); **WBCL tahlili** (PCR 11-14 + Secure Boot/test-signing/kernel debug) v1.1 ga rejalashtirilsinmi - tavsiya: ha.
5. **Raqam moslash** mobil ilova tomonida (INTEGRATION-PATCH P-2): mobil jamoa ishi; qo'llanmaguncha kompyuter ovozi telefon tasdig'idan o'tmaydi (fail-closed). Sinov davrida `off` qilish = yumshatish.
6. **Kirish imkoniyati** (screen reader): `injected_input` UI Automation bilan bosishni ham ushlaydi; nogironligi bor foydalanuvchilar uchun alternativ (masalan faqat telefon tasdig'i bilan) kerakmi.
7. **Tijoriy imzo sertifikati**: Trusted Root CA'dan vazirlik nomida OV/EV, HSM'da; leaf SHA-256 `desktop.tamper.signers` ga.

## Manbalar

- Microsoft Learn: VBS enclaves (learn.microsoft.com/windows/win32/trusted-execution/vbs-enclaves), VBS attestation protocol (learn.microsoft.com/azure/attestation/virtualization-based-security-protocol), Artifact (Trusted) Signing quickstart (learn.microsoft.com/azure/artifact-signing/quickstart), TPM attestation (learn.microsoft.com/azure/attestation/tpm-attestation-concepts), HealthAttestation CSP (learn.microsoft.com/windows/client-management/mdm/healthattestation-csp), Smart App Control (learn.microsoft.com/windows/security/application-security/application-control/smart-app-control), SmartScreen reputation (learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation), `INPUT_MESSAGE_ORIGIN_ID` (learn.microsoft.com/windows/win32/api/winuser/ne-winuser-input_message_origin_id), `MSLLHOOKSTRUCT` (learn.microsoft.com/windows/win32/api/winuser/ns-winuser-msllhookstruct), measured boot logs (learn.microsoft.com/troubleshoot/windows-client/windows-security/decode-measured-boot-logs-to-track-pcr-changes).
- Google go-attestation (pkg.go.dev/github.com/google/go-attestation/attest), go-eventlog (github.com/google/go-eventlog).
- Linux: IMA policy ABI (kernel.org/doc/Documentation/ABI/testing/ima_policy), Yama (docs.kernel.org/admin-guide/LSM/Yama.html), RHEL kernel integrity (docs.redhat.com, RHEL 9 "Enhancing security with the kernel integrity subsystem"), Keylime runtime IMA (keylime.readthedocs.io).
- Akamai: VBS enclave zaifligi (akamai.com/blog/security-research/2025/aug/virtualized-insecurity-attackers-weaponize-vbs-enclaves).
- Number matching: BleepingComputer (2023), The Register (2023-05-09).
- ConfuserEx deobfuskatsiyasi: github.com/ViRb3/de4dot-cex.
- faulTPM: arxiv.org/abs/2304.14717.
