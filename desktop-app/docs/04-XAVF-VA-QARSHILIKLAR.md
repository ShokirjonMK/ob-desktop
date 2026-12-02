# 04. Xavf va qarshiliklar (threat model): kompyuter ilovasi

Sana: 2026-11-25. TADQIQOT. Belgilar: **[K]** kodda bor, **[F]** manba bilan, **[T]** taxmin. Baho: **Y** = yopiladi, **Q** = qisman yopiladi, **B** = BARTARAF ETILMAYDI (qoldiq xavf).

Asosiy xavf (egasi qarori [M]): yig'ilgan OneID loginlari bilan ommaviy ovoz. Kompyuter ilovasining vazifasi har ovoz uchun **haqiqiy, alohida, ro'yxatdan o'tgan apparat** talab qilib, bu hujumning narxini ko'tarish. U shaxs haqiqiyligini isbotlamaydi (shaxs = OneID) va "fuqaro o'z ixtiyori bilan ovoz bermoqda" ni ham kafolatlamaydi.

![dk-05 hujum yuzasi](chizmalar/dk-05-hujum-yuzasi.png)

## 1. Hujumchi modellari

| # | Hujum | Qarshi chora | Baho | Qoldiq xavf |
|---|---|---|---|---|
| 1 | **Yig'ilgan OneID loginlari bilan ommaviy ovoz** | (a) ovoz faqat ro'yxatdan o'tgan qurilmadan; (b) reg faqat TPM EK zanjiri bilan (`desktop_tpm`); (c) 5 ovoz/qurilma/mavsum; (d) telefon 2FA (profilga ulangan telefon [K]); (e) reg tezligi signali: bir ASN/IP dan ko'p yangi reg => incident | **Q** | firibgar yetarli haqiqiy kompyuter/TPM modullar sotib olsa, har biri 5 ovoz beradi. Narx: ~1 qurilma = 5 ovoz; 100 000 ovoz = 20 000 qurilma (taxminan $2-10 mln [T], ommaviy hujum iqtisodiy jihatdan qimmat, lekin siyosiy motiv bilan imkonsiz emas). Telefon 2FA qo'shimcha to'siq |
| 2 | **Virtual mashinalar** (VM, Hyper-V, VMware, QEMU) | EK ishlab chiqaruvchi CA zanjiri majburiy; VM belgilari (CPUID hypervisor, SMBIOS) signal sifatida; bulut CA allowlist'da yo'q [T] | **Q/Y** | hypervisor belgilarini yashirsa signal yo'qoladi; lekin EK zanjiri bo'lmagani uchun reg `desktop_soft` yoki rad. PCI passthrough bilan fizik TPM VM'ga ulansa VM "haqiqiy qurilma" ko'rinadi (bitta TPM = bitta reg, baribir limit 5) |
| 3 | **vTPM / software TPM emulyatori** (swtpm, IBM sim) | EK sertifikati ishlab chiqaruvchi CA zanjiri tekshiruvi; zanjirsiz = rad yoki past trust. Bulut vTPM CA'lari (Azure va b.) allowlist'ga **kiritilmaydi** [F] Azure vTPM bor: learn.microsoft.com/en-us/azure/virtual-machines/trusted-launch | **Y** (CA ro'yxati to'g'ri bo'lsa) | allowlist xatosi; ba'zi haqiqiy fTPM'da sertifikat yo'q (bu qurilmalar past trust yoki rad: **halol xarajat**: haqiqiy foydalanuvchilar yo'qotiladi) |
| 4 | **Emulyatorlar (VM ichida macOS/Hackintosh)** | macOS'da TPM yo'q: IOPlatformUUID/serial VM'da soxta; App Attest ishonchsiz [F] developer.apple.com/forums/thread/682488 | **B (macOS)** | macOS'da apparat isboti zaif; macOS kvotasi past (`desktop_soft`), yoki macOS uchun faqat ilova-telefon yo'li |
| 5 | **Ilovani reverse-engineering / patch / o'z ilovasini yozish** | server kodga emas, **TPM kalitiga** ishonadi: imzo faqat shu TPM yaratgan kalit bilan; ilova kodi sirli emas (ochiq qilish ham mumkin). Himoya: attestatsiya (AK TPM'da non-migratable), challenge nonce, ack | **Y** | patch qilingan ilova haqiqiy TPM'dan imzo olishi mumkin (real qurilma) => bu "bitta haqiqiy qurilma", limit 5 ushlab turadi. Ilovaga "foydalanuvchi bosdimi" tekshiruvi (UI) bypass qilinsa: zararli dastur foydalanuvchisiz imzo oladi (qoldiq xavf, 12 ga qarang) |
| 6 | **Proksi / MITM / soxta localhost server** | TLS 1.3 + sertifikat pinning (gateway); imzolangan challenge; mahalliy kanal ishonchsiz deb hisoblanadi; ack serverga ilovadan | **Y** | foydalanuvchi o'z kompyuteriga root sertifikat qo'shsa (korporativ proksi) pinning ulanishni buzadi: ilova ishlamaydi (xato), xavfsizlik zaiflashmaydi |
| 7 | **Aloqa uzilishini soxtalashtirish** (heartbeat'ni boshqa mashinadan yuborish, tarmoqni "ushlab turish") | heartbeat qurilma kaliti bilan imzolangan, nonce/vaqt bilan; ulanish bitta (ikkinchisi birinchisini uzadi); IP/ASN/RTT keskin o'zgarishi signal | **Q** | TPM-relay (haqiqiy TPM'ni uzoqdan ishlatish) imzoni uzoqdan oladi; kechikish (RTT) va IP signali orqali ushlanadi, lekin to'liq bartaraf etilmaydi |
| 8 | **Bitta kompyuterda ko'p hisob** | limit 5/mavsum/qurilma (mavjud [K]); ovoz serverda hisoblanadi | **Y** | oilalar uchun 5 yetarli (4.6 ga qarang) |
| 9 | **Ilovani ko'p nusxada ishga tushirish** (bir nechta jarayon, bir nechta OS foydalanuvchi, ko'p VM bir TPM bilan) | bitta reg = bitta kalit; kanal bitta: ikkinchi ulanish birinchisini uzadi; ovoz hisobi qurilmada, jarayonda emas | **Y** | - |
| 10 | **RDP / masofaviy ish stoli / TeamViewer: boshqa odamning kompyuteridan ovoz berish** | OS qulfi/biometrik (Windows Hello) har ovozda; telefon 2FA; masofaviy sessiya belgisi (`GetSystemMetrics(SM_REMOTESESSION)`, macOS `Screen Sharing`) signal sifatida; bir kompyuterdan ko'p hisob signali | **B** | texnik jihatdan **bartaraf etilmaydi**: haqiqiy kompyuter, haqiqiy ilova, masofadan boshqariladi. Faqat telefon 2FA (fuqaroning telefoni) va hisob egasi OneID bilan kirgani qoldiradi |
| 11 | **Soxta ilova tarqatish / phishing sayt** | rasmiy domen, kod imzolash (EV/OV/Artifact Signing, Apple Developer ID + notarizatsiya) va hash tekshiruvi, do'kon (Microsoft Store) | **Q** | soxta ilova server kalitisiz reg bo'lmaydi (server tekshiradi) => soxta ilova ovoz bera olmaydi, lekin **foydalanuvchini aldab OneID parolini olishi mumkin** (OneID sahifasi alohida; ilova OneID parolini so'ramaydi) |
| 12 | **Zararli dastur foydalanuvchi kompyuterida (ovoz ustidan nazorat)** | foydalanuvchi tasdig'i (ilova oynasi + OS qulfi); imzolanayotgan matn ko'rsatiladi (tashabbus nomi); telefon 2FA | **Q** | zararli dastur yashirin bosish simulyatsiyasi qiladi; Windows Hello tasdig'i uni to'xtatadi, lekin foydalanuvchi o'zi "OK" bosishga aldanishi mumkin |
| 13 | **DoS: ommaviy ulanish / reconnect bo'roni / handshake flud** | handshake limiti, backoff + jitter, `retry_after`, IP/ASN limiti, L4 DDoS provayder; gateway alohida host, asosiy saytga ta'sir qilmaydi | **Q** | katta botnet gateway'ni to'ldirsa, ovoz kompyuterdan vaqtincha bo'lmaydi (fail-closed): **ovoz kanallaridan biri** o'chadi, telefon ilovasi/saytning qolgan qismi ishlaydi |
| 14 | **Yangilanish kanalini buzish** (zararli yangilanish yetkazish) | yangilanish alohida imzo kaliti (HSM), versiya tekshiruvi, monoton versiya (rollback yo'q), hash; yangilanish serveri alohida; min versiya | **Q** | imzo kaliti o'g'irlansa: millionlab kompyuterga zararli kod => **eng og'ir** senariy. Kalit HSM'da, ikki kishilik tasdiq, kalit rotatsiyasi rejasi, supply chain nazorati majburiy |
| 15 | **Supply chain** (qaramliklar, build serveri) | reproduktiv build, SBOM, qaramliklar auditi, build serveri izolyatsiyasi | **Q** | to'liq bartaraf etilmaydi |
| 16 | **Server tomonida ichki xavf** (DB'ga yozish huquqi bor odam reg yaratadi) | mavjud: registr trigger (o'zgarmas), `vote:audit`, critical audit [K] | **Q** | DB admin (qoldiq, mavjud tizimdagi kabi) |
| 17 | **Replay / nonce qayta ishlatish** | nonce bir martalik (Redis SETNX, TTL), imzolanadigan satrda `device_id`, `initiative_id`, vaqt | **Y** | - |
| 18 | **Origin/DNS rebinding (mahalliy port)** | Origin allowlist, Host tekshiruvi, token; mahalliy kanal xavfsizlik uchun muhim emas (server tasdig'i bor) | **Y** | Zoom 2019 saboqi [F] |

## 2. Qaysilari BARTARAF ETILMAYDI (halol ro'yxat)

1. **RDP / masofaviy ish stoli bilan boshqa odam kompyuteridan ovoz** (10): texnik chora yo'q; faqat telefon 2FA va signal.
2. **Haqiqiy apparatlarni ommaviy sotib olish** (1): iqtisodiy to'siq; har qurilma 5 ovoz. Telefon 2FA va qo'shimcha signallar bilan kamayadi.
3. **TPM-relay** (7): kam ehtimol, qimmat, lekin imkonsiz emas.
4. **macOS** (4): TPM yo'q; apparat isboti zaif.
5. **Zararli dastur / foydalanuvchini aldab ovoz berdirish** (12): ovoz berish tasdig'i foydalanuvchining ixtiyorini isbotlamaydi.
6. **Imzo kaliti kompromatsiyasi** (14) va supply chain (15): bartaraf etib bo'lmaydi, faqat jarayon bilan kamaytiriladi.
7. **Fizik kompyuter egasi**: kompyuter egasi o'z ovozi bilan hamma narsani qila oladi (kuchsiz: bu "bitta qurilma = 5 ovoz" sifatida cheklangan).

Xulosa: kompyuter ilovasi **web-signallarga nisbatan sezilarli darajada kuchli** (anti-detect brauzerlar, cookie tozalash, tasodifiy fingerprint'lar bartaraf etiladi), lekin telefon ilovasidagi Play Integrity / App Attest + telefon 2FA darajasiga **teng** emas; ishonchlilik jihatidan: Windows/Linux TPM + EK zanjiri **yuqori**, macOS **o'rtacha**, TPM'siz Windows 10 **past**.

## 3. Operatsion to'siqlar

| To'siq | Ta'sir | Choralar |
|---|---|---|
| **SmartScreen** (Windows) | yangi imzolangan ilova ogohlantirish chiqaradi; EV'ning "darhol obro'" imtiyozi 2024'da olib tashlangan, OV va EV obro'ni yuklashlar bilan yig'adi [F] learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options | imzolash (Artifact Signing yoki OV/EV), Microsoft Store/MSIX, birinchi haftalarda foydalanuvchiga "Batafsil -> Baribir ishga tushirish" ko'rsatmasi, SmartScreen'ga ilova yuborish |
| **Gatekeeper / notarizatsiya** (macOS) | notarizatsiyasiz ilova bloklanadi | Apple Developer Program $99/yil [F] developer.apple.com/support/compare-memberships , Developer ID, `notarytool`, staple |
| **Antivirus** | fon xizmati, TPM va tarmoq faoliyati shubhali ko'rinishi mumkin | imzo, vendorlarga oldindan yuborish (whitelist), aniq ilova nomi |
| **Administrator huquqi** | TPM EK'ni o'qish va xizmat o'rnatish ba'zi OS'da admin talab qiladi (Linux: `tss` guruhi; Windows: TBS oddiy foydalanuvchi uchun ochiq, EK ba'zi konfiguratsiyada admin) [T] | o'rnatish bir martalik admin (UAC), keyin oddiy foydalanuvchi; admin yo'q kompyuterda (ofis, maktab) **o'rnatib bo'lmaydi** |
| **Korporativ siyosatlar** | AppLocker/WDAC, proksi, TLS inspection, LNA siyosati | rasmiy yozma talablar (IT admin uchun hujjat: portlar, domenlar, imzo); korporativ kompyuterlardan ovoz tavsiya qilinmaydi |
| **Windows 10 va TPMsiz kompyuterlar** | Windows 10 qo'llab-quvvatlash 2025-10-14 da tugagan [F] learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro ; Windows 11 TPM 2.0 talab qiladi, yangi modellar 2016-07-28 dan TPM 2.0 yoqilgan [F] learn.microsoft.com/en-us/windows/security/hardware-security/tpm/tpm-recommendations ; TPM 2.0 faqat UEFI'da | zaxira yo'li: **cheklangan holat** `desktop_soft` (dasturiy kalit, kvota 1-2/mavsum, qo'shimcha tasdiq: telefon 2FA majburiy) YOKI rad (egasi qarori kerak: 00-hujjat, savol 2). Fuqaroga "telefon ilovasidan ovoz bering" yo'li har doim ochiq |
| **Linux xilma-xilligi** | distributivlar, tpm2-tss versiyalari, `tss` guruhi, konteyner/WSL, Wayland/X11 | rasmiy qo'llab-quvvatlanadigan ro'yxat (Ubuntu LTS, Debian, Fedora), AppImage/deb/rpm, boshqalar "best effort" |
| **Wi-Fi / NAT / proksi / firewall** | doimiy kanal NAT bo'sh turish vaqti (30-120 s, ayrimlarida 5 daq [T]) tufayli uziladi; proksi WebSocket'ni uzadi; firewall 443 ni (odatda ochiq) | heartbeat 20-30 s; wss port 443; HTTP proksi (CONNECT) qo'llab-quvvatlash; diagnostika ekrani |
| **Bir kompyuter — ko'p odam (oila)** | oilalarda 2-5 kishi bitta kompyuterdan ovoz berishi tabiiy | limit 5/mavsum (panel), kerak bo'lsa oshirish faqat superadmin (mavjud [K]); har kishi o'z OneID'si bilan |
| **Maxfiylik/qonuniy** | apparat identifikatorlari shaxsiy ma'lumotga yaqin | 02-hujjat §7: rozilik, xesh, DM O'zbekistonda, maqsad cheklangan, yurist tasdig'i |
| **Qulaylik (keksalar, nogironlar)** | o'rnatish murakkab; ekran o'quvchilar; kichik harflar | o'rnatuvchi oddiy (1 tugma), katta shrift, ekran o'quvchi bilan sinash, telefon/yordam markazi, "yaqin kishi yordami" emas (bir kishi — bir ovoz: boshqa odamga ilovani sozlash xavfi), **muqobil: telefon ilovasi doim ochiq** |
| **Qo'llab-quvvatlash** | yuz minglab murojaat (01-hujjat 4.3) | diagnostika tugmasi, qadamli qo'llanma, video, qo'ng'iroq markazi |
| **Ilova yangilanishi va eski versiyani o'chirish** | zaif versiya ishlashda qolishi mumkin | `min_app_version` (panel), kanal ulanishda versiyani rad etadi ("yangilang"); kill-switch: kanalni majburan uzish; bosqichma-bosqich yangilash (kohortalar); eski versiyaga qaytish (rollback) taqiqlangan |

## 4. Qoldiq xavf va shu bilan yashash

| Savol | Javob |
|---|---|
| Ommaviy firibgarlik to'liq yo'qoladimi? | **Yo'q.** Narxi ko'tariladi (har ovoz uchun haqiqiy apparat + telefon). Uzoq muddatli maqsad: ommaviy hujumni iqtisodiy ma'nosiz qilish |
| Hech narsa o'zgarmasmi? | Telefon ilovasi (Play Integrity / App Attest) kuchliroq: u shaxsning telefon egaligini ham tekshiradi. Kompyuter ilovasi **ikkinchi darajali kanal** bo'lib qoladi |
| Eng katta bitta xavf | **yangilanish imzo kaliti** (14) va **TPM EK allowlist xatosi** (3) |
| Eng katta operatsion xavf | o'rnatish voronkasi (01-hujjat 4.4: 40-65 % muvaffaqiyat) va qo'llab-quvvatlash yuki |

## Manbalar

- Windows 10 hayot sikli: https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro
- TPM tavsiyalari: https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/tpm-recommendations
- Kod imzolash, SmartScreen: https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options
- Azure Trusted Launch (vTPM): https://learn.microsoft.com/en-us/azure/virtual-machines/trusted-launch
- Apple Developer Program: https://developer.apple.com/support/compare-memberships ; App Attest macOS: https://developer.apple.com/forums/thread/682488
- Zoom localhost server (Origin/mahalliy port saboqi): https://nvd.nist.gov/vuln/detail/cve-2019-13450
- Repo [K]: `ob-docs/vote/QURILMA-SIYOSATI.md` §13 (halol cheklovlar), `ob-docs/api/mobil-telefon-ulash.md` (telefon 2FA), `src/Modules/Vote/Device/*`. [M] `memory`: OB ovoz firibgarlik tahdidi (5/qurilma, SMS yo'q, fail-closed).

## Taxminlar

1. Qurilma narxi va ommaviy hujum iqtisodiyoti ($2-10 mln / 100 000 ovoz): taxmin; ishlatilgan kompyuter/TPM modul narxlari bozorda tekshirilmagan.
2. Hypervisor belgilarini yashirish, PCI passthrough: umumiy bilim [T].
3. TPM EK'ni o'qish uchun admin huquqi talabi Windows/Linux versiyalariga bog'liq: tekshirilmagan.
4. NAT bo'sh turish vaqti (30-120 s, 5 daqiqagacha): umumiy tarmoq tajribasi [T].
5. `SM_REMOTESESSION` va shunga o'xshash masofaviy sessiya aniqlash ishonchli emas (TeamViewer/AnyDesk kabi vositalarni aniqlamaydi): signal sifatida, kafolat emas [T].
6. Ommaviy hujum bahosi va "qo'llab-quvvatlash" raqamlari 01-hujjat taxminlariga bog'liq.
7. Barcha "Y/Q/B" baholari ichki ekspert bahosi; tashqi pentest bilan tasdiqlanishi kerak.
