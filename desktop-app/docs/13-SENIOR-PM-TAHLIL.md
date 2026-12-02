# Kompyuter ilovasi: to'liq jarayon tahlili (Senior PM va soha eksperti nigohi, 2026-11-27)

Manba: shu kunlardagi real sinovlar (Intel PTT, LAN dev server), agent hisobotlari, xavfsizlik auditi (`ob-docs/xavfsizlik/desktop/01..05`), spec v1/v2. Belgilar: **[F]** sinovda tasdiqlangan fakt, **[T]** taxmin/ekspert baho.

## 1. Qisqa xulosa

Texnik yadro to'g'ri qurilgan: ishonch TPM va serverda, ilova oynasiz va kichik (Windows exe ~341 KB, MSI ~184 KB), haqiqiy TPM'da ActivateCredential isbotlangan **[F]**. Lekin **mahsulot sifatida hali ishga tushirishga tayyor emas**: birinchi real o'rnatishda ikkita server xatosi chiqdi (VM'ni noto'g'ri aniqlash, saytda eski "Qurilma aniqlanmadi" xabari) **[F]**, o'rnatish UAC'i 1,5 soat ko'rinmay qoldi **[F]**, test muhiti jonli sozlamani buzdi (`computer_vote` o'zi `web` ga qaytdi) **[F]**. Asosiy xavflar endi kodda emas, **qamrov (qaysi kompyuterlar o'tadi), o'rnatish tajribasi, operatsiya va jarayon** da.

## 2. Jarayon bo'yicha kamchiliklar (topilgan joyi bilan)

| # | Bosqich | Kamchilik | Dalil | Ta'sir |
|---|---|---|---|---|
| K1 | Majburiy rejim | `desktop_app_required` ilova real ishlamasdan yoqildi | 2026-11-27, ro'yxatdan o'tish hali muvaffaqiyatsiz [F] | Prodda shunday qilinsa kompyuterdan hech kim ovoz bera olmaydi |
| K2 | VM aniqlash | `hypervisor_bit` yolg'iz rad sababi edi | real host rad etildi [F] | VBS/WSL/Docker yoqilgan har Windows 11 rad etilardi (katta ulush [T]) |
| K3 | Sayt | kompyuterda eski web-attestatsiya xabari, tashabbus sahifasida oddiy "Ovoz" tugmasi | cabinet/vote sahifasi [F] | foydalanuvchi adashadi |
| K4 | O'rnatish | UAC oynasi ko'rinmadi, MSI jim (`/qn`) ishga tushirildi | 1,5 soat kutildi [F] | real foydalanuvchida "o'rnatilmadi" murojaatlari |
| K5 | Test muhiti | e2e testlari jonli dev sozlamalarini o'zgartiradi, Desktop integration testi `desktop_versions` ni tozalaydi | asosiy sessiya xabari [F] | sinov natijalari ishonchsiz, vaqt yo'qoladi |
| K6 | Reliz | release xeshlari qo'lda panelga kiritiladi | bir kunda 3 marta yangilandi [F] | xato xesh = hamma ovozi bloklanadi |
| K7 | Yangilanish | avtomatik yangilanish yo'q (qurilma-autentifikatsiyali yuklash yo'q) | server bo'shlig'i [F] | eski versiyalar qoladi, majburiy yangilash brauzerga tayanadi |
| K8 | Qamrov | faqat Intel PTT sinalgan; AMD fTPM, Pluton, diskret TPM, Win10, ARM64, real Linux TPM sinalmagan | [F] | qancha kompyuter o'tishi noma'lum |
| K9 | Tarmoq | korporativ proksi/TLS inspeksiya, Chrome LNA ruxsat so'rovi, Safari bloki | spec/audit [F], UX [T] | ulanish xatolari, murojaatlar |
| K10 | Firibgarlik | telefon 2FA olib tashlandi; mahalliy portda imzo oynasiz | egasi qarori; audit Y-2 [F] | yig'ilgan OneID + haqiqiy kompyuter fermasi bilan 5 ovoz/kompyuter |
| K11 | Huquqiy | apparat inventari, ichki IP, seriya xeshlari; rozilik `site` rejimida | [F] | shaxsiy ma'lumot qonuni bo'yicha xavf |
| K12 | Sig'im | PHP gateway ~900 ulanish/jarayon | server hisoboti [F] | 20 mln da ko'p replika yoki Go/Rust gateway kerak |
| K13 | Jarayon | 3 sessiya + ko'p agent bir repoda, umumiy fayllar to'qnashuvi, 31 GB'da ~2 GB bo'sh xotira | [F] | sekinlik, rebuild kechikishi (6 soat) |
| K14 | Qo'llab-quvvatlash | foydalanuvchiga ko'rinadigan aniq sabab/kod yo'q, support uchun qidiruv vositasi kam | [T] | murojaatlarni hal qilish qiyin |

## 3. Nimani o'zgartirish kerak (aniq)

1. **Majburiy rejim faqat mezon bajarilganda.** Prod uchun qoida: `desktop_app_required` yoqilishidan oldin pilotda ro'yxatdan o'tish muvaffaqiyati >= 95 % (qo'llab-quvvatlanadigan kompyuterlarda), link muvaffaqiyati >= 98 %, 0 ta kritik xato. Panelda bu rejimni yoqish preflight tekshiruvi bilan bog'lansin (statistika ko'rsatiladi).
2. **VM qarori faqat kuchli dalil bilan** (EK ishlab chiqaruvchi zanjiri + SMBIOS virtual sotuvchi), gipervizor biti faqat signal - asosiy sessiyada tuzatilyapti; real kompyuterlar matritsasida qayta sinash.
3. **O'rnatish interaktiv bo'lsin**: saytdan yuklangan MSI oddiy oyna bilan (bitta "O'rnatish" tugmasi, UAC aniq ko'rinadi), jim o'rnatish faqat korporativ/test uchun. Saytda 3 qadamli ko'rsatma (yuklab olish > ochish > "Ha").
4. **Sayt ovoz bloki yagona** (tashabbus sahifasida ham, kabinetda ham Desktop holatlari), eski web-attestatsiya xabari kompyuter rejimida chiqmasin - tuzatilyapti.
5. **Alohida test stek** (e2e/integration o'z bazasida, jonli dev sozlamalariga tegmaydi); staging prodga o'xshash HTTPS bilan.
6. **Reliz quvuri (CI)**: build (Windows/Linux/macOS), testlar, imzo (EV/HSM, GPG, Developer ID), xeshlarni panelga **avtomatik** e'lon qilish (imzolangan release manifest), kanallar (pilot > stable) va bosqichma-bosqich tarqatish.
7. **Avtomatik yangilanish**: qurilma imzosi bilan autentifikatsiyalangan yuklash endpointi, imzo/xesh tekshiruvi, majburiy yangilash muddati.
8. **Gateway sig'imi**: Go yoki Rust'da kichik gateway (bir xil `WsSession` kontrakti) yoki gorizontal masshtab + yuk sinovi (k6) 20 mln ssenariysi bilan.

## 4. Qanday yangiliklar qo'shish kerak

| # | Yangilik | Nima beradi | Ustuvorlik |
|---|---|---|---|
| Y1 | **Oldindan ro'yxatdan o'tish kampaniyasi** (ovoz muddatidan 2-4 hafta oldin "kompyuteringizni tayyorlang") | ovoz kuni yuk va murojaatlar tarqaladi | P0 |
| Y2 | **Saytda "Tekshirish" sahifasi**: ilova o'rnatilganmi, TPM bormi, ro'yxatdan o'tganmi, versiya - bitta tugma, aniq natija va keyingi qadam | foydalanuvchi o'zi hal qiladi, support yuki kamayadi | P0 |
| Y3 | **Sabab kodlari va yordam sahifasi** (masalan `DK-VM-1`, `DK-TPM-0`), saytda qisqa matn + havola; panelda reg raqami yoki foydalanuvchi bo'yicha qidiruv | murojaatni 1 daqiqada aniqlash | P0 |
| Y4 | **Desktop monitoring paneli**: onlayn kompyuterlar, ro'yxatdan o'tish voronkasi (yuklash > o'rnatish > ro'yxat > link > ovoz), rad sabablari bo'yicha grafik, TPM ishlab chiqaruvchilari ulushi, alertlar | muammoni real vaqtda ko'rish | P0 |
| Y5 | **Kompyuterni almashtirish oqimi** (yangi kompyuter, anakart almashgan: karantindan chiqarish so'rovi, operator tekshiruvi) | adolatli va nazoratli | P1 |
| Y6 | **Qurilma matritsasi bo'yicha sinov laboratoriyasi** (Intel PTT, AMD fTPM, Infineon/Nuvoton/STM dTPM, Pluton, Win10 22H2, Win11 24H2+, ARM64, Ubuntu/Debian/Kali/RHEL, Apple Silicon) | qamrovni raqam bilan bilish | P0 |
| Y7 | **Anomaliya qoidalarini kuchaytirish** (telefon 2FA olib tashlangani uchun): bitta OneID uchun yangi kompyuter bilan ovoz > qo'shimcha tekshiruv, ASN/subnet bo'yicha klasterlar, vaqt ritmi, bir kunda ko'p yangi ro'yxat | ferma xavfini qisman qoplaydi | P0 |
| Y8 | **Panel profillari** (dev / pilot / prod): 70+ sozlamani bitta tugma bilan to'g'ri to'plamga o'tkazish, farqlarni ko'rsatish | xato sozlama xavfi kamayadi | P1 |
| Y9 | **Ommaviy ochiqlik**: ilova manbasi/xeshlari va xavfsizlik tavsifi ochiq sahifada | ishonch, firibgar "soxta ilova"larga qarshi | P1 |
| Y10 | **Qulaylik (a11y)**: ekran o'quvchi foydalanuvchilar uchun sun'iy bosish signali istisnosi yoki muqobil yo'l | adolat, shikoyatlar kamayadi | P1 |
| Y11 | **Protokol v2 ga reja** (vaqtga bog'liq kalitlar, shifrlangan WS): bitta muddat, ikki versiyani uzoq ushlamaslik | xavfsizlik, kamroq texnik qarz | P1 |
| Y12 | **DPIA va yuridik paket**: rozilik matni, saqlash muddatlari, ma'lumot minimizatsiyasi (ichki IP kerakmi?) | qonuniylik | P0 |

## 5. Ustuvor yo'l xaritasi

| Bosqich | Muddat [T] | Ishlar | Chiqish mezoni |
|---|---|---|---|
| 0. Barqarorlash | 2-3 kun | K2-K5 tuzatish, shu kompyuterda to'liq oqim (ro'yxat > onlayn > link > ovoz), alohida test stek | 1 ta real ovoz Windows'dan muvaffaqiyatli |
| 1. Ichki sinov | 1-2 hafta | qurilma matritsasi (Y6), monitoring (Y4), sabab kodlari (Y3), CI + avtomatik xesh (K6) | >= 10 xil kompyuter, muvaffaqiyat >= 90 % |
| 2. Pilot | 2-4 hafta | 200-1000 fuqaro, oldindan ro'yxat (Y1), tekshirish sahifasi (Y2), interaktiv MSI + EV imzo | ro'yxat >= 95 %, link >= 98 %, kritik 0 |
| 3. Kengaytirish | 4-8 hafta | gateway sig'imi, avtomatik yangilanish, macOS pilot, Linux real TPM, v2 protokol | yuk sinovi o'tdi |
| 4. Majburiy | mezon bajarilgach | `desktop_app_required` prodda, telefon yo'li zaxira sifatida | voronka va murojaatlar nazoratda |

## 6. Egasi qarori kutayotgan savollar

1. Majburiy rejimni dev'da hozir yoqiq qoldiramizmi (sinov uchun) va prodda faqat 5-bo'limdagi mezon bilan yoqamizmi?
2. Telefon 2FA'siz qoldiq xavf qabul qilinadimi yoki faqat shubhali holatlarda (Y7) qo'shimcha tekshiruv qo'shamizmi?
3. Ichki IP va to'liq apparat inventari haqiqatan kerakmi (minimizatsiya) - yurist bilan.
4. Pilot hududi va hajmi.
5. Qo'llab-quvvatlanmaydigan kompyuterlar (TPMsiz, Win10 eski, Intel Mac) uchun yagona yo'l - telefondagi ilova; bu aholiga qanday e'lon qilinadi?
6. Offer muddati (120 yoki 60 s), tez tasdiq signallari, Win10 uchun TLS 1.2.
