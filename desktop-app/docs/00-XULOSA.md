# 00. Xulosa: kompyuter ilovasi (desktop) bilan ovoz berish

Sana: 2026-11-25. Loyiha: Open Budget (new-open). Holat: **TADQIQOT va hujjat**, kod yozilmagan. Hujjatlar: 01 hisob-kitob, 02 o'zgarmas parametrlar, 03 arxitektura, 04 xavf, 05 protokol/API, 06 tayyorlash rejasi, **07 egasi jarayoni (1->4), OS bo'yicha parametrlar va ilovalar, inventar, yuklash reyestri**. Chizmalar: `ob-docs/chizmalar/dk-01 ... dk-06`.

![dk-01](chizmalar/dk-01-umumiy-arxitektura.png)

## Yangilangan jarayon (2026-11-26, egasi aniqlashtirishi): 1 -> 4 qadam

![dk-06](chizmalar/dk-06-jarayon-1-4.png)

1. **Yuklash:** ovoz tugmasi o'rniga "ilovani yuklang va o'rnating"; **yuklash reyestri** (`desktop_downloads`: user, brauzer/UA, IP, brauzer fingerprint, OS, versiya, xesh; user-bound bir martalik yuklash tokeni). O'rnatgich fayli umumiy; foydalanuvchiga bog'lash ilova birinchi ishga tushganda juftlash kodi bilan.
2. **Ro'yxat:** ilova avtomatik ishga tushadi, serverda ro'yxatdan o'tadi va reg ID oladi (TPM EK asosida, 02/05).
3. **Inventar:** CPU, GPU, RAM, SSD/HDD, anakart, BIOS, TPM, tarmoq (chiqish IP serverda, ichki IP ilovadan), ekran, USB, virtualizatsiya; seriyalar xeshlanadi. **Hard** o'zgarish (EK, anakart, CPU, tizim disk) = soxtalashtirish urinishi/yangi qurilma = **karantin**, ovozlari alohida ko'rsatiladi; **soft** (RAM, GPU, qo'shimcha disk) = flag.
4. **Ovoz:** ilova presence bor bo'lsagina server **bir martalik unique ovoz URL** beradi (user + qurilma + mavsum + tashabbus); ilova TPM imzosi bilan tasdiqlaydi; server ID, user, qurilma, drift, limit, fuqaro holati va telefon 2FA ni **qayta tekshiradi**; ack'siz front orqali yuborib bo'lmaydi.

**Halol:** "soxtalashtirish imkoni umuman yo'q" erishilmaydi (mutlaq o'zgarmas parametr yo'q; TPM EK + ishlab chiqaruvchi sertifikati eng yaqini, qolganlari drift uchun to'plam). **Windows uchun bitta ilova** (x64+ARM64, Win10 22H2 + Win11; TPMsiz = cheklangan rejim), macOS (universal binary) va Linux (deb/rpm/AppImage) alohida o'rnatgich, umumiy Rust yadro. To'liq inventar va ichki IP shaxsiy ma'lumotga yaqin: rozilik, minimizatsiya (xesh), saqlash muddati va yurist tasdig'i shart. Tafsilot: `07-JARAYON-VA-OS-ILOVALAR.md`.

## Nima

Kompyuterdan ovoz berish uchun fuqaro ilova o'rnatadi; ilova kompyuterni serverda ro'yxatdan o'tkazadi (reg raqami); ovoz faqat shu reg raqami bo'yicha; ilova serverga doimiy kanal bilan ulangan; kanal uzilsa ovoz imkoni yo'qoladi; kompyuter to'liq server tomonda nazorat qilinadi (ovoz soni, limit, bloklash, masofadan bekor qilish, kill-switch).

## Nima uchun

Asosiy xavf (egasi qarori): yig'ilgan OneID loginlari bilan ommaviy ovoz. Brauzer MAC, seriya raqami, CPU ID bermaydi, hamma web-signal soxtalashtiriladi [K] `QURILMA-SIYOSATI.md` §13. Ilova TPM 2.0 ishlab chiqaruvchi sertifikati zanjirini va TPM'da chiqmaydigan kalitni ishlatib, firibgarga **har 5 ovoz uchun alohida haqiqiy kompyuter** kerak qiladi.

## Asosiy topilmalar (halol)

1. **"Hech qanday imkoni yo'q" darajada o'zgarmas parametr YO'Q.** Eng yaqini: apparat TPM EK kaliti + ishlab chiqaruvchi CA sertifikat zanjiri (admin/root uni o'zgartira olmaydi, TPM Clear ham o'zgartirmaydi). Aylanib o'tish: TPM modulini almashtirish (qimmat), firmware EPS (kam), emulyator/vTPM (EK zanjiri tekshiruvi bilan aniqlanadi). MachineGuid, machine-id, MAC, hostname — bir bosishda o'zgaradi: faqat drift signali. (02)
2. **Sayt <-> ilova "bir port" shart emas va xavfsizlik uchun asos bo'la olmaydi.** Mahalliy port soxtalashtiriladi va brauzerga bog'liq (Safari `ws://127.0.0.1` ni bloklaydi; Chrome 142+ ruxsat so'raydi; korporativ siyosat o'chiradi). Xavfsizlik asosi: **ilova <-> server doimiy kanal** (TPM imzosi). **Tavsiya: gibrid C**: server asosiy, mahalliy port faqat avto-juftlash qulayligi. (03)
3. **Uzilsa ovoz yo'q** to'rt qatlamda ta'minlanadi: presence TTL; `vote_path` faqat ilova ack'i bilan yaratiladi; iste'mol paytida presence yana tekshiriladi; grant faqat shundan keyin. Brauzerdan yuborilgan isbotsiz so'rov rad. Redis javob bermasa ham fail-closed. (03)
4. **Qayta o'rnatish teshigi:** reg raqami ilova kalitidan olinsa, ilovani qayta o'rnatish limitni nolga qaytaradi. Shuning uchun reg **TPM EK**'dan olinadi. macOS'da bunday tayanch yo'q (TPM yo'q, App Attest ishonchsiz): macOS ishonchi past. (02)
5. **Sig'im ko'tariladi.** 20 mln fuqaroning 5/10/20 % i (1/2/4 mln kompyuter), rezident rejimda peak 350 k / 700 k / 1,4 mln ulanish, 12-47 k heartbeat/s, 3 / 5 / 8-10 gateway tuguni; ovoz yo'liga qo'shimcha ~0,3 yadro. Sessiya rejimida (ilova ovoz paytida ulanadi) 78-390 k ulanish, 2-3 tugun. Xavfli joy: reconnect bo'roni (jitterisiz 84 yadro; jitter bilan 14). (01)
6. **Mehnat: ~123 odam-hafta (78-196), 9-10 kishi, MVP ~5-6 oy, 3 OS + audit + pilot ~8-10 oy.** Pul: dasturlash ~$120-370k [T] + pentest $20-60k [T] + imzolash ~$0,5-1,5k/yil [F] (Artifact Signing $9,99/oy, OV $150-300, EV $400+, Apple $99). (01)
7. **Eng katta yashirin xarajat — o'rnatish voronkasi va qo'llab-quvvatlash:** kutilgan muvaffaqiyat 40-65 % (SmartScreen, TPM yo'q/Windows 10, firewall), 70-600 mingdan ortiq murojaat. (01, 04)

## Eng katta to'siqlar

| # | To'siq | Nega |
|---|---|---|
| 1 | TPMsiz va Windows 10 kompyuterlar | Windows 10 qo'llab-quvvatlash 2025-10-14 da tugagan [F]; ko'plarida TPM yo'q/o'chiq; ba'zi fTPM'da EK sertifikati yo'q |
| 2 | macOS | TPM yo'q, App Attest ayrim Mac'larda `isSupported=false` [F] |
| 3 | RDP/masofaviy boshqarish va haqiqiy apparatlarni ommaviy sotib olish | texnik BARTARAF ETILMAYDI (04) |
| 4 | SmartScreen/Gatekeeper/antivirus, administrator huquqi | tarqatish va o'rnatish ulushi |
| 5 | Yangilanish imzo kaliti va supply chain | bitta kalit = millionlab kompyuter |
| 6 | Qo'llab-quvvatlash hajmi, qonuniy jihat (EK/qurilma xeshi shaxsiy ma'lumotga yaqin, ZRU-547) | yurist tasdig'i kerak |

## Tavsiya

1. **Kompyuter ilovasini ikkinchi darajali, ixtiyoriy kanal sifatida** ishlab chiqing; telefon ilovasi asosiy bo'lib qoladi (u shaxsning telefon egaligini tekshiradi). Telefon 2FA kompyuter ovozida ham saqlansin.
2. **Arxitektura: C (server asosiy, mahalliy port qulaylik).** 1-reliz: B + deep link + 6 xonali kod; mahalliy port 2-relizda.
3. **Sessiya rejimi** bilan boshlang (ilova ovoz paytida ulanadi): gateway 2-3 tugun. Rezident rejim faqat zarur bo'lsa.
4. **Avval Windows MVP** (eng katta auditoriya, TPM kuchli), keyin Linux, macOS eng oxirida va `desktop_soft` kvotasi bilan.
5. **Reg = TPM EK, ishlab chiqaruvchi CA allowlist majburiy;** VM/bulut/emulyator rad; TPMsiz = past kvota yoki rad (egasi qarori).
6. **Mavjud `DeviceRegistry`, `VotePaths`, `DeviceGuard`, `VoteChannelPolicy` ga qo'shing**, yangi tizim qurmang (03 §8). Hamma limitlar paneldan (06 §5).
7. **Avval 3-4 haftalik PoC (E0):** 10-20 real kompyuterda EK sertifikati statistikasi va Windows'da ActivateCredential. PoC natijasiga qadar byudjet va muddatni qat'iy qilmang.
8. Rezident bo'lmagan, kichikdan boshlang: 5 % ssenariy (3 gateway tuguni) va bosqichma-bosqich pilot.

## Qaror kutayotgan savollar (egasi uchun)

1. Kompyuter ilovasi majburiymi (kompyuterdan ovoz faqat ilova) yoki ixtiyoriy (veb attestatsiya ham qoladi)? Tavsiya: ixtiyoriy pilotda, keyin majburiy.
2. TPMsiz / Windows 10 eski kompyuterlar: rad yoki cheklangan holat (kvota 1-2 + telefon tasdig'i)? Tavsiya: cheklangan holat.
3. Telefon 2FA kompyuter ovozida ham majburiymi? Tavsiya: ha.
4. 1-relizda qaysi OS: faqat Windows yoki uchalasi? Tavsiya: Windows.
5. Rezident yoki sessiya rejimi? Tavsiya: sessiya.
6. Uzilishda kechirim (grace): 0 yoki 10-15 s? Tavsiya: 10 s.
7. Bulut/VM'dan ovoz butunlay taqiqlansinmi? Tavsiya: ha.
8. Kod imzolash: Artifact Signing (O'zbekiston uchun mavjudligi tekshirilmagan) yoki OV/EV; yuridik shaxs hisobi kim nomida?
9. Tashqi pentest va bug bounty byudjeti.
10. Rozilik matni va qurilma xeshlarini saqlash bo'yicha yurist tasdig'i.
11. Mavsum muddati: pilot qaysi mavsumga yetishi kerak (MVP 5-6 oy, to'liq 8-10 oy).

## Eslatma: boshqa agent bilan moslik

`ob-docs/hisobot/2026-11-25-qurilma-registri.md` yozilayotgan paytda hali yo'q edi; kod (`src/Modules/Vote/Device/DeviceRegistry.php`) o'qildi. Bu hujjatlar registrni **takrorlamaydi**: desktop ilovasi registrning yangi kanali (channel + trust darajalari + o'zgarmas imzo = EK) sifatida tavsiflangan. Registr agenti yakunlagach 03 §8 va 02 §6.1 qayta tekshirilsin.

## Manbalar

- Hujjatlar 01-06 ning "Manbalar" bo'limlari (tashqi havolalar shu yerda yig'ilgan).
- Repo [K]: `ob-docs/vote/QURILMA-SIYOSATI.md`, `ob-docs/api/mobil-*.md`, `ob-docs/arxitektura/MALUMOTLAR-ARXITEKTURASI.md` §7-8, `ob-docs/deploy/50-20MLN-VA-PROD-ARXITEKTURA.md`, `src/Modules/Vote/Device/*`, `Phone/*`, `Channel/*`.
- Asosiy tashqi: Windows 10 hayot sikli https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro ; TPM https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/tpm-recommendations ; Chrome LNA https://developer.chrome.com/blog/local-network-access ; Safari https://bugs.webkit.org/show_bug.cgi?id=171934 ; Centrifugo https://centrifugal.dev/blog/2026/08/17/tuning-idle-connections ; Artifact Signing https://azure.microsoft.com/pricing/details/artifact-signing/ ; Qonun https://lex.uz/docs/4831939

## Taxminlar

1. Kompyuter ulushi (5/10/20 %), onlayn ulush (35 %), xotira/ulanish, handshake narxi: taxmin (01).
2. Mehnat/jamoa/muddat/narx diapazonlari (pentest, dasturlash, infra, qo'llab-quvvatlash): ichki baho, PoC bilan aniqlanadi.
3. TPM EK sertifikati qamrovi (qaysi modellarda yo'q), vTPM sertifikatlari, macOS tafsilotlari: qisman taxmin (02).
4. Brauzer LNA/Safari xatti-harakati manbalarda tasdiqlangan; Edge xulqi taxmin.
5. Ovoz sirining aniq saqlash tafsilotlari va hamma yangi nomlar (yo'llar, jadvallar, sozlamalar) shartli.
6. Hech narsa o'lchanmagan, hech qanday kod ishga tushirilmagan; faqat kod o'qildi va tashqi manbalar ko'rib chiqildi.
