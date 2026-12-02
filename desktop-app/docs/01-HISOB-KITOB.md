# 01. Hisob-kitob: kompyuter ilovasi (sig'im, yuk, mehnat, xarajat)

Sana: 2026-11-25. Loyiha: Open Budget (new-open). Egasi talabi: "avval hisob qil". Bu hujjat **TADQIQOT**: kodga tegilmagan, hech narsa o'lchanmagan (yangi komponent hali yo'q). Hamma raqam [T] (taxmin/hisob) yoki [M] (mavjud hujjatdan olingan) bilan belgilangan. [O] = repoda o'lchangan.

Belgilar: **[K]** kodda tasdiqlangan, **[O]** o'lchangan, **[M]** mavjud hujjat, **[F]** tashqi manba bilan tasdiqlangan fakt, **[T]** taxmin/hisob (PoC'da o'lchanadi).

![dk-04 sig'im](chizmalar/dk-04-presence-sigim.png)

---

## 1. Doimiy aloqa sig'imi (presence / gateway)

### 1.1. Kirish taxminlari

| Kattalik | Qiymat | Asos |
|---|---|---|
| Fuqarolar | 20 000 000 | [M] `deploy/50-20MLN-VA-PROD-ARXITEKTURA.md` §2.1 |
| Kompyuterdan ovoz beradigan ulush | **5 % / 10 % / 20 %** | [T] ssenariylar. Joriy taxmin: ovozlarning 20 % veb/kompyuterdan [M] (§2.2). Telefonda faqat ilova (egasi qarori), demak kompyuter ulushi 20 % dan oshmasligi kutiladi |
| Ilova o'rnatgan kompyuterlar | 1 mln / 2 mln / 4 mln | = ulush x 20 mln. Eslatma: 5 ovoz/qurilma/mavsum limiti tufayli 1 qurilma bir necha ovoz beradi, shuning uchun o'rnatilgan kompyuterlar soni kompyuterdan ovozlar sonidan KAMROQ bo'ladi (1,5 ovoz/qurilma bo'lsa, 4 mln ovoz = ~2,7 mln qurilma) [T] |
| Peak ovoz/s (jami) | 1 300 ovoz/s, 15 daqiqa | [M] loyihalash maqsadi |
| Desktop ovoz/s | 260 (20 %) | [M] (§2.2 dagi 20 % kompyuter) |
| Ovoz sessiyasi uzunligi | ~5 daqiqa | [M] (§2.1: 1 300 x ~5 daq) |
| Rezident ilova peak onlayn ulushi | 35 % | [T] kechqurun ish vaqtidan keyin |
| Xotira/ulanish | 40 KB (25-60) | [F]+[T], 1.2 ga qarang |
| Ulanish/tugun | 250 000 | [T] konservativ (16 vCPU, 32 GB) |
| Heartbeat | 30 s (20-60) | [T], paneldan boshqariladi |

### 1.2. Ikki ish rejimi (bu qaror hisobni 5 barobar o'zgartiradi)

| Rejim | Mazmuni | Bir vaqtdagi ulanish |
|---|---|---|
| **Sessiya** (tavsiya, boshlash uchun) | Ilova ovoz sahifasi ochilganda ishga tushadi (deep link) va faqat shu paytda serverga ulangan; yopilsa kanal uzilib, ovoz imkoniyati yo'qoladi | = ovoz/s x sessiya uzunligi: 260 x 300 = **78 000**; jami 1 300 x 300 = **390 000** (yuqori chegara); brauzer ochiq turgan ko'ruvchilar qo'shilsa ~2x |
| **Rezident** (fon xizmati, avtoyuklanish) | Ilova kompyuter yoqilganda ulanadi, doim "onlayn" | o'rnatilganlar x 35 % = **350 k / 700 k / 1,4 mln** |

Egasining talabi "doimiy aloqa" ma'nosida ikkala rejim ham mos: kanal ovoz paytida doimiy, uzilsa ovoz yo'q. Rezident rejim faqat qo'shimcha afzallik beradi (oldindan isitilgan kanal, masofadan bekor qilish darhol, "onlayn" holatini sayt ovozdan oldin ko'rsatadi), lekin sig'imni va foydalanuvchi noroziligini (fon jarayon, batareya, antivirus) oshiradi.

### 1.3. Ulanish boshiga xotira (manba bilan)

| O'lchov | Qiymat | Manba |
|---|---|---|
| Centrifugo (Go), 1 mln bo'sh ulanish, 16 vCPU / 30 GB | RSS ~11,3 GB = **~11,6 KB/ulanish**; kernel soket buferlari (~4 KB) RSS'da ko'rinmaydi, jami ~15,5 GB; CPU ~2,3 yadro | [F] centrifugal.dev/blog/2026/08/17/tuning-idle-connections |
| Centrifugo standart sozlama | ~27 KB/ulanish (200 k, 5,4 GB) | [F] shu manba |
| Centrifugo 2020 | 1 mln ulanishga 27 GB (~30 KB) | [F] centrifugal.dev/blog/2020/02/10/million-connections-with-centrifugo |
| Python `websockets` standart | 70 KiB/ulanish | [F] websockets.readthedocs.io/en/10.1/topics/memory.html |
| NGINX | 50 000 ulanishga < 1 GB (~20 KB yoki kamroq) | [F] f5.com/company/blog/nginx/nginx-websockets-performance.html |
| TLS qo'shimcha xotirasi | +10-20 KB/ulanish | [T] (o'lchanmagan; o'sha manbalarda TLS yo'q) |

Xulosa: **25-60 KB/ulanish** (TLS va ilova holati bilan), asosiy hisob uchun 40 KB. Haqiqiy chegara xotira emas: fayl deskriptorlari, yadro sozlamalari va **ulanish churn'i** (TLS handshake) [F] websocket.org/guides/connection-limits/.

### 1.4. Ssenariylar jadvali (rezident rejim, yuqori baho)

| Ko'rsatkich | 5 % | 10 % | 20 % |
|---|---|---|---|
| O'rnatilgan kompyuterlar | 1 mln | 2 mln | 4 mln |
| Peak onlayn (35 %) | 350 000 | 700 000 | 1 400 000 |
| Xotira 40 KB (25-60) | 14 GB (9-21) | 28 GB (18-42) | 56 GB (35-84) |
| Heartbeat 30 s: xabar/s | 11 700 | 23 300 | 46 700 |
| Heartbeat 20 s / 60 s: xabar/s | 17 500 / 5 800 | 35 000 / 11 700 | 70 000 / 23 300 |
| Heartbeat tarmog'i (~200 B juft) | 19 Mbit/s | 37 Mbit/s | 75 Mbit/s |
| Heartbeat CPU (~40 mks/xabar) | 0,5 yadro | 0,9 yadro | 1,9 yadro |
| Gateway tugunlari (250 k/tugun, +30 %, min 3 zaxira bilan) | **3** | **5** | **8-10** |
| Redis presence (~200 B/qurilma) | 70 MB | 140 MB | 280 MB |
| Redis yozuv (TTL/3 da yangilash, 10 s) | 35 k/s | 70 k/s | 140 k/s |

Redis yozuvi haqida: har heartbeat'da Redis'ga yozmaslik kerak. Gateway ulanish holatini xotirada tutadi va Redis'ga faqat holat o'zgarganda va TTL/3 oraliqda "lease" yangilaydi. Heartbeat 30 s, TTL 75 s bo'lsa yangilash har 25 s: Redis yozuvi heartbeat'dan oshmaydi, 20 % ssenariyda ~56 k/s, bu bitta Redis uchun ham chegarada, shuning uchun presence Redis'i shardlanadi (hash(device_id)) yoki lease yangilash pipelining bilan guruhlanadi [T].

### 1.5. Reconnect bo'roni ("thundering herd")

Sabab: gateway tuguni qulashi yoki deploy (250 k ulanish bir zumda uziladi), tarmoq uzilishi, DC failover, yoki hamma uchun yangi versiya.

Hisob (hamma ulanish qayta ulansin, 1 handshake = 0,6 ms CPU [T]: TLS 1.3 ECDHE+ECDSA ~0,3 ms, ilova imzosi tekshiruvi ~0,1 ms, registry/Redis ~0,2 ms; ~5 KB tarmoq):

| Oyna | 5 % (350 k) | 10 % (700 k) | 20 % (1,4 mln) |
|---|---|---|---|
| 10 s (jitterisiz, "hamma bir zumda") | 21 yadro, 1,4 Gbit/s | 42 yadro, 2,8 Gbit/s | **84 yadro, 5,6 Gbit/s** |
| 60 s (jitterli) | 3,5 yadro, 0,23 Gbit/s | 7 yadro, 0,47 Gbit/s | 14 yadro, 0,93 Gbit/s |
| 120 s (jitter + retry-after) | 1,7 yadro | 3,5 yadro | 7 yadro |

Himoya (hammasi ilovaning majburiy xatti-harakati, serverda `retry_after` bilan boshqariladi):
1. Eksponentsial backoff (1 s -> 120 s) **to'liq jitter** bilan (tasodifiy 0..cap).
2. Server yopganda `retry_after_ms` yuboradi (drain: tugunni 5-10 daqiqada bo'shatish).
3. TLS session ticket / resumption: handshake CPU ~2-3 barobar kamayadi [T].
4. Registry holati (`active/revoked`) gateway keshida (30-60 s), PG'ga har ulanishda murojaat yo'q.
5. Handshake qabul limiti tugunda (~20 k/s [T]), ortig'iga `503 + retry_after`.
6. Yangi versiya chiqarilganda ilovalar **bosqichma-bosqich** (soat bo'yicha kohortalar) yangilanadi.

### 1.6. Heartbeat va TTL siyosati (sozlamalar)

| Sozlama (panel) | Standart | Mazmuni |
|---|---|---|
| `heartbeat_interval` | 30 s | ilova yuboradi; NAT/proxy bo'sh turish vaqtidan (odatda 30-120 s, ayrimlarida 5 daq [T]) qisqa |
| `presence_ttl` | 75 s (2,5 x) | shundan keyin qurilma "offline" |
| `offline_grace` | 10 s | uzilishdan keyin ovoz so'rovi uchun kechirim (0 = qat'iy) |
| `vote_ack_ttl` | 60 s | ilova tasdig'i amal qilish vaqti |

TCP uzilishi (FIN/RST) darhol aniqlanadi, TTL faqat "jim" uzilish (kabel tortildi, jarayon muzladi) uchun. Yuqori `heartbeat` = kam yuk, lekin uzilish kechroq aniqlanadi (maks. `presence_ttl`). Ovozni iste'mol qilish paytida baribir tirik kanal tekshiriladi, shuning uchun TTL oynasi ovoz xavfsizligiga emas, "ovoz tugmasi" holatiga ta'sir qiladi.

---

## 2. Ovoz yo'li yuki (1 300 ovoz/s bilan birga)

| Qism | Hisob | Natija |
|---|---|---|
| Hozirgi veb ovoz | ~130 ms CPU/ovoz [M][O] | 260/s x 130 ms = ~34 yadro |
| Ilova yo'li (API ovoz) | ~40 ms CPU/ovoz [M] | 260/s x 40 ms = ~10 yadro |
| Desktop qo'shimchasi | imzo tekshiruvi ~0,1 ms + Redis 3 buyruq + 1 jurnal = ~1 ms [T] | 260 x 1 ms = 0,3 yadro |
| Tejash | 34 - 10 - 0,3 | **~20-24 yadro** (agar desktop ovoz API yo'liga o'tsa) [T] |

Muhim: desktop ovozi **veb sahifa yo'lini** ishlatsa (tavsiya qilingan integratsiya: mavjud `vote_paths` + ovoz sahifasi, 03-hujjat), CPU tejamaydi (130 ms qoladi), faqat 0,3 yadro qo'shiladi. Tejash faqat ovoz API orqali (ilova to'g'ridan-to'g'ri ovoz yuborsa) bo'ladi. Birinchi bosqichda yo'l o'zgarmaydi: "xavfsizlik oldin, tezlik keyin".

Redis: presence + nonce o'qishlari ovoz yo'lida ovoz uchun 3 ta qo'shimcha buyruq (1 300 x 3 = ~4 k/s), mavjud grant Redis'ga (AOF) tegilmaydi. Presence uchun **alohida** Redis instansiyasi tavsiya (mavjud 3 ta alohida Redis amaliyotiga mos [M] `MALUMOTLAR-ARXITEKTURASI.md` §1.4).

PG: registry o'qishi ovoz oldida mavjud `DeviceGuard` oqimiga qo'shiladi (indeks bo'yicha PK, ~1 ms) [K].

Mavjud prod hajmiga qo'shimcha: 3-10 gateway tuguni x 16 vCPU = **48-160 vCPU** (asosiy ~650-700 vCPU [M] ning ~7-23 %), sessiya rejimida 2-3 tugun (32-48 vCPU, ~5-7 %).

---

## 3. Ishlab chiqish mehnati (odam-hafta)

Taxminlar: Rust yoki Go yadrosi (06-hujjat), TPM attestatsiya, har OS uchun alohida modul, backend mavjud PHP monolitga integratsiya + yangi gateway servisi. [T] hamma raqam: shunga o'xshash loyihalar (eID/attestatsiya agentlari) tajribasi; PoC bilan aniqlashtiriladi.

| # | Komponent | Min | Taxmin | Maks | Izoh |
|---|---|---|---|---|---|
| 1 | Umumiy yadro (konfiguratsiya, log, mahalliy server, yangilash mijozi) | 6 | 9 | 14 | Rust/Go |
| 2 | Windows moduli (TBS/CNG-PCP, EK sertifikat, AK, MSIX/MSI, xizmat) | 8 | 12 | 18 | eng katta auditoriya, ko'p variant |
| 3 | macOS moduli (Secure Enclave, Keychain, notarizatsiya, Apple Silicon+Intel) | 5 | 8 | 12 | TPM yo'q; App Attest ishonchsiz |
| 4 | Linux moduli (tpm2-tss, deb/rpm/AppImage, distributiv matritsasi) | 6 | 10 | 16 | xilma-xillik |
| 5 | TPM attestatsiya (mijoz + server tekshiruvchi: EK zanjir, credential activation, quote, CA ro'yxati, bekor qilish) | 8 | 12 | 20 | eng xavfli/murakkab qism |
| 6 | Mahalliy protokol (WS, Origin, token, port tanlash, sayt SDK, deep link, brauzer matritsasi) | 4 | 6 | 10 | Safari, LNA |
| 7 | Server: presence/gateway (wss/mTLS, Redis, drain, kuzatuv) | 8 | 12 | 18 | yangi servis |
| 8 | Server: registry/vote_path/grant integratsiyasi, kill-switch (PHP) | 5 | 8 | 12 | mavjud `DeviceRegistry`, `VotePaths` |
| 9 | Panel (sozlamalar, qurilmalar ro'yxati, bekor qilish, statistika, qo'llanma) | 3 | 5 | 8 | panel qo'llanmasi majburiy [M] |
| 10 | Sayt front (aniqlash, o'rnatish ko'rsatmasi, holatlar, 5 til) | 3 | 5 | 8 | |
| 11 | O'rnatuvchi, imzolash konveyeri, yangilash serveri, reliz | 4 | 6 | 10 | |
| 12 | Testlar (avtomatik, VM/TPM matritsasi, e2e, yuklama 1 mln ulanish) | 8 | 14 | 24 | |
| 13 | Xavfsizlik auditi: ichki yordam (tashqi pentest alohida xarajat) | 2 | 3 | 5 | |
| 14 | Hujjat, qo'llanma, qo'llab-quvvatlash materiallari | 2 | 3 | 5 | |
| 15 | Loyiha boshqaruvi, kelishuvlar (CA, do'konlar, yuridik) | 6 | 10 | 16 | |
| | **Jami (odam-hafta)** | **78** | **123** | **196** | |

### Jamoa va muddat

| Rol | Soni | Izoh |
|---|---|---|
| Texnik rahbar / xavfsizlik arxitektori | 1 | TPM/attestatsiya tajribasi |
| Desktop dasturchi (Rust/Go) | 2 | yadro + Windows |
| macOS/Linux dasturchi | 1-2 | |
| Backend (PHP + Go gateway) | 2 | |
| Front | 0,5 | |
| QA/avtomatlashtirish | 2 | VM/TPM stend |
| DevOps | 1 | imzolash, reliz, gateway |
| PM | 0,5 | |
| **Jami** | **~9-10 kishi** | |

Muddat (taxmin 123 odam-hafta, ~9-10 kishi, parallel ishlash va bog'liqliklar bilan): **~5-6 oy** MVP (Windows + attestatsiya + server, ichki sinov), **~8-10 oy** hamma 3 OS, tashqi audit va ommaviy pilotgacha. Diapazon: 4 oydan (min, faqat Windows) 14 oygacha (maks). Pilotdan keyin ommaviy tarqatish: 2-3 oy (yuklama, qo'llab-quvvatlash).

Kritik yo'l: (a) EK sertifikat ishonch zanjiri va ishlab chiqaruvchi CA ro'yxati, (b) Windows TPM kutubxonasi (CNG-PCP), (c) imzolash sertifikati va SmartScreen obro'si, (d) tashqi audit.

---

## 4. Xarajatlar (taxminiy diapazon)

### 4.1. Tashqi manbali, aniq narxlar

| Band | Narx | Manba / holat |
|---|---|---|
| Microsoft Artifact Signing (avval Trusted Signing), Basic | **$9,99/oy** (5 000 imzo kvotasi; ortiqcha $0,005/imzo); pullik Azure obuna kerak | [F] azure.microsoft.com/pricing/details/artifact-signing/ . **Taxmin/xavf:** O'zbekiston tashkiloti uchun mavjudligi TASDIQLANMAGAN (Q&A'da tashkilotlar uchun AQSh, Kanada, EI, BK deyilgan) |
| OV kod imzolash sertifikati | ~$150-300/yil | [F] learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options |
| EV kod imzolash sertifikati | $400+/yil; DigiCert datasheet $699/yil; reseller'larda $319-564 | [F] shu manba, digicert.com datasheet, cheapsslsecurity.com (2026 list narxlari tasdiqlanmagan) |
| Sertifikat muddati | maks. **460 kun** (2026-03-01 dan; DigiCert/Sectigo 459, SSL.com 458 kun) => deyarli har yili yangilash | [F] cabforum.org/2025/11/17/ballot-csc-31-maximum-validity-reduction |
| SmartScreen | EV'ning "darhol obro'" imtiyozi 2024'da olib tashlangan; OV va EV obro'ni yuklashlar soni bilan yig'adi => birinchi haftalarda ogohlantirish bo'lishi mumkin | [F] MS Learn (yuqoridagi sahifa) |
| Apple Developer Program | **$99/yil** (Developer ID + notarizatsiya) | [F] developer.apple.com/support/compare-memberships |
| Microsoft Store | shaxs hisobi bepul (2025-09, tanlangan bozorlarda), kompaniya hisobi to'lovi 2026-05'da olib tashlangan | [F] blogs.windows.com/windowsdeveloper/2025/09/10/... va .../2026/05/07/... . O'zbekiston bozorida mavjudligi tekshirilmagan |
| Linux paketlar | imzolash sertifikati shart emas; repo GPG kaliti bepul | [T] |

**Jami imzolash/tarqatish: ~$500-1 500/yil** (Artifact Signing yoki OV/EV + Apple $99) [T, yuqoridagilarga asoslangan]. Bu loyiha xarajatining kichik qismi; asosiy xavf pul emas, **SmartScreen/Gatekeeper obro'si va O'zbekiston uchun hisob ochish imkoni**.

### 4.2. Taxminiy (manbasiz, loyiha ichida baholanadi)

| Band | Diapazon | Asos [T] |
|---|---|---|
| Ishlab chiqish mehnati | 78-196 odam-hafta x $1 000-3 000 = **$80k-590k** (taxmin: 123 x $1 000-3 000 = **$120k-370k**) | blended stavka; mahalliy jamoa pastroq, chet ellik TPM mutaxassis yuqoriroq |
| Tashqi pentest/audit (ilova + attestatsiya + gateway) | **$20k-60k** | bozor tajribasi [T]; ikki marta (pilotdan oldin va keyin) tavsiya |
| Infra (gateway 3-10 tugun x 16 vCPU, Redis, kuzatuv) | 48-160 vCPU: **$1k-4k/oy** (bulut tarifida), o'z DC'da kapital | mavjud 650-700 vCPU hisobiga qo'shimcha [T] |
| DDoS himoya (gateway uchun alohida) | provayderga bog'liq | [T] |
| Qo'llab-quvvatlash | 4.3 ga qarang | |
| Yillik texnik xizmat (yangilanish, OS yangi versiyalari, sertifikat) | 15-25 % ishlab chiqish narxidan/yil | [T] odatiy |

### 4.3. Qo'llab-quvvatlash yuki (foydalanuvchi tomoni)

| Ko'rsatkich | Hisob [T] |
|---|---|
| O'rnatish urinadigan kompyuter foydalanuvchilari | 1-4 mln (5-20 %) |
| Muammoga duch kelgan ulush (SmartScreen/antivirus, TPM yo'q/o'chiq, portlar, firewall, korporativ siyosat) | 7-15 % (birinchi mavsum) |
| Murojaatlar | 70 k-600 k (1 mln x 7 % ... 4 mln x 15 %) |
| O'rtacha ishlov | 12-15 daqiqa |
| Mehnat | 14 k-150 k soat. Bitta operator mavsumda ~90 samarali soat (15 ish kuni x 6 soat) => **150-1 600 operator**-mavsum |
| Kamaytirish | 1-darajali: o'zi tuzatadigan diagnostika (ilovada "Tekshirish" tugmasi), qadamli qo'llanma, video, chatbot; murojaat 3-4 barobar kamayishi mumkin [T] |

Bu **eng katta yashirin xarajat**: ilova o'rnatish talabi o'zi tashabbus ishtirokchilarini kamaytiradi (o'rnatmaganlar kompyuterdan ovoz bera olmaydi; telefondan ilova bor). Shuning uchun o'rnatish ulushi (5-20 %) mahsulot qarori: kompyuter ovozi ixtiyoriy kanal bo'lishi kerak, telefon ilovasi esa asosiy.

### 4.4. Foydalanuvchi tomoni: o'rnatish to'siqlari (kutilayotgan voronka) [T]

| Bosqich | Yo'qotish |
|---|---|
| Yuklab olish va ishga tushirish (SmartScreen/Gatekeeper ogohlantirishi) | 10-25 % |
| TPM yo'q/o'chiq (BIOS) yoki Windows 10 eski PC | 10-30 % (Windows 10 qo'llab-quvvatlash 2025-10-14'da tugagan [F] learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro) |
| Ulanish (firewall, proxy, korporativ siyosat, LNA ruxsati) | 5-10 % |
| Hisobga ulash va ro'yxat | 3-5 % |
| **Jami muvaffaqiyat** | taxminan 40-65 % |

---

## 5. Xulosa raqamlarda

| Savol | Javob [T] |
|---|---|
| Sessiya rejimi uchun gateway | 2-3 tugun (78-390 k bir vaqtda) |
| Rezident rejim, 10 % | 5 tugun, 700 k ulanish, 23 k heartbeat/s |
| Rezident rejim, 20 % | 8-10 tugun, 1,4 mln ulanish, 47 k heartbeat/s, 280 MB Redis |
| Reconnect xavfi | jitterisiz 84 yadro/5,6 Gbit/s; jitter bilan 14 yadro |
| Ovoz yo'liga qo'shimcha | ~0,3 yadro (verify + Redis), ahamiyatsiz |
| Mehnat | 123 odam-hafta (78-196), 9-10 kishi, 5-6 oy MVP, 8-10 oy to'liq |
| Pul (dasturlash) | ~$120k-370k + audit $20-60k + yillik $0,5-1,5k imzolash |
| Eng katta yashirin xarajat | qo'llab-quvvatlash (yuz minglab murojaat) |

## Manbalar

- [M] `ob-docs/deploy/50-20MLN-VA-PROD-ARXITEKTURA.md` §2-3 (yuk, tugunlar); `ob-docs/arxitektura/MALUMOTLAR-ARXITEKTURASI.md` §1.4, §7 (Redis, o'lchov); `ob-docs/hisobot/2026-11-24-qurilma-limiti.md`; `src/Modules/Vote/Device/DeviceRegistry.php`, `VotePaths.php`.
- Centrifugo: https://centrifugal.dev/blog/2026/08/17/tuning-idle-connections ; https://centrifugal.dev/blog/2020/02/10/million-connections-with-centrifugo
- websockets xotira: https://websockets.readthedocs.io/en/10.1/topics/memory.html ; NGINX: https://www.f5.com/company/blog/nginx/nginx-websockets-performance.html ; chegaralar: https://websocket.org/guides/connection-limits/
- Artifact Signing narxi: https://azure.microsoft.com/pricing/details/artifact-signing/
- Kod imzolash variantlari (OV/EV, SmartScreen): https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options
- CA/B Forum, sertifikat muddati 460 kun: https://cabforum.org/2025/11/17/ballot-csc-31-maximum-validity-reduction
- Apple Developer Program: https://developer.apple.com/support/compare-memberships
- Microsoft Store ro'yxat: https://blogs.windows.com/windowsdeveloper/2025/09/10/free-developer-registration-for-individual-developers-on-microsoft-store/ ; https://blogs.windows.com/windowsdeveloper/2026/05/07/publish-to-microsoft-store-as-a-company-now-with-free-registration-and-faster-onboarding/
- Windows 10 hayot sikli: https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro

## Taxminlar (tasdiqlanmagan, PoC/biznes qarori bilan aniqlanadi)

1. Kompyuterdan ovoz ulushi 5/10/20 % va peak onlayn ulushi 35 %: ikkalasi ham taxmin.
2. 40 KB/ulanish (TLS bilan) va 250 k ulanish/tugun: sanoat o'lchovlariga asoslangan ekstrapolyatsiya; bizning stack'da o'lchanmagan.
3. Handshake 0,6 ms CPU, heartbeat 40 mks CPU: odatiy qiymatlar, o'lchanmagan.
4. Odam-hafta, jamoa tarkibi, muddat, mehnat stavkalari: tajribaga asoslangan baho, PoC va jamoa tajribasiga qarab 1,5x farq qilishi mumkin.
5. Pentest, infra, qo'llab-quvvatlash narxlari: manbasiz diapazonlar.
6. Muvaffaqiyat voronkasi va qo'llab-quvvatlash murojaati ulushi: ilovalar bo'yicha umumiy tajriba; O'zbekiston kompyuter parki (TPM, Windows 10/11 ulushi) o'lchanmagan.
7. Artifact Signing O'zbekiston uchun mavjudligi: tasdiqlanmagan.
8. Windows 10 ESU (kengaytirilgan yangilanishlar) holati: tekshirilmagan.
