# 15. DPIA: kompyuter ilovasi ma'lumotlariga ta'sirni baholash va minimizatsiya (K11 / Y12)

Sana: 2026-11-27. Holat: **qoralama, huquqiy maslahat emas**. Yakuniy matn, huquqiy asos va muddatlar **yurist tasdig'i** bilan. Asos: spec `INVENTORY.md` (dk-inv-1), `PANEL-SETTINGS.md` §10-11, §16, `PROTOCOL.md` §2.5 (rozilik), `TAMPER.md`, docs `02` §7, `07` C.5 va D, `11` (rozilik rejimlari), 13-SENIOR-PM-TAHLIL (K11, Y12, egasi savoli 3). Belgilar: **[F]** manba/kodda tasdiqlangan, **[T]** taxmin, **[Y]** yurist tekshiradi.

## 1. Qisqa xulosa

1. Ilova yig'adigan ma'lumot OneID hisobiga bog'langani uchun **shaxsga doir ma'lumot** sifatida ishlov berilishi kerak (02 §7: "aniqlash imkonini beradigan axborot" ta'rifi) [Y].
2. Dizayn allaqachon minimizatsiyaga yaqin: seriyalar mijozda xeshlanadi, serverda kalitli HMAC; hostname, foydalanuvchi nomi, fayl yo'llari, Wi-Fi, dasturlar ro'yxati umuman yig'ilmaydi (X-sinf) [F]; ovoz mazmuni qurilma yozuvidan ajratilgan [F].
3. Ortiqcha deb baholangan qismlar: **xom ichki IP** (`network.lan`), **USB qurilmalar** (`peripherals`), **ekranlar** (`displays`): fingerprint/klon aniqlashga deyarli hissa qo'shmaydi, lekin shaxsiy hayot haqida ma'lumot beradi va soft-drift "shovqini" yaratadi. Taklif: panelda o'chirish (§7, ta'siri jadvalda).
4. Eng katta huquqiy savollar: (a) huquqiy asos: rozilikmi yoki davlat vazifasi; (b) **o'zgarmas registr** (muddatsiz) va saqlash muddati cheklovi; (c) umumiy kompyuter (oila/ofis): kompyuter egasi va ovoz beruvchi turli odamlar; (d) superadmin "jim" ko'rishi (egasi qarori) va ichki nazorat.
5. Rozilik matni (qisqa va to'liq, 5 til) §9 da yangilandi: hozirgi standart matn (`ConsentDefaults`) ichki IP, ulanish IP'si, USB va saqlash muddatini aytmaydi.

## 2. Ishlov berish tavsifi

| Savol | Javob |
|---|---|
| Operator | Open Budget tizimi egasi (vazirlik) [Y: aniq yuridik shaxs nomi] |
| Maqsad | kompyuterdan ovoz berishning yaxlitligi: bitta haqiqiy kompyuter = cheklangan ovoz (5/qurilma), VM/emulyator/ferma/klonni aniqlash, buzilgan ilovani bloklash |
| Maqsad emas | marketing, profillash, reyting, uchinchi shaxslarga berish, ovoz mazmunini qurilma bilan bog'lash |
| Sub'ektlar | ovoz beruvchi fuqarolar (OneID); **kompyuter egasi yoki boshqa foydalanuvchilar** (umumiy kompyuter) |
| Hajm | mavsumda yuz minglab - millionlab kompyuter (spec README savol 9: 2 mln qurilma hisobi) [T] |
| Joylashuv | server, baza va jurnallar O'zbekiston hududidagi DM [F: 07 C.5 tavsiyasi] |
| Texnologiya | TPM 2.0 attestatsiya, apparat inventari, doimiy WebSocket aloqa, imzolangan hujjatlar |
| Qachon | o'rnatish/ro'yxat, har ishga tushish va 24 soatda bir (inventar), har 15 s (heartbeat), har ovoz |

## 3. Ma'lumotlar inventari

Sinf (spec INVENTORY §2): **R** xom (model darajasi), **H** mijoz xeshi `SHA-256("ob-dk-h1|" + yo'l + "|" + normallashgan qiymat)`, serverda yana `HMAC(K_inv)` (kalit faqat serverda), **IP** xom ichki manzil, **E** shifrlangan (v1 da yo'q). Muddatlar = panel standarti (`desktop.retention.*`). "Kim ko'radi": SA = superadmin (to'liq, jim audit), OP = operator/support (qurilma kartasi: reg raqami, holat, drift tarixi, xeshlar), AU = auditor (jurnal), SYS = faqat server avtomatikasi.

### 3.1. Ilova yuboradigan inventar (dk-inv-1)

| # | Maydon | Sinf | Maqsad | Saqlash | Kim ko'radi | Zarurlik |
|---|---|---|---|---|---|---|
| 1 | TPM EK ochiq kaliti -> `ek_hash`, `device_id`, `reg_number` | H (SHA-256 / HMAC) | **identifikatsiya** (yagona ishonchli belgi) | registr: o'zgarmas, muddatsiz | SA, OP (reg raqami) | majburiy |
| 2 | EK sertifikati (ishlab chiqaruvchi zanjiri) | R (sertifikat) | TPM haqiqiyligi, VM/vTPM rad | ro'yxat paytida tekshiriladi; saqlanishi server kodiga bog'liq [Y: faqat issuer + xesh saqlash taklifi] | SYS | majburiy (tekshiruv), saqlash minimal |
| 3 | AK / DSK ochiq kalitlari | R | imzolarni tekshirish | `desktop_keys`, qurilma umri | SYS | majburiy |
| 4 | `platform.*` (OS, versiya, build, yadro, distro) | R | OS siyosati, versiya, drift `os_build` | inventar tarixi 730 kun | SA, OP | majburiy |
| 5 | `tpm.*` (ishlab chiqaruvchi, vendor string, firmware, tur) | R | allowlist, zaif firmware | 730 kun | SA, OP | majburiy |
| 6 | `firmware.*` (BIOS vendor/versiya/sana, UEFI, Secure Boot) | R | drift `bios`, signal | 730 kun | SA, OP | majburiy (minimal qiymat) |
| 7 | `firmware.smbios_uuid_h`, `system.serial_h`, `board.serial_h` | H | **hard** komponentlar `serial`, `board` (klon) | 730 kun (HMAC) | SA (xesh) | kerak (Windows); Linux'da root'siz `null` |
| 8 | `system.*`, `board.*` (ishlab chiqaruvchi, model) | R | hard `manufacturer`, `model`, `board` | 730 kun | SA, OP | kerak |
| 9 | `cpu[]` (vendor, model, family, cores) + `id_h` | R + H | hard `cpu` | 730 kun | SA, OP | kerak (`id_h` unikal emas, v2 da olib tashlash mumkin) |
| 10 | `storage[]` (model, tur, hajm) + `serial_h`, `wwn_h` | R + H | hard `sysdisk` (sinf xonasidagi bir xil kompyuterlarni ajratish), soft `disk` | 730 kun | SA, OP | tizim diski kerak; boshqa disklar ixtiyoriy |
| 11 | `gpu[]` (vendor/device ID, xotira) + `serial_h` | R + H | soft `gpu` | 730 kun | SA, OP | ixtiyoriy (`desktop.inventory.gpu`) |
| 12 | `ram` (jami MB, modullar, `serial_h`) | R + H | soft `ram` | 730 kun | SA, OP | ixtiyoriy (`.ram`) |
| 13 | `network.adapters[]` (tur, virtual) + `mac_h`, `perm_mac_h` | R + H | soft `net` | 730 kun | SA | ixtiyoriy (`.network`) |
| 14 | `network.lan[]` **ichki IP** (192.168.x.x, 10.x...) | **IP xom** | signal `lan` (faqat `/24` prefiks hisobga olinadi) | xom 30 kun, keyin `/24` + xesh | SA, OP | **ortiqcha** (§7 M1) |
| 15 | `displays[]` (PNP ishlab chiqaruvchi, model kodi, o'lcham) + `serial_h` | R + H | soft `screen` | 730 kun | SA, OP | **ortiqcha** (§7 M3) |
| 16 | `peripherals[]` (USB VID/PID) + `serial_h` | R + H | soft `usb` | 730 kun | SA, OP | **ortiqcha** (§7 M2) |
| 17 | `virt.*` (gipervizor biti, VM sotuvchi sinfi, konteyner, WSL, emulyatsiya, masofaviy sessiya) | R | VM/ferma signali | 730 kun | SA, OP | kerak |
| 18 | `ids.machine_guid_h` / `machine_id_h` | H | signal `machine_id` (klonlangan disk tasviri) | 730 kun | SA | ixtiyoriy (`.ids`), past foyda |
| 19 | `tamper` (binar xeshi, kod imzosi, bayroqlar, modullar) | R | buzilgan/avtomatlashtirilgan ilovani aniqlash | sessiya jurnali 365 kun [Y: alohida muddat] | SA, OP | kerak |
| 20 | `fp` (22 komponent digesti, `fp_all`) | H | drift, klon | registr `param_snapshot` (HMAC, o'zgarmas) + tarix 730 kun | SYS | majburiy |

### 3.2. Server o'zi yozadigan ma'lumot

| # | Ma'lumot | Maqsad | Saqlash (panel) | Kim |
|---|---|---|---|---|
| 21 | chiqish (ommaviy) IP, ASN, mamlakat, vaqt | bulut ASN rad, IP to'planishi (ferma), `require_same_ip` | 365 kun (`public_ip_days`) | SA, OP |
| 22 | WS sessiyalari (ulanish/uzilish vaqti, versiya, sabab kodi) | presence, support | 365 kun (`sessions_days`) | SA, OP |
| 23 | yuklash reyestri: hisob havolasi (`acct_ref`, PINFL emas), IP, User-Agent, brauzer qurilma ID va fingerprint xeshi, sessiya xeshi, til, referrer, fayl, voronka vaqtlari | yuklashni cheklash, voronka (07 D) | 730 kun (`downloads_days`) | SA, OP |
| 24 | rozilik yozuvi (matn versiyasi, til, vaqt, hisob, IP) | rozilikni isbotlash (21-modda, 02 §7) | [Y] tavsiya: qurilma faol bo'lgan muddat + 3 yil | SA, AU |
| 25 | hisob <-> qurilma bog'lanishi (`vote_device_accounts`, ovozlar soni) | 5/qurilma limiti | registr bilan (o'zgarmas) | SA, OP |
| 26 | ulash yozuvlari (`desktop_links`: hisob, sessiya xeshi, qurilma, IP) | bir ovoz uchun bog'lash | TTL + 10 daqiqa [F] | SYS |
| 27 | audit (panel amallari, superadmin ko'rishlari) | ichki nazorat | o'zgarmas | AU |

**Yig'ilmaydi** (spec INVENTORY §2 X-sinf, sxema rad etadi [F]): kompyuter nomi, foydalanuvchi nomi, fayl yo'llari, Wi-Fi SSID, shlyuz, DNS, dasturlar ro'yxati, brauzer tarixi, ekran tasviri, USB qurilmaning marketing nomi, joylashuv (GPS). **Ovoz mazmuni** (qaysi tashabbusga) qurilma yozuvida saqlanmaydi [F: 02 §7, 07 C.4].

## 4. Huquqiy asos

| Masala | Holat |
|---|---|
| Qonun | O'zbekiston Respublikasining "Shaxsga doir ma'lumotlar to'g'risida"gi Qonuni, O'RQ-547, 2019-07-02, manba: lex.uz/docs/4831939 (docs 02 §7, 07 C.5 da keltirilgan) [F] |
| Ta'rif | 4-modda: shaxsga doir ma'lumot = aniq shaxsga tegishli yoki uni aniqlash imkonini beradigan axborot (02 §7 manbasi) [F]. OneID bilan bog'langan qurilma ma'lumoti shu ta'rifga kiradi deb ishlov berish tavsiya [Y] |
| Rozilik | 21-modda: rozilik har qanday shaklda, lekin tasdiqlanadigan bo'lishi kerak (02 §7 manbasi) [F]. Tizim: `desktop.consent.mode` (standart `site`), yozuv: versiya + til + vaqt + hisob (docs 11) |
| Saqlash joyi | 27-1-modda: docs 02 §7 "biometrik/genetik ma'lumot O'zbekiston hududida saqlanishi shart" deb, 07 C.5 "biometrikaga, qolganiga ehtiyot" deb keltiradi; moddaning aniq qamrovi (barcha fuqarolar ma'lumotlarimi) **[Y: yurist tekshiradi]**. Amalda hammasi O'zbekiston DM'da (§2) |
| Maqsad cheklanganligi, saqlash muddati, sub'ekt huquqlari (tanishish, o'chirish, rad etish), operatorning xavfsizlik majburiyatlari, ma'lumot bazasini ro'yxatdan o'tkazish/xabardor qilish | moddalar raqami bu hujjatda keltirilmaydi: **[Y: yurist tekshiradi]** (manbasiz raqam yozilmadi) |
| Asos turi | (a) sub'ekt roziligi yoki (b) qonun/davlat vazifasi (Open Budget ovozi rasmiy jarayon bo'lsa) [Y]. Rozilik asos bo'lsa: rad etgan fuqaro uchun muqobil yo'l bor (telefondagi ilova), shuning uchun rozilik "majburiy" emas [T] |
| Taqqoslash | EDPB 2/2023: qurilma fingerprinting ePrivacy 5(3) doirasida, rozilik talab qiladi (02 §7 manbasi) - O'zbekiston uchun majburiy emas, yaxshi amaliyot sifatida |

## 5. Zarurlik va mutanosiblik

| Guruh | Nima uchun kerak | Kamroq bilan bo'ladimi |
|---|---|---|
| TPM EK, AK, DSK | yagona ishonchli identifikatsiya; usiz bitta kompyuter cheksiz "yangi qurilma" bo'la oladi | yo'q (asos) |
| Hard komponentlar (ishlab chiqaruvchi, model, plata, seriya xeshlari, CPU, tizim diski, TPM ishlab chiqaruvchi, OS) | TPM almashtirish/klon (`fp_hard` bir xil, EK boshqa), anakart almashtirish = karantin | seriyalar faqat xesh (shunday); Linux'da root'siz `null` [F] |
| Soft (BIOS, GPU, RAM, disklar, tarmoq, OS build, TPM firmware) | o'zgarish tarixi, 24 soatda ko'p o'zgarish = shubha | ha: `usb`, `screen` tushirilishi mumkin (§7) |
| Signal (`lan`, `virt`, `remote`, `machine_id`, `secure_boot`) | xavf bahosi | `lan` (ichki IP) server ko'radigan ommaviy IP bilan almashtiriladi |
| Server IP/ASN | bulut/hosting rad, ferma klasteri, `require_same_ip` ("teskari ulash" himoyasi, PROTOCOL §4.4) | yo'q; muddatni qisqartirish mumkin |
| Yuklash reyestri | yuklashni cheklash, voronka | brauzer fingerprint xeshi va referrer [Y: kerakmi] |

## 6. Xavflar va choralar

Ehtimol / ta'sir: P (past), O (o'rta), Y (yuqori).

| # | Xavf | Ehtimol | Ta'sir | Mavjud chora | Qo'shimcha chora (taklif) | Qoldiq |
|---|---|---|---|---|---|---|
| R1 | Qurilma ma'lumoti orqali shaxsni kuzatish (bir kompyuter -> bir nechta hisob, ofis/uy) | O | O | xeshlar, HMAC, maqsad cheklangan | panelda qurilma kartasini ko'rish jurnallansin (audit bor) va har chorakda DPO ko'rib chiqsin | P-O |
| R2 | Baza sizishi: past entropiyali seriya xeshlarini brute-force | O | Y | serverda `HMAC(K_inv)`, kalit alohida [F] | `K_inv`/`K_device` KMS'da, zaxira nusxalar shifrlangan, kirish 2 kishi | P |
| R3 | Maqsaddan tashqari foydalanish (boshqa idoralar so'rovi, reklama) | P | Y | maqsad cheklangan (texnik: allowlist) | yozma ichki siyosat: faqat ovoz yaxlitligi va qonuniy so'rov (yurist), so'rovlar jurnali | P |
| R4 | Ortiqcha saqlash: registr va jurnali **o'zgarmas, muddatsiz** | Y | O | xeshlangan | mavsum + N yildan keyin psevdonim arxiv yoki qayta ko'rib chiqish (kod o'zgarishi, [Y]) | O |
| R5 | Umumiy kompyuter: egasining apparat ma'lumoti boshqa odam (ovoz beruvchi) roziligi bilan yuboriladi | Y | P | ma'lumot asosan apparat (shaxsiy emas) | rozilik matnida "kompyuter egasi bilan kelishing"; kabinetda "kompyuterni uzish" | P |
| R6 | Ichki IP: uy/ofis tarmog'i tuzilishini ochadi | O | P | 30 kunda `/24` + xesh [F] | **yig'ishni o'chirish** (M1) | P |
| R7 | USB qurilmalar: telefon, quloqchin, token modeli (VID/PID) shaxsiy odatlarni ochadi | O | O | marketing nomi yo'q, seriya xesh [F] | **o'chirish** (M2) | P |
| R8 | Superadmin "jim" to'liq ko'rishi (egasi qarori) - ichki suiiste'mol | P | Y | audit jim yoziladi [F] | auditni mustaqil shaxs (DPO/xavfsizlik) davriy ko'rib chiqadi; eksport cheklovi | O |
| R9 | Ovoz siri: qurilma <-> tashabbus bog'lanishi | P | Y | ovoz yozuvi ajratilgan, qurilma yozuvida tashabbus yo'q [F] | DB rollari: desktop jadvallari va ovoz jadvallari alohida huquqlar | P |
| R10 | Rozilik to'liq emas (hozirgi matn IP, USB, muddatni aytmaydi) | Y | O | rozilik rejimlari, versiya | §9 yangi matn, `desktop.consent.version` oshirish | P |
| R11 | Chegaradan tashqari uzatish (CDN, bulut monitoring, xato hisobotlari) | O | O | DM O'zbekistonda | ilova o'zi uchinchi tomonga hech narsa yubormaydi (tekshirish: tarmoq trafigi); server tomonda CDN faqat statik o'rnatgich uchun | P |
| R12 | Soxta "ovoz ilovasi" (fishing, OneID parolini o'g'irlash) | O | Y | imzo (EV/GPG), rasmiy xeshlar | ochiqlik sahifasi (docs/16), xeshlarni tekshirish ko'rsatmasi | O |
| R13 | Sub'ekt huquqlari (o'chirish so'rovi) va o'zgarmas registr ziddiyati | O | O | uzish = bog'lanish o'chadi, ovoz hisobi qoladi (07 C.5) | javob shabloni: nima o'chiriladi, nima qonuniy asos bilan qoladi [Y] | O |
| R14 | Ilova xatosi bilan ortiqcha ma'lumot (X-sinf) yuborilishi | P | O | server sxemasi X-sinfni rad etadi [F] | CI'da sxema testlari (bor), har relizda inventar namunasini ko'rib chiqish | P |
| R15 | QA yig'ish vositalari (qa/collect-*.ps1/.sh) natijalari | O | P | seriyalar xesh, nom/IP yo'q | fayllar faqat QA papkasida, sinov tugagach 90 kunda o'chiriladi | P |

## 7. Minimizatsiya takliflari (panel sozlamasi va ta'siri)

Muhim: inventar bo'limini o'chirish panel qoidasiga ko'ra **yumshatish** (`loosen: down`: superadmin + step-up + kritik audit, PANEL-SETTINGS §1). Bo'lim o'chirilganda komponent "absent" bo'ladi va drift algoritmi (INVENTORY §7.1) uni **soft o'zgarish** deb biladi: bir vaqtda 4 va undan ko'p soft komponent beradigan bo'limni o'chirish (`peripherals` -> `usb`, `displays` -> `screen`, `network` -> `net`, `gpu`, `ram`; `lan` va `ids` signal, hisobga kirmaydi) `desktop.drift.soft_burst = 3` sababli **barcha qurilmalarni karantinga** tushiradi. Shuning uchun: o'zgarishlar **pilotdan oldin** (ro'yxatlar boshlanmasdan) yoki 24 soatda ko'pi bilan 3 ta soft bo'lim, yoki server "config o'zgarishidan keyin asosni yangilash" qoidasi bilan [kod taklifi].

| # | Taklif | Panel sozlamasi (hozir -> taklif) | Drift ta'siri | Klon ta'siri | Firibgarlikka qarshi ta'sir | Tavsiya |
|---|---|---|---|---|---|---|
| M1 | Ichki IP yubormaslik | `desktop.inventory.lan` true -> **false**; `desktop.retention.lan_ip_days` 30 -> 1 | yo'q (`lan` signal, hard/soft emas) | yo'q | "bir LAN'da ko'p kompyuter" signali yo'qoladi; ommaviy IP (server ko'radi) va ASN/subnet klasteri (13-tahlil Y7) qoladi | **o'chirish** |
| M1b | (uzoq muddat) faqat prefiks | yangi spec: `network.lan[]` o'rniga mijozda `/24` prefiks xeshi (fingerprint `lan` proyeksiyasi allaqachon prefiks) | yo'q | yo'q | signal saqlanadi | spec v2 ga taklif |
| M2 | USB qurilmalarni yig'maslik | `desktop.inventory.peripherals` true -> **false** | soft `usb` yo'qoladi; **foyda**: USB ulash/uzish tufayli soxta soft flag va `soft_burst` karantin xavfi kamayadi | yo'q (hard emas) | juda kuchsiz signal edi | **o'chirish** |
| M3 | Ekranlarni yig'maslik | `desktop.inventory.displays` true -> **false** | soft `screen` yo'qoladi (noutbuk + tashqi monitor shovqini kamayadi) | yo'q | kuchsiz | **o'chirish** |
| M4 | MachineGuid / machine-id | `desktop.inventory.ids` true -> false (ixtiyoriy) | yo'q (signal) | klonlangan disk tasvirlari signali yo'qoladi (hard `fp_hard` baribir ishlaydi) | past | yurist bilan; standart qoldirish mumkin (faqat xesh) |
| M5 | Tarmoq adapterlari MAC xeshi | `desktop.inventory.network` true -> qoldirish | soft `net` | yo'q | o'rta (adapter almashtirish tarixi) | qoldirish (xesh) |
| M6 | GPU, RAM | `.gpu`, `.ram` qoldirish | soft | yo'q | o'rta | qoldirish (model darajasi, shaxsiy emas) |
| M7 | Ommaviy IP jurnali muddati | `desktop.retention.public_ip_days` 365 -> 180 | yo'q | yo'q | mavsum + shikoyat muddati yetarli [Y] | qisqartirish (yurist muddatni aytadi) |
| M8 | Inventar tarixi | `desktop.retention.inventory_days` 730 -> 400 | eski drift tahlili 400 kundan uzoq bo'lmaydi | yo'q | mavsum + 1 oy [T] | yurist bilan |
| M9 | Yuklash reyestri | `desktop.retention.downloads_days` 730 -> 365; brauzer fingerprint va referrer maydonlarini yozmaslik [kod] | yo'q | yo'q | voronka statistikasi agregat holda qoladi | qisqartirish |
| M10 | WS sessiyalari | `desktop.retention.sessions_days` 365 -> 180 | yo'q | yo'q | support 180 kun ichida | qisqartirish |
| M11 | `cpu.id_h` (Win32 ProcessorId, unikal emas) | panelda emas (fingerprint formulasi) | `cpu` komponenti o'zgaradi | - | foydasi kam | spec v2 da olib tashlash |
| M12 | EK sertifikatini to'liq saqlamaslik | kod: faqat issuer, ildiz xeshi, `ek_hash` | yo'q | yo'q | yo'q (tekshiruv ro'yxat paytida) | kodda tekshirish [Y] |

Minimizatsiyadan keyin rozilik matni (§9) ichki IP va USB qatorlarisiz qoladi: M1/M2 qabul qilinsa §9 dagi "[ixtiyoriy]" bo'laklar olib tashlanadi.

## 8. Sub'ekt huquqlari (amalda)

| Huquq | Qanday |
|---|---|
| Xabardor bo'lish | rozilik matni (§9), ochiqlik sahifasi (docs/16) |
| Tanishish | kabinet "Mening kompyuterlarim": reg raqami, ro'yxat sanasi, holat, oxirgi ulanish, yuborilgan ma'lumot turlari (07 C.5) [kod] |
| Rozilikni qaytarib olish | kompyuterni kabinetdan uzish (bog'lanish o'chadi, ilova shu hisob uchun ishlamaydi); ilovani o'chirish |
| O'chirish | bog'lanish va xom ichki IP darhol; registr qatori va ovozlar soni (limit uchun) xeshlangan holda qoladi [Y: asos] |
| Shikoyat | support kanali, javob muddati [Y] |

## 9. Rozilik matni (qisqa va to'liq, 5 til)

Panel: `desktop.consent.short.<til>` (<= 400 belgi), `desktop.consent.full.<til>` (<= 4000), versiya `desktop.consent.version` (yangi matn = `2026-11-27.1` taklif). Asos matn **uz**; oz/ru/en/kp tarjimalari tarjimon va yurist tekshiruvidan o'tadi. `{...}` = panel qiymati (sozlamadan avtomatik qo'yish yoki qo'lda). `[ixtiyoriy: ...]` = M1/M2 qabul qilinmasa qoladi.

### 9.1. Qisqa matn

- **uz**: Kompyuter ilovasi ovoz berish yaxlitligini himoya qilish uchun kompyuteringizning apparat belgilarini (TPM, protsessor, anakart, disklar, xotira, BIOS; seriya raqamlari faqat xesh ko'rinishida) va ulanish manzilini yig'adi. Ma'lumotlar O'zbekistonda saqlanadi va boshqa maqsadda ishlatilmaydi. Davom etish orqali rozilik berasiz. Batafsil: to'liq matn.
- **oz**: Компьютер иловаси овоз бериш яхлитлигини ҳимоя қилиш учун компьютерингизнинг аппарат белгиларини (TPM, процессор, оналик плата, дисклар, хотира, BIOS; серия рақамлари фақат хеш кўринишида) ва уланиш манзилини йиғади. Маълумотлар Ўзбекистонда сақланади ва бошқа мақсадда ишлатилмайди. Давом этиш орқали розилик берасиз. Батафсил: тўлиқ матн.
- **ru**: Для защиты целостности голосования приложение собирает аппаратные признаки вашего компьютера (TPM, процессор, материнская плата, диски, память, BIOS; серийные номера только в виде хешей) и адрес подключения. Данные хранятся в Узбекистане и не используются в других целях. Продолжая, вы даёте согласие. Подробнее: полный текст.
- **en**: To protect the integrity of voting, the app collects hardware characteristics of your computer (TPM, processor, motherboard, disks, memory, BIOS; serial numbers only as hashes) and the connection address. The data is stored in Uzbekistan and is not used for any other purpose. By continuing you give your consent. Details: full text.
- **kp**: Dawıs beriw putinligin qorǵaw ushın kompyuter qosımshası kompyuterińizdiń apparat belgilerin (TPM, processor, ana plata, diskler, yad, BIOS; seriya nomerleri tek hesh túrinde) hám baylanıs mánzilin jıynaydı. Maǵlıwmatlar Ózbekstanda saqlanadı hám basqa maqsette paydalanılmaydı. Dawam etiw arqalı razılıq bildiresiz. Tolıǵıraq: tolıq tekst.

### 9.2. To'liq matn (uz, asos)

> **Kompyuter ilovasi qanday ma'lumot yig'adi va nima uchun**
>
> **Maqsad.** Open Budget kompyuter ilovasi faqat bitta maqsadda ishlaydi: kompyuterdan berilgan ovozlar haqiqiy kompyuterdan, belgilangan limit ichida va soxtalashtirilmagan holda berilganini tekshirish (virtual mashina, "ovoz fermasi", nusxalangan kompyuterlarning oldini olish).
>
> **Nima yig'iladi.** (1) Kompyuterdagi TPM 2.0 xavfsizlik moduli kalitlari va uning ishlab chiqaruvchi sertifikati: kompyuterni tanib olish uchun. (2) Apparat belgilari: kompyuter, anakart, protsessor, disklar, xotira, videokarta, tarmoq adapterlari, BIOS ishlab chiqaruvchisi va modeli, operatsion tizim versiyasi; seriya raqamlari, UUID va MAC manzillar kompyuteringizda xeshlanadi (asl qiymat yuborilmaydi). [ixtiyoriy: (3) Kompyuterning ichki tarmoq manzili (masalan 192.168.x.x): {lan_ip_days} kun saqlanadi, keyin qisqartiriladi.] [ixtiyoriy: (4) Ulangan USB qurilmalar turi (ishlab chiqaruvchi va model kodi, nomi emas).] (5) Server ko'radigan ulanish manzili (IP) va vaqti, ilova versiyasi va xavfsizlik holati.
>
> **Nima yig'ilmaydi.** Kompyuter va foydalanuvchi nomi, fayllaringiz, dasturlar ro'yxati, brauzer tarixi, Wi-Fi nomi, ekran tasviri, joylashuv. Qaysi tashabbusga ovoz berganingiz kompyuter ma'lumotlari bilan birga saqlanmaydi.
>
> **Saqlash va kirish.** Ma'lumotlar O'zbekiston hududidagi serverlarda saqlanadi: inventar tarixi {inventory_days} kun, ulanish jurnali {public_ip_days} kun; kompyuterni tanib olish yozuvi (xeshlangan) ovoz limitlarini ta'minlash uchun uzoqroq saqlanadi. Ma'lumotlarni faqat vakolatli xodimlar xizmat vazifasi doirasida ko'radi, har bir kirish jurnalga yoziladi. Ma'lumotlar uchinchi shaxslarga berilmaydi (qonunda belgilangan hollar bundan mustasno).
>
> **Sizning huquqlaringiz.** Kabinetdagi "Mening kompyuterlarim" bo'limida kompyuteringiz holatini ko'rishingiz va uni hisobingizdan uzishingiz mumkin: shundan keyin bu kompyuterdan ovoz berib bo'lmaydi. Rozilik bermasangiz, telefondagi rasmiy ilova orqali ovoz berishingiz mumkin. Agar kompyuter sizniki bo'lmasa (oila, ish joyi), egasi bilan kelishib oling.
>
> **Xavfsizlik.** Ilova hech qachon OneID parolingizni so'ramaydi. Rasmiy ilovani faqat openbudget.uz saytidan yuklab oling.

### 9.3. To'liq matn: tarjimalar

**oz**

> **Компьютер иловаси қандай маълумот йиғади ва нима учун**
>
> **Мақсад.** Open Budget компьютер иловаси фақат битта мақсадда ишлайди: компьютердан берилган овозлар ҳақиқий компьютердан, белгиланган лимит ичида ва сохталаштирилмаган ҳолда берилганини текшириш (виртуал машина, "овоз фермаси", нусхаланган компьютерларнинг олдини олиш).
>
> **Нима йиғилади.** (1) Компьютердаги TPM 2.0 хавфсизлик модули калитлари ва унинг ишлаб чиқарувчи сертификати: компьютерни таниб олиш учун. (2) Аппарат белгилари: компьютер, оналик плата, процессор, дисклар, хотира, видеокарта, тармоқ адаптерлари, BIOS ишлаб чиқарувчиси ва модели, операцион тизим версияси; серия рақамлари, UUID ва MAC манзиллар компьютерингизда хешланади (асл қиймат юборилмайди). [ихтиёрий: (3) Компьютернинг ички тармоқ манзили (масалан 192.168.x.x): {lan_ip_days} кун сақланади, кейин қисқартирилади.] [ихтиёрий: (4) Уланган USB қурилмалар тури (ишлаб чиқарувчи ва модел коди, номи эмас).] (5) Сервер кўрадиган уланиш манзили (IP) ва вақти, илова версияси ва хавфсизлик ҳолати.
>
> **Нима йиғилмайди.** Компьютер ва фойдаланувчи номи, файлларингиз, дастурлар рўйхати, браузер тарихи, Wi-Fi номи, экран тасвири, жойлашув. Қайси ташаббусга овоз берганингиз компьютер маълумотлари билан бирга сақланмайди.
>
> **Сақлаш ва кириш.** Маълумотлар Ўзбекистон ҳудудидаги серверларда сақланади: инвентар тарихи {inventory_days} кун, уланиш журнали {public_ip_days} кун; компьютерни таниб олиш ёзуви (хешланган) овоз лимитларини таъминлаш учун узоқроқ сақланади. Маълумотларни фақат ваколатли ходимлар хизмат вазифаси доирасида кўради, ҳар бир кириш журналга ёзилади. Маълумотлар учинчи шахсларга берилмайди (қонунда белгиланган ҳоллар бундан мустасно).
>
> **Сизнинг ҳуқуқларингиз.** Кабинетдаги "Менинг компьютерларим" бўлимида компьютерингиз ҳолатини кўришингиз ва уни ҳисобингиздан узишингиз мумкин: шундан кейин бу компьютердан овоз бериб бўлмайди. Розилик бермасангиз, телефондаги расмий илова орқали овоз беришингиз мумкин. Агар компьютер сизники бўлмаса (оила, иш жойи), эгаси билан келишиб олинг.
>
> **Хавфсизлик.** Илова ҳеч қачон OneID паролингизни сўрамайди. Расмий иловани фақат openbudget.uz сайтидан юклаб олинг.

**ru**

> **Какие данные собирает компьютерное приложение и зачем**
>
> **Цель.** Компьютерное приложение Open Budget работает только с одной целью: проверить, что голоса с компьютера поданы с настоящего компьютера, в пределах установленного лимита и без подделки (предотвращение виртуальных машин, «ферм голосов», клонированных компьютеров).
>
> **Что собирается.** (1) Ключи модуля безопасности TPM 2.0 вашего компьютера и сертификат его производителя: для опознания компьютера. (2) Аппаратные признаки: производитель и модель компьютера, материнской платы, процессора, дисков, памяти, видеокарты, сетевых адаптеров, BIOS, версия операционной системы; серийные номера, UUID и MAC-адреса хешируются на вашем компьютере (исходные значения не передаются). [необязательно: (3) Внутренний сетевой адрес компьютера (например, 192.168.x.x): хранится {lan_ip_days} дн., затем сокращается.] [необязательно: (4) Типы подключённых USB-устройств (код производителя и модели, без названий).] (5) Адрес подключения (IP), который видит сервер, и время, версия приложения и состояние безопасности.
>
> **Что не собирается.** Имя компьютера и пользователя, ваши файлы, список программ, история браузера, имя сети Wi-Fi, снимки экрана, местоположение. За какую инициативу вы проголосовали, не хранится вместе с данными компьютера.
>
> **Хранение и доступ.** Данные хранятся на серверах на территории Узбекистана: история инвентаря {inventory_days} дн., журнал подключений {public_ip_days} дн.; запись об опознании компьютера (в виде хеша) хранится дольше для соблюдения лимитов голосования. Доступ имеют только уполномоченные сотрудники в рамках служебных обязанностей, каждый доступ записывается в журнал. Данные не передаются третьим лицам (кроме случаев, установленных законом).
>
> **Ваши права.** В разделе кабинета «Мои компьютеры» можно увидеть состояние компьютера и отключить его от учётной записи: после этого голосовать с этого компьютера нельзя. Если вы не согласны, вы можете голосовать через официальное мобильное приложение. Если компьютер вам не принадлежит (семья, работа), согласуйте это с владельцем.
>
> **Безопасность.** Приложение никогда не запрашивает пароль OneID. Скачивайте официальное приложение только с сайта openbudget.uz.

**en**

> **What the computer app collects and why**
>
> **Purpose.** The Open Budget computer app has one purpose only: to check that votes cast from a computer come from a real computer, within the set limit and without forgery (preventing virtual machines, "vote farms" and cloned computers).
>
> **What is collected.** (1) The keys of your computer's TPM 2.0 security module and its manufacturer certificate: to recognise the computer. (2) Hardware characteristics: manufacturer and model of the computer, motherboard, processor, disks, memory, graphics card, network adapters, BIOS, and the operating system version; serial numbers, UUIDs and MAC addresses are hashed on your computer (the original values are not sent). [optional: (3) The computer's internal network address (for example 192.168.x.x): kept {lan_ip_days} days, then shortened.] [optional: (4) The types of connected USB devices (manufacturer and model codes, not names).] (5) The connection address (IP) seen by the server and the time, the app version and its security state.
>
> **What is not collected.** Computer and user names, your files, the list of programs, browser history, Wi-Fi network name, screenshots, location. Which initiative you voted for is not stored together with the computer data.
>
> **Storage and access.** The data is stored on servers in Uzbekistan: inventory history {inventory_days} days, connection log {public_ip_days} days; the computer recognition record (hashed) is kept longer to enforce the voting limits. Only authorised staff see the data as part of their duties, and every access is logged. The data is not passed to third parties (except where the law requires it).
>
> **Your rights.** In the "My computers" section of your cabinet you can see your computer's status and remove it from your account: after that this computer cannot vote. If you do not agree, you can vote with the official phone app. If the computer is not yours (family, workplace), agree it with the owner.
>
> **Security.** The app never asks for your OneID password. Download the official app only from openbudget.uz.

**kp**

> **Kompyuter qosımshası qanday maǵlıwmat jıynaydı hám ne ushın**
>
> **Maqset.** Open Budget kompyuter qosımshası tek bir maqsette isleydi: kompyuterden berilgen dawıslardıń haqıyqıy kompyuterden, belgilengen limit ishinde hám jalǵanlastırılmaǵan halda berilgenin tekseriw (virtual mashina, "dawıs fermaları", nusqalanǵan kompyuterlerdiń aldın alıw).
>
> **Ne jıynaladı.** (1) Kompyuterdegi TPM 2.0 qáwipsizlik moduliniń giltleri hám onıń islep shıǵarıwshı sertifikatı: kompyuterdi tanıw ushın. (2) Apparat belgileri: kompyuter, ana plata, processor, diskler, yad, videokarta, tarmaq adapterleri, BIOS islep shıǵarıwshısı hám modeli, operaciyalıq sistema versiyası; seriya nomerleri, UUID hám MAC mánzilleri kompyuterińizde heshlenedi (dáslepki mánis jiberilmeydi). [qálewge qaray: (3) Kompyuterdiń ishki tarmaq mánzili (mısalı 192.168.x.x): {lan_ip_days} kún saqlanadı, keyin qısqartıladı.] [qálewge qaray: (4) Jalǵanǵan USB qurılmalarınıń túri (islep shıǵarıwshı hám model kodı, atı emes).] (5) Server kóretuǵın baylanıs mánzili (IP) hám waqtı, qosımsha versiyası hám qáwipsizlik jaǵdayı.
>
> **Ne jıynalmaydı.** Kompyuter hám paydalanıwshı atı, fayllarıńız, baǵdarlamalar dizimi, brauzer tariyxı, Wi-Fi atı, ekran súwreti, jaylasıw ornı. Qaysı baslamaǵa dawıs bergenińiz kompyuter maǵlıwmatları menen birge saqlanbaydı.
>
> **Saqlaw hám kiriw.** Maǵlıwmatlar Ózbekstan aymaǵındaǵı serverlerde saqlanadı: inventar tariyxı {inventory_days} kún, baylanıs jurnalı {public_ip_days} kún; kompyuterdi tanıw jazıwı (heshlengen) dawıs limitlerin támiyinlew ushın uzaǵıraq saqlanadı. Maǵlıwmatlardı tek wákilatlı xızmetkerler xızmet wazıypası sheńberinde kóredi, hár bir kiriw jurnalǵa jazıladı. Maǵlıwmatlar úshinshi shaxslarǵa berilmeydi (nızamda belgilengen jaǵdaylar bunnan tısqarı).
>
> **Sizdiń huqıqlarıńız.** Kabinettegi "Meniń kompyuterlerim" bóliminde kompyuterińizdiń jaǵdayın kóriwińiz hám onı esabıńızdan úziwińiz múmkin: sonnan keyin bul kompyuterden dawıs beriw múmkin emes. Razılıq bermeseńiz, telefondaǵı rásmiy qosımsha arqalı dawıs bere alasız. Eger kompyuter sizdiki bolmasa (shańaraq, jumıs ornı), iyesi menen kelisip alıń.
>
> **Qáwipsizlik.** Qosımsha hesh qashan OneID parolińizdi soramaydı. Rásmiy qosımshanı tek openbudget.uz saytınan júklep alıń.

## 10. Yurist uchun savollar

1. Huquqiy asos: rozilikmi yoki qonun/davlat vazifasi (Open Budget ovozining huquqiy maqomi)? Rozilik asos bo'lsa, telefon ilovasi muqobili rozilikni ixtiyoriy qiladimi?
2. OneID hisobiga bog'langan apparat xeshlari, EK xeshi va reg raqami O'RQ-547 bo'yicha shaxsga doir ma'lumotmi? Psevdonim (HMAC) ma'lumotga alohida rejim bormi?
3. Rozilik shakli: saytda tugma bosish (`site` rejimi, hisob + vaqt + versiya yozuvi) 21-modda talabiga yetarlimi? Ilovadagi qisqa jumla (`app_short`) yetarlimi? `off` rejimi qachon mumkin?
4. 27-1-modda qamrovi: barcha shaxsga doir ma'lumot O'zbekistonda saqlanishi shartmi (CDN, monitoring, xato hisobotlari, zaxira nusxalar)?
5. Saqlash muddatlari: inventar tarixi, IP jurnali, yuklash reyestri, sessiya jurnali, rozilik yozuvi uchun qonuniy yoki tavsiya etilgan muddatlar; **o'zgarmas, muddatsiz registr** (ovoz limitini ta'minlash) qonuniymi va qanday asoslanadi?
6. O'chirish so'roviga javob: bog'lanish o'chiriladi, xeshlangan registr qoladi - bu yetarlimi? Javob muddati?
7. Umumiy kompyuter: egasi bo'lmagan ovoz beruvchi rozilik bersa, egasining apparat ma'lumoti (shaxsiy bo'lmasa ham) uchun nima kerak?
8. Ichki IP, USB qurilmalar, ekranlar: minimizatsiya tamoyili bo'yicha yig'ish oqlanadimi (§7 M1-M3 taklifi)?
9. Superadmin ogohlantirishsiz to'liq ko'rishi (egasi qarori): qonun operatorga qanday ichki nazorat majburiyatini yuklaydi (DPO, jurnal ko'rib chiqish)?
10. Ma'lumot bazasini ro'yxatdan o'tkazish / vakolatli organni xabardor qilish majburiyati bormi?
11. Sizish (incident) bo'lsa xabar berish majburiyati va muddati.
12. Yuklash reyestridagi brauzer fingerprint xeshi va referrer: alohida rozilik kerakmi yoki olib tashlash kerakmi?
13. QA laboratoriyasida testchi kompyuterlaridan yig'ilgan ma'lumot (qa/collect-*): testchi bilan yozma kelishuv yetarlimi?
14. Rozilik matnidagi "qonunda belgilangan hollar" (huquqni muhofaza qiluvchi organlar so'rovi) qanday ifodalanishi kerak?

## 11. Keyingi qadamlar

| # | Ish | Egasi | Bog'liq |
|---|---|---|---|
| 1 | Yurist savollariga javob, huquqiy asos tanlovi | egasi + yurist | §10 |
| 2 | M1-M3 qarori, pilotdan **oldin** panelda qo'llash (soft_burst ogohlantirishi) | egasi | §7 |
| 3 | Yangi rozilik matni panelga, `desktop.consent.version = 2026-11-27.1`, `ConsentDefaults` yangilash (server kodi) | asosiy sessiya | §9 |
| 4 | Muddatlar (M7-M10) yurist javobiga ko'ra panelda | egasi | §7 |
| 5 | Kabinet "Mening kompyuterlarim" (tanishish, uzish) | asosiy sessiya | §8 |
| 6 | Audit davriy ko'rib chiqish tartibi (DPO/xavfsizlik) | egasi | R8 |
| 7 | Spec v2 takliflari: `lan` faqat prefiks (M1b), `cpu.id_h` olib tashlash (M11) | spec egasi | §7 |
