# 16. Ochiqlik: fuqarolar uchun "Kompyuter ilovasi" sahifasi matni (Y9)

Sana: 2026-11-27. Holat: **qoralama** (matn egasi, yurist va tarjimon tekshiruvidan keyin saytga). Maqsad: ishonch va soxta ilovalarga qarshi himoya (13-SENIOR-PM-TAHLIL Y9, DPIA R12). Til: asos **uz**; oz/ru/en/kp tarjimalari rozilik matni bilan bir tartibda (docs/15 §9). `{...}` = reliz manifestidan avtomatik to'ldiriladigan qiymatlar (release/MANIFEST-FORMAT.md): sahifa server import qilgan oxirgi `stable` manifestdan quriladi, qo'lda yozilmaydi.

Sahifa manzili taklifi: `https://openbudget.uz/kompyuter-ilovasi` (ovoz blokidagi "Ilovani yuklab olish" yonida "Bu nima?" havolasi).

---

## 1. Sahifa matni (to'liq)

### Kompyuterdan ovoz berish: rasmiy ilova

Kompyuterdan ovoz berish faqat rasmiy **Open Budget Ovoz** ilovasi orqali mumkin. Ilova kompyuteringizning o'rnatilgan xavfsizlik modulidan (TPM 2.0) foydalanib, ovoz haqiqiy kompyuterdan berilayotganini tasdiqlaydi. Bu ovozlarni soxta "fermalar", virtual mashinalar va avtomatik dasturlardan himoya qiladi.

### Ilova nima qiladi

- Kompyuteringizni Open Budget registrida **bir marta** ro'yxatdan o'tkazadi va unga ro'yxat raqami beradi (masalan `OB-XXXX-XXXX-X`).
- Ovoz paytida saytdagi ovozingiz shu kompyuterdan ekanini TPM kaliti bilan tasdiqlaydi. Ovozni siz **saytda** berasiz; ilova oyna ochmaydi va hech narsa so'ramaydi.
- Server bilan doimiy xavfsiz aloqada turadi (internet uzilsa kompyuterdan ovoz berib bo'lmaydi: bu soxta ovozlarning oldini oladi).
- Kompyuterning apparat belgilarini (protsessor, anakart, disklar va hokazo) yig'adi; seriya raqamlari kompyuteringizda **xeshlanadi**, ya'ni asl qiymat yuborilmaydi. To'liq ro'yxat: "Ma'lumotlar va rozilik" bo'limi.

### Ilova nima qilmaydi

- **OneID parolingizni, SMS kodni, bank karta ma'lumotlarini hech qachon so'ramaydi.** Bunday so'rov ko'rsangiz, bu soxta ilova.
- Fayllaringizni, dasturlar ro'yxatini, brauzer tarixini, ekran tasvirini, joylashuvingizni o'qimaydi va yubormaydi.
- Qaysi tashabbusga ovoz berganingizni kompyuter ma'lumotlari bilan birga saqlamaydi.
- Antivirusni o'chirishni, "administrator parolini" berishni yoki qo'shimcha dastur o'rnatishni so'ramaydi (o'rnatishda Windows faqat bir marta standart "Ha / Yo'q" (UAC) oynasini ko'rsatadi).
- Pul to'lashni talab qilmaydi: ilova bepul.
- Reklama ko'rsatmaydi, boshqa saytlarga ma'lumot yubormaydi.

### Qaysi kompyuterlarda ishlaydi

| Tizim | Talab |
|---|---|
| Windows | Windows 11 (23H2 va yangiroq) yoki Windows 10 22H2; TPM 2.0 yoqilgan; 64-bit (x64) |
| Linux | Ubuntu 22.04 / 24.04, Debian 12, Kali, RHEL / Rocky / Alma 9; TPM 2.0 |
| macOS | hozircha qo'llab-quvvatlanmaydi |

Virtual mashina, bulut serveri yoki TPM'siz kompyuterdan ovoz berib bo'lmaydi. Kompyuteringiz mos kelmasa, **telefondagi rasmiy Open Budget ilovasi** orqali ovoz bering. "Tekshirish" sahifasi kompyuteringiz mosligini bitta tugma bilan ko'rsatadi.

### Rasmiy ilovani qanday tanish mumkin

1. **Faqat shu saytdan yuklab oling**: `openbudget.uz`. Telegram, WhatsApp, elektron pochta, flesh-disk yoki "tanish yuborgan" fayl orqali kelgan ilovani o'rnatmang.
2. **Fayl nomi va xeshini tekshiring.** Joriy rasmiy fayllar:

| Tizim | Fayl | Versiya | Hajm | SHA-256 |
|---|---|---|---|---|
| Windows | `{windows.file}` | `{windows.version}` | `{windows.size}` | `{windows.sha256}` |
| Ubuntu / Debian / Kali | `{deb.file}` | `{deb.version}` | `{deb.size}` | `{deb.sha256}` |
| RHEL / Rocky / Alma | `{rpm.file}` | `{rpm.version}` | `{rpm.size}` | `{rpm.sha256}` |

Reliz: `{release_id}`, sana `{created_at}`. O'rnatilgan dastur fayli xeshi (ilg'or foydalanuvchilar uchun): Windows `ObOvoz.exe` = `{windows.bin_sha256}`, Linux `/usr/bin/ob-companion` = `{deb.bin_sha256}`.

3. **Raqamli imzoni tekshiring.**

**Windows**: faylni o'ng tugma bilan bosing -> "Xususiyatlar" (Properties) -> "Raqamli imzolar" (Digital Signatures). Imzolovchi: **{windows.signer_name}**, holati "Bu raqamli imzo yaroqli". Imzo yo'q yoki boshqa nom bo'lsa, o'rnatmang. PowerShell orqali:

```
Get-FileHash .\{windows.file} -Algorithm SHA256
Get-AuthenticodeSignature .\{windows.file} | Format-List Status, SignerCertificate
```

`Status` = `Valid`, `Hash` = yuqoridagi jadvaldagi SHA-256.

**Ubuntu / Debian / Kali**: rasmiy repozitoriy imzolangan (kalit barmoq izi `{gpg.fingerprint}`). Yuklab olingan fayl uchun:

```
sha256sum {deb.file}
gpg --verify SHA256SUMS.asc        # "Good signature", barmoq izi {gpg.fingerprint}
```

**RHEL / Rocky / Alma**: `rpm -K {rpm.file}` -> `digests signatures OK`.

4. **Ilova ichida**: ilova belgisi (tray) menyusida "Ilova haqida" bo'limi versiya va "rasmiy nusxa" holatini ko'rsatadi.

### Soxta ilovalardan ehtiyot bo'ling

- "Ovozni tezlashtiruvchi", "ko'p ovoz beruvchi", "VPN orqali ovoz", "telefonsiz ovoz" kabi dasturlar **soxta**: ular OneID ma'lumotlaringizni o'g'irlaydi yoki kompyuteringizni boshqalar uchun ovoz "fermasiga" aylantiradi.
- Kimdir sizdan ilovani o'rnatib, kompyuteringizni "ovoz uchun ijaraga" berishni so'rasa, bu qonunbuzarlik bo'lishi mumkin; kompyuteringiz karantinga tushadi va undan berilgan ovozlar tekshiriladi.
- Shubhali fayl yoki sayt haqida xabar bering: `{support.contact}`.

### Ma'lumotlar va rozilik

Ilova faqat ovoz yaxlitligi uchun kerakli apparat belgilarini yig'adi. To'liq ro'yxat, saqlash muddatlari va huquqlaringiz: **rozilik matni** (`{consent.full_url}`, versiya `{consent.version}`). Kabinetdagi "Mening kompyuterlarim" bo'limida kompyuteringiz holatini ko'rishingiz va uni hisobingizdan uzishingiz mumkin.

### Xavfsizlik qanday ta'minlanadi (qisqa)

- Kompyuter TPM 2.0 modulidagi, tashqariga chiqarib bo'lmaydigan kalit bilan tanib olinadi; ilova nusxasi boshqa kompyuterda ishlamaydi.
- Barcha qarorlar serverda qabul qilinadi; ilova faqat ko'rganini imzolab yuboradi.
- Ilova va uning yangilanishlari raqamli imzolangan; server faqat rasmiy relizdagi fayl xeshlarini qabul qiladi.
- Ilova bilan server o'rtasidagi aloqa shifrlangan va server sertifikati ilovaga "mahkamlangan" (soxta server bilan ishlamaydi).

### Xavfsizlik zaifligini topdingizmi?

Mas'uliyatli xabar berish: `{security.contact}`. Iltimos, zaiflikni ommaga e'lon qilishdan oldin bizga xabar bering va boshqa fuqarolarning hisoblari yoki ovozlari bilan sinab ko'rmang.

### Ko'p so'raladigan savollar

**Ilova kompyuterimni sekinlashtiradimi?** Yo'q: ilova kichik (Windows'da ~0,3 MB), oynasiz ishlaydi va deyarli resurs ishlatmaydi.

**Ilovani o'chirsam nima bo'ladi?** Kompyuterdan ovoz bera olmaysiz; telefondagi ilova orqali ovoz berish mumkin. Qayta o'rnatsangiz, kompyuter o'sha ro'yxat raqami bilan taniladi.

**Kompyuterimni almashtirsam yoki ta'mirlasam?** Anakart yoki TPM almashsa, kompyuter "yangi" hisoblanishi yoki tekshiruvga (karantin) tushishi mumkin: kabinetdagi ko'rsatmaga amal qiling yoki qo'llab-quvvatlash xizmatiga murojaat qiling.

**Bitta kompyuterdan nechta odam ovoz bera oladi?** Belgilangan limit doirasida (mavsum qoidalarida e'lon qilinadi).

**Manba kodi ochiqmi?** {source.policy}

---

## 2. Sayt uchun qisqa versiya (ovoz bloki va yuklab olish tugmasi yonida)

> **Rasmiy Open Budget Ovoz ilovasi.** Kompyuterdan ovoz berish uchun kerak. Faqat openbudget.uz dan yuklab oling. Ilova OneID parolingizni, SMS kodni yoki pulni **hech qachon** so'ramaydi. Fayl imzolovchisi: {windows.signer_name}; SHA-256: `{windows.sha256_short}`. [Rasmiy ilovani qanday tekshirish](/kompyuter-ilovasi)

Juda qisqa (banner, ~140 belgi):

> Kompyuterdan ovoz - faqat openbudget.uz dagi rasmiy ilova orqali. Ilova parol va SMS kod so'ramaydi. [Batafsil](/kompyuter-ilovasi)

## 3. Sahifani to'ldirish qoidalari (texnik)

| Qiymat | Manba |
|---|---|
| `{*.file, version, size, sha256, bin_sha256}` | oxirgi import qilingan `env = prod`, `channel = stable` manifest yozuvlari (`desktop_release_manifests`, MANIFEST-FORMAT §6.2) |
| `{windows.signer_name}` | EV sertifikat egasi nomi (`signer.value` -> panelda sertifikat subject'i saqlanadi) |
| `{gpg.fingerprint}` | Linux `signer.value` (40 hex, 4 belgidan bo'lib ko'rsatiladi) |
| `{consent.*}` | `desktop.consent.version`, to'liq matn sahifasi |
| `{support.contact}`, `{security.contact}`, `{source.policy}` | egasi qarori (manba kodi ochiqligi: ochiq savol, 13-tahlil Y9) |

Qoidalar: (1) sahifa faqat imzosi tekshirilgan manifestdan; (2) xesh to'liq 64 belgi, nusxa olish tugmasi bilan; (3) pilot fayllari bu sahifada ko'rsatilmaydi; (4) eski versiyalar ro'yxati (oxirgi 3 ta) "Avvalgi versiyalar" ostida, bloklanganlari belgilanib.
