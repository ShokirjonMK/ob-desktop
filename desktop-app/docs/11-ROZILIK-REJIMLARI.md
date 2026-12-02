# 11. Rozilik rejimlari (apparat belgilarini yig'ishga)

Sana: 2026-11-27. Holat: texnik imkoniyat; yuridik matn va rejim tanlovi **yurist tasdig'i** bilan. Bu hujjat huquqiy maslahat emas.

Ilova kompyuterning apparat belgilarini (TPM, anakart, protsessor, xotira, disklar, BIOS, tarmoq adapterlari; asosan xesh ko'rinishida) faqat ovoz yaxlitligini himoya qilish uchun yig'adi. Rozilik **qayerda** olinishi panelda tanlanadi: `desktop.consent.mode` (Ovoz berish -> Kompyuter ilovasi -> Ulanish).

| Rejim | Qanday ishlaydi | Yuridik jihati | Tavsiya |
|---|---|---|---|
| `site` (STANDART) | Saytda "ilovani yuklab oling" tugmasi yonida bitta qisqa jumla (qaysi ma'lumot, nima uchun) + to'liq matn havolasi. Tugmani bosish = rozilik. Server yuklash reyestriga yozadi: matn versiyasi, til, vaqt, hisob, IP. Ilovada rozilik oynasi yo'q; juftlash kodi faqat rozilikli yozuvi bor hisobga beriladi | Rozilik shaxs aniqlangan holda, ma'lumot yig'ilishidan OLDIN, isbotlanadigan tarzda (hisob + vaqt + versiya) olinadi; sayt - fuqaro tanlov qiladigan joy. Kamchilik: ilova boshqa yo'l bilan olingan bo'lsa (nusxa) yozuv bo'lmaydi: kod berilmaydi | **Tavsiya etiladi** |
| `app_short` | Ilovada bitta jumla + "Davom etish" | Rozilik qurilmada, ma'lumot yig'ilishidan oldin; isbot - ro'yxatdan o'tishdagi `consent {version, accepted_at, lang}` | Yaxshi muqobil |
| `app_full` | Ilovaning uzun rozilik oynasi (avvalgi xulq) | Eng to'liq, lekin foydalanuvchi tajribasi og'ir ("juda uzun") | Faqat yurist talab qilsa |
| `off` | Hech qayerda so'ralmaydi | Faqat yig'ishning yuridik asosi **boshqa joyda** bo'lsa: ro'yxatdan o'tishda qabul qilingan foydalanish shartnomasi (apparat belgilari aniq yozilgan) yoki qonun normasi. Aks holda shaxsiy ma'lumotlarni qonunsiz yig'ish xavfi | **Faqat yurist yozma tasdig'i bilan.** Yoqish = loosen: superadmin + yangi kirish + kritik audit + incident; panelda yuridik ogohlantirish |

Matn versiyasi (`desktop.consent.version`): matn o'zgarsa oshiriladi; `site` da keyingi yuklashda yangi versiya yoziladi, `app_*` da ilova rozilikni qayta ko'rsatadi (config `settings.consent`). Matnlar (qisqa jumla va to'liq matn, 5 til) paneldan tahrirlanadi; standart matnlar yuridik **qoralama**.

Texnik shartnoma: `desktop-app/spec/PROTOCOL.md` §2.5, `test-vectors/consent.json`, CONFORMANCE E-CONSENT-1..4.

## Telefon tasdig'i va ulash (2026-11-27 soddalashtirish)

Desktop oqimida telefon tasdig'i, raqam moslash, juftlash kodi, saytda kod/seriya kiritish va ilovadagi ovoz tasdiq oynasi YO'Q. Ilova o'zi ro'yxatdan o'tadi; ovoz paytida sayt uni avtomatik hisobga bog'laydi (tasodifiy mahalliy port + server challenge'ini TPM bilan imzolash). Qoldiq xavf: yig'ilgan OneID loginlari + haqiqiy TPMli kompyuter (ferma) telefon 2FA'siz ovoz bera oladi; qoplanadi: qurilma limiti (5/qurilma), tamper va anomaliya qoidalari (bir IP/ASN to'planishi), `desktop.link.require_same_ip` (mahalliy port faqat sessiya bilan bir xil ommaviy manzildan ulangan kompyuterlarga beriladi), karantin. Matn: spec PROTOCOL §2.6, LOCAL-PORT.
