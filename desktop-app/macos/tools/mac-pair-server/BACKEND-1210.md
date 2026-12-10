# Open Budjet Vote 1.1.10 (13) — backend topshirig‘i

2026-12-10. Muhit faqat demo.openbudget.uz. Yii3 monolitida src/Modules/Desktop, Vote va portal jamoasi uchun. Windows oqimi va production siyosatini o‘zgartirmang.

## 1. Backend va DevOps — 404 ni bartaraf qilish

- [ ] Nginx va Yii3 routerda /api/desktop/v1/mac-pair/ prefiksini ulang. Hozir GET status, POST begin va POST finish 404 qaytaryapti. Controllergacha borishini tekshiring. Aniq so‘rov va javoblar [README](README.md), [PHP](MacPair.php) va [brauzer](../mac-pair-web/mac-pair.mjs) ichida.
- [ ] GET status, POST start, begin, finish, options, verify. Portalda start, options va verify uchun test akkaunt, OneID sessiyasi, CSRF, Origin va amal vakolati shart. Mac uchun begin va finish cookie olmaydi. Begona akkaunt, eskirgan kod, almashtirilgan amal va takroriy imzoni rad eting. Kod muddati 120 soniya.
- [ ] Demo bazasini prod tizimidan ajrating. Klasterda umumiy tranzaksion ombor ishlating. Bir martalik holat o‘tishlari atomar bo‘lsin. IP va akkaunt limitlari, no-store, maxfiy ma’lumot loglanmasligi va tez o‘chirish tugmasini tekshiring.
- [ ] Haqiqiy WebAuthn tekshiruvchisini ulang. Testdagi soxta callbackni serverga qo‘ymang. Hammasi tayyor bo‘lgandagina status 200 va quyidagi JSONni qaytarsin. O‘chiq holatda 403, nosozlikda 503, bo‘sh begin va finish uchun 400 yoki 403 kutiladi.

```json
{"protocol":"ob.mac.pair.v1","origin":"https://demo.openbudget.uz","enabled":true}
```

## 2. Portal va xavfsizlik jamoasi — macOS 15–26

- [ ] Alohida test mavsumi, sun’iy loyiha va sinov akkaunti oching. Portal amalni to‘liq ko‘rsatsin. Kodni Mac’ga kiriting, tekshiruv qiymatlarini solishtiring, foydalanuvchi tasdiqlaganda passkey chaqirilsin.
- [ ] verified faqat juftlash tekshiruvidan o‘tganini bildiradi. Bu natija bilan haqiqiy VotePaths yaratmang. Alohida demo hisoblagich va bir martalik sinov kvitansiyasini faqat test tranzaksiyasi saqlangach bering. UI sinov ekanini ko‘rsatsin.
- [ ] Production uchun alohida qaror kerak. App Attest talabini saqlagan holda 15–26 uchun teng kuchli qurilma isboti, qurilma limiti, jonli ulanish, qayta o‘rnatish va bekor qilish siyosatini tasdiqlang. Protokolni Mac jamoasi bilan kelishing. Build 13 ushbu versiyalarda faqat demoni qo‘llaydi. Passkey o‘zi qurilma yagonaligini isbotlamaydi.

## 3. Store kanali — server administratori va Apple hisob egasi

- [ ] [DIST-PKG](../../docs/DIST-PKG.md) bo‘yicha desktop.apple.store hozir reject. DeviceCheck Key ID va .p8 ni server secret manager orqali sozlang. Team ID V845339WXU, Store imzosi, validation category 4 va serverdagi ruxsat siyosatini tekshiring. Kalitni chatga yoki Git’ga yubormang.
- [ ] macOS 27+ da App Attest, DeviceCheck, channel=store, qurilma ro‘yxati, obvote://link va WSS presence ni demo muhitida tekshiring. Tekshiruvlar ishlagach Store kanalini demoda yoqing. Noto‘g‘ri imzo va uzilgan ulanish rad etilsin.
- [ ] Sayt yuklamasi uchun Developer ID bilan imzolangan, notarizatsiyadan o‘tgan paket kerak. Eski TEST.pkg ni reliz deb bermang. Paket va binar xeshlarini alohida tekshiring, imzolangan manifestni import qiling.

## 4. QA — ovoz qabul qilinganini tekshirish

[PROTOCOL §6](../../spec/PROTOCOL.md) asosida faqat izolyatsiyalangan sinovda, vakolatli test foydalanuvchisi bilan tekshiring.

1. GET /{lang}/cabinet/vote/{id}/desktop/status holatini 2–5 soniya oralig‘ida tekshiring. DESKTOP_READY, DESKTOP_WAIT_APP, ELIGIBLE bosqichlarining hech biri yakuniy kvitansiya bermaydi.
2. To‘liq qurilma tekshiruvi mavjud kanalda foydalanuvchi saytda bir marta tasdiqlasin. Mavjud POST /{lang}/cabinet/vote/{id} yo‘lida bir martalik confirm, jonli presence, sessiya, qurilma, limitlar va VoteGate tekshiruvlari saqlansin.
3. Core qabul qilgach kvitansiya, vote_citizen_state desktop, vote_device_votes o‘zgarishi +1 va DeviceRegistry::noteVote ni tekshiring. Takroriy so‘rovda qo‘shimcha yozuv 0. Demo juftlash sinovi uchun faqat alohida demo bazasida tekshiring.
4. Internet uzilishi, muddati o‘tgan tasdiq, bekor qilish, boshqa sessiya va takroriy bosishda yangi ovoz 0. Javob yo‘qolsa avval serverdan natijani tekshiring. Avtomatik qayta ovoz yubormang. Qayta ulanishdan keyin holat yangilansin.
5. Natijani qaytaring — deploy commit, test vaqti, macOS/build, anonim test raqami, uchta HTTP holati, kvitansiya mavjudligi, yozuvlar farqi, takroriy yozuvlar soni va rad etish testlari. PINFL, akkaunt va tanlov, token, kod yoki kvitansiyaning o‘zini yubormang.

## Topshiriqni topshirish

Backend sessiyasi demo sahifa manzili va anonim natijani qaytarsin. Server onlayn bo‘lgach Mac va Safari bilan real demo sinovini takrorlang. Production uchun xavfsizlik qarori va mos klient tasdiqlanmaguncha macOS 15 da haqiqiy ovoz ishlaydi deb e’lon qilmang.
