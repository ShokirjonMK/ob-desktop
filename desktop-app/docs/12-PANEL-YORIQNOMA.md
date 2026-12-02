# Kompyuter ilovasi: panel yo'riqnomasi (2026-11-27, yangi tuzilma)

Manba: `ob-docs/hisobot/2026-11-27-desktop-panel-qayta-tuzish.md`, qo'llanma 3.7.5. Panel: `/control` (faqat superadmin), alohida menyu guruhi **"Kompyuter ilovasi"** (ikonka `monitor`), 12 band, ichki yorliqlar yo'q.

## 1. Menyu va sahifalar

| Band | Manzil | Nima qilinadi |
|---|---|---|
| Umumiy ko'rinish | `/control/desktop` | ogohlantirishlar, favqulodda boshqaruv, jonli blok (onlayn kompyuterlar, ochiq sessiyalar, gatewaylar), 24 soatlik ro'yxatdan o'tish va rad sabablari, versiyalar taqsimoti, tamper 24 soat, voronka, kritik hodisalar |
| Kompyuterlar | `/control/desktop/devices` | ro'yxatdan o'tgan kompyuterlar (reg raqami, ishonch darajasi, OT, versiya, holat, bog'langan hisoblar soni); karta: inventar xulosasi, drift tarixi; amallar: karantin / bekor qilish / bloklash / qayta faollashtirish (sabab + qayta kirish + audit) |
| Sessiyalar va ulanishlar | `/control/desktop/sessions` | ochiq WS sessiyalar, gatewaylar jadvali, "Hamma sessiyalarni uzish", qator bo'yicha "Uzish" |
| Ovoz takliflari | `/control/desktop/offers` | ilovaga yuborilgan takliflar; `#flagged` - karantindagi kompyuterlar ovozlari (eski `/control/desktop/votes` shu yerga 301) |
| Versiyalar va tarqatish | `/control/desktop/versions` | har platforma (OT, arxitektura, kanal, distributiv) uchun min/tavsiya/majburiy versiya, bloklangan versiyalar, yuklash fayli va SHA-256, ruxsat etilgan binar xeshlari, imzolovchilar, dev_signing |
| Yuklashlar reyestri | `/control/desktop/downloads` | kim, qachon, qaysi brauzer/IP bilan yuklagan, rozilik versiyasi, voronka |
| Tamper va anomaliyalar | `/control/desktop/tamper` | ilova yuborgan buzish signallari, har signal harakati (karantin / ovozni bloklash / jurnal / e'tiborsiz) |
| Ro'yxatdan o'tish siyosati | `/control/desktop/registration` | EK ildizlari, ruxsat etilgan ishlab chiqaruvchilar, VM/bulut/OT/arxitektura qoidalari, limitlar, rad sabablari (faqat ko'rsatish) + **ro'yxatdan o'tishni to'xtatish** kaliti |
| Server kalitlari | `/control/desktop/keys` | dk-srv / dk-rel kalitlari (kid, manba, ochiq kalit izi); aylantirish keyingi bosqich |
| Ulanish va rozilik | `/control/desktop/connection` | base URL, pinlar, ko'chish bosqichi, HTTP ruxsati (faqat dev), rozilik rejimi va matnlari, "Ulanishni tekshirish" |
| Sozlamalar | `/control/desktop/settings` | 18 ta "Desktop: ..." guruhi, standartdan o'zgarganlar, Limitlar sahifasiga havola |
| Jurnal | `/control/desktop/events` | append-only hodisalar (ro'yxat, rad, panel amallari `panel.*`) |

## 2. Favqulodda boshqaruv (hammasi kritik: superadmin + qayta kirish + sabab + audit + incident)

| Amal | Natija |
|---|---|
| Ro'yxatdan o'tishni to'xtatish (`desktop.registration.paused`) | yangi kompyuterlar ro'yxatdan o'tmaydi (`registration_paused`), mavjudlari ishlayveradi |
| Ovoz takliflarini to'xtatish (`desktop.vote.offers_paused`) | ilovalar ulangan qoladi, ovoz takliflari berilmaydi |
| Umumiy o'chirgich (kill-switch) | ochiq ulanishlar ham uziladi (WS yopilish kodi 4050) |
| Hamma sessiyalarni uzish | ilovalar `desktop.ws.drain_retry_s` dan keyin qayta ulanadi |
| Bitta sessiyani uzish | shu kompyuter qayta ulanadi |

## 3. Tez-tez qilinadigan ishlar

1. **Yangi reliz:** imzolangan reliz manifestini import qilish (`desktop:release:import`, `desktop-app/release/RELEASE.md`) yoki zaxira sifatida "Versiyalar va tarqatish" da qo'lda: versiya qatori + yuklash fayli xeshi + ruxsat etilgan binar xeshi.
2. **Kompyuter rad etildi:** "Ro'yxatdan o'tish siyosati" > rad sabablari yoki "Jurnal" (`refused.register_*`, `chain_stage`), keyin "Kompyuterlar" kartasi.
3. **Karantindan chiqarish:** "Kompyuterlar" > karta > "Qayta faollashtirish" (sabab bilan).
4. **Majburiy rejim:** `vote.registry.computer_vote = desktop_app_required` faqat pilot mezonlari bajarilganda (ro'yxat >= 95 %, link >= 98 %, kritik xato 0).
