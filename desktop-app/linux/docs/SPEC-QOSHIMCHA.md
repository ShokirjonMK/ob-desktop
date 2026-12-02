# Linux 1.0.4: spec'ga qo'shimcha takliflar (spec fayllariga tegilmagan)

Sana: 2026-11-30. Linux ilovasi Windows 1.0.4-1.0.15 o'zgarishlarini ko'chirganda (hisobot `ob-docs/hisobot/2026-11-30-desktop-linux-paritet.md`)
spec'ga o'zgartirish kerak bo'lgan yoki aniqlashtirish zarur joylar. Spec egasi qaror qiladi; bu fayl faqat taklif.

## 1. Mahalliy port: chaqiruvchini tekshirish (LOCAL-PORT.md, yangi bo'lim)

Windows 1.0.4 (W-01) buni kodda qildi, lekin spec'da yo'q. Taklif: LOCAL-PORT.md ga "Chaqiruvchi" bo'limi (platforma bo'yicha normativ
bo'lmagan ilova):

> Ilova mahalliy portga ulangan TCP tomonini operatsion tizim jadvalidan aniqlaydi (`Origin` sarlavhasi dalil emas: har qanday mahalliy
> dastur uni yozishi mumkin). Faqat brauzer jarayoni (nomi ro'yxatda **va** o'rnatilgan joyi tizim egaligida) o'tadi; aniqlanmasa
> ulanish so'rov o'qilmasdan rad etiladi (fail-closed). Linux: `/proc/net/tcp*` -> `/proc/<pid>/fd` -> `/proc/<pid>/exe`
> (ildiz egali yo'l, `/usr/bin`, `/opt/<brauzer>`, `/snap/<brauzer>/...`; Flatpak: `/.flatpak-info` ilova identifikatori).

Brauzer ro'yxati (Windows bilan bir xil): chrome, msedge, firefox, brave, opera, vivaldi, Yandex. Yangi brauzer = yangi reliz.

## 2. `DK-TPM-5`: TPM'ga ruxsat yo'q (Linux)

Linux'da `/dev/tpmrm0` mavjud, lekin ilova uni ocha olmaydi (`tss` guruhi / udev qoidasi hali qo'llanmagan). docs/14 da bunga mos kod yo'q:
hozir `DK-TPM-2` ("TPM javob bermadi: kompyuterni qayta yoqing") ga xaritalanadi (qayta yoqish udev qoidasini ham qo'llaydi), lekin aniq
kod yaxshiroq: `DK-TPM-5` "TPM'ga ruxsat yo'q: kompyuterni qayta yoqing yoki o'rnatishni qayta bajaring". Kodlar o'zgarmas qoidasi
tufayli yangi kod qo'shish kerak; matn 5 tilda docs/14 ga.

## 3. Mahalliy port `status` va `state` qiymatlari

`LOCAL-PORT.md` `status {state, dk, version}` allaqachon bor. Linux `state` ni PROTOCOL 7.1 ro'yxatiga shunday xaritalaydi: TPM'ga ruxsat yo'q /
TPM xatosi / ro'yxatdan o'tmagan / sozlanmagan = `starting`; server rad etgan = `unsupported`; eski versiya = `update_required`. Shu xarita
Windows'dagi `StateMachine.Code` bilan bir xil ekanini tasdiqlang (docs/14 ga bitta jadval sifatida qo'shish taklif).

## 4. `local_origins` va brauzer siyosati

`BrowserPolicy` (Windows) ham, Linux ham origin'larni imzolangan config'ning `settings.local_origins` idan oladi; Linux qo'shimcha ravishda
bootstrap `base_url` origin'ini ham yozadi (vazifa shartiga ko'ra). Taklif: PANEL-SETTINGS.md `desktop.local.origins` tavsifiga "brauzer
korporativ siyosatiga (LoopbackNetworkAllowedForUrls, LocalNetworkAccessAllowedForUrls, AutoLaunchProtocolsFromOrigins) ham yoziladi,
shuning uchun faqat ishonchli https origin'lar" degan jumla. Kamchilik: brauzer "Tashkilot tomonidan boshqariladi" yozuvini ko'rsatadi.

## 5. `latest` va yangilash sahifasi

Versiya qatori (`Versiya: X - yangi versiya bor: Y`) imzolangan release hujjatidagi `latest` dan olinadi. Linux'da "rasmiy yuklash sahifasi" =
held `base_url` + `/` (Windows `UpdatePage ?? base_url`). Agar release hujjatiga `update_page` (rasmiy host) qo'shilsa, ikkala ilova
undan foydalana oladi: hozir spec'da bunday maydon yo'q.

## 6. Ro'yxatdan o'tishdan keyingi kutish (PROTOCOL.md)

`register/begin|finish` har urinishi (muvaffaqiyatsizi ham) serverda sanaladi. Taklif: PROTOCOL.md "mijoz majburiyatlari" ga: "4xx rad
etilgandan keyin keyingi `register/begin` kamida 5 daqiqadan keyin; `registration_paused` da `Retry-After` (>= 15 daqiqa, <= 6 soat)".
Hozir bu faqat Windows kodida va hujjat 15 da.
