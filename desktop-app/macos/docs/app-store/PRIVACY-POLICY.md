# Open Budget (macOS): Maxfiylik siyosati / Privacy Policy — QORALAMA

> **QORALAMA, internetga joylanmagan (2026-12-04), yurist tekshiruvidan o'tmagan.** App Store Connect "Privacy Policy URL" uchun.
> Matn haqiqiy kod oqimiga asoslangan (docs/APP-STORE.md §4, `Resources/PrivacyInfo.xcprivacy`).
>
> Store kanalida server qurilma ro‘yxatini App Attest va DeviceCheck orqali tekshiradi. Developer ID kanalida server qurilma identifikatorlarining xeshlaridan ham foydalanadi.
>
> Ochiq savollar:
> - **P-1** ma'lumot nazoratchisi (operator, yuridik shaxs nomi va manzili);
> - **P-2** maxfiylik bo'yicha kontakt;
> - **P-3** saqlash muddatlari (qurilma yozuvi, ovoz tasdig'i, diagnostika, jurnal);
> - **P-4** rasmiy prod domeni (`demo.openbudget.uz` sinov serveri, prod emas);
> - **P-5** amaldagi qonun (masalan O'zbekiston Respublikasining "Shaxsga doir ma'lumotlar to'g'risida"gi qonuni) va ma'lumotlar qayerda saqlanishi (mahalliylashtirish);
> - **P-6** foydalanuvchi so'rovlari tartibi (ko'rish, o'chirish) va muddati;
> - **P-7** kuchga kirish sanasi.

---

## O'zbekcha

**Kim:** [OCHIQ SAVOL P-1]. **Aloqa:** [OCHIQ SAVOL P-2]. **Kuchga kirish sanasi:** [OCHIQ SAVOL P-7].

**Ilova nima qiladi.** Open Budget kompyuterdan berilgan ovozni tasdiqlaydi. Bitta qurilmadan ko'p marta yoki soxta qurilmadan ovoz berilishining oldini oladi. Buning uchun ilova o'zini rasmiy serverga [OCHIQ SAVOL P-4] qurilma sifatida ro'yxatdan o'tkazadi.

**Qanday ma'lumot yuboriladi**

1. **Qurilma ma'lumotlari** (ro'yxatdan o'tishda va keyin davriy):
   - Mac modeli, chip, yadrolar soni, operativ xotira hajmi, macOS versiyasi, displey o'lchami, tarmoq adapteri turi;
   - xavfsizlik holati: tizim himoyasi (SIP), virtual mashina belgilari;
   - App Store kanalida Apple DeviceCheck tokeni, Developer ID kanalida apparat identifikatorlarining bir tomonlama xeshlari (Mac seriya raqami, platforma UUID, disk, tarmoq va USB qurilmalari seriyalari) — xom qiymat yuborilmaydi;
   - Apple'ning qurilma tasdig'i (App Attest) va Mac'ning himoyalangan chipida (Secure Enclave) yaratilgan kalitning ochiq qismi. Maxfiy kalit qurilmadan chiqmaydi.
2. **Ilova yaxlitligi:** ilova fayli xeshi va imzo holati (ilova o'zgartirilmaganini tekshirish uchun).
3. **Ovoz tasdig'i:** saytda ovoz berganingizda tashabbus va mavsum identifikatorlari, tasdiq yoki rad javobi, imzo.
4. **Hisobni ulash:** saytdagi hisobingizni shu kompyuterga ulashni menyuda tasdiqlaganingizda.
5. **Diagnostika:** faqat menyuda "Diagnostikani yuborish"ni bossangiz. Ilova jurnali va hisoblagichlar shifrlangan holda yuboriladi.

**Kompyuterda saqlanadigan ma'lumot:**
- qurilma raqami va kalitlar — macOS Keychain'da;
- til va "kompyuter yoqilganda ishga tushirish" tanlovi — ilova sozlamalarida.

Ilova fayllaringiz, kamera, mikrofon, joylashuv, kontaktlar yoki brauzer tarixiga kirmaydi. App Store versiyasi bog‘lash so‘rovini obvote:// orqali ochadi va Open Budget serveriga ulanadi. Developer ID versiyasi 127.0.0.1 orqali ham ulana oladi.

**Nima uchun:** faqat xizmatni ishlatish uchun — qurilmani tanish, firibgarlikka qarshi kurash va xavfsizlik. Reklama, kuzatuv (tracking) va profil yaratish **yo'q**. Uchinchi tomon analitika yoki reklama SDK'lari **yo'q**. Ma'lumot sotilmaydi.

**Kimga beriladi:** [OCHIQ SAVOL P-1/P-5: operator va qonun bo'yicha majburiy hollar]. Apple App Attest tasdig'ini Apple xizmatlari bilan tekshiradi.

**Saqlash muddati:** [OCHIQ SAVOL P-3].

**Huquqlaringiz:** [OCHIQ SAVOL P-5/P-6]. Ilovani Savatga o'tkazish ilova sozlamalarini qoldirishi mumkin, macOS Keychain'dagi qurilma yozuvi ham o'zi o'chmaydi (Keychain Access ilovasida o'chirish mumkin). Serverdagi qurilma yozuvini o'chirish yoki ko'rish uchun [OCHIQ SAVOL P-2] ga murojaat qiling.

**Bolalar:** ilova yosh chegarasi 4+. Ovoz berish huquqi xizmat qoidalariga ko'ra belgilanadi [OCHIQ SAVOL P-5].

**O'zgarishlar:** siyosat o'zgarsa yangi versiya shu sahifada sana bilan e'lon qilinadi.

---

## English

**Who:** [OPEN QUESTION P-1]. **Contact:** [OPEN QUESTION P-2]. **Effective date:** [OPEN QUESTION P-7].

**What the app does.** Open Budget confirms a vote cast from this computer and helps prevent repeated voting from one device or voting from fake devices. To do this, it registers itself as a device with the official server [OPEN QUESTION P-4].

**What is sent**

1. **Device information** (at registration and periodically):
   - Mac model, chip, core count, memory size, macOS version, display size, network adapter type;
   - security state: System Integrity Protection, virtual-machine indicators;
   - an Apple DeviceCheck token for the App Store channel, or one-way hashes of hardware identifiers for the Developer ID channel (Mac serial number, platform UUID, disk, network and USB device serials) — raw values are not sent;
   - Apple device attestation (App Attest) and the public part of a key created in the Mac's Secure Enclave. The private key never leaves the device.
2. **App integrity:** the app file hash and signature state (to check the app has not been modified).
3. **Vote confirmation:** when you vote on the website, the initiative and season identifiers, approve/decline, and a signature.
4. **Account linking:** when you confirm in the menu that your website account should be linked to this computer.
5. **Diagnostics:** only if you click "Send diagnostics" in the menu; the app log and counters are sent encrypted.

**Stored on your Mac:**
- device number and keys — in the macOS Keychain;
- language and "Open at login" choice — in the app's preferences.

The app does not access your files, camera, microphone, location, contacts or browsing history. The App Store version opens linking requests through `obvote://` and communicates with the Open Budget server. The Developer ID version can also use a local connection on `127.0.0.1`.

**Why:** only to provide the service — recognizing the device, preventing fraud, and security. **No** advertising, tracking or profiling. **No** third-party analytics or advertising SDKs. Data is not sold.

**Sharing:** [OPEN QUESTION P-1/P-5: operator and legally required cases]. Apple verifies App Attest with Apple services.

**Retention:** [OPEN QUESTION P-3].

**Your rights:** [OPEN QUESTION P-5/P-6]. Moving the app to the Trash may leave its preferences behind, and the device entry in the macOS Keychain is not removed automatically (it can be deleted in Keychain Access). To view or delete the device record on the server, contact [OPEN QUESTION P-2].

**Children:** the app is rated 4+. Eligibility to vote is set by the service rules [OPEN QUESTION P-5].

**Changes:** any update will be published on this page with its date.
