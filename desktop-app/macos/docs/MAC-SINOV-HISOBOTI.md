# Open Budjet macOS sinov hisoboti

2026-12-02 · 1.1.8 (build 10) · dastlabki kod f48ccf3 · tuzatish 78e1d21.
Qurilma arm64, macOS 15.7.4, SDK 26.2, Swift 6.2.3. Mahalliy nusxa ishlab chiqish uchun yig‘ildi.

| Tekshiruv | Natija | Izoh |
|---|---|---|
| Swift sintaksisi | O‘tdi | ObMac va ObOvozApp uchun 15 ta fayl. |
| XcodeGen | O‘tdi | Xcode loyihasi yaratildi. Xcode arxivi paket manifesti keshiga yozish cheklovida to‘xtadi. |
| SwiftPM Dev | O‘tdi | ObCore, ObMac va ObOvozApp arm64 uchun kompilyatsiya qilindi. Tarmoq orqali Linux bog‘liqliklarini tortmaslik uchun faqat sinov nusxasidan Package.resolved vaqtincha olib qo‘yildi. |
| Swift sinovlari | 142 o‘tdi, 82 yiqildi | 224 ta test, tashlab ketilgan test yo‘q. 82 holatning barchasida mock server bind bosqichida to‘xtadi. Alohida 127.0.0.1:0 sinovi ham operatsion tizimdan EPERM oldi. Mahalliy TCP ochiladigan muhitda 82 tasini qayta ishlatish kerak. |
| Menyu modeli | O‘tdi | macOS 15 uchun DK-OS-1 va ovoz berish talabi besh tilda tekshirildi. |
| Python tekshiruvlari | O‘tdi | Bootstrap va release qoidalarining 18 ta testi. 15 ta Swift gzip vektorini Python ham asl baytlarga qaytardi. |
| Mahalliy Dev .app | Qisman | SwiftPM binari, Dev plist va bootstrap bir paketga yig‘ildi. Ad-hoc imzoni codesign tekshirdi. .app ichidan selfcheck bajarildi. |
| Selfcheck | Yiqildi, chiqish kodi 1 | Bundle ID, menyu rejimi va obvote sxemasi o‘qildi. App Attest qo‘llanmaydi. Sinov muhiti qurilma imkoniyatlari, Keychain va server aloqasi bo‘yicha ham to‘siqlar qaytardi. |
| Haqiqiy menyu va brauzerlar | Tasdiqlanmadi | LaunchServices ochish urinishida -10827 qaytardi. GUI tekshiruvi kutish muddatida natija bermadi. Safari, Chrome, hisobni ulash va qayta ulanish jonli sinovdan o‘tmadi. |
| Boshqa qurilma sinovlari | Kutilmoqda | P-01/05/14/19, login item, o‘chirish, tamper holatlari va diagnostikani serverga yetkazish. |
| Developer ID va notarizatsiya | Bajarilmadi | Release .pkg va uning SHA-256 qiymati mavjud emas. |

Mahalliy Dev arxivi ish nusxasidagi `desktop-app/macos/dist/local/ObOvoz-1.1.8-macOS-local.zip` ichida. Qurilma identifikatorlari va xom diagnostika hisobotga kiritilmadi.
