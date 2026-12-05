# ob-app-store-shots: App Store skrinshotlari (faqat lokal vosita)

Ilovaga va Xcode loyihasiga kirmaydi. Production kod o'zgarmaydi, ObMac/ObCore'ga faqat SwiftPM path bog'liqligi bor.

```
cd tools/app-store-shots && swift build -c release
cd ../.. && tools/app-store-shots/.build/release/ob-app-store-shots docs/app-store/screenshots/en-GB build/app-store-shots
tools/app-store-shots/.build/release/ob-app-store-shots docs/app-store/screenshots/uz-UZ build/app-store-shots/uz-UZ uz
```

**Capture usuli**
- Haqiqiy `ObMac.StatusMenu` Store yig'masidagi konstruktor bilan ishga tushadi (`storeChannel: true`, 1.1.10).
  - Holat `.starting` (DK-RUN-1), bo'sh `BootTracker`.
  - Engine, tarmoq, ro'yxatdan o'tish va ovoz yo'q. Muvaffaqiyatli ulanish tasvirlanmaydi.
- Til `en` faqat xotiradagi `UserDefaults` registration domain orqali beriladi: saqlanmaydi, ilova sozlamalariga tegmaydi.
- `StatusMenu` capture davomida strong ushlanadi (`NSMenuItem.target` weak).
- Asosiy menyu haqiqiy status tugmasi (`performClick`) bilan ochiladi.
  - Menyu obyekti `NSMenu.didBeginTracking`'dan olinadi.
  - Kursor menyu ustida bo'lsa, kadr tashlanadi va qayta uriniladi (hover belgisi tushmasin).
- `item.submenu` (Language, About) alohida native `NSMenu.popUp` bilan ochiladi.
  - Kadrda submenyu ota qator yoniga joylanadi: qator o'rni menyuning o'z `NSTableRowView` freymidan olinadi.
- Faqat shu jarayonning `NSPopupMenuWindow.contentView` oynasi `cacheDisplay` bilan 6x piksel zichlikda olinadi.
  - Ekran yozish ruxsati yo'q, boshqa oynalar va ekran olinmaydi.
- 03 kadr: o'sha menyu, `NSMenu.appearance = darkAqua` (faqat shu jarayonda).
  - About submenyusi kadrda juda mayda chiqadi (keng, o'chirilgan qatorlar), shuning uchun u faqat `build/app-store-shots/raw/about.png` ga yoziladi.
- Menyu piksellari qayta chizilmaydi: faqat masshtab va soya beriladi.
- Fon, ikonka (`Resources/Assets.xcassets`) va sarlavha Swift/AppKit renderer'da chiziladi.

**Natija**
- `docs/app-store/screenshots/en-GB/`: 2880x1800, sRGB, alfasiz PNG.
- `build/app-store-shots/`: gitignore. `preview/` ichida 900 px previewlar, `raw/` ichida asl capture'lar.
