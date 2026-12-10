# macOS 15–26 uchun demo integratsiya

Bu modul mustaqil ochiq server emas. Uni mavjud portalning autentifikatsiya va WebAuthn xizmatlariga ulang. Haqiqiy ovoz yoki doimiy qurilma ro‘yxati yaratmaydi. App Attest va bitta jismoniy qurilma isbotini bermaydi.

PHP 8.3, OpenSSL va PDO SQLite bilan tekshirildi. Bir demo server uchun SQLite fayli web-root tashqarisida, faqat xizmat akkaunti uchun ochiq bo‘lsin. Barcha workerlar bitta bazani ishlatsin. Tasodifiy kamida 32 baytli HMAC sirini secret manager orqali bering. Klientga yubormang. Klaster uchun markaziy tranzaksion ombor va atomar holat o‘tishlarini saqlash zarur.

## Portal adapteri

Prefiks `/api/desktop/v1/mac-pair/`. Barcha javoblarga Cache-Control no-store qo‘ying. Rejim o‘chiq bo‘lsa so‘rovlarni 403 bilan rad eting. Xizmat faqat demo.openbudget.uz uchun. Test akkauntlari va sinov amallari ro‘yxati, hisob va IP limitlari, bloklar, CSRF, Origin hamda sessiya tekshiruvlari portal zimmasida. Body va tokenlarni loglamang. Noto‘g‘ri kod yoki imzoga umumiy 403, nosozlikka 503, limitga 429 qaytaring. So‘rov o‘lchamini cheklang.

- GET status faqat barcha adapterlar ulanganida status() javobini beradi. Bu holat ulangan qurilmani bildirmaydi.
- POST start uchun sayt sessiyasi va action_id vakolatini tekshiring. Binding qiymatini akkaunt, sessiya, amal ID va versiyasidan server HMAC orqali oling. tx qiymatini o‘zgarmas amal tafsilotlarining SHA-256 xeshidan hisoblang. Ikkala qiymat base64url formatida. start(binding, tx) javobini aynan shu sahifada ko‘rsating.
- POST begin(code, spki) va finish(id, sig) Mac’dan keladi. Cookie qabul qilmang. JSON javoblarini data bilan o‘ramang.
- POST options uchun asl sessiya va amal versiyasidan binding’ni qayta hisoblang. options(id, binding, credentialIds) faqat shu akkauntning faol credential ID ro‘yxatini oladi.
- POST verify uchun binding’ni qayta tekshiring. verify(id, binding, credential, verifyPasskey) ichidagi callback mavjud WebAuthn kutubxonasida challenge, imzo, origin, RP ID, UP, UV, hisob, bekor qilish, counter va amal limitlarini tekshirishi shart. Sinov natijasini action_id bo‘yicha bir marta saqlang. Xato bo‘lsa qayta start kerak.
- Brauzer uchun ../mac-pair-web/mac-pair.mjs dan foydalaning. Sinov uchun php test.php va node ../mac-pair-web/test.mjs. PHP testida faqat portalning passkey tekshiruvi modellashtirilgan. Test fayllarini public papkaga qo‘ymang.
