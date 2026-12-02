# macOS 15 da ovoz berish uchun qurilmani tasdiqlash

2026-12-02. Talab — Open Budjet yordamchisi shu Apple Silicon, macOS 15.7.4 qurilmada ham ishlashi (ochilish, hisobni bog‘lash, ovoz berish).

## Hozirgi kontrakt

- `spec/APPLE.md` Q1: `apple_se` = Apple Silicon + **macOS 27 yoki yangi** + App Attest + seriya/UUID xeshi. Isbot = App Attest attestatsiyasi (§4.3–4.4, §6.1).
- `spec/CONFORMANCE.md` E07 va panel `desktop.attestation.apple_se = reject` (standart) — boshqa macOS usuli yo‘q.
- Mac’da tekshirildi: macOS 15.7.4 da `DCAppAttestService.isSupported = false`. Secure Enclave kaliti va imzosi ishlaydi.
- Repo va spec’da eski macOS uchun tasdiqlangan muqobil usul topilmadi. Ilova soxta attestatsiya qilmaydi va tekshiruvni o‘chirmaydi: macOS < 27 da kalit yaratishdan oldin to‘xtab, “macOS 27 kerak” deb ko‘rsatadi.

## Server tomonidan nima kerak (agar macOS 15 qo‘llab-quvvatlansa)

1. Yangi `attestation.kind` (masalan `apple_se_legacy`) va uning ishonch darajasi: App Attest’siz faqat Secure Enclave DSK + seriya/UUID xeshi. Bu Apple tomonidan imzolangan dalil emas, faqat mijozning o‘z bayonoti — soxta mijoz uni yasashi mumkin.
2. Panel sozlamasi (standart `reject`), alohida kvota (`vote.registry.max.*`) va registr qoidalari.
3. `register/begin` va `register/finish` uchun maydonlar, xato kodlari, CONFORMANCE vektorlari.
4. Ovoz niyatini tekshirishda App Attest assertion o‘rniga nima ishlatilishi (DSK imzosi yetarlimi).
5. Test muhiti: tunnel `alt_base`, test hisobi, panelda yangi turni yoqish.

## Savol (egasi / server jamoasi)

macOS 15 Mac’lar uchun App Attest’siz, faqat Secure Enclave kaliti va seriya/UUID xeshiga tayangan, pastroq ishonch darajasidagi yangi ro‘yxat turi qabul qilinadimi? Ha bo‘lsa, `spec/` ga kontraktni asosiy sessiya kiritsin. Yo‘q bo‘lsa, macOS 15 da ilova faqat holatni ko‘rsatadi, bog‘lash va ovoz berish esa macOS 27 qurilmada sinaladi.
