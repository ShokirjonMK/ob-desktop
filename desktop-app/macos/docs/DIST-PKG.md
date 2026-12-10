# macOS .pkg ni saytga (demo server) joylash yo'li

Manba: server sessiyasi (2026-12-10, faqat o'qish). Kalit, token va maxfiy qiymatlar bu hujjatda YO'Q.

## Ilova nimani oladi
- `GET /api/desktop/v1/version` (macos / arm64 / stable) -> `url`, `sha256`, `size`, imzo `kid` (dk-rel). Ilova (`UpdateInstaller`) faqat bootstrap hostidan, https, `.pkg`, hajm <= 200 MB, sha256 mos va `pkgutil --check-signature` (Developer ID Installer, Team V845339WXU) o'tsa Installer'ni ochadi.
- URL panelning "Versiyalar" qatoridan (`desktop_versions`, `macos/arm64/stable`) olinadi. Namuna: `https://demo.openbudget.uz/desktop-dist/ObOvoz-<versiya>-demo.pkg`.

## Fayl serverda qayerda
- `/data/ob-desktop-dist/windows/` papkasi (nginx internal `/_ob/desktop-dist/`, imzolangan havola). macOS uchun alohida papka YO'Q: URL generatori faqat `linux/` prefiksini biladi, qolgani windows papkasidan beriladi.
- Fayl nomi: harf, raqam, `. _ -`, 120 belgigacha (`+` li nom rasmiy havoladan berilmaydi).
- Paneldan macOS fayl yuklash hozir ishlamaydi (app konteyneriga papka ulanmagan): fayl serverga qo'lda qo'yiladi.

## Ikki xil sha256 (aralashtirmang)
- (a) versiya qatoridagi `sha256` = yuklanadigan `.pkg` xeshi (sayt va ilova shuni tekshiradi).
- (b) `desktop_release_bins` = ilova ichidagi binar xeshi (tamper tekshiruvi), pkg emas.

## Joylash tartibi (server egasi qiladi, men emas)
1. Imzolangan va notarizatsiyalangan `ObOvoz-<versiya>-demo.pkg` tayyor: `shasum -a 256`, hajm.
2. Faylni serverga qo'lda qo'yish (windows papkasiga), nomi yuqoridagi qoidaga mos.
3. Reliz manifesti (`desktop:release:import` yoki panel "Relizlar", dk-rel imzosi) versiya qatorini va binar allowlist'ni yangilaydi: `url`, `sha256` (pkg), `size`.
4. Tekshiruv: `/version` 200, `force:false`, `sha256` fayl xeshiga teng.

## Hozirgi holat (2026-12-10)
- latest 1.1.10, `ObOvoz-1.1.10-demo.pkg`, sha256 `c45f06fd…`, 887965 B. Bu aslida TEST.pkg. Haqiqiy pkg xeshi (`6c9c264e…`) serverga yuklanmagan, shuning uchun mos kelmaydi. To'g'ri pkg joylash egadan tasdiq kutadi.
- Imzolangan haqiqiy pkg uchun Developer ID Installer sertifikati kerak (hali yo'q).

## Store DeviceCheck holati (faqat holat)
`desktop.apple.store` sozlanmagan (reject), `devicecheck_key_id` bo'sh, `team_id` bor, `.p8` yo'q, `desktop.attestation.apple_se` allow, `desktop.apple.min_os` 15.0, validation_categories 3, 6, 7 (Store uchun 4 qo'shiladi). Kalit egasida.
