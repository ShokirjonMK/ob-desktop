# Ikkinchi Mac (macOS 27): qolgan ishlar

2026-12-03. Ikkinchi Mac: Apple M4, macOS 27.0.1, Xcode 27.2. Asosiy yo'riqnoma: `MAC27-SOZLASH.md`, natijalar: `MAC-SINOV-HISOBOTI.md`.
Maxfiy narsalar (parol, app-specific parol, token, bir martalik kirish havolasi, test login, qurilma UDID) bu faylga, chatga, logga va commit'ga **yozilmaydi**.

## 1. Holat

### Ikkinchi Mac'da bajarilgan (6–7-sinov)

| Ish | Natija |
|---|---|
| Xcode 27.2, XcodeGen 2.49.0 (`~/.local/bin`) | o'rnatilgan |
| `swift test` | 268/268, skip yo'q |
| `OB_CHECK_ONLY=1 build-dev-signed.sh` | sozlamalar to'g'ri |
| Imzosiz yig'ma `--selfcheck=attest` | App Attest, Secure Enclave, SIP joyida; yagona to'siq `keychain` (profilsiz, kutilgan) |
| Dev server | LAN `base_url` ishlaydi (`/time` 200), tunnel `alt_bases[0]` DNS'da yo'q |
| `build-dev-signed.sh` | to'xtadi: `No Accounts` (Xcode'da jamoa hisobi yo'q) |

### Birinchi Mac'da bajarilgan (8-sinov)

- Imzo tekshiruvi strukturaviy: `verify_signed_app.py`.
- Package.resolved himoyasi.
- Xatolar aniq sabab bilan chiqadi: `build_diag.py`.
- Release preflight.
- postinstall bajariladigan qilindi.
- Python testlari 63/63.

## 2. Egasi qiladi (to'siqlar)

| # | Nima | Qayerda | Tekshiruv |
|---|---|---|---|
| 1 | Xcode'ga jamoa hisobi | Ikkinchi Mac: Xcode > Settings > Accounts > "+" > Apple ID. Parol va kodni egasi o'zi kiritadi | ro'yxatda Team `V845339WXU` |
| 2 | App ID `uz.openbudget.desktop`, **App Attest** yoqilgan | developer.apple.com > Identifiers | App ID ichida App Attest belgisi |
| 3 | (ixtiyoriy) yangi tunnel manzili | server sessiyasi | LAN ishlaydi, shuning uchun 1-bosqich uchun majburiy emas |

Profilni qo'lda yaratish shart emas: `build-dev-signed.sh` Xcode avtomatik imzolashini `-allowProvisioningUpdates` bilan ishlatadi. Bu jarayon shu Mac'ni jamoa qurilmalariga qo'shadi (egasi ruxsati, MAC-JAVOBLAR 4).

## 3. Ikkinchi Mac'da ketma-ketlik (egasi 1–2 ni bajargach)

### 3.1. Yangilash va testlar

```bash
cd ~/Documents/GitHub/ob-desktop && git pull --ff-only
cd desktop-app/macos
swift test                                           # kutilgan: 268+ test, 0 xato, skip yo'q
for t in scripts/test_*.py; do python3 -I "$t" || echo "XATO: $t"; done
python3 -I scripts/build_diag.py toolchain           # kutilgan: "toolchain OK ... macOS SDK 27.x"
```

### 3.2. Imzolangan Dev yig'ma

```bash
bash scripts/build-dev-signed.sh
```

Kutilgan oxirgi qatorlar:

- `imzo OK: uz.openbudget.desktop, V845339WXU, Apple Development, App Attest development, hardened runtime; profil '…' (… gacha)`
- `OK (faqat sinov, tarqatilmaydi): …/dist/dev/ObOvoz.app`

To'xtasa, skript sababni va yechimni o'zi chop etadi:

| Chiqqan sabab | Kim | Nima qilinadi |
|---|---|---|
| Xcode'da Apple hisobi yo'q / Team V845339WXU yo'q | egasi | 2-bo'lim 1-band |
| App ID'da App Attest yoqilmagan yoki profil eski | egasi | 2-bo'lim 2-band, keyin skriptni qayta ishga tushirish |
| provisioning profile topilmadi / App ID boshqa jamoada | egasi | portalda App ID Team V845339WXU da ekanini tekshirish |
| shu Mac profil qurilmalarida yo'q | — | skriptni qayta ishga tushirish (Xcode qo'shadi); bo'lmasa portal > Devices |
| keychain qulflangan | egasi | Mac'ning o'zida (grafik sessiyada) ishga tushirish |
| `verify_signed_app: N ta xato` | Claude Code | xatoni hisobotga yozish; tekshiruv yumshatilmaydi (fail-closed). Spec bilan ziddiyat bo'lsa, `SPEC-SAVOL.md` |

### 3.3. `--selfcheck=attest`

```bash
dist/dev/ObOvoz.app/Contents/MacOS/ObOvoz --selfcheck=attest | python3 -m json.tool
```

Kutilgan:

- `app_attest_supported` va `app_attest_generate_key` true;
- `keychain_rw` true (imzosiz yig'mada false edi);
- `secure_enclave_sign` true;
- `sip` enabled;
- `server_reachable_via` = `base_url` (1.1.9: demo domen, backend ishga tushgach) yoki `alt_bases[0]` (tunnel) / `alt_bases[1]` (LAN);
- `verdict` = `ok` yoki `warn`.

### 3.4. Server sessiyasiga xabar

Format: kontekst, aniq savol, tavsiya. Matn: "macOS 27 Mac tayyor, imzolangan Dev yig'ma 1.1.8 (build 10) `--selfcheck` dan o'tdi. `desktop_versions` ga `macos/arm64/stable` 1.1.8 qatorini qo'shing."

Usiz `register/begin` `os_unsupported` bilan rad etiladi. Panel: `apple_se = allow`, `environment = development`, `min_os = 27.0` (SPEC-SAVOL "Hal qilingan").

### 3.5. 1-bosqich sinovlari

Batafsil: `MAC27-SOZLASH.md` §7.

1. **Ro'yxat:** menyu "Onlayn", panelda `trust = apple_se`. Rad bo'lsa, menyudan "Sabab kodini nusxalash" (DK + kod + vaqt) bilan server sessiyasiga yuboriladi.
2. **Ovoz:** havola egasining shaxsiy kanalidan keladi va hech qayerga yozilmaydi. `[TEST] 2099` tashabbusiga ovoz, takroriy ovoz va limit.
3. **Bog'lash:** Safari `obvote://`, Chrome `127.0.0.1` port, begona Origin rad etilishi.
4. **Boshqa:**
   - DK-NET (Wi-Fi o'chirib yoqish);
   - tamper;
   - Diagnostika;
   - login item va qayta ishga tushish;
   - `--uninstall`;
   - paritet P-01/05/14/19;
   - rozilik oynasi (agar panelda `app_short`/`app_full` sinalsa).
5. `bash scripts/field-test.sh --app dist/dev/ObOvoz.app`.
6. Natijalar `MAC-SINOV-HISOBOTI.md` ning 9-sinoviga yoziladi (maxfiy qiymatsiz dalil). Keyin commit, push va Telegram.
7. Tozalash: `bash scripts/cleanup-local.sh dist/dev/ObOvoz.app`. Accessibility ruxsati olib tashlanadi.

## 4. 2-bosqich (tarqatish) uchun kerak bo'ladi

| Nima | Kim | Tekshiruv |
|---|---|---|
| Developer ID Application va Developer ID Installer sertifikatlari (Mac keychain'ida) | egasi | `verify_signed_app.py --preflight-release` |
| Developer ID provisioning profile, App Attest **production**, `uz.openbudget.desktop` | egasi | xuddi shu preflight (turi, App ID, muddat, App Attest muhiti) |
| Notary profili (`xcrun notarytool store-credentials`) | egasi o'zi saqlaydi, nomini aytadi | `OB_NOTARY_PROFILE` |
| `Resources/bootstrap.prod.json` (https, ≥ 2 SPKI pin, dk-srv/dk-rel kalitlari). 1.1.9 demo: `cp Resources/bootstrap.prod-demo.json Resources/bootstrap.prod.json` (koordinator: demo uchun dev kalitlar to'plami) | server sessiyasi / Claude Code | `check-bootstrap.py prod`, `check_pins_live.py` |
| Har relizda `CURRENT_PROJECT_VERSION` oshirish, `RELEASED-BUILDS.txt` | Claude Code | `check-release.py` |

Buyruq: `OB_PROFILE="<nom>" OB_NOTARY_PROFILE="<nom>" OB_CONFIG=Release bash scripts/build-mac.sh`.

Skript quyidagilarni o'zi tekshiradi va birortasi o'tmasa to'xtaydi:

- yig'ishdan oldin: SDK ≥ 27, sertifikatlar va profil;
- yig'ilgandan keyin: imzo (Developer ID, runtime, entitlement'lar aynan) va notarizatsiya.
