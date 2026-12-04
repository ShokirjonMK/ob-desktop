# macOS 27 Mac'ni 1-bosqichga tayyorlash

2026-12-02. 1-bosqich (real dev serverda ro'yxat, ovoz, bog'lash) **alohida Apple Silicon Mac'da, macOS 27** da bajariladi (egasi qarori). Joriy Mac (macOS 15) yangilanmaydi: unda faqat 0-bosqich va `UNSUPPORTED` holati sinaladi.

Maxfiy narsalar (parol, app-specific parol, token, bir martalik kirish havolasi, test login) bu faylga, chatga, logga va commit'ga **yozilmaydi**.

## 0. Egasi oldindan qiladi

| # | Nima | Qayerda | Tekshiruv |
|---|---|---|---|
| 1 | Apple Silicon Mac, **macOS 27**, administrator hisobi | — | `sw_vers -productVersion` 27.x |
| 2 | App ID `uz.openbudget.desktop`, **App Attest** capability yoqilgan | developer.apple.com > Identifiers (Team V845339WXU) | portalda App Attest belgisi |
| 3 | Xcode'da jamoa hisobi | Xcode > Settings > Accounts | Team `V845339WXU` ko'rinadi |
| 4 | Bir martalik test kirish havolasi | faqat egasining shaxsiy chatiga keladi | hech qayerga yozilmaydi |

Development profilini Xcode avtomatik imzolash o'zi yaratadi va shu Mac'ni jamoa qurilmalariga qo'shadi (egasi ruxsati, MAC-JAVOBLAR 4-band). Developer ID va notarizatsiya 1-bosqichda **kerak emas** (2-bosqich).

## 1. Vositalar

```bash
xcode-select -p                          # Xcode 27 (macOS 27 SDK) tanlangan bo'lsin
sudo xcodebuild -license accept
xcodebuild -runFirstLaunch
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"   # Homebrew yo'q bo'lsa
brew install xcodegen
swift --version && python3 --version && git --version
```

## 2. Repo

```bash
mkdir -p ~/Documents/GitHub && cd ~/Documents/GitHub
git clone git@github.com:ShokirjonMK/ob-desktop.git     # SSH kaliti GitHub'ga qo'shilgan bo'lsin
cd ob-desktop/desktop-app/macos
bash scripts/install-hooks.sh                           # Package.resolved pre-commit tekshiruvi
swift test                                              # kutilgan: hammasi yashil, skip yo'q
for t in test_check_bootstrap test_check_release test_verify_gzip_vectors test_set_dev_base; do python3 -I scripts/$t.py; done
```

## 3. Tunnel bazasi (bitta joy)

Dev server manzili **faqat** `Resources/bootstrap.dev.json` da (1.1.9: `base_url` = `https://demo.openbudget.uz`, Let's Encrypt zanjiri pinlari; `alt_bases[0]` = Cloudflare tunnel; `alt_bases[1]` = LAN http). Ilova, `--selfcheck`, testlar va `field-test.sh` uni shu fayldan oladi.

Tunnel manzili o'zgarsa (server sessiyasi yangisini beradi; nomli tunnelga o'tilganda ham):

```bash
python3 -I scripts/set_dev_base.py https://<yangi-host> --dry-run   # tekshiruv, fayl o'zgarmaydi
python3 -I scripts/set_dev_base.py https://<yangi-host>             # yozadi
```

- Pinlar leaf emas, zanjirdagi CA kalitlari (oraliq + ildiz). Yangi host joriy CA'lardan birida bo'lsa, pinlar avtomatik qoladi.
- Boshqa CA bo'lsa (masalan nomli tunnel: Google Trust Services, Let's Encrypt yoki SSL.com) skript **to'xtaydi** va yangi zanjirni ko'rsatadi. O'tish faqat kamida **ikkita ildiz** pin bilan (joriy beruvchi + zaxira; MAC-JAVOBLAR-2 §5):
  `python3 -I scripts/set_dev_base.py https://<host> --accept-new-pins --root "<joriy ildiz CA>" --root "<zaxira ildiz CA>"`.
  Ildizlar macOS tizim ishonch omboridan olinadi va kamida bittasi zanjirga bog'langan bo'lishi kerak. Server panelida `desktop.client.base_pins_next` / `base_next_not_before` bilan almashuv oldindan e'lon qilinadi.
- Natija `check-bootstrap.py dev` dan o'tmasa, fayl o'zgarmaydi. O'zgarishni commit qiling (`bootstrap.dev.json`).

## 4. Imzolangan Dev yig'ma

```bash
OB_CHECK_ONLY=1 bash scripts/build-dev-signed.sh   # sozlamalar: identifikator, jamoa, entitlement (tarmoqsiz)
bash scripts/build-dev-signed.sh                   # Apple Development, avtomatik imzolash -> dist/dev/ObOvoz.app
```

Yig'ishdan oldin `build_diag.py toolchain` tekshiradi: Xcode tanlanganmi va macOS SDK ≥ 27. xcodebuild xatosida skript jurnaldan sababni va yechimni chop etadi (hisob yo'q, App Attest capability, profil, sertifikat, qurilma, keychain qulfi).

Yig'madan keyin `verify_signed_app.py` plistlib bilan, matn qidiruvisiz tekshiradi. Quyidagilar aynan bo'lmasa xato bilan to'xtaydi:

- `Identifier=uz.openbudget.desktop`;
- `TeamIdentifier=V845339WXU`;
- birinchi Authority = Apple Development;
- hardened runtime (CodeDirectory runtime biti);
- `com.apple.developer.devicecheck.appattest-environment = development`;
- `keychain-access-groups` aynan `["V845339WXU.uz.openbudget.desktop"]`;
- `embedded.provisionprofile`: jamoa, aniq App ID, muddat, App Attest, imzolovchi sertifikat, shu Mac qurilmalar ro'yxatida.

Package.resolved yig'ishdan oldingi holatiga qaytariladi, foydalanuvchi o'zgarishi saqlanadi. Qolgan ishlar: `MAC27-KEYINGI-QADAMLAR.md`.

## 5. `--selfcheck`

```bash
dist/dev/ObOvoz.app/Contents/MacOS/ObOvoz --selfcheck=attest | python3 -m json.tool
```

| Maydon | Kutilgan |
|---|---|
| `macos` | 27.x |
| `app_attest_supported` | `true` |
| `app_attest_generate_key` | `true` (`=attest` bilan; kalit serverga yuborilmaydi) |
| `keychain_rw` | `true` |
| `secure_enclave`, `secure_enclave_sign` | `true` |
| `sip` | `enabled` |
| `bases` | har baza alohida: LAN `ok: false` (kutilgan), tunnel `ok: true`, `time_http: 200` |
| `server_reachable_via` | `alt_bases[0]` |
| `verdict` | `ok` yoki `warn` (`fail` bo'lsa `blockers` ni hisobotga yozing) |

## 6. Server sessiyasiga xabar (ro'yxatdan oldin)

`--selfcheck` o'tgach, server sessiyasiga yozing: "macOS 27 Mac tayyor, `macos/arm64/stable` 1.1.8 versiya qatori kerak". Usiz `register/begin` `os_unsupported` bilan rad etiladi. Format: kontekst, aniq savol, tavsiya (`docs/SPEC-SAVOL.md`).

## 7. 1-bosqich sinovlari

Ilovani ishga tushiring (`open dist/dev/ObOvoz.app`). Har punkt natijasi va dalilini (maxfiy qiymatsiz log parchasi) `docs/MAC-SINOV-HISOBOTI.md` ga yozing:

1. **Ro'yxat:** menyu "Onlayn", panelda qurilma `trust = apple_se`. Xato bo'lsa, javobdagi `code` va `details.reason` server sessiyasiga yuboriladi.
2. **Ovoz:** bir martalik havola bilan saytga kiring, `[TEST] 2099` tashabbusiga ovoz bering. Takroriy ovoz va limit holatlarini ham sinang.
3. **Bog'lash:**
   - Safari'da `obvote://` (sayt va ilova bitta IP'dan); menyuda Tasdiqlash.
   - Chrome'da `127.0.0.1` port. Begona Origin rad etilishi kerak.
4. **Boshqa:**
   - DK-NET (Wi-Fi o'chirib yoqing);
   - tamper;
   - Diagnostika;
   - login item va qayta ishga tushish;
   - `--uninstall`;
   - paritet P-01/05/14/19.
5. **Umumiy maydon tekshiruvi:** `bash scripts/field-test.sh --app dist/dev/ObOvoz.app`.

## 8. Tozalash

```bash
bash scripts/cleanup-local.sh dist/dev/ObOvoz.app   # login item o'chiriladi, ro'yxatdan o'tgan bo'lsa serverga revoke, Keychain tozalanadi
```

Accessibility ruxsati faqat sinov davrida beriladi, keyin olib tashlanadi (System Settings > Privacy & Security > Accessibility).
