# Kompyuter ilovasi: reliz tartibi (K6)

Sana: 2026-11-27. Kim uchun: reliz egasi, imzo kalitlari egalari, server operatori. Maqsad: xeshlar panelga **qo'lda kiritilmasin** (13-SENIOR-PM-TAHLIL K6: bir kunda 3 marta qo'lda yangilandi; xato xesh = hamma ovozi bloklanadi). Format: [MANIFEST-FORMAT.md](MANIFEST-FORMAT.md). Vositalar: `build-all.sh`, `make-manifest.mjs`, `verify-manifest.mjs`, `tools/check_manifest.py`, `test/selftest.mjs`, CI namunasi `ci/gitlab-ci.yml`.

## 0. Qisqa oqim

```
versiya oshirish -> build-all.sh (Windows, Linux ketma-ket; EV + GPG imzo) -> MSI/deb ichidagi binar tekshiruvi
  -> imzosiz manifest -> OFLAYN marosim (2 kishi): dk-rel bilan imzo (+ ixtiyoriy dk-release-2)
  -> verify (Node + Python) -> staging import (dry-run, keyin haqiqiy) -> prod import -> pilot kanali
  -> bosqichma-bosqich (rollout %) -> stable -> min_version ko'tarish
```

Asosiy qoidalar: (1) **server avval** (spec README: yangi protokol/maydon avval serverda); (2) bitta reliz = bitta manifest = bitta `seq`; (3) prod manifest hech qachon build kompyuterida imzolanmaydi; (4) import hech qachon `min_version` ni pasaytirmaydi va blokdan chiqarmaydi; (5) reliz egasi bitta odam (docs/17 §6).

## 1. Rollar

| Rol | Kim | Nima qiladi |
|---|---|---|
| Reliz egasi | bitta tayinlangan odam (har reliz uchun nomi yoziladi) | versiya, build, tekshiruv ro'yxati, qaror "chiqaramiz / to'xtatamiz" |
| Imzo egasi A va B | ikki alohida odam | oflayn marosim (dk-rel), EV token PIN, GPG kalit paroli; bittasi yolg'iz imzolay olmaydi (§4.2) |
| Server operatori | backend navbatchisi | `desktop:release:import` staging va prodda, panel tekshiruvi |
| Kuzatuvchi | QA / support | pilotda voronka va murojaatlarni kuzatadi (§7 mezonlari) |

## 2. Versiyani oshirish

| Platforma | Qayerda | Qoida |
|---|---|---|
| Windows | `OB_VERSION` (build vaqtida; `build-all.sh --version`) | exe `Version`, MSI `ProductVersion` (wixl); har relizda oshadi (MSI yangilash `ProductVersion` bo'yicha) |
| Linux | `linux/Cargo.toml` `[workspace.package] version` | reliz commitida; `build-all.sh --version` farqni prod'da xato deb biladi |
| macOS | `macos/project.yml` (`MARKETING_VERSION`) | Mac build (§3.3) |

semver: `MAJOR.MINOR.PATCH`; xavfsizlik tuzatishi = PATCH, protokol o'zgarishi bilan = MINOR (+ server avval). `seq` = `YYYYMMDDNN` (kun + tartib), `env` bo'yicha faqat o'sadi. Git tag: `desktop-vX.Y.Z` (CI prod oqimi shu tag bilan). `spec/CHANGELOG.md` mijoz o'zgarishlari bo'lsa yangilanadi.

## 3. Build va OS imzolari

Bitta buyruq (Docker build'lar **ketma-ket**, har biri `--memory 3g`; `desktop-app/.release.lock` boshqa rebuild bilan to'qnashuvni oldini oladi):

```
# dev / sinov (LAN + dev bootstrap, dev imzo, manifest dev kalit bilan shu yerda)
bash desktop-app/release/build-all.sh --env dev --version 1.0.2 --key ~/ob-keys/dk-rel-dev-1.secret.json
# prod (EV token ulangan, GPG kalit o'qish uchun ulangan, toza checkout)
bash desktop-app/release/build-all.sh --env prod --version 1.1.0 --seq 2026120101
# faqat manifest (build qilingan dist/ dan)
bash desktop-app/release/build-all.sh --env dev --skip-build
```

`build-all.sh` 4-qadami **o'rnatgich ichidagi binar** = manifestdagi `bin_sha256` ekanini tekshiradi (MSI -> `msiextract`, deb -> `dpkg-deb`). 2026-11-27 holati: `windows/dist/ObOvoz-1.0.0.msi` ichidagi exe `dist/ObOvoz.exe` ga teng emas va MSI imzosiz (`make-manifest` buni "mixed build output" deb rad etadi): prod-flavor qayta build qilinmaguncha bu fayllar relizga yaroqsiz. LAN (`ObOvoz-1.0.1-lan.msi`) va Linux deb'lar mos.

### 3.1. Windows: EV Authenticode

- Sertifikat: vazirlik (yuridik shaxs) nomidagi **EV code signing**, kalit USB token / HSM'da (eksport qilinmaydi), PKCS#11 orqali `osslsigncode` (`windows/scripts/build-inner.sh`, `OB_SIGN_MODE=ev`). Vaqt tamg'asi majburiy (`OB_TIMESTAMP_URL`, RFC 3161).
- O'zgaruvchilar: `OB_EV_PKCS11_MODULE`, `OB_EV_KEY_ID`, `OB_EV_CERT`, `OB_TIMESTAMP_URL`; `windows/build/bootstrap.prod.json` (prod `base_url` + SPKI pinlari) repoda yo'q, reliz kompyuterida.
- Imzo exe'ga **va** MSI'ga; `make-manifest` ikkalasining leaf sertifikati bir xil ekanini tekshiradi va SHA-256 ni `signer.value` ga yozadi. Shu qiymat panelda `desktop.tamper.signers` da bo'lishi shart (yangi sertifikat = import `--add-signers` yoki panel, superadmin).
- Tekshirish: `osslsigncode verify -in ObOvoz-X.msi` (build ichida), Windows'da `Get-AuthenticodeSignature` (Status `Valid`, SignerCertificate thumbprint), SmartScreen: EV bilan reputatsiya darhol.

### 3.2. Linux: GPG

- `OB_SIGN_KEY_FILE` (zirhli maxfiy kalit, repodan tashqarida, faqat o'qish uchun ulanadi) + `OB_SIGN_KEY_ID` (barmoq izi) bilan `linux/scripts/package.sh` -> `sign-release.sh`: rpm ichiga imzo (`rpmsign`), imzolangan apt/dnf repozitoriy, `SHA256SUMS.asc`, ochiq kalit `dist/signed/ob-companion-release.asc`.
- `make-manifest` paketlarni **`dist/signed/`** dan oladi (rpm imzodan keyin baytlari o'zgaradi) va barmoq izini ochiq kalitdan hisoblaydi (`signer.type = gpg`). Prod'da `signed/` yo'q bo'lsa manifest yozilmaydi.
- GPG kaliti: RSA 4096 yoki Ed25519, asosiy kalit oflayn, imzo subkey'i reliz kompyuterida; muddati 2 yil, bekor qilish sertifikati seyfda.

### 3.3. macOS: Developer ID + notarization

- Mac'da (Xcode): `macos/scripts/build-mac.sh` -> `.pkg` (Developer ID Installer) va ilova (Developer ID Application, hardened runtime), `notarytool submit --wait`, `stapler staple`.
- Manifest uchun Mac skript `macos/dist/<pkg>.meta.json` yozishi kerak: `{"version","bin_name","bin_sha256","bin_size","team_id","built_at"}` (`bin_sha256` = o'rnatilgan ilova ichidagi bajariladigan fayl). Hozir macOS v1 da `apple_se` rad (spec README ochiq savol 1): macOS yozuvlari pilotdan keyin.

## 4. Manifest imzosi (oflayn marosim)

### 4.1. Kalitlar

| Kalit | Turi | Qayerda | Kim |
|---|---|---|---|
| `dk-rel-<YYYY>` (prod) va `dk-rel-<YYYY>b` (zaxira) | Ed25519 | **oflayn** kompyuter (tarmoqsiz, disk shifrlangan) yoki HSM; zaxira nusxa: shifrlangan USB x2, alohida seyflarda (yoki Shamir 3-of-5, CRYPTO-v2 §3.1 ROOT bilan bir xil tartib) | imzo egalari A + B |
| `dk-rel-dev-<nom>` | Ed25519 | dasturchi kompyuteri, **repodan tashqarida** (`release/.gitignore` `*.secret.json` ni bloklaydi) | dev |
| v2 `ShokirjonMK-rel-<YYYY>` (+ kcert) | Ed25519 | oflayn (CRYPTO-v2 §3.1) | A + B, ixtiyoriy (`docs_v2`) |

Dev kalit faqat dev/staging serverda pinlanadi; prod server dev kalitni qabul qilmaydi (MANIFEST-FORMAT §6.4). Ochiq kalitlar `release/keys/*.pub.json` ga commit qilinadi (maxfiysi hech qachon).

### 4.2. Kalit yaratish (bir marta, yiliga)

Oflayn kompyuterda, ikki kishi ishtirokida, bayonnoma bilan:

```
node make-manifest.mjs keygen --kid dk-rel-2027 --out /media/secure --i-am-offline
node make-manifest.mjs keygen --kid dk-rel-2027b --out /media/secure-backup --i-am-offline
```

`*.pub.json` ni USB orqali olib chiqib `release/keys/` ga commit; ochiq kalitni server pin ro'yxatiga (kod standarti + panel) qo'shish. Maxfiy fayl hech qachon tarmoqqa ulangan kompyuterga tushmaydi.

### 4.3. Marosim (har reliz)

1. Build kompyuteri: `release/out/<id>/release-manifest.v1.unsigned.json` -> toza USB.
2. Oflayn kompyuter (A + B): `node make-manifest.mjs sign --in <unsigned> --key /media/secure/dk-rel-2026.secret.json --out release-manifest.v1.json` (v2 bilan: `--rel2-key <v2 secret> --rel2-kcert <kcert>`). Skript jadvalni chiqaradi: **ikkala kishi** fayl nomi, versiya, `sha256`, `bin_sha256`, imzolovchini reliz egasining tekshiruv varag'i bilan solishtiradi (build kompyuteridagi `SHA256SUMS` va EV/GPG chiqishi bilan).
3. `node verify-manifest.mjs release-manifest.v1.json --pub keys/dk-rel-2026.pub.json --env prod` -> USB -> build kompyuteri.
4. HSM yo'li (kalit eksport qilinmaydi): `make-manifest.mjs message --in <unsigned> --kid dk-rel-2026 --out msg.bin` -> HSM'da **pure Ed25519** imzo (prehash yo'q) -> `make-manifest.mjs attach --in <unsigned> --kid dk-rel-2026 --sig <64 bayt fayl yoki b64u> --pub keys/dk-rel-2026.pub.json --out release-manifest.v1.json` (biriktirishdan oldin tekshiradi).
5. Ikkinchi, mustaqil tekshiruv: `python -I tools/check_manifest.py release-manifest.v1.json --pub keys/dk-rel-2026.pub.json --env prod`.

## 5. Serverga import

1. **Staging** (prodga o'xshash, docs/17 §4): `php yii desktop:release:import release-manifest.v1.json --dry-run --actor <login>` -> rejani reliz egasi tasdiqlaydi -> `--dry-run` siz. Staging'da to'liq oqim: o'rnatish, ro'yxat, ulanish, ovoz (sinov tashabbusi), yangilanish (eski versiyadan).
2. **Prod**: xuddi shu fayl (bayt-bayt), `--dry-run` -> import. Yangi imzolovchi bo'lsa `--add-signers` (superadmin + step-up) yoki panelda. Yangi platforma qatori `--create-rows` bilan (superadmin).
3. Panel "Versiyalar": `latest`, xeshlar, "Ruxsat etilgan binar xeshlari" yangi qatorlari, audit `desktop.release.import`.
4. Fayllarni rasmiy hostga (`desktop.download.host`) yuklash **importdan oldin** (aks holda yuklash havolasi 404); `--files=<dir>` bilan server xeshlarni qayta tekshiradi.

Format va buyruq interfeysi: MANIFEST-FORMAT §6.

## 6. Pilot kanali

- Manifest standarti `channel = pilot` (`make-manifest --channel pilot`). Pilot qatorlari faqat `desktop.app.channels` da `pilot` bo'lsa ishlaydi; pilot foydalanuvchilar (200-1000, 13-tahlil §5 bosqich 2) ilovani pilot havolasidan oladi.
- Pilot muddati: kamida 7 kun yoki 1 ta sinov ovozi + 500 ro'yxat (qaysi biri keyin).
- `stable` ga o'tkazish: **yangi manifest** (`--channel stable`, yangi `seq`, o'sha fayllar va xeshlar) -> import. Fayllar qayta build qilinmaydi.

## 7. Bosqichma-bosqich tarqatish

| Qadam | Nima | O'tish mezoni (oldingi qadamdan keyin 24-48 soat) |
|---|---|---|
| 0 | pilot, `rollout_percent` 0 (faqat yangi o'rnatishlar) | ro'yxat >= 95 %, link >= 98 %, kritik 0 |
| 1 | stable, `rollout_percent` 5 (v2 `update/check`), `recommended_version` = yangi | `update/report` xato < 1 %, `bin_unknown` 0, murojaatlar o'smagan |
| 2 | 25 % | shu |
| 3 | 50 % -> 100 % | shu |
| 4 | `min_version` = yangi (`--apply-min` yoki panel), eski versiyalar `426 app_outdated` | 100 % da 7 kun barqaror; ovoz mavsumi boshlanishidan **kamida 14 kun oldin**, mavsum ichida emas |

Ovoz kunlarida reliz yo'q (muzlatish): faqat kritik xavfsizlik tuzatishi, reliz egasi + egasi qarori bilan.

## 8. Orqaga qaytarish

Yangilanish pasaytirishni taqiqlaydi (`allow_downgrade = false`, E-UP-5), shuning uchun "orqaga" = **to'xtatish + oldinga tuzatish**:

1. **To'xtatish (daqiqalar)**: panel versiya qatorida `halted = true` (v2 rollout) va/yoki `recommended_version` ni oshirmaslik; yangi yuklashlar uchun `latest` ni oldingi versiyaga qaytarish = **yumshatish** (superadmin, kritik audit).
2. **Bloklash** (zaif versiya): panelda `blocked_versions` ga qo'shish (darhol `app_version_blocked`, WS 4027) yoki keyingi manifestda `--block windows:1.1.0:<sabab>`. Ehtiyot: bloklangan versiyadagi kompyuterlar yangilanmaguncha ovoz bera olmaydi; avval tuzatilgan versiya tayyor bo'lsin.
3. **Oldinga tuzatish**: oldingi kod + yangi PATCH versiya (`1.1.1`), to'liq §2-§5 oqimi.
4. **Binar xeshini bekor qilish** (`desktop_release_bins`): faqat binar buzilgan/sizgan bo'lsa (shu versiyadagi hamma `bin_unknown` bo'ladi = ovoz yo'q).
5. **Kalit buzilsa**: dk-rel -> zaxira `...b` bilan yangi manifest, serverdan eski kalit pinini olib tashlash; EV sertifikat -> CA orqali bekor qilish, `desktop.tamper.signers` dan olib tashlash, yangi sertifikat bilan qayta build; GPG -> bekor qilish sertifikati, yangi kalit, repo qayta imzolash.

## 9. Tekshiruv varag'i (reliz egasi)

- [ ] Server o'zgarishlari (agar bor) prodda va staging'da
- [ ] Versiya oshirilgan (Windows, Linux Cargo.toml, macOS), tag `desktop-vX.Y.Z`
- [ ] `node desktop-app/spec/tools/gen_vectors.mjs --check`, `python -I desktop-app/spec/tools/check_vectors.py`, `node desktop-app/release/test/selftest.mjs` yashil
- [ ] OS testlari (Windows unit + E2E, Linux test.sh) yashil; qurilma matritsasi (qa/DEVICE-MATRIX.md) asosiy qatorlari o'tgan
- [ ] `build-all.sh --env prod` 4-qadam OK (o'rnatgich ichidagi binar)
- [ ] EV imzo `Valid`, GPG `Good signature`, notarization (macOS bo'lsa)
- [ ] Oflayn marosim bayonnomasi (A, B, sana, `sha256` lar)
- [ ] Node + Python verify OK (`--env prod`)
- [ ] Fayllar rasmiy hostda, staging import + to'liq oqim OK
- [ ] Prod import, panel tekshirildi, monitoring (13-tahlil Y4) kuzatilmoqda
- [ ] Pilot -> stable -> rollout qadamlari mezon bilan
