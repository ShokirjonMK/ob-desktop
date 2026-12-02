# 19. Avtomatik yangilanish: DEV (LAN) tartibi

Sana: 2026-11-30. Doira: faqat dev/LAN (`MKdev-*` kalitlari, dev imzo sertifikati). Prod: `release/RELEASE.md` (oflayn marosim, EV imzo). Spetsifikatsiya: PROTOCOL §4.5, CRYPTO-v2 §3.4 va §12.

## 1. Qanday ishlaydi

Xizmat (`ObOvozSvc`, LocalSystem) `CompanionEngine.Update.cs` bilan: ishga tushgandan 60 s keyin, keyin har 24 soatda (xato bo'lsa 1 soatda) yoki `update_required` freymida `POST update/check` yuboradi. Server yangiroq versiya bo'lsa imzolangan manifest + qurilmaga xos rollout + bir martalik havola beradi. Ilova faylni `GET update/file/{token}` bilan oladi, tekshiradi, `msiexec /i FILE /qn /norestart /l*v install.log` (SYSTEM, UAC yo'q) ishga tushiradi. MSI `UpgradeCode` bo'yicha eski versiyani olib tashlab yangisini qo'yadi (xato bo'lsa MSI orqaga qaytaradi), xizmat qayta ishga tushadi, tray avtomatik chiqadi, yangi versiya `update/report installed` yuboradi.

## 2. Ilova nimani tekshiradi (tartib normativ, birinchi xato to'xtatadi)

| # | Tekshiruv | Kod | Manba |
|---|---|---|---|
| 0 | bootstrap `update.enabled` + kamida 1 ROOT + kamida 1 signer; ROOT kid kanali build kanaliga teng (LAN/dev = `MKdev-*`) | yangilanish o'chiq (brauzer yo'li) | `ServerDocs.cs` Bootstrap.Parse |
| 1 | `rel_kc` (kcert): `iss` = pinlangan ROOT, ROOT imzosi (label `MKdev/ob-desktop/v2/kcert`), rol `rel`, umr <= 400 kun, `nb <= now < na`, KRL | E-UP-1 | `KeyCerts.Check` |
| 2 | manifest `dk-release-2`: `kid`/`kch` = kcert, imzo, `nb <= now <= na`, platform/arch | E-UP-1 | `UpdatePolicy.Decide` |
| 3 | rollout `dk-rollout-2`: `upd_kc` (rol `upd` yoki `srv`, umr <= 30 kun), imzo, `device_id`, `iat/exp`, `version` = manifest versiyasi, `halted` | wait (`rollout_invalid`, `halted`) | shu |
| 4 | `version > o'rnatilgan` (yoki `allow_downgrade`) | E-UP-5 | shu |
| 5 | `download.url` = `/api/desktop/v1/update/file/<32>` (faqat `base_url` hostiga, tashqi host yo'q), fayl nomi `[A-Za-z0-9._-]+.msi` | `bad_download` | `UpdateOnceAsync` |
| 6 | yuklangan fayl SHA-256 va hajmi = manifest | E-UP-2 | shu |
| 7 | Authenticode (`WinVerifyTrust`, MSI) | E-UP-3 | `WindowsUpdatePlatform.Verify` |
| 8 | imzolovchi leaf SHA-256 manifest `signers[]` da **va** bootstrap `update.signers` da | E-UP-4 | shu |

Hisobotlar: `update/report` (`installed` / `failed` / `rejected` + kod).

### Dev'da yumshatilgan va qat'iy qolgan qismlar

Yumshatilgan (faqat `!Prod`, ya'ni LAN/dev exe; prod exe buni qilmaydi): Authenticode `untrusted_root` qabul qilinadi (dev sertifikat o'z-imzoli, ishonchli ildizga ulanmagan); kalit kanali `dev` (`MKdev-*`); http base. **Yumshatilmaydi**: ROOT -> kcert -> imzo zanjiri, kcert muddati, manifest oynasi, SHA-256/hajm, signer pini (E-UP-4), versiya o'sishi, bir martalik token. Ya'ni dev'da ham "kcert yo'q" yoki "signer pin yo'q" bo'lsa ilova o'rnatmaydi, va shunday qolishi kerak. `signer` qiymati: `31db9ccf7d41262b7c0f294ddc2fc35bba7ad658e18258622b7e7cdc108495fc` (`windows/build/dev-signing/dev.crt` leaf SHA-256; `make-manifest` MSI dan ham shuni o'qidi). Bu qiymat prod'da `desktop.tamper.signers` ga kiritilmasligi shart (preflight dev sertifikatni rad etadi).

## 3. Hozirgi dev'da nima uchun rad etardi

1. Bootstrap `update.enabled=false` edi: halqa umuman ishlamaydi (brauzer yo'li). Hozir yoqildi.
2. Serverning dev `upd` kaliti (`ServerKeys::upd()`, `MKdev-upd-<yil>`, platforma sirrdan hosil qilingan) **kcert'siz**: `update/check` javobida `upd_kc` yo'q, rollout `kch` = `sha256("no-kcert|kid")` -> ilova `kcert_missing` -> `wait/rollout_invalid`.
3. `rel_kc` ham yo'q: panel qatoridagi `release_v2` da `rel_kc` bo'lmasa manifest `E-UP-1` bilan rad.
4. Ilova ichida pinlangan ROOT yo'q edi, shuning uchun hech qaysi kcert tekshirilmasdi.
5. Panel qatorida `rollout_percent` 0 bo'lsa server taklif qilmaydi (faqat `min_version` dan pastlar majburan oladi).

## 4. Dev kalit marosimi (repodan tashqarida: `C:\Users\<user>\ob-keys`)

Vosita: `desktop-app/release/dev-ceremony.mjs` (repoga maxfiy yozishni rad etadi) + mavjud `make-manifest.mjs`.

```
cd desktop-app/release
K=C:/Users/<user>/ob-keys
node make-manifest.mjs keygen --kid dk-rel-dev-1 --out $K                       # v1 konvert kaliti
node dev-ceremony.mjs init --out $K --year 2026                                 # MKdev-root / -rel / -upd
node dev-ceremony.mjs kcert --root $K/MKdev-root-2026.secret.json --key $K/MKdev-rel-2026.secret.json --role rel --out $K/MKdev-rel-2026.kcert.json
node dev-ceremony.mjs kcert --root $K/MKdev-root-2026.secret.json --key $K/MKdev-upd-2026.secret.json --role upd --out $K/MKdev-upd-2026.kcert.json
node dev-ceremony.mjs bootstrap --root-pub $K/MKdev-root-2026.pub.json --signer <leaf sha256>   # ochiq "update" bloki
```

Natija (2026-11-30 yaratilgan): `*.secret.json` (maxfiy, ko'chirilmasin), `*.pub.json`, `MKdev-upd-2026.seed.hex` (server uchun UPD seed, maxfiy), `MKdev-rel-2026.kcert.json` (365 kun), `MKdev-upd-2026.kcert.json` (30 kun: **2026-12-30 gacha**, so'ng qayta chiqarish: yuqoridagi `kcert --role upd` + serverga yangi `DESKTOP_UPD_KCERT`).
ROOT ochiq kalit (bootstrap'ga kiritilgan): `MKdev-root-2026` = `kOBcYvd438qSkEojyOcwIat_JLQ8vtqxmj3Xgi-TB88`.

Manifest (har dist qayta build bo'lgandan keyin, chunki MSI xeshi bir xil versiyada ham o'zgaradi):

```
bash desktop-app/release/dev-manifest.sh        # OB_KEYS=~/ob-keys; build + verify (re-hash dist) + panel-row.json
```

Chiqish: `release/out/<ver>-lan/release-manifest.v1.json` va `panel-row.json` (`release/.gitignore` `out/` ni bloklaydi). `verify-manifest.mjs ... --root-pub dev-roots.json --dist windows=windows/dist` shu skriptda ishlaydi (OK = SHA-256, hajm, signer, kcert zanjiri ROOT gacha).

## 5. SERVER sessiyasi nima qilishi kerak

1. **Rollout kaliti** (server env yoki `*_FILE` sirrlari; `ServerKeys::upd()`/`updKcert()`): `DESKTOP_UPD_KID=MKdev-upd-2026`, `DESKTOP_UPD_SEED` (= `ob-keys/MKdev-upd-2026.seed.hex` ichi, 64 hex; `DESKTOP_UPD_SEED_FILE` bilan mount qilish afzal), `DESKTOP_UPD_KCERT` (= `ob-keys/MKdev-upd-2026.kcert.json` ichi, bitta qator JSON). Kcert `kid` i `DESKTOP_UPD_KID` ga teng bo'lishi shart, aks holda `updKcert()` null qaytaradi.
2. **Panel versiya qatori** (Windows / x64 / stable / distro `*`): `latest_version` = dist versiyasi, `sha256`, `size` (= `panel-row.json`), `url` = `https://<host>/desktop-dist/ObOvoz-<ver>-lan.msi` (faqat yo'l qismi muhim: `/desktop-dist/<fayl>`), **`rollout_percent = 100`** (0 bo'lsa taklif yo'q), `halted = false`, `release_v2` = `panel-row.json` ichidagi `release_v2` obyekti (`{manifest, rel_kc}`, <= 16384 bayt). Server `manifestError` qatorni manifest bilan solishtiradi (sha256/size/file/versiya/oyna).
3. **Fayl**: `desktop-app/windows/dist` allaqachon `compose*.yaml` da `/srv/desktop-dist:ro` ga ulangan, nginx `/_ob/desktop-dist/` (internal) `X-Accel-Redirect` bilan beradi. Qo'shimcha nginx sozlamasi kerak emas; MSI shu papkada bo'lib, nomi manifest `file` ga teng bo'lsin.
4. Sozlamalar: `desktop.update.enabled=true` (standart), `desktop.rate.update_check_device_hour` (12), `desktop.rate.update_file_device_day` (xato-sikl himoyasi, pastga qarang), `desktop.update.token_ttl` (300).
5. Tekshirish kerak (men PHP'ni ishga tushirmadim): `update/check` javobi `upd_kc` va `rel_kc` ni qaytarayotganini; rollout `kch` = `sha256(OB-CJ1(kcert))` ilovadagi `KeyCerts.Kch` bilan bir xilligini (`CanonicalJson::encode` = OB-CJ1).
6. Endpoint bo'shlig'i: topilmadi. Eslatma: yangilanish sinovi uchun serverdagi soat ilova bilan mos bo'lsin (manifest `nb` = yaratilgan vaqt).

## 6. Sinash

Muhim: **o'rnatilgan ilova yangilanishni faqat bootstrap'da `update.enabled=true` bilan yig'ilgan bo'lsa qiladi**. Eski 1.0.x qurilmada bir marta qo'lda yangi MSI o'rnatiladi (tovuq-tuxum), keyin avtomatik.

1. Yoqilgan bootstrap bilan `OB_VERSION=1.0.8` (LAN) build -> o'rnatish -> `ObOvoz.exe --status`: versiya 1.0.8, `DK-OK-0`.
2. `OB_VERSION=1.0.9` (LAN) build -> `bash release/dev-manifest.sh` -> panel qatorini 1.0.9 ga yangilash (yuqori 5.2).
3. Xizmatni qayta ishga tushirish (`Restart-Service ObOvozSvc`; aks holda 24 soat kutiladi) va ~60 s kutish.
4. Kuzatish: `desktop_events`: `update.offered` -> `update.downloaded` -> `update.report` (`result=installed`); ilovada `--status`: o'rnatish paytida `DK-UPD-1`, keyin versiya 1.0.9 va `DK-OK-0` (`DK-OK-1` = yangi versiya bor, lekin o'rnatilmagan). Rad bo'lsa `update.report` `rejected` + `E-UP-n`; ilova `LastUpdateResult`: `wait/...`, `rejected/...`, `failed/...`. MSI jurnali: `%ProgramData%\ObOvoz\update\install.log` (keyingi tekshiruvda papka tozalanadi).
5. Salbiy sinovlar: kcert muddati o'tgan / boshqa signer / buzilgan MSI -> o'rnatilmasligi kerak.

## 7. Orqaga qaytarish

Pasaytirish taqiqlangan (E-UP-5): "orqaga" = to'xtatish + oldinga tuzatish. Panelda `halted = true` (yangi taklif yo'q, rollout `wait/halted`), `rollout_percent = 0`; kerak bo'lsa oldingi kodli yangi PATCH versiya chiqarib manifest qayta imzolanadi. MSI xatosida MSI o'zi orqaga qaytaradi, eski versiya qoladi. Kalit almashtirish: yangi `MKdev-root-YYYY` = yangi bootstrap (qo'lda o'rnatish); `rel`/`upd` kcert ni ROOT bilan qayta chiqarish yetarli.

## 8. Yangilovchida topilgan bo'shliqlar (kodga tegilmadi)

1. **Tekshiruv chastotasi**: majburiy bo'lmagan (min_version ko'tarilmagan) yangi versiya 24 soatgacha, yoki xizmat qayta ishga tushguncha (+60 s) kutadi: `WakeUpdate()` faqat `update_required` freymida chaqiriladi, `UpdateAvailable` (`recommended`) holatida chaqirilmaydi. Taklif: `UpdateAvailable` true bo'lganda `WakeUpdate()` va/yoki `UpdateCheckIntervalMs` ni 6 soatga (jitter bilan) tushirish.
2. **Orqaga qaytgandan keyingi sikl**: `msi_rollback` (MSI orqaga qaytardi, xizmat eski versiyada qayta ishga tushdi) holatida xato versiya eslab qolinmaydi; keyingi sikl 60 s dan keyin (`UpdateFirstDelayMs`) o'sha MSI ni yana yuklab o'rnatadi. Faqat server `update_file_device_day` chegarasi to'xtatadi. Taklif: `upd_fail {version, at}` ni holatda saqlab shu versiyani >= 6 soat o'tkazib yuborish (eksponensial).
3. **MSI chaqiruvi**: `msiexec /i FILE /qn /norestart /l*v LOG`, `REINSTALL`/`REINSTALLMODE` yo'q: kerak ham emas, chunki yangilanish Upgrade jadvali (`RemoveExistingProducts`) orqali. wixl uni 6601 ga qo'yadi; `build-inner.sh` 1401 ga (InstallValidate dan keyin, yangi fayllardan oldin) o'tkazadi va shu bilan bir xil komponentli yangilashda yangi exe yozilmay qolish xatosi yo'qoladi. Eski mahsulot o'chirilayotganda `UninstallCleanup` (`NOT UPGRADINGPRODUCTCODE`) ishlamaydi, ya'ni `%ProgramData%\ObOvoz` (qurilma holati, TPM bloblari) saqlanadi: kodni o'qib shunday xulosa qildim, real Windows'da sinalmagan.
4. **Xizmat o'zini yangilashi**: msiexec xizmatning bolasi; MSI `ObOvozSvc` ni to'xtatadi. Bola jarayon ota to'xtashi bilan o'lmaydi (job obyekti yo'q) va MSI o'rnatish `msiserver` xizmatida davom etadi, shuning uchun ishlashi kerak, lekin bu E2E sinalmagan: birinchi real sinovda `install.log` va `update.report` ni tekshiring.
5. **Bir xil versiya** (qayta build): yangilanish bo'lmaydi (E-UP-5 va server `current >= version`), shuning uchun sinov uchun har safar versiya oshirilsin. Dist qayta build bo'lsa panel qatoridagi `sha256`/`size`/`release_v2` yangilanishi shart, aks holda `E-UP-2`.
6. `UpdateRetryMs` va oynalar (manifest 365 kun, upd kcert 30 kun) tugaganda sukut bilan `wait/rollout_invalid` bo'ladi: upd kcert muddatini kuzatib boring.
