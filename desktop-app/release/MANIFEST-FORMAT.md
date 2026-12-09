# Reliz manifesti `dk-release-manifest-1` (server agentlari uchun format)

Sana: 2026-11-27. Holat: **v1, normativ** (shu papkadagi kod: `lib/manifest.mjs`, mustaqil tekshiruvchi `tools/check_manifest.py`, sxema `release-manifest.v1.schema.json`). Maqsad: K6 (13-SENIOR-PM-TAHLIL): reliz xeshlari panelga **qo'lda emas**, bitta imzolangan fayl orqali import qilinsin (xato xesh = hamma ovozi bloklanadi).

## 1. Qisqa

| Narsa | Qiymat |
|---|---|
| Fayl | `release-manifest.v1.json`, **OB-CJ1 kanonik JSON** (spec CRYPTO §2.1), oxirida yangi qator yo'q |
| Hujjat turi | `typ = "dk-release-manifest-1"` |
| Imzo | Ed25519, **dk-rel** (offline release kaliti, CRYPTO §4), `sig = Ed25519(M("ob.dk.release.manifest.v1", manifest sig'siz))`, `M` = CRYPTO §2.4 (`label || 0x00 || OB-CJ1`) |
| Kalit nomi (`kid`) | prod: `dk-rel-<YYYY>` (zaxira `dk-rel-<YYYY>b`), dev: `dk-rel-dev-<nom>`; ikkalasi spec v1 `kid` naqshiga mos |
| Bitta manifest | bitta reliz, barcha platformalar (Windows MSI, Linux deb/rpm, macOS pkg) |
| Kim yaratadi | `release/make-manifest.mjs` (dist papkalaridan), imzolaydi: oflayn marosim (RELEASE.md §4) |
| Kim o'qiydi | server: `php yii desktop:release:import` (§6); CI va odam: `release/verify-manifest.mjs` |

Yorliq `ob.dk.release.manifest.v1` **yangi** (spec CRYPTO §2.4 jadvalidagi `ob.dk.release.v1` (bitta platformaning `release_doc`) bilan to'qnashmaydi: bir turdagi imzo boshqa tur sifatida ishlatilmaydi). Spec'ga kiritish taklifi: CRYPTO §2.4 jadvaliga bitta qator (orqaga mos, mavjud vektorlar o'zgarmaydi); bu ish doirasida spec fayllariga tegilmadi.

## 2. Nega alohida manifest (mavjud `release_doc` / `dk-release-2` bilan farqi)

| Hujjat | Kim uchun | Kim imzolaydi | Nima beradi |
|---|---|---|---|
| `dk-release-manifest-1` (shu) | **server importi** (panel jadvallari) | dk-rel, oflayn, relizda bir marta | barcha fayllar xeshi, o'rnatilgan binar xeshi, imzolovchi, build/git ma'lumoti |
| `release_doc` `dk-release-1` (spec PROTOCOL §4.3) | ilova (`GET /version`) | release kaliti | bitta platforma siyosati |
| `dk-release-2` (CRYPTO-v2 §12.1) | ilova avtomatik yangilanishi (`update/check`) | v2 `rel` kaliti (oflayn, kcert bilan) | bitta fayl uchun imzolangan yozuv |

Manifest ixtiyoriy ravishda har yozuv uchun tayyor **`dk-release-2`** hujjatlarini (`docs_v2`) va ularning `kc_v2` sertifikatini olib yuradi: shu marosimda imzolanadi, server ularni o'zgartirmay `update/check` javobida beradi (server oflayn `rel` kalitisiz yangi binar e'lon qila olmaydi: CRYPTO-v2 §12.1 maqsadi saqlanadi).

## 3. Maydonlar

### 3.1. Yuqori daraja

| Maydon | Tur | Majburiy | Ma'nosi |
|---|---|---|---|
| `typ` | const | ha | `dk-release-manifest-1` |
| `kid` | string | ha | imzo kaliti (§1) |
| `env` | `prod` \| `dev` | ha | `kid` turi bilan teng bo'lishi SHART; prod server faqat `prod`, dev/staging server ikkalasini (sozlamaga qarab) qabul qiladi |
| `seq` | int >= 1 | ha | `env` bo'yicha **monoton**: server oxirgi import qilinganidan kichik yoki tengini rad etadi (bayt-bayt bir xil fayl = idempotent, jim OK). Tavsiya: `YYYYMMDDNN` |
| `release_id` | string | ha | odam o'qiydigan nom (`2026.12.01-1`) |
| `created_at` | ts ms | ha | manifest yaratilgan vaqt |
| `git` | `{commit, dirty, ref?}` | ha | `commit` 40 hex; `dirty = true` prod'da TAQIQ |
| `build_id` | string | ha | CI pipeline (`gl-123456`) yoki `local-<ts>` |
| `entries` | massiv 1..64 | ha | §3.2 |
| `blocked` | massiv | yo'q | `[{platform, version, reason}]`: import shu versiyalarni `blocked_versions` ga **qo'shadi** (orqaga qaytarish, RELEASE.md §8) |
| `notes` | `{uz\|oz\|ru\|en\|kp: [qator...]}` | yo'q | o'zgarishlar matni (siyosat qatorlariga ko'chiriladi) |
| `kc_v2` | `dk-kcert-2` | `docs_v2` bo'lsa ha | `docs_v2` ni imzolagan v2 `rel` kalitining sertifikati |
| `sig` | b64u 86 | ha | §1 |

### 3.2. Yozuv (`entries[]`)

| Maydon | Ma'nosi | Serverda qayerga |
|---|---|---|
| `platform` | `windows` \| `linux` \| `macos` | siyosat qatori `os` |
| `arch` | `x64` \| `arm64` | `arch` |
| `os_family` | `windows`, `debian` (.deb: Ubuntu/Debian/Kali), `rhel` (.rpm: RHEL/Rocky/Alma), `linux` (yalang binar), `macos` | ma'lumot |
| `distros` | siyosat qatorlari: Windows/macOS `["*"]`, .deb `["*","debian","kali","ubuntu"]` (`*` = distro aniqlanmagan, server qatori distro="*"), .rpm `["rhel"]` | `distro` (PROTOCOL §4.3) |
| `channel` | `pilot` \| `stable` | `channel` |
| `flavor` | `prod` \| `lan` \| `local` \| `demo` (LAN/local = http bazali dev build; demo = https demo domen, qat'iy TLS, dev kalit kanali; hammasi **faqat `env = dev`**) | prod serverda faqat `prod` |
| `version` | semver | `latest` |
| `min_version` | semver yoki `null` | `null` = o'zgartirmaydi; qiymat faqat **oshiradi** (import hech qachon pasaytirmaydi) |
| `recommended_version` | semver | faqat oshiradi |
| `kind` | `msi`, `deb`, `rpm`, `bin`, `pkg`, `dmg` | |
| `file`, `size`, `sha256` | foydalanuvchi yuklaydigan fayl | `url = https://<desktop.download.host>/<yo'l>/<file>`, `sha256`, `size` |
| `bin_name`, `bin_sha256`, `bin_size` | **o'rnatilgan** bajariladigan fayl (Windows `ObOvoz.exe`, Linux `/usr/bin/ob-companion`) | `desktop_release_bins (os, version, sha256)` = TAMPER `bin_unknown` tekshiruvi |
| `signer` | `{type, value}`: `authenticode` = leaf sertifikat DER SHA-256 (64 hex, `desktop.tamper.signers` bilan bir xil), `gpg` = v4 barmoq izi (40 hex), `apple_team` = Team ID (10), `none` = imzosiz (`value = null`, faqat dev) | §6.3 |
| `built_at` | ts ms yoki `null` | ma'lumot |
| `docs_v2` | ixtiyoriy: har `distros` elementi uchun bitta `dk-release-2` (o'z `sig` i bilan) | `update/check` javobi |

## 4. Sxemadan tashqari qoidalar (SHART; `lib/manifest.mjs semanticErrors`, `tools/check_manifest.py rules`)

1. `kid` turi (prod/dev) = `env`.
2. `env = prod`: `git.dirty = false`; har yozuv `flavor = prod` va `signer.type != none`.
3. `platform` / `os_family` / `kind` / `distros` mosligi (yuqoridagi jadval); `signer.type` platformaga mos (Windows = authenticode, Linux = gpg, macOS = apple_team) yoki `none`.
4. `min_version <= recommended_version <= version` (`min_version` null bo'lmasa).
5. `(platform, arch, channel, flavor, kind)` va `file` takrorlanmaydi.
6. `blocked` dagi versiya shu manifestda chiqarilmaydi.
7. `docs_v2`: distrolar to'plami `distros` ga teng; har hujjat `platform, arch, channel, version, file, sha256, size` yozuvga teng, `signers` ichida yozuv imzolovchisi, kid prefiksi `env` ga mos (`ShokirjonMK` = prod, `MKdev` = dev), `kch == kch(kc_v2)`; `kc_v2.role = rel`.

## 5. Tekshiruv tartibi (server va `verify-manifest.mjs`, birinchi xato bilan to'xtash shart emas, lekin bitta xato = import yo'q)

1. Fayl <= 1 MiB; **qat'iy parse** (takror kalit, float, `-0`, butun son oralig'i: CRYPTO §2.1; PHP'da `json_decode` dan **oldin** profil tekshiruvi, CRYPTO §2.2).
2. `OB-CJ1(parse(fayl)) == fayl baytlari` (kanonik bo'lmagan fayl rad: bitta imzo = bitta bayt ketma-ketligi).
3. JSON Schema (`release-manifest.v1.schema.json`) + §4.
4. `kid` serverda pinlangan release kalitlaridan biri va kalit `env` i manifest `env` iga teng; prod server `dev` kalitni umuman yuklamaydi (preflight FAIL).
5. Ed25519 imzo (`M("ob.dk.release.manifest.v1", manifest sig'siz)`).
6. `seq` > oxirgi import (`env` bo'yicha); teng `seq` faqat bayt-bayt bir xil faylda (idempotent).
7. `docs_v2` bo'lsa: `kc_v2` ROOT zanjiri (CRYPTO-v2 §3.4: kanal, ROOT pin, rol `rel`, muddat, KRL) va har hujjat imzosi.
8. (ixtiyoriy, `--files`) server fayl omboridagi fayllar `size`/`sha256` ga mos.

## 6. Server buyrug'i `desktop:release:import` (asosiy sessiya uchun spetsifikatsiya)

### 6.1. Interfeys

```
php yii desktop:release:import <manifest-fayl>
    [--dry-run]                 # hech narsa yozmaydi, rejani chiqaradi (standart: yo'q)
    [--channel-only=pilot]      # faqat shu kanal yozuvlari
    [--apply-min]               # entries[].min_version ni ham qo'llash (standart: faqat latest/recommended/bins)
    [--add-signers]             # yangi imzolovchini desktop.tamper.signers ga qo'shish (loosen: superadmin + step-up)
    [--create-rows]             # yo'q siyosat qatorini yaratish (yangi platforma ochiladi = loosen: superadmin)
    [--files=<dir>]             # fayllarni xesh bo'yicha qayta tekshirish (5.8)
    [--actor=<admin login>]     # audit uchun (CLI'da majburiy)
```

Chiqish kodlari: `0` import qilindi (yoki idempotent), `1` tekshiruv xatosi (hech narsa yozilmagan), `2` noto'g'ri argument, `3` `seq` eski, `4` yozishda xato (tranzaksiya qaytarildi).

### 6.2. Nima yoziladi (bitta tranzaksiyada)

| Jadval / sozlama | Amal | Yo'nalish |
|---|---|---|
| `desktop_release_manifests` (yangi) | `id, env, seq, release_id, kid, sha256 (fayl), git_commit, build_id, created_at, imported_at, imported_by, raw (fayl baytlari)` | jurnal; `UNIQUE(env, seq)` |
| `desktop_release_bins` | har yozuv: `(os = platform, version, sha256 = bin_sha256, arch, flavor, manifest_id)` qo'shiladi (bor bo'lsa o'zgarishsiz) | qo'shish = yumshatish emas (PANEL-SETTINGS §14) |
| `desktop_versions` (siyosat qatorlari, PROTOCOL §4.3) | har yozuv va har `distros` elementi uchun qator `(os, arch, channel, distro)`: `latest = version`, `url`, `sha256`, `size`, `published_at = created_at`, `notes`; `recommended_version = max(eski, yangi)`; `--apply-min` bilan `min_version = max(eski, yangi)`; `force_update` o'zgarmaydi | faqat qattiqlashadi yoki `latest` yangilanadi; qator yo'q bo'lsa **yaratiladi** (bu yumshatish: yangi platforma ochiladi, shuning uchun yangi qator yaratish uchun `--create-rows` + superadmin) |
| `blocked_versions` | `blocked[]` qo'shiladi | qattiqlashtirish |
| `desktop.tamper.signers` | imzolovchi ro'yxatda bo'lmasa: **ogohlantirish** (standart) yoki `--add-signers` bilan qo'shish | qo'shish = loosen (superadmin + step-up + kritik audit) |
| `desktop_release_docs_v2` (yangi) | `docs_v2` va `kc_v2` o'zgarishsiz saqlanadi (`update/check` javobi uchun) | |
| audit | `desktop.release.import` (kritik), rejaning to'liq farqi | |

Hech qachon: `min_version` yoki `recommended_version` ni pasaytirish, `blocked_versions` dan olib tashlash, `desktop_release_bins` qatorini o'chirish (bekor qilish alohida panel amali), `flavor != prod` yozuvni prod serverga yozish.

### 6.3. Dry-run chiqishi (namuna)

```
manifest 2026.12.01-1 env=prod seq=2026120101 kid=dk-rel-2026 git=1a2b3c4d5e6f sha256=...
  + bins     windows 1.1.0 ObOvoz.exe       9f86d0...  (yangi)
  ~ policy   windows/x64/pilot/*            latest 1.0.1 -> 1.1.0, recommended 1.0.1 -> 1.1.0, min 1.0.0 (o'zgarmaydi)
  ! signer   authenticode 31db9c... desktop.tamper.signers da yo'q (--add-signers yoki panel)
  + blocked  windows 1.0.0 "CVE-..."
OK: 4 amal (dry-run, hech narsa yozilmadi)
```

### 6.4. Release kalitlarini pinlash

Standart (kodda, `DesktopLimits` uslubida): prod `dk-rel-<YYYY>` va zaxira `dk-rel-<YYYY>b` ochiq kalitlari (32 bayt b64u). Panel kaliti taklifi: `desktop.release.manifest_keys` (list, `kid:public_raw_b64u:env`, loosen = `grow`: qo'shish superadmin + step-up + kritik audit; kodda yo'q dev kalit prod serverda **umuman** qabul qilinmaydi). Ochiq kalitlar repoda `release/keys/*.pub.json` (faqat ochiq kalit; maxfiysi hech qachon).

## 7. Namuna

`release/examples/release-manifest.v1.example.json` (TEST kaliti `dk-rel-dev-test`, ochiq kaliti `examples/dk-rel-dev-test.pub.json`, seed = `SHA-256("ob-dk-rel-test|dk-rel-dev-test")`, **prodda ishonilmasin**). Tekshirish:

```
node desktop-app/release/verify-manifest.mjs desktop-app/release/examples/release-manifest.v1.example.json --pub desktop-app/release/examples/dk-rel-dev-test.pub.json
python -I desktop-app/release/tools/check_manifest.py desktop-app/release/examples/release-manifest.v1.example.json --pub desktop-app/release/examples/dk-rel-dev-test.pub.json
```

PHP implementatsiyasi uchun minimal test to'plami: namuna fayl OK; `"seq":1` -> `"seq":2` = `bad signature`; chiroyli (pretty) JSON = kanonik emas; takror kalit = parse xatosi; `env` almashtirilgan = kid/env xatosi. Hammasi `release/test/selftest.mjs` da bor.

## 8. Ochiq savollar

1. v1 `GET /version` `release_doc` (`dk-release-1`) ham oflayn kalit bilan imzolanadi, lekin unda panelda o'zgaradigan `min_version`/`force` bor: server buni oflayn kalitisiz qayta imzolay olmaydi. Taklif: v1 `release_doc` ni ham shu marosimda har yozuv uchun yaratib manifestga qo'shish (`docs_v1`) yoki v1 da `/version` ni faqat ma'lumot sifatida qoldirish (majburiylik WS `update_required` va `426` bilan). Qaror: spec egasi.
2. Yalang Linux binari (`ob-companion-linux-x86_64`) rasmiy tarqatiladimi? Hozir manifestga kirmaydi (`kind = bin` sxemada band).
3. macOS: `macos/dist/<pkg>.meta.json` (versiya, binar xeshi, Team ID) Mac build skriptida yozilishi kerak (`macos/` kodiga bu ishda tegilmadi).
