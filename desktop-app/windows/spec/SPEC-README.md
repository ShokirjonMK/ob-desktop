# OB desktop ilovasi: yagona protokol spetsifikatsiyasi (v1)

Sana: 2026-11-26. Holat: **v1 qoralama** (normativ matn; PoC-A natijalari bilan [T] belgili joylar tasdiqlanadi). Kim uchun: Windows (C#), macOS (Swift), Linux (Rust) ilovalari jamoalari va server (`src/Modules/Desktop`, PHP; WebSocket gateway). Asos: `desktop-app/docs/00..08`, mavjud server kodi (`DeviceRegistry`, `VotePaths`, `DeviceAttestController`, `vote-kernel Canonical/Domain`). `desktop-app/crates/` dagi Rust qoralamasi ko'rib chiqildi; farq bo'lsa **shu spetsifikatsiya ustun**.

## Indeks

| Fayl | Mazmuni |
|---|---|
| [PROTOCOL.md](PROTOCOL.md) | transport (TLS 1.3, pinning), endpointlar, WebSocket, ovoz oqimi, holat mashinalari, xato kodlari, rate limitlar |
| [LOCAL-PORT.md](LOCAL-PORT.md) | sayt <-> ilova `127.0.0.1` kanali, Origin/Host, LNA/PNA, Safari, `obvote://` |
| [INVENTORY.md](INVENTORY.md) | dk-inv-1, maydon sinflari, normalizatsiya, fingerprint, drift (hard/soft), klon |
| [CRYPTO.md](CRYPTO.md) | OB-CJ1 kanonik JSON, kalitlar (EK/AK/DSK/server), MakeCredential/ActivateCredential, Quote/Certify, reg_number, rotatsiya |
| [PANEL-SETTINGS.md](PANEL-SETTINGS.md) | barcha `desktop.*` sozlamalari (standart = eng qattiq) |
| [CONFORMANCE.md](CONFORMANCE.md) | vektor, sxema va 40 ta E2E tekshiruv |
| `schemas/` | JSON Schema 2020-12: `common`, `inventory`, `register`, `server-docs`, `vote-intent`, `ws-frames`, `site-and-device`, `error`, `local-port` |
| `test-vectors/` | `keys`, `canonical`, `normalization`, `fingerprint`, `drift`, `reg_number`, `credential`, `signatures`, `attestation`, `misc`, `errors` |
| `tools/gen_vectors.mjs` | referens generator (Node >= 20, qaramliksiz, deterministik) |
| `tools/check_vectors.py` | mustaqil tekshiruvchi (Python 3 + `cryptography`), sxemalar bilan |

## Asosiy qarorlar (qisqa)

1. **Transport**: HTTPS (TLS 1.3, SPKI pinlari: build'dagi >= 2 + imzolangan config faqat qo'shadi) bir martalik amallar uchun; **doimiy aloqa = WebSocket** `wss://gw.<domen>/api/desktop/v1/ws` (darhol uzilishni bilish, server push, grace 0). HTTPS heartbeat v1 da yo'q.
2. **Identifikatsiya**: TPM EK (RSA-2048) + ishlab chiqaruvchi CA zanjiri (panel allowlist), `device_id`/`reg_number` mavjud `DeviceRegistry` formulasi bilan (`OB-XXXX-XXXX-C`), trust `desktop_attested`. TPMsiz, VM, `apple_se`: rad.
3. **Imzo**: AK va DSK = RSA-2048 RSASSA-PKCS1-v1_5 / SHA-256 (DSK AK tomonidan `TPM2_Certify` qilingan); ovoz intent'i = DSK imzosi + AK quote. Server hujjatlari = Ed25519.
4. **Kanonik JSON**: OB-CJ1 = mavjud `Canonical::encode` ning qat'iy kichik to'plami; imzo `label || 0x00 || canonical`.
5. **Fingerprint**: 22 komponent, har biri `SHA-256(M("ob.dk.fp.v1", {c, v}))`; seriyalar mijozda kalitsiz domen-xesh (`ob-dk-h1`), serverda HMAC; hard drift = karantin, soft = flag, 24 soatda >3 soft = karantin, klon (`fp_hard` bir xil, EK boshqa) = ikkalasi karantin.
6. **Ovoz**: sayt -> server tekshiradi -> WS `vote_offer` (Ed25519) -> ilova oynasida tasdiq -> imzolangan intent + quote bir martalik URL'ga -> telefon 2FA -> mavjud `VotePaths` path -> mavjud vote endpointi; har bosqichda presence qayta tekshiriladi.

## Versiyalash qoidasi

- **Protokol versiyasi** `proto` (butun son; hozir `1`): `X-DK-Proto`, WS `hello.proto`, `register/begin.proto`, mahalliy kanal `proto`. Yo'llar `/api/desktop/v1/...`.
- **Orqaga mos o'zgarish (v1 ichida)**: server javobiga yangi ixtiyoriy maydon, yangi xato kodi (ilova noma'lum kodni `internal_error` kabi qayta urinishsiz ko'rsatadi), yangi WS server freymi (ilova noma'lum `t` ni e'tiborsiz qoldiradi; server noma'lum freym olsa 4400), yangi panel kaliti, yangi `invalid_values` emas (bu fingerprint'ni o'zgartiradi). Server **eski ilovadan** kelgan so'rovni v1 sxemasi bo'yicha qabul qilishda davom etadi.
- **Mos bo'lmagan o'zgarish = `proto 2`**: majburiy maydon qo'shish/olib tashlash, imzo qamrovi yoki yorliq, kanonik qoida, fingerprint formulasi/komponent ro'yxati/normalizatsiya ro'yxatlari (`ob-dk-h2`, `ob.dk.fp.v2`), algoritm. Server o'tish davrida ikkala versiyani parallel qo'llaydi (`/api/desktop/v2/...`), eski versiya `desktop.app.min_version` bilan yopiladi.
- **Vektorlar**: vektor fayli faqat qo'shiladi; mavjud qiymat o'zgarsa bu xato tuzatish (spetsifikatsiya matni avval) yoki yangi proto. `node tools/gen_vectors.mjs --check` CI'da.
- **Hujjat versiyasi**: har normativ o'zgarish shu README'dagi o'zgarishlar ro'yxatiga sana bilan yoziladi.

## Ishlatish

```
node desktop-app/spec/tools/gen_vectors.mjs           # vektorlarni yozadi (deterministik)
node desktop-app/spec/tools/gen_vectors.mjs --check   # o'zgarish yo'qligini tekshiradi (CI)
python -I desktop-app/spec/tools/check_vectors.py     # mustaqil tekshiruv + sxemalar
```

## Ochiq savollar (egasi / PoC)

1. **macOS**: `apple_se` (Secure Enclave + App Attest) qabul qilinadimi va qaysi trust bilan? v1 da rad; sxemada joy bor.
2. **Pluton / `MSFT`**: Hyper-V vTPM va Microsoft Pluton bir xil ishlab chiqaruvchi ID'si (`MSFT`): Pluton'li yangi noutbuklar hozir rad bo'ladi. Ajratish usuli (EK sertifikati ildizi bo'yicha) PoC'da.
3. **ARM64** (Snapdragon): standart `desktop.arch.allowed = x64`; EK sertifikati qamrovi o'lchanmagan.
4. **Intel/AMD EK sertifikat xizmati** URL formulasi va hostlari PoC-A da tasdiqlanadi; `desktop.ek.roots` ro'yxati ishga tushirishdan oldin to'ldirilishi shart (bo'sh = hech kim o'tmaydi).
5. **WebSocket bloklangan tarmoqlar** (korporativ proksi, TLS inspeksiya): pinning sababli ishlamaydi; HTTP long-poll zaxirasi v1.1 da kerakmi?
6. **Bir hisobga nechta kompyuter**: standart 1 (eng qattiq); uy + ish holati uchun 2 kerakmi?
7. **Windows 11 minimal build**: standart 22631 (23H2); faqat Microsoft qo'llab-quvvatlayotgan buildlar (24H2+) bo'lsinmi?
8. **Inventar V1/V2** (xom seriyalarni shifrlab saqlash): v1 = V1 (faqat xesh); V2 yurist tasdig'i bilan.
9. **Har heartbeat imzosi** (standart): 2 mln qurilmada RSA tekshiruv yuki va fTPM tezligi PoC'da o'lchanadi; kerak bo'lsa `desktop.hb.sign_every` paneldan.
10. **Kod o'zgarishlari** (bu ish doirasidan tashqari): `vote.registry.computer_vote` standarti `desktop_app_required`, `vote.registry.hard.desktop` yangi ro'yxati, `LimitRules` ga yangi formatlar, `desktop_keys`/`desktop_pairings`/`desktop_downloads`/`desktop_offers` jadvallari.

## O'zgarishlar

- 2026-11-26: v1 qoralama (birinchi to'liq nashr).
