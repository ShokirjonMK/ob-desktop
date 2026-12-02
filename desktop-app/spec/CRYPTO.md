# CRYPTO: kanonik JSON, kalitlar, imzolar, TPM attestatsiyasi (protokol v1)

Sana: 2026-11-26 (yangilangan 2026-11-27 (5): xavfsizlik auditi, AK faqat SHA-256, v2 ko'rsatkichlari). Holat: **v1 qoralama, normativ**. Protokol **v2** kriptografiyasi (kalit ierarxiyasi, sessiya qatlami, imzolangan vaqt, intent v2, release-2) alohida: [CRYPTO-v2.md](CRYPTO-v2.md); v1 o'tish davrida parallel ishlaydi (`desktop.protocol.min_version` standarti 1). Bu hujjat va `tools/gen_vectors.mjs` bir-birining aksi: matn asosiy, skript uning bajariladigan shakli, `test-vectors/*.json` natija. Ikkinchi, mustaqil tekshiruvchi: `tools/check_vectors.py`.

Belgilar: **SHART** = majburiy (MUST), **TAQIQ** = mumkin emas (MUST NOT), **TAVSIYA** = kuchli tavsiya (SHOULD). [T] = PoC'da tasdiqlanadigan taxmin. Barcha xeshlar SHA-256, hex har doim kichik harf, base64 har doim **base64url, paddingsiz** (RFC 4648 §5).

## 1. Qisqa xulosa (qarorlar)

| Masala | Qaror | Sabab (qisqa) |
|---|---|---|
| Kanonik JSON | **OB-CJ1** = mavjud `Ob\VoteKernel\Canonical::encode` ning qat'iy kichik to'plami (§2) | Server allaqachon shu qoidani imzolar uchun ishlatadi; qat'iy kichik to'plamda PHP, C#, Swift, Rust bir xil baytlarni oson beradi |
| Domen ajratish | `label || 0x00 || canonical(doc)` (`Domain::message` bilan bir xil) | Bir turdagi imzo boshqa tur sifatida qayta ishlatilmaydi |
| Qurilma identifikatori | **TPM EK** (RSA-2048, EK sertifikati ishlab chiqaruvchi CA'ga zanjir) | Yagona "deyarli o'zgarmas" parametr (07 A.4) |
| Attestatsiya kaliti (AK) | **RSA-2048, restricted signing, RSASSA-PKCS1-v1_5 / SHA-256** (yagona sxema, SHA-1 istisnosi yo'q: §5.3) | xom TPM2 (Windows TBS, Linux tpm2-tss) va TSS.MSR'da universal; deterministik imzo (§4.1) |
| Ilova imzo kaliti (DSK) | **RSA-2048, non-restricted signing, RS256**, AK tomonidan `TPM2_Certify` bilan tasdiqlangan | Restricted AK tashqi ma'lumotni to'g'ridan-to'g'ri imzolay olmaydi (§4.2) |
| Server hujjatlari (config, revoke, offer) | **Ed25519** (`kid` bilan), alohida offline **release** kaliti | `vote-kernel` `Ed25519Signer` bilan bir oila; deterministik |
| reg_number | Mavjud `DeviceRegistry::regNumberOf` (server kaliti bilan, `OB-XXXX-XXXX-C`) | Mobil registr bilan bir xil format; mijoz faqat formatni tekshiradi |
| ECC P-256 | v1 da **ishlatilmaydi**; `es256` nomi zaxira, panel `desktop.crypto.allow_es256 = false` | ECC EK sertifikati barcha TPM'larda yo'q; PCP ECC AIK qo'llab-quvvatlashi bir xil emas [T] |

## 2. Kanonik JSON: OB-CJ1

### 2.1. Qoidalar (SHART)

Imzolanadigan yoki xeshlanadigan har bir JSON hujjat quyidagi profilga mos bo'lishi SHART. Tekshiruvchi tomon **avval qat'iy parse qiladi, keyin profilni tekshiradi, keyin kanonik baytlarni quradi, keyin imzoni tekshiradi**. Kelgan xom tana (raw body) hech qachon imzolanmaydi/xeshlanmaydi (HTTP so'rov imzosidagi `b` bundan mustasno, §8.3).

| # | Qoida | Buzilsa (xato kodi vektorlarda) |
|---|---|---|
| 1 | Qiymat turlari: `null`, `true`, `false`, butun son, satr, massiv, obyekt. **Float yo'q**: `1.5`, `1.0`, `1e3` rad | `float` |
| 2 | Butun son oralig'i: `[-(2^53-1), 2^53-1]`; `-0` rad; JSON tokeni kasr/eksponentsiz bo'lishi shart | `int_range`, `neg_zero` |
| 3 | Obyekt kaliti `^[a-z][a-z0-9_]{0,63}$` (ASCII snake_case). Takror kalit rad | `bad_key`, `dup_key` |
| 4 | **Bo'sh obyekt `{}` rad** (PHP `[]` va `{}` ni ajratmaydi; noaniqlik yo'q bo'lishi uchun) | `empty_object` |
| 5 | Satr: to'g'ri UTF-8/Unicode (yolg'iz surrogat yo'q); U+0000..U+001F, U+007F, U+2028, U+2029 **taqiq** | `bad_unicode`, `bad_char` |
| 6 | Ichma-ich chuqurlik: ildiz konteyner = 1, maksimum 16 | `too_deep` |
| 7 | Chiqish: bo'shliqsiz; obyekt kalitlari **bayt tartibida** o'sish bo'yicha (kalitlar ASCII, shuning uchun oddiy satr solishtirish); massiv tartibi saqlanadi | |
| 8 | Satr chiqishi: `"` -> `\"`, `\` -> `\\`; **boshqa hech narsa escape qilinmaydi** (`/` va ASCII'dan tashqari belgilar xom UTF-8) | |
| 9 | Son chiqishi: o'nlik, minimal (`0`, `-17`, oldida nol yo'q) | |

Kirishdagi JSON matnida `\uXXXX`, `\/` kabi escape'lar bo'lishi mumkin (parse qilinadi), chiqishda ular xom belgiga aylanadi (vektor `unicode_raw_utf8`, `slash_not_escaped`).

### 2.2. Mavjud server qoidasi bilan mosligi

`packages/vote-kernel/src/Canonical.php`: kalitlar `ksort(SORT_STRING)` (bayt tartibi), `JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES`, float rad. OB-CJ1 ga mos har bir hujjat uchun `Canonical::encode()` **aynan bir xil baytlarni** beradi, chunki: (a) taqiqlangan belgilar (C0, U+2028/2029) yo'q, shuning uchun PHP'ning `\u001f`/` ` escape'lari ishga tushmaydi; (b) kalitlar raqamli satr emas (PHP massiv kalitini int'ga aylantirmaydi); (c) bo'sh obyekt yo'q. Server (`src/Modules/Desktop`) qo'shimcha ravishda §2.1 tekshiruvlarini **parse paytida** bajarishi SHART (PHP `json_decode` takror kalitni jim yutadi va `1.0` ni float qiladi: profil tekshiruvi `Canonical`dan oldin).

### 2.3. Tillar bo'yicha eslatma

- **C#**: `System.Text.Json` `Utf8JsonWriter` sukut bo'yicha `+`, `<`, `>`, `&`, ASCII'dan tashqari belgilarni escape qiladi: kanonik yozuvchini o'zingiz yozing (8-qoida). Parse uchun `JsonDocument` takror kalitni aniqlamaydi: tokenlar bo'yicha o'qib, `HashSet` bilan tekshiring; sonlarni `JsonTokenType.Number` + `TryGetInt64` + xom tokenda `.`/`e` yo'qligi bilan.
- **Swift**: `JSONSerialization`/`JSONEncoder` `/` ni escape qiladi va `sortedKeys` Unicode tartibida: o'z yozuvchingiz SHART.
- **Rust**: `serde_json::Value` takror kalitni oxirgisi bilan almashtiradi: qat'iy parse uchun `serde_json::Deserializer` + `RawValue` yoki o'z parser. `desktop-app/crates/ob-core/src/canonical.rs` qoralamasi 1, 3 (qisman), 7-qoidalarni bajaradi, lekin 2 (oraliq), 3 (kalit naqshi), 4, 5, 6 va 8 (`serde_json::to_string` boshqaruv belgilarini escape qiladi) ni qo'shish kerak.

### 2.4. Domen ajratilgan xabar

```
M(label, doc) = UTF8(label) || 0x00 || UTF8(OB-CJ1(doc))
```

Imzo bitta obyekt ichida `sig` a'zosi bilan yuboriladi: **imzo `sig` olib tashlangan obyekt ustida hisoblanadi** (ichma-ich hujjat bo'lsa, o'sha hujjatning o'z `sig`i). Yorliqlar (yangi yorliq = yangi versiya):

| Yorliq | Kim imzolaydi | Algoritm | Hujjat |
|---|---|---|---|
| `ob.dk.req.v1` | ilova (DSK) | RS256 | HTTP so'rov (§8.3) |
| `ob.dk.ws.hello.v1` | ilova (DSK) | RS256 | WS `hello` |
| `ob.dk.hb.v1` | ilova (DSK) | RS256 | WS `hb` |
| `ob.dk.link.v1` | ilova (DSK) | RS256 | mahalliy port `link_result` (`{device_id, ch, ts}`, LOCAL-PORT §5) |
| `ob.dk.link.claim.v1` | ilova (DSK) (+ macOS App Attest assertion) | RS256 | WS `link_claim` (`{link_id, challenge, reg, ts}`, PROTOCOL §4.4; 2026-11-27 (4): yangi freym uchun yangi yorliq, mavjudlari o'zgarmagan) |
| `ob.dk.vote.v1` | ilova (DSK) + AK quote | RS256 + TPM2_Quote | vote intent |
| `ob.dk.reg.v1` | AK (quote qualifyingData) | TPM2_Quote | ro'yxat bog'lovchisi |
| `ob.dk.certify.v1` | AK (certify qualifyingData) | TPM2_Certify | DSK isboti |
| `ob.dk.fp.v1` | hech kim (faqat xesh) | SHA-256 | fingerprint komponentlari |
| `ob.dk.config.v1` | server | Ed25519 | sozlamalar |
| `ob.dk.revoke.v1` | server | Ed25519 | bekor qilish |
| `ob.dk.offer.v1` | server | Ed25519 | ovoz taklifi |
| `ob.dk.release.v1` | release kaliti (offline) | Ed25519 | versiya manifesti |
| `ob.dk.release.manifest.v1` | release kaliti (offline) | Ed25519 | reliz manifesti (`dk-release-manifest-1`, `desktop-app/release/MANIFEST-FORMAT.md`; serverga `desktop:release:import`) |

Vektorlar: `test-vectors/canonical.json` (27 holat: 12 ijobiy, 15 xato), `signatures.json` (`message_hex` maydoni M ning o'zi).

**v2 yorliqlari** (2026-11-27 (5)): `ShokirjonMK/ob-desktop/v2/<nom>` (prod) va `MKdev/ob-desktop/v2/<nom>` (dev), ro'yxat CRYPTO-v2 §4. Yuqoridagi `ob.dk.*.v1` yorliqlari v1 da o'zgarmaydi; v2 sessiyada ham `ob.dk.reg.v1`, `ob.dk.certify.v1` (TPM) va `ob.dk.link.claim.v1` saqlanadi.

## 3. Kodlash qoidalari

| Narsa | Qoida |
|---|---|
| base64url | paddingsiz; decoder `=`, `+`, `/`, bo'shliqni **rad etadi** (qat'iy; Rust qoralamasidagi "tolerant" decode protokolda TAQIQ) |
| hex | kichik harf; xeshlar 64 belgi; `device_id` 32 belgi |
| vaqt | `ts` = Unix ms, butun son; server vaqti `server_time` |
| nonce | server: 32 bayt (43 belgi b64u); mijoz: 16 bayt (22 belgi); token: 24 bayt (32 belgi) |
| TPM tuzilmalari | big-endian, TPM 2.0 Part 2 bo'yicha; `TPM2B_*` uzunlik prefiksi bilan faqat hujjatda shunday deyilgan joyda |

## 4. Kalitlar ierarxiyasi

| Kalit | Algoritm | Qayerda | Kim tekshiradi | Umr | Vazifa |
|---|---|---|---|---|---|
| **EK** (endorsement) | RSA-2048, TCG EK profili L-1 shabloni (decrypt, restricted, AES-128-CFB, policy `8371...69AA`) | TPM (ishlab chiqaruvchi) | server: sertifikat zanjiri | TPM umri | **identifikatsiya**: `ek_hash = SHA-256(EK SPKI DER)` |
| **AK** (attestation) | RSA-2048 restricted sign, RSASSA-SHA256 (faqat) | TPM, ilova yaratadi (Windows: TBS orqali xom `TPM2_Create`, SRK `0x81000001` ostida; Linux: tpm2-tss) | server: MakeCredential/ActivateCredential bilan EK'ga bog'laydi | qayta ro'yxatgacha | Quote, Certify |
| **DSK** (device signing) | RSA-2048 non-restricted sign, RS256 | TPM (eksport qilinmaydi) | server: AK Certify | rotatsiya (§10) | so'rov, hello, hb, intent imzosi |
| **dk-srv** (server) | Ed25519 | server HSM/KMS | ilova: build'dagi pin + config `next_keys` | 1 yil, rotatsiya | config, revoke, offer |
| **dk-rel** (release) | Ed25519 | **offline**, ikki kishilik | ilova: build'dagi 2 pin | uzoq | versiya manifesti |
| **K_device** | HMAC-SHA256 kaliti (`Encrypter::hmac(..., 'device')`) | server | faqat server | **o'zgarmas** | `device_id`, `reg_number`, snapshot HMAC |
| TLS | server sertifikati | gateway | ilova: SPKI pin | CA siyosati | transport |
| **ROOT** (v2) | Ed25519 | **offline** (`ShokirjonMK-root-<YYYY>`, zaxira `...b`; dev `MKdev-root-<YYYY>`) | ilova: build'dagi pin | 3-5 yil | faqat `kcert`, `krl` (CRYPTO-v2 §3) |
| **ONLINE `srv`** (v2) | Ed25519 | server (`ShokirjonMK-srv-<YYYYMMDD>`) | ilova: `kcert` ROOT bilan | 14 kun (<= 30) | v2 config, revoke, offer, `/time`, WS challenge, REST javobi |
| **RELEASE `rel`** (v2) | Ed25519 | **offline** (`ShokirjonMK-rel-<YYYY>`) | ilova: `kcert` ROOT bilan + imzolovchi pini | <= 400 kun | `dk-release-2` |
| **UPDATE `upd`** (v2, ixtiyoriy) | Ed25519 | server (`ShokirjonMK-upd-<YYYYMMDD>`) | ilova: `kcert` | <= 30 kun | `dk-rollout-2` |

Test kalitlari: `test-vectors/keys.json` (ochiq yorliqlardan deterministik; **production'da ishonilmasin**).

### 4.1. Nega RSA-2048 + RSASSA-PKCS1-v1_5 (AK va DSK)

1. **EK sertifikati**: RSA EK sertifikati (NV `0x01C00002`) amalda barcha TPM 2.0 da bor; ECC EK sertifikati (`0x01C0000A`) hamma joyda emas [T: PoC-A statistikasi]. MakeCredential uchun EK ning o'zi RSA bo'lgani yetarli, lekin bitta algoritm oilasi kodni kamaytiradi.
2. **Windows**: ilova TPM'ga TBS (`Tbsip_Submit_Command`) orqali xom TPM2 buyruqlarini yuboradi: AK va DSK `TPM2_Create` bilan Windows SRK `0x81000001` (yo'q bo'lsa standart SRK shablonidan `CreatePrimary(OWNER)`) ostida yaratiladi, RSA-2048, AK restricted RSASSA-SHA256 (haqiqiy Intel PTT'da tasdiqlangan, 2026-11-27). PCP AIK yo'li (SHA-1 sxemali) **ishlatilmaydi** (§5.3). Linux `tpm2-tss` va C# `TSS.MSR` xuddi shu shablonni qo'llaydi.
3. **Deterministik**: PKCS#1 v1.5 imzosi deterministik, shuning uchun test vektorlari bayt-bayt takrorlanadi (ECDSA uchun RFC 6979 kerak bo'lardi, TPM esa tasodifiy k ishlatadi).
4. **PSS tuzog'i**: TPM spetsifikatsiyasi revizyalari RSAPSS tuz uzunligini turlicha belgilagan (hash uzunligi vs maksimal), tekshiruvchi ikkalasini qabul qilishga majbur bo'ladi: v1 da PSS TAQIQ.
5. **Narx**: RSA-2048 tekshiruvi ~20-50 mks/yadro; 2 mln qurilma x har 15 s imzolangan heartbeat = ~133 ming tekshiruv/s = bir necha yadro: qabul qilinadi.

### 4.2. Nega alohida DSK

AK `restricted` (TPM o'zi yaratgan tuzilmalarni imzolaydi): tashqi ma'lumotni imzolash uchun `TPM2_Hash` chiptasi kerak. Standart yo'l (Windows: TBS orqali xom `TPM2_Certify`; Linux `tpm2_certify` / `Esys_Certify`; TSS.MSR `Certify`): oddiy imzo kaliti (DSK) TPM ichida yaratiladi va AK uni `TPM2_Certify` bilan tasdiqlaydi. Ovoz intent'i bundan tashqari **AK quote** bilan ham bog'lanadi (§6.5): "AK bilan imzolash" talabi shu bilan bajariladi.

### 4.3. EK sertifikati: manbalar va tekshiruv

**Kim oladi**: ilova o'zida borini yuboradi (`ek_certs`, `ek_cert_source`): Windows `Get-TpmEndorsementKeyInfo` / TBS NV o'qish (`0x01C00002`) / Windows EK sertifikat ombori; Linux `tpm2_nvread 0x01C00002` (`tpm2_getekcertificate`). Agar **leaf yo'q bo'lsa** (Intel PTT va ba'zi fTPM'larda NV bo'sh), **sertifikatni SERVER oladi**: ishlab chiqaruvchi xizmati URL'ini EK ochiq kalitidan **o'zi hisoblaydi** (Intel EK sertifikat xizmati; aniq formula tpm2-tools `tpm2_getekcertificate` va go-attestation'dagidek, PoC-A da tasdiqlanadi [T]) va faqat `desktop.ek.fetch_hosts` dagi hostlarga boradi. Oraliq sertifikatlar AIA orqali ham faqat shu hostlardan. Server **mijoz bergan URL'ga hech qachon bormaydi**; natija kesh (EK xeshi bo'yicha, 30 kun). Sabab: zanjir baribir server tomonda tekshiriladi, lekin tarmoq so'rovini mijoz boshqarmasligi kerak (SSRF, kuzatuv).

**Tekshiruv tartibi (server, SHART, birinchi xato bilan to'xtaydi)**:

1. `ek_pub` TPMT_PUBLIC ni parse qil: `type=RSA`, `nameAlg=SHA256`, atributlar §5.1 qoidasiga mos, `authPolicy` = EK policy, `symmetric = AES-128-CFB`, `scheme = NULL`, `keyBits = 2048`, `exponent ∈ {0, 65537}`. Aks holda `ek_invalid`.
2. Leaf sertifikat SPKI modulus = `ek_pub.unique` va eksponent mos. Aks holda `ek_invalid`.
3. Zanjirni qur: leaf -> oraliqlar -> ildiz; ildizning `SHA-256(DER)` qiymati `desktop.ek.roots` da bo'lishi SHART. Imzolar RFC 5280 bo'yicha (RSA/ECDSA ruxsat), oraliqlarda `basicConstraints cA=TRUE`. Aks holda `tpm_untrusted`.
4. Ishlab chiqaruvchi: leaf `subjectAltName` dagi `tcg-at-tpmManufacturer` (OID 2.23.133.2.1, masalan `id:49465800`) -> 4 belgili ID; u `desktop.ek.manufacturers` da va ilova yuborgan `tpm_info.manufacturer` bilan bir xil bo'lishi SHART. Aks holda `tpm_untrusted`.
5. Muddat: `desktop.ek.expiry = strict` da butun zanjir hozir amal qilishi shart; `ignore_leaf` da faqat leaf muddati e'tiborsiz (ayrim EK sertifikatlari g'alati muddatli [T]).
6. Bekor qilish: `desktop.ek.crl = require` da har oraliq/leaf uchun CRL (faqat ruxsat etilgan hostlardan, kesh 24 soat); CRL olinmasa `ek_cert_missing` (retry), bekor qilingan bo'lsa `tpm_untrusted`.

Ruxsat etilgan ishlab chiqaruvchilar (standart): `IFX` (Infineon), `STM` (STMicro), `NTC` (Nuvoton), `INTC` (Intel PTT), `AMD` (AMD fTPM). **Kiritilmaganlar** (rad): `MSFT` (Hyper-V vTPM **va** Pluton bir xil ID ishlatadi: ajratish usuli ochiq savol), `IBM`/`SW` (swtpm), `GOOG`, `AMZN` va boshqa bulut vTPM'lari, `QCOM` (ARM64 PoC'dan keyin).

## 5. TPM tuzilmalari

### 5.1. TPMT_PUBLIC va atributlar

Server ilova yuborgan TPMT_PUBLIC'ni (TPM2B prefiksisiz) parse qiladi va **kalit nomini o'zi hisoblaydi**: `Name = 0x000B || SHA-256(TPMT_PUBLIC)`.

| Kalit | Kutilgan `objectAttributes` | SHART (required) | TAQIQ (forbidden) | Sxema |
|---|---|---|---|---|
| EK | `0x000300B2` | fixedTPM, fixedParent, sensitiveDataOrigin, adminWithPolicy, restricted, decrypt (`0x000300B2`) | sign, userWithAuth (`0x00040040`) | symmetric AES-128-CFB, scheme NULL |
| AK | `0x00050072` | fixedTPM, fixedParent, sensitiveDataOrigin, restricted, sign (`0x00050032`) | decrypt (`0x00020000`) | **faqat** RSASSA + SHA256 (§5.3; boshqasi `ak_invalid`) |
| DSK | `0x00040072` | fixedTPM, fixedParent, sensitiveDataOrigin, sign (`0x00040032`) | decrypt, restricted (`0x00030000`) | RSASSA + SHA256 yoki NULL |

Qolgan bitlar (`noDA`, `userWithAuth` AK/DSK da, `stClear`) "farqi yo'q": Windows xom TPM2 kalitlari `userWithAuth + noDA` bilan (AK `0x00050472`, DSK `0x00040472`). Barcha kalitlar: `nameAlg = SHA256`, `keyBits = 2048`, `exponent ∈ {0, 65537}`. Vektorlar: `keys.json` (`tpma`, `attr_rules`, har kalit uchun `tpmt_public_b64u`, `tpm_name_hex`).

### 5.2. TPMS_ATTEST

`magic (u32 = 0xFF544347) | type (u16) | qualifiedSigner (TPM2B_NAME) | extraData (TPM2B_DATA) | clock (u64) | resetCount (u32) | restartCount (u32) | safe (u8) | firmwareVersion (u64) | attested`.
- Quote (`type = 0x8018`): `attested = TPML_PCR_SELECTION (count u32, {hash u16, sizeofSelect u8, bitmap}) | pcrDigest (TPM2B_DIGEST)`.
- Certify (`type = 0x8017`): `attested = name (TPM2B_NAME) | qualifiedName (TPM2B_NAME)`.

Simda: `attest` = TPMS_ATTEST baytlari (TPM2B prefiksisiz), `sig` = xom RSA imzosi (256 bayt; `TPMT_SIGNATURE` dan ajratib olinadi). Imzo `RSASSA-PKCS1-v1_5(SHA-256(attest))`, ya'ni oddiy RS256 tekshiruvi `attest` baytlari ustida (AK sxemasi faqat SHA-256: §5.3). `qualifiedSigner` tekshirilmaydi (ota kalitga bog'liq, vendorlar turlicha).

### 5.3. AK imzo xeshi: faqat SHA-256 (2026-11-27 (5); Windows PCP SHA-1 istisnosi olib tashlandi)

Qaror: AK sxemasi **RSASSA + SHA-256, boshqa variant yo'q**. Quote va Certify imzosi `RSASSA-PKCS1-v1_5(SHA-256(attest))`, Quote `pcrDigest = SHA-256(PCR...)` (32 bayt). Sabab: Windows ilovasi endi PCP AIK (`NCryptCreatePersistedKey` + `PCP_KEY_USAGE_POLICY = AIK`, sxemasi majburan RSASSA + SHA-1) o'rniga TBS orqali **xom TPM2** yo'lidan foydalanadi va SHA-256 AK yaratadi; bu haqiqiy Intel PTT (INTC, Windows 11) da ro'yxat, Certify va Quote bilan tasdiqlangan.

1. **Windows shabloni** (SHART): ota kalit Windows SRK `0x81000001` (restricted decrypt RSA bo'lsa; aks holda standart RSA-2048 SRK shablonidan `CreatePrimary(TPM_RH_OWNER)`); AK = `TPM2_Create`: `type = RSA`, `nameAlg = SHA256`, `objectAttributes = 0x00050472` (§5.1 talablari + `userWithAuth` + `noDA`), `authPolicy` bo'sh, `symmetric = NULL`, `scheme = RSASSA`, `scheme.details.hashAlg = SHA256`, `keyBits = 2048`, `exponent = 0`. Kalitning ochiq va yopiq qismi (TPM2B_PRIVATE, SRK bilan TPM ichida shifrlangan) diskda saqlanadi (DPAPI bilan o'ralgan), har foydalanishda `TPM2_Load`. DSK xuddi shunday, `0x00040472`, restricted emas. Linux (tpm2-tss) va macOS uchun ham sxema bir xil.
2. Ilova `TPM2_Quote` / `TPM2_Certify` ga `inScheme = TPM_ALG_NULL` (kalit sxemasi) yoki aniq `RSASSA/SHA256` beradi; ikkalasi bir xil natija.
3. **Server** (SHART): `register/begin` da `ak_pub` (TPMT_PUBLIC) ni parse qiladi; `scheme != RSASSA` yoki `scheme.details.hashAlg != SHA256` (masalan PCP AIK `RSASSA + SHA1`, `0x0014 0x0004`), `NULL` sxema, RSAPSS, atributlar §5.1 ga mos emas yoki `keyBits != 2048` bo'lsa **`422 ak_invalid`** (mavjud kod). Imzo va `pcrDigest` faqat SHA-256 bilan tekshiriladi; SHA-1 kod yo'li (`OPENSSL_ALGO_SHA1`, 20 baytli digest) TAQIQ.
4. Panelda AK xeshi uchun sozlama **yo'q** (algoritm protokol invarianti, PANEL-SETTINGS §1-5): `desktop.ak.sig_hashes` olib tashlandi; server kodida qolgan bo'lsa yagona ruxsat etilgan qiymat `sha256`.
5. Eski reja (audit 04 P0-1 va ilova W-1 "SHA-1 AK yo'li") **bekor**: SHA-1 AK bilan ro'yxatdan o'tgan qurilma prodda yo'q (v1 hali prodda emas); dev/test serverda shunday yozuv bo'lsa qurilma qayta ro'yxatdan o'tadi (yangi SHA-256 AK, o'sha EK -> o'sha `device_id`, CRYPTO §10).
6. Vektorlar: `keys.json -> ak_scheme_cases` (test AK va Windows xom TPM2 shabloni `ok`; PCP AIK SHA-1, NULL, RSAPSS, `decrypt`, restricted emas -> `ak_invalid` + sabab), CONFORMANCE V09 va E-AK-1. Mavjud attestatsiya vektorlari (SHA-256) o'zgarmagan.

## 6. Ro'yxatdan o'tish kriptografiyasi

### 6.1. MakeCredential (server)

Kirish: EK ochiq kaliti (RSA-2048, nameAlg SHA-256, AES-128-CFB), AK nomi `akName`, server tanlagan `secret` (32 tasodifiy bayt, bir martalik). Server har ro'yxatda yangi tasodifiy `seed` (32 bayt) va OAEP seed oladi (vektorlarda qat'iy qiymatlar).

```
encSeed        = RSAES-OAEP-ENCRYPT(EKpub, seed, hash = SHA-256, MGF1-SHA-256, label = "IDENTITY\0")   // label NUL bilan, 9 bayt
symKey         = KDFa(SHA-256, seed, "STORAGE",   contextU = akName, contextV = "", 128)
encIdentity    = AES-128-CFB(key = symKey, IV = 0^16, plaintext = u16(len(secret)) || secret)        // 34 bayt
hmacKey        = KDFa(SHA-256, seed, "INTEGRITY", "", "", 256)
outerHMAC      = HMAC-SHA-256(hmacKey, encIdentity || akName)
credential_blob  = TPM2B_ID_OBJECT       = u16(2 + 32 + len(encIdentity)) || u16(32) || outerHMAC || encIdentity
encrypted_secret = TPM2B_ENCRYPTED_SECRET = u16(256) || encSeed
```

`KDFa(hash, key, label, U, V, bits)` (TPM 2.0 Part 1 §11.4.10.2): `K(i) = HMAC(key, u32(i) || label || 0x00 || U || V || u32(bits))`, `i = 1, 2, ...`, natija birlashtirilib `bits/8` baytgacha kesiladi. Barcha oraliq qiymatlar `test-vectors/credential.json` -> `intermediate` da.

### 6.2. ActivateCredential (ilova)

TPM bajaradi: EK ga avtorizatsiya `PolicySecret(TPM_RH_ENDORSEMENT)` sessiyasi bilan (EK policy), AK ga uning o'z avtorizatsiyasi. Platformalar: Windows TBS orqali xom `TPM2_ActivateCredential` (AK xom TPM2 kaliti, §4.1) / TSS.MSR `ActivateCredential`; Linux `Esys_ActivateCredential` (`tpm2_activatecredential`). Natija `secret` (32 bayt) `register/finish` ga `secret` maydonida yuboriladi; server doimiy vaqtda solishtiradi. Boshqa kalit nomi bilan faollashtirish integrity xatosi beradi (vektor `negative`).

### 6.3. Quote tekshiruvi (server, SHART)

1. RS256 (SHA-256, §5.3): `attest` imzosi AK kaliti (`ak_pub`) bilan to'g'ri. Aks holda `quote_invalid / bad_signature`.
2. `magic = 0xFF544347`, `type = 0x8018`.
3. `extraData` = kutilgan qiymat (§6.5).
4. Bitta tanlov, bank SHA-256, PCR ro'yxati aynan `register/begin` da berilgan `pcrs` (standart `desktop.quote.pcrs = 0..7`).
5. `pcrDigest = SHA-256(PCR[i0] || PCR[i1] || ...)` ilova yuborgan `pcr_values` (o'sish tartibida) bo'yicha (32 bayt).
6. `(resetCount, restartCount, clock)` shu qurilma uchun oxirgi qabul qilingandan leksikografik **kichik emas**; kichik bo'lsa `quote_replay`.
7. PCR qiymatlari **signal**: PCR0 (firmware) o'zgarsa soft, PCR7 (Secure Boot siyosati) o'zgarsa signal; v1 da event log tahlil qilinmaydi.

Vektorlar: `attestation.json` -> `quotes` (2 ta to'g'ri, 5 ta noto'g'ri: nonce, PCR, magic, kalit, tur).

### 6.4. Certify tekshiruvi (server, SHART)

RS256 AK bilan (SHA-256); `type = 0x8017`; `extraData = SHA-256(M("ob.dk.certify.v1", {"reg_session", "nonce"}))`; `attested.name = Name(dsk.pub)`; DSK atributlari §5.1 ga mos. Vektorlar: `attestation.json` -> `certify`.

### 6.5. Bog'lovchi hujjatlar (qualifyingData)

| Qayerda | qualifyingData |
|---|---|
| ro'yxat quote | `SHA-256(M("ob.dk.reg.v1", {"reg_session", "nonce", "inv": hex(SHA-256(OB-CJ1(inventory))), "dsk_name": hex(Name(DSK)), "ak_name": hex(Name(AK))}))` |
| DSK certify | `SHA-256(M("ob.dk.certify.v1", {"reg_session", "nonce"}))` |
| ovoz quote | `SHA-256(M("ob.dk.vote.v1", intent_without_sig))` |

Natija: bitta quote inventarni, DSK ni va AK ni bir TPM'ga va shu sessiyaga bog'laydi; secret esa AK ni EK ga.

## 7. reg_number va device_id

```
ek_hash     = hex(SHA-256(EK SPKI DER))                       // RSA SPKI: rsaEncryption OID + NULL, RSAPublicKey{n, e}
fingerprint = hex(HMAC-SHA-256(K_device, "reg1|desktop|" + ek_hash))     // DeviceRegistry::fingerprint('desktop', ek_hash)
device_id   = fingerprint[0:32]                                // DeviceRegistry::idOf
x           = first 40 bits of HMAC-SHA-256(K_device, "regno|" + device_id)
sym[0..7]   = 5-bit groups of x, most significant first
reg_number  = "OB-" + B32[sym0..3] + "-" + B32[sym4..7] + "-" + B32[(Σ sym[i]·(i+1)) mod 32]
B32         = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"               // Crockford, I L O U yo'q
```

Bu aynan mavjud `DeviceRegistry::regNumberOf`. `K_device` faqat serverda: **ilova reg_number'ni hisoblay olmaydi**, faqat formatni va nazorat belgisini tekshiradi (`regNumberValid`, vektor `reg_number.json -> validity`). Bir EK = bir `device_id` = bir `reg_number` (idempotent). Ro'yxatga `register(channel = 'desktop', keyHash = ek_hash, publicKey = AK SPKI (base64), trust = 'desktop_attested', params = komponent digestlari)` bilan yoziladi (INVENTORY.md §7.4). `K_device` **rotatsiya qilinmaydi** (barcha id'lar o'zgarardi).

## 8. Imzolangan hujjatlar

### 8.1. Ilova -> server (RS256, DSK)

`hello`, `hb`, vote intent va har bir imzolangan HTTP so'rov. Tekshiruv: registrdagi `active` qurilmaning **joriy** DSK'si (`desktop_keys` jadvali, §10.1) bilan; yorliq to'g'ri; `ts` oynada; nonce bir martalik.

### 8.2. Server -> ilova (Ed25519)

`config_doc`, `revoke_doc`, `offer_doc` (`dk-srv` kaliti) va `release_doc` (`dk-rel` kaliti). Ilova: `kid` pinlangan to'plamda bo'lishi SHART (build'dagi + imzolangan config'dagi `next_keys`, `not_before` o'tgan); imzo noto'g'ri bo'lsa hujjat e'tiborsiz, hodisa jurnalga. `config.seq` monoton (2026-12-02 aniqlashtirish, vektor `config-seq.json`): kichik `seq` = rad (`stale_seq`); katta `seq` = qabul; **teng** `seq`: bayt-bayt bir xil = jim qabul, `settings` kanonik ko'rinishda bir xil va `issued_at` kattaroq = qabul (server har `GET /config` da `seq` ni o'zgartirmay `issued_at`/`expires_at` ni yangilab qayta imzolaydi; faqat shu ikki maydon yangilanadi, E-CFG-1), `settings` bir xil lekin `issued_at` katta emas = rad (`stale_seq`), `settings` farqli = rad (`seq_conflict`) va jurnalga hodisa (buzilish belgisi), `expires_at` o'tgan config ishlatilmaydi (ilova `GET /config` qiladi; olinmasa **eng qattiq** build standartlari bilan ishlaydi va ovoz bermaydi).

### 8.3. HTTP so'rov imzosi

Sarlavhalar: `X-DK-Device: <device_id>`, `X-DK-Ts: <ms>`, `X-DK-Nonce: <16 bayt b64u>`, `X-DK-Sig: <RS256 b64u>`.

```
doc = {"d": device_id, "m": METHOD, "p": path_with_query_exactly_as_sent, "ts": ts, "n": nonce, "b": hex(SHA-256(raw body bytes))}   // bo'sh tana: SHA-256("")
sig = RS256_DSK(M("ob.dk.req.v1", doc))
```

Server: `|ts - now| <= desktop.clock.skew`; `n` `2 x skew` davomida birinchi marta (Redis `SET NX`); imzo; keyin tana JSON sifatida parse va sxema. Vektor: `signatures.json -> http_request`.

## 9. Nonce, vaqt, replay

| Qiymat | Kim beradi | Hajm | TTL | Bir martalik | Saqlash |
|---|---|---|---|---|---|
| `reg_session` | server | 16 B | `desktop.reg.session_ttl` (120 s) | ha | Redis |
| `nonce` (reg) | server | 32 B | shu | ha | Redis |
| `secret` | server | 32 B | shu | ha | Redis (faqat xesh) |
| WS `challenge.n` | server | 32 B | `desktop.ws.hello_timeout` (10 s) | ha | gateway xotirasi |
| WS `n_next` | server | 32 B | keyingi hb gacha | ha (zanjir) | gateway |
| HTTP `X-DK-Nonce` | ilova | 16 B | 2 x skew | ha | Redis |
| `offer.n` | server | 32 B | `desktop.vote.offer_ttl` (120 s) | ha | Redis |
| intent token (URL) | server | 24 B | offer bilan | ha | Postgres (faqat SHA-256) |
| link challenge | server | 32 B | `desktop.link.ttl` (60 s) | ha (bir martalik, sessiya + hisobga bog'liq) | Postgres (SHA-256) |
| `link_id` (`url_scheme`, 2026-11-27 (4)) | server | 16 B (>= 128 bit) | `desktop.link.ttl` | ha (bir martalik; user + sessiya + sessiya IP'siga bog'liq) | Postgres (SHA-256) |
| download token | server | 24 B | `desktop.download.token_ttl` (900 s) | ha | Postgres (SHA-256) |

**Soat**: har javobda `X-DK-Server-Time` (ms) va WS `server_time`. Ilova `offset = server_time - (t_send + t_recv)/2` ni hisoblaydi va barcha `ts` larni `local_now + offset` bilan yozadi; offset 5 daqiqadan katta bo'lsa foydalanuvchiga ogohlantirish (imzolar baribir offset bilan to'g'ri). Server `clock_skew` xatosida `details.server_time` beradi; ilova bir marta qayta sinxronlab qayta yuboradi.

## 10. Kalit rotatsiyasi

1. **DSK**: ilova yangi DSK yaratib `register/begin`->`finish` ni qaytadan bajaradi (bir xil EK -> bir xil `device_id`, `created = false`). Registr qatori o'zgarmas (trigger) bo'lgani uchun joriy DSK/AK `desktop_keys(device_id, ak_name, ak_spki, dsk_spki, dsk_hash, valid_from, revoked_at)` jadvalida; eski DSK darhol bekor. Tavsiya: 180 kunda bir yoki DSK xatosi bo'lganda.
2. **AK**: xuddi shu (yangi MakeCredential). `vote_device_registry.public_key` = birinchi AK (ma'lumot uchun); haqiqiy tekshiruv `desktop_keys` bo'yicha.
3. **dk-srv**: yangi kalit avval config `next_keys` da e'lon qilinadi (`not_before` >= 7 kun), keyin imzolash o'tadi; eskisi 30 kun qabul qilinadi; build'da kamida 2 kalit pinlangan.
4. **dk-rel**: faqat ilova yangilanishi bilan (build'da 2 kalit: joriy + zaxira).
5. **TLS pinlari**: build'da >= 2 SPKI pin (joriy + zaxira, zaxira kalit oldindan yaratilgan, offline); imzolangan config pin **qo'sha oladi**, build pinlarini **olib tashlay olmaydi**. Pin mos kelmasa: ulanish yo'q, hech qanday "pinsiz" zaxira yo'l TAQIQ.
6. **K_device**: rotatsiya yo'q (§7).
7. **v2 server kalitlari** (ROOT, `srv`, `rel`, `upd`): sertifikatlar (`dk-kcert-2`), KRL va aylanish tartibi CRYPTO-v2 §3.5. v1 `dk-srv-1` / `dk-rel-1` v1 hujjatlari uchun o'tish davri tugaguncha (PROTOCOL §11, `v1_sunset` + 30 kun) saqlanadi.

## 11. Amalga oshirish eslatmalari (SHART)

- Maxfiy/imzo qiymatlarini solishtirish doimiy vaqtda.
- `secret`, `seed`, AES/HMAC kalitlari ishlatilgach xotiradan tozalanadi (C#: `CryptographicOperations.ZeroMemory`, Rust: `zeroize`, Swift: `withUnsafeMutableBytes` + `memset_s`).
- RNG: OS CSPRNG (`RandomNumberGenerator`, `SecRandomCopyBytes`, `getrandom`). Server: `random_bytes`.
- Jurnalda imzo, nonce, secret, token, xom seriya **yozilmaydi** (faqat xeshning 8 belgisi).
- TPM xatolari foydalanuvchiga TPM kodi bilan ko'rsatilmaydi; diagnostika oynasida.

## Manbalar

- TPM 2.0 Library Part 1 (§11.4.10 KDFa, §24 Credential Protection), Part 2 (TPMT_PUBLIC, TPMS_ATTEST), Part 3 (MakeCredential, ActivateCredential, Quote, Certify); TCG EK Credential Profile (template L-1, NV 0x01C00002).
- RFC 8017 (RSAES-OAEP, RSASSA-PKCS1-v1_5), RFC 8032 (Ed25519), RFC 5280, RFC 4648.
- Repo: `packages/vote-kernel/src/{Canonical,Domain,Ed25519Signer}.php`, `src/Modules/Vote/Device/{DeviceRegistry,AppDeviceProof}.php`, `desktop-app/docs/05`, `07`, `08`.
