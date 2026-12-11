# CRYPTO-v2: protokol v2 kriptografiyasi (kalit ierarxiyasi, sessiya qatlami, vaqt, ovoz intenti, yangilanish)

Sana: 2026-11-27. Holat: **v2 qoralama, normativ** (xavfsizlik auditi spec patch S-1, `ob-docs/xavfsizlik/desktop/05` §9; dizayn asosi `03-KRIPTO-PROTOKOL-v2.md`). v1 (CRYPTO.md) o'zgarmaydi va o'tish davrida parallel ishlaydi: `desktop.protocol.min_version` standarti **1** (PROTOCOL §11). Bu hujjat va `tools/gen_vectors_v2.mjs` bir-birining aksi; vektorlar `test-vectors/v2-*.json`, mustaqil tekshiruvchi `tools/check_vectors.py` (v2 qismi).

Belgilar: **SHART** / **TAQIQ** / **TAVSIYA** (CRYPTO.md bilan bir xil). base64 = base64url paddingsiz, hex = kichik harf, vaqt = Unix ms. `M(label, doc) = UTF8(label) || 0x00 || UTF8(OB-CJ1(doc))` (CRYPTO §2.4, o'zgarmagan).

## 1. v2 nima qo'shadi va nima qilmaydi

| Qo'shadi | Qayerda |
|---|---|
| Offline ROOT -> qisqa muddatli ONLINE kalitlar (kcert), offline RELEASE kaliti, KRL; prod (`ShokirjonMK`) va dev (`MKdev`) kriptografik ajratilgan | §3 |
| Har WS ulanishda ephemeral X25519 + HKDF-SHA256 + AES-256-GCM sessiya qatlami (TLS ustidan), TPM DSK bilan bog'langan handshake, rekey | §7, §8 |
| Imzolangan `/time`, heartbeat xesh zanjiri `hc`, epoch kalitlari | §5, §9 |
| Ovoz intenti shifrlangan sessiya ichida, offer `conn` va VoteEntry (`eb`) ga bog'langan, TTL 60 s | §10 |
| REST so'rov imzosida `X-DK-App`, javob imzosi | §11 |
| Offline imzolangan release manifest + alohida onlayn rollout | §12 |
| Versiya muzokarasi, pasaytirishdan himoya | PROTOCOL §11, `v2-negotiation.json` |

v2 **qilmaydi**: ilova binarining haqiqiyligini isbotlamaydi (haqiqiy TPM'li kompyuterdagi patchlangan ilova v2 ni ham bajaradi). Ishonch langari baribir TPM (EK/AK/DSK, CRYPTO §4-§6) + server qarori. TPM qismi (MakeCredential, ActivateCredential, Certify, Quote; yorliqlar `ob.dk.reg.v1`, `ob.dk.certify.v1`) v2 da **o'zgarmaydi**.

## 2. Primitivlar

| Vazifa | Algoritm | Standart | Platformalar |
|---|---|---|---|
| Server imzosi (root, srv, rel, upd) | Ed25519 | RFC 8032 | Windows: mavjud managed `Ed25519.cs`; Linux `ring::signature::ED25519`; macOS `Curve25519.Signing` |
| Qurilma imzosi | RSA-2048 RSASSA-PKCS1-v1_5 / SHA-256 (DSK); AK quote **faqat SHA-256** (CRYPTO §5.3) | RFC 8017 | TPM |
| Kalit kelishuvi | X25519 | RFC 7748 | Windows CNG `BCRYPT_ECDH_ALGORITHM` + `BCRYPT_ECC_CURVE_25519`; Linux `ring::agreement::X25519`; macOS `Curve25519.KeyAgreement` |
| KDF | HKDF-SHA256 (Extract + Expand alohida) | RFC 5869 | Windows: `HMACSHA256` bilan; Linux `ring::hkdf`; macOS `HKDF<SHA256>` |
| AEAD | AES-256-GCM, nonce 96 bit, teg 128 bit | NIST SP 800-38D | Windows CNG `BCRYPT_CHAIN_MODE_GCM` (`BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO`, padding yo'q, bitta freym = bitta chaqiruv); Linux `ring::aead::AES_256_GCM`; macOS `AES.GCM` |
| Xesh | SHA-256 | FIPS 180-4 | |

ChaCha20-Poly1305 zaxira nom (`c20p`), v2 da ishlatilmaydi. **Windows CNG X25519 bayt tartibi [T]**: `BCryptDeriveKey(BCRYPT_KDF_RAW_SECRET)` natijasi little-endian qaytishi mumkin; implementatsiya `v2-session.json -> prod.shared_hex` bilan bayt-bayt mos kelguncha tekshiradi (kerak bo'lsa teskari aylantiradi).

## 3. Server kalitlari ierarxiyasi

### 3.1. Rollar va `kid`

| Rol | kid (prod) | kid (dev) | Qayerda | Umr (`na - nb` chegarasi) | Imzolaydi |
|---|---|---|---|---|---|
| ROOT | `ShokirjonMK-root-<YYYY>`, zaxira `...<YYYY>b` | `MKdev-root-<YYYY>` | **offline** (HSM yoki havo bo'shlig'i; Shamir 3-of-5) | 3-5 yil (sertifikatsiz, build'da pin) | faqat `kcert`, `krl` |
| ONLINE `srv` | `ShokirjonMK-srv-<YYYYMMDD>` | `MKdev-srv-<YYYYMMDD>` | server xotirasi (Vault/KMS yoki shifrlangan secret) | `desktop.v2.srv_key_days` (14), **<= 30 kun** | config, revoke, offer, `/time`, WS challenge, REST javobi, `register/begin` `srv` bloki |
| RELEASE `rel` | `ShokirjonMK-rel-<YYYY>` | `MKdev-rel-<YYYY>` | **offline**, ikki kishilik marosim | **<= 400 kun** | `dk-release-2` |
| UPDATE `upd` (ixtiyoriy) | `ShokirjonMK-upd-<YYYYMMDD>` | `MKdev-upd-<YYYYMMDD>` | server | **<= 30 kun** | `dk-rollout-2` (bo'lmasa `srv`) |

kid naqshi (v2, SHART; `common.json#/$defs/kid_v2`): `^(ShokirjonMK|MKdev)-(root|srv|rel|upd)-[0-9]{4}([0-9]{4})?[a-z]?$`. v1 hujjatlari (`dk-*-1`) v1 naqshida qoladi (`^[a-z0-9][a-z0-9-]{2,40}$`). Prefiks **sir emas**: build kanalini ajratadi (prod build faqat `ShokirjonMK-root-*` ni, dev build faqat `MKdev-root-*` ni o'z ichiga oladi; CI tekshiradi), jurnal va panelda kelib chiqishni ko'rsatadi, domen yorlig'iga kiradi (§4).

### 3.2. Kalit sertifikati `dk-kcert-2`

`server-docs.json#/$defs/kcert`: `{typ: "dk-kcert-2", kid, role (srv|rel|upd), alg: "ed25519", pub (32 B), env (prod|dev), nb, na, iss (ROOT kid), seq, sig}`; `sig = Ed25519_ROOT(M(L/kcert, kcert sig'siz))`. Sertifikat xeshi: `kch = hex(SHA-256(OB-CJ1(kcert, sig bilan)))`. ONLINE/RELEASE kalit bilan imzolangan har hujjat `kid` va `kch` ni o'z ichiga oladi (imzo ostida).

### 3.3. Bekor qilish ro'yxati `dk-krl-2`

`{typ: "dk-krl-2", iss, seq, iat, revoked: [kid...], sig}`, faqat ROOT (`M(L/krl, ...)`): buzilgan ONLINE kalit o'zini "tiklay" olmaydi. Server KRL'ni v2 `config` freymi bilan (`krl`) va `GET /api/desktop/v2/krl` da beradi. Ilova eng katta `seq` ni diskda saqlaydi; teng `seq` qabul, kichigi rad (`E-KC-6`).

### 3.4. Ilova tekshiruvi (SHART, tartib normativ, birinchi xato bilan to'xtaydi; `v2-kcert.json -> cases`, `krl_cases`)

| # | Tekshiruv | Xato (ilova diagnostikasi) |
|---|---|---|
| 1 | sxema: `typ`, `alg`, `kid`/`iss` v2 naqshi | `bad_schema` |
| 2 | `kid` prefiksi, `env` va `iss` prefiksi build kanaliga teng (prod build: `ShokirjonMK` + `prod`) | `E-KC-2` |
| 3 | `iss` build'da pinlangan ROOT'lardan biri (joriy + zaxira) va `sig` shu ROOT bilan, **kanal yorlig'i** bilan (`ShokirjonMK/ob-desktop/v2/kcert`) to'g'ri | `E-KC-1` |
| 4 | `role` kid'dagi rolga teng va hujjat turiga mos (config/revoke/offer/time/challenge/resp/reg = `srv`; release = `rel`; rollout = `upd` yoki `srv`) | `E-KC-5` |
| 5 | `nb < na`, `na - nb` <= rol chegarasi (§3.1); `nb <= now < na` (`now` = imzolangan vaqt bilan tuzatilgan soat, §5) | `E-KC-3` |
| 6 | `kid` saqlangan KRL'da emas | `E-KC-4` |
| 7 | (hujjat) `doc.kid == kcert.kid`, `doc.kch == kch`, Ed25519 imzo `kcert.pub` bilan, hujjat yorlig'i bilan | `bad_signature` (hujjat e'tiborsiz, jurnal) |

KRL: kanal (`E-KC-2`) -> ROOT imzosi (`E-KC-1`) -> `seq >= saqlangan` (`E-KC-6`). Ilova `kcert` ni `kid` bo'yicha keshlaydi, muddati o'tganini o'chiradi. Server ham shu qoidalar bilan ishga tushadi: prod'da `MKdev-*` kalit yoki `env = dev` sertifikat yuklangan bo'lsa ishga tushmaydi (preflight FAIL).

### 3.5. Aylanish (v2)

1. ROOT marosimi (oyiga bir, 2 kishi): navbatdagi 3 ta `srv` kalit (har biri 14 kun, 3 kun ustma-ust) yaratiladi, `kcert` lari imzolanadi, seed'lar serverning maxfiy omboriga shifrlangan holda yuklanadi. ROOT doim offline; server ~6 hafta mustaqil ishlaydi.
2. Server imzolash uchun `nb <= now < na - overlap` bo'lgan eng yangi kalitni tanlaydi; har hujjatda `kid` + `kch`, WS challenge'da va `register/begin` `srv` blokida to'liq `kc`.
3. Buzilgan `srv` kaliti: yangi KRL (ROOT), keyingi kalitga o'tish; KRL ilovalarga config bilan darhol.
4. ROOT zaxirasi (`...b`) build'da pinlangan; asosiy ROOT yo'qolsa yoki buzilsa zaxira bilan yangi sertifikatlar, keyingi ilova relizida yangi ROOT jufti.
5. `rel` kaliti faqat ilova yangilanishi bilan almashadi (build'da ROOT pin, `rel` esa kcert orqali: ROOT o'zgarmasa ilova yangi `rel` ni qabul qiladi).
6. v1 o'tish: `dk-srv-1` (v1 kid) v1 hujjatlari uchun saqlanadi (CRYPTO §10); v1 config'ga `next_keys` chiqariladi.
7. **Test kalitlari prodga tushmaydi (SHART, 2026-12-11):** prod build (har platforma) `test-vectors/` dagi istalgan root, srv, rel yoki upd ochiq kalitini pinlasa, build **to'xtaydi**. Tekshiruv kid nomidan qat'i nazar, kalit baytlari bo'yicha. Qo'shimcha: `-dev` / `MKdev-` kid va DEV PGP kaliti ham prod build'da rad (Windows `build-inner.sh`, macOS `check-release.py --final`, Linux prod guard).

## 4. Domen yorliqlari

`L = "ShokirjonMK/ob-desktop/v2"` (prod) yoki `"MKdev/ob-desktop/v2"` (dev); yorliq = `L + "/" + nom`.

| Nom | Kim | Algoritm | Hujjat |
|---|---|---|---|
| `kcert`, `krl` | ROOT | Ed25519 | §3.2, §3.3 |
| `time` | srv | Ed25519 | §5 |
| `config`, `revoke`, `offer` | srv | Ed25519 | `config_doc_v2`, `revoke_doc_v2`, `offer_doc_v2` |
| `ws/challenge` | srv | Ed25519 | §7.2 |
| `resp` | srv | Ed25519 | §11.2 |
| `reg/begin` | srv | Ed25519 | §11.3 |
| `release` | rel | Ed25519 | §12.1 |
| `rollout` | upd / srv | Ed25519 | §12.2 |
| `req` | DSK | RS256 | §11.1 |
| `ws/hello` | DSK | RS256 | §7.2 |
| `ws/transcript` | - | SHA-256 | §7.3 |
| `hb` | DSK | RS256 | §9 |
| `vote` | DSK + AK quote | RS256 + TPM2_Quote | §10 |
| `link` | DSK | RS256 | LOCAL-PORT §5 (v2) |
| `session`, `key/c2s`, `key/s2c`, `iv/c2s`, `iv/s2c`, `rekey` | - | HKDF info | §7.3 |
| `frame` | - | AEAD AAD | §8 |

O'zgarmaydi (v2 ichida ham): `ob.dk.reg.v1`, `ob.dk.certify.v1` (TPM tuzilmalari), `ob.dk.link.claim.v1` (`link_claim` v2 sessiyada ichki freym sifatida, yorlig'i o'zgarmagan). Prod va dev yorliqlari farq qilgani uchun noto'g'ri serverga ulangan ilova birinchi freymda `aead_failed` bilan to'xtaydi (`v2-frames.json -> negative.dev_keys_on_prod_session`).

## 5. Imzolangan vaqt

```
GET /api/desktop/v2/time?n=<16 B b64u>
-> {"data": {"server_time", "n", "kid", "kch", "kc"?, "sig"}}      sig = Ed25519_srv(M(L/time, {kch, kid, n, server_time}))
```

Ilova: `n` o'ziniki, imzo (§3.4) to'g'ri va `RTT = t_recv - t_send <= 5000` bo'lsagina `offset = server_time - floor((t_send + t_recv) / 2)`; aks holda offset **qo'llanmaydi** (`E-TM-1`). Sabab: `kcert nb/na`, offer `exp`, KRL vaqti ilova soatiga bog'liq; imzosiz vaqt bilan hujumchi ilovani "o'tmishga" qaytarib eski sertifikatni qabul qildirishi mumkin edi. Vektor: `v2-time-resp.json -> time_cases`.

## 6. Vaqt qoidalari (v2)

| Qoida | Qiymat (panel) |
|---|---|
| Har imzolangan mijoz xabarida `|ts - server_now| <= desktop.clock.skew` | 30 s (v1 bilan bir xil) |
| AEAD sanagich `q` qat'iy +1 (§8) | - |
| Heartbeat xesh zanjiri `hc` (§9) | - |
| Offer TTL | `desktop.v2.offer_ttl` 60 s (30..120) |
| Rekey | `desktop.v2.rekey_s` 600 s (60..3600) |
| Sessiya maksimal umri (to'liq qayta handshake) | `desktop.v2.session_max_s` 21600 |
| ONLINE kalit umri | `desktop.v2.srv_key_days` 14 (7..30) |

## 7. WS handshake v2

### 7.1. Ketma-ketlik

1. Ilova: `GET /api/desktop/v1/ws`, `Sec-WebSocket-Protocol: ob-dk.v2, ob-dk.v1`, `X-DK-Proto: 2`. Server muzokara qiladi (PROTOCOL §11); `ob-dk.v2` tanlansa davom etadi.
2. Server: `conn` (16 B), `n_s` (32 B), ephemeral `(e_s, E_s)`; ochiq `challenge` freymi.
3. Ilova: `kc` ni (§3.4) va `sig` ni tekshiradi; `(e_c, E_c)`, `n_c` (16 B); `chh`; ochiq `hello` (DSK imzosi).
4. Server: v1 hello tekshiruvlari + `chh` (o'zi yuborgan challenge'dan qayta hisoblaydi) + `versions` (PROTOCOL §11) + `eph`; `shared`; kalitlar; birinchi shifrlangan freym `ready` (s2c, e=0, q=0).
5. Ilova: `ready` ni ochadi (kalitlar ikki tomonda bir xil ekanining isboti), birinchi shifrlangan `hb` (c2s, e=0, q=0). **Presence faqat shu birinchi to'g'ri shifrlangan `hb` dan keyin yoziladi.**

### 7.2. Freymlar (`schemas/ws-frames-v2.json`)

`challenge` (server, ochiq): `{t, proto: 2, conn, n, eph, server_time, kid, kch, kc, sig}`, `sig = Ed25519_srv(M(L/ws/challenge, {conn, eph, kch, kid, n, proto, server_time}))`. `kc` har doim yuboriladi.

`hello` (ilova, ochiq): `{t, proto: 2, versions, device_id, app, cfg_seq, local_port?, n, nc, eph, chh, ts, tamper?, sig}`; `versions` = ilova qo'llaydigan versiyalar o'sish tartibida (masalan `[1, 2]`), DSK imzosi ostida; `chh = hex(SHA-256(OB-CJ1(challenge)))` (challenge freymi qabul qilingan ko'rinishda, `t`, `kc` va `sig` bilan); `sig = RS256_DSK(M(L/ws/hello, hello sig'siz))`.

Server tekshiruvi (birinchi xato bilan to'xtaydi): sxema -> `n` -> `chh` -> `ts` -> qurilma va joriy DSK -> imzo -> `versions` va `proto` (PROTOCOL §11; `v2-negotiation.json -> hello`) -> `eph` 32 B -> X25519 natijasi nol emas (`4401`) -> rate limit -> registr holati -> versiya siyosati -> kill switch.

### 7.3. Kalit jadvali

```
shared = X25519(e_s, E_c) = X25519(e_c, E_s)       // 0^32 bo'lsa: yopish 4401 (past tartibli nuqta; v2-session.json -> low_order)
TH     = SHA-256(M(L/ws/transcript, {"ch": chh, "he": hex(SHA-256(OB-CJ1(hello, sig bilan)))}))
salt   = n_s (32 B) || n_c (16 B)
PRK    = HKDF-Extract(SHA-256, salt, shared)                       // = HMAC-SHA256(salt, shared)
S_0    = HKDF-Expand(PRK, UTF8(L/session) || 0x00 || TH, 32)
epoch e (S_e dan):
  k_c2s  = HKDF-Expand(S_e, UTF8(L/key/c2s) || 0x00 || u32be(e), 32)
  k_s2c  = HKDF-Expand(S_e, UTF8(L/key/s2c) || 0x00 || u32be(e), 32)
  iv_c2s = HKDF-Expand(S_e, UTF8(L/iv/c2s)  || 0x00 || u32be(e), 12)
  iv_s2c = HKDF-Expand(S_e, UTF8(L/iv/s2c)  || 0x00 || u32be(e), 12)
rekey:  S_{e+1} = HKDF-Expand(S_e, UTF8(L/rekey) || 0x00 || u32be(e+1), 32); S_e o'chiriladi
```

`e_s`, `e_c`, `shared`, `PRK`, `S_e` va AEAD kalitlari faqat jarayon xotirasida, ishlatilgach tozalanadi (C#: pinned buffer + `Array.Clear`, CNG handle `BCryptDestroyKey`; Rust `zeroize`; Swift `memset_s`); diskka/jurnalga hech qachon. Vektor: `v2-session.json` (prod va dev: bir xil kirish, turli chiqish).

## 8. Shifrlangan freym

```
{"t": "x", "e": <epoch>, "q": <sanagich>, "c": "<b64u(ciphertext || tag16)>"}
nonce = iv_dir XOR (0x00000000 || u64be(q))
aad   = M(L/frame, {"conn": conn, "dir": "c2s" | "s2c", "e": e, "q": q})
c     = AES-256-GCM(k_dir, nonce, plaintext = OB-CJ1(ichki freym), aad)
```

| Qoida (SHART) | Buzilsa |
|---|---|
| `q` har yo'nalish va epoch uchun 0 dan, qat'iy +1 (takror yoki sakrash rad) | yopish `4421 aead_failed` |
| Teg xatosi (qayta urinish yo'q, sabab jurnalda) | `4421` |
| Qabul qiluvchi faqat joriy epoch'ni (rekey o'tishida `e` yoki `e+1`) qabul qiladi | `4421` |
| Bitta epoch'da <= 2^20 freym; oshsa server majburiy rekey, ilova javob bermasa | `4422 rekey_required` |
| Ichki freym <= 16 KiB, OB-CJ1 qat'iy | `4400` |
| Handshake'dan keyin ochiq matnli freym (`t != "x"`) | `4400` |
| Rekey: server ichki `rekey {e: e+1, server_time}` ni epoch `e` da yuboradi va o'zi `e+1` ga o'tadi; ilova o'qiganda o'tadi | - |

Vektorlar: `v2-frames.json` (`frames`: s2c `ready`, `hb_ack`, `rekey`; c2s `hb`; rekey'dan keyin e=1; `negative`: teg, `q` takror/sakrash, eski epoch, `dir` almashgan, dev kalitlari, ochiq matn).

## 9. Ichki freymlar va heartbeat zanjiri

Ichki freymlar: `ready` (s2c, birinchi; `n_next` yo'q), `hb` (c2s), `hb_ack` (s2c; `n_next` yo'q, ixtiyoriy `vote_block`, `proto_warn`), `vote_offer` (`dk-vote-offer-2`), `intent` (c2s, **yangi**), `intent_result` (s2c), `rekey` (s2c), `config` (`config_doc_v2` + ixtiyoriy `kc`, `krl`), `revoke` (`revoke_doc_v2`, `conn` ga bog'langan), hamda v1 dagi `offer_cancel`, `update_required`, `inventory_request`, `bye`, `error`, `link_claim`, `link_claim_ack` (o'zgarmagan sxemalar).

`hb` = `{t, device_id, seq, ts, state, fp_all, tamper?, hc, sig?}` (v1 dagi `n` o'rniga `hc`):

```
hc_0 = hex(TH)
hc_k = hex(SHA-256( raw(hc_{k-1}) || u64be(seq_k) || SHA-256(M(L/hb, hb_k sig'siz va hc'siz)) ))
hb_k.sig = RS256_DSK(M(L/hb, hb_k sig'siz, hc bilan))        // desktop.hb.sign_every (standart 1 = har biri)
```

Nega AEAD bo'lsa ham DSK imzosi: AEAD kalitlari ilova xotirasida (patchlangan ilova ularni chiqarib sessiyani TPM'siz mashinaga uzatishi mumkin); har heartbeat'dagi DSK imzosi TPM hozir ham sessiya ortida turganini isbotlaydi. Qoldiq: TPM relay (shu qurilma). Vektor: `v2-frames.json -> hb_chain` (3 qadam).

## 10. Ovoz oqimi v2

### 10.1. Qisqa ketma-ketlik

Sayt `desktop/start` -> server: `VoteEntry::opened(session, initiative, browser_device)` SHART (aks holda `entry_required`), presence (**shu** `conn`), holat, limit, tamper, ulash -> `vote_offer {offer}` shu shifrlangan ulanishda -> ilova offer'ni tekshiradi (§3.4 + `device_id` + `conn` + `exp`) -> `intent {intent, sig, quote}` shu ulanishda -> server `intent_result` -> sayt `ELIGIBLE` + `confirm` (vote path, mavjud oqim, PROTOCOL §6).

### 10.2. `dk-vote-offer-2` (`server-docs.json#/$defs/offer_doc_v2`)

`{typ, kid, kch, offer_id, device_id, initiative_id, season_id, title, n, conn, eb, iat, exp, sig}`; `sig = Ed25519_srv(M(L/offer, offer sig'siz))`; `exp - iat = desktop.v2.offer_ttl` (60 s); `eb = hex(SHA-256(UTF8("ve|" + session_hash + "|" + initiative_id + "|" + entry_opened_at)))` (`entry_opened_at` o'nlik ms; sessiya ma'lumotini ochmaydi). v1 dagi `intent_url` tokeni **yo'q**: intent faqat `conn` ulanishida qabul qilinadi.

### 10.3. Intent (`ws-frames-v2.json#/$defs/intent_doc`)

`intent = {typ: "dk-vote-intent-2", offer_id, device_id, initiative_id, season_id, n, eb, approve, ts, app_version, fp_all, tamper?, presence?, th, hc}`; `th = hex(TH)`, `hc` = oxirgi qabul qilingan heartbeat `hc`. `sig = RS256_DSK(M(L/vote, intent))`; `quote = TPM2_Quote(AK, pcrs, extraData = SHA-256(M(L/vote, intent)))` (AK sxemasi SHA-256, CRYPTO §5.3). `presence` (`click`|`hello`) faqat imzolangan config `user_presence` talab qilsa.

Server tekshiruvi (birinchi rad bilan to'xtaydi; `v2-intent.json -> decisions`): offer mavjud va `offered` (`offer_gone`) -> `offer.conn == ulanish conn` (`session_unbound/conn`) -> `device_id` (`offer_mismatch/device`) -> `offer_id, initiative_id, season_id, n` (`offer_mismatch/fields`) -> `eb` (`offer_mismatch/entry`) -> `exp` (`offer_gone/expired`) -> `ts` oynasi (`clock_skew`) -> DSK imzosi (`bad_signature`) -> `th == TH` (`session_unbound/th`) -> `hc == oxirgi hc` (`session_unbound/hc`) -> AK quote (CRYPTO §6.3) va TPM soati (`quote_invalid`/`quote_replay`) -> versiya (`app_outdated`) -> `fp_all` (`offer_mismatch/inventory_stale`) -> tamper/anomaliya (`tamper_blocked`) -> `VoteGate` (`vote_not_allowed`) -> holat `approved`, **o'zgargan qator soni 1** (aks holda `offer_used`).

## 11. REST v2

### 11.1. So'rov imzosi

Sarlavhalar: `X-DK-Proto: 2`, `X-DK-App`, `X-DK-Device`, `X-DK-Ts`, `X-DK-Nonce` (16 B), `X-DK-Sid` (ixtiyoriy: joriy WS `conn`), `X-DK-Kid` (ilova ishonayotgan joriy `srv` kid), `X-DK-Sig`.

```
doc = {"v": 2, "d": device_id, "m": METHOD, "p": path_with_query, "ts": ts, "n": nonce,
       "b": hex(SHA-256(raw body)), "a": X-DK-App (aynan), "s": X-DK-Sid yoki "", "k": X-DK-Kid}
sig = RS256_DSK(M(L/req, doc))
```

v1 dan farqi: `X-DK-App` (versiya/platforma) imzo ichida (versiya almashtirish = `bad_signature`), so'rov ixtiyoriy jonli WS sessiyasiga bog'lanadi, `k` orqali server ilovaning kalit holatini biladi (eski kid = yangi config). Vektor: `v2-time-resp.json -> rest_request`, `rest_request_negative`.

### 11.2. Javob imzosi

```
X-DK-Kid: <srv kid>
X-DK-Resp-Sig: Ed25519_srv(M(L/resp, {"n": so'rov X-DK-Nonce, "st": HTTP status, "b": hex(SHA-256(javob tanasi)), "t": X-DK-Server-Time}))
```

Ilova (SHART, v2): imzo noto'g'ri yoki `n` boshqa = javob **e'tiborsiz** (TLS terminatsiyasi buzilgan holatda ham javob almashtirilmaydi). `/time`, `/version`, `/consent`, `/register/*` uchun ham (u yerda ham mijoz `X-DK-Nonce` yuboradi). Vektor: `rest_response`, `rest_response_negative`.

### 11.3. Ro'yxat v2 qo'shimchalari

TPM qismi o'zgarmaydi (CRYPTO §6). `begin_request.proto = 2`, `protos = [1, 2]`, ixtiyoriy `app_attest` (`tamper` shakli; TAMPER §4 `register_policy`). `begin_response.proto`, `begin_response.srv = {kid, kch, kc, sig}`, `sig = Ed25519_srv(M(L/reg/begin, {cb: hex(SHA-256(credential_blob baytlari)), es: hex(SHA-256(encrypted_secret baytlari)), nonce, reg_session, server_time}))`. Ilova `ActivateCredential` dan **oldin** tekshiradi (soxta serverni va MITM'ni erta aniqlash).

## 12. Release manifest v2 va avtomatik yangilanish

### 12.1. `dk-release-2` (offline `rel` kaliti; `server-docs.json#/$defs/release_doc_v2`)

`{typ, kid, kch, seq, platform, arch, channel, distro, version, min_version, file, sha256, size, signers[], nb, na, allow_downgrade, sig}`, `sig = Ed25519_rel(M(L/release, ...))`. `signers`: Windows Authenticode leaf SHA-256, Linux GPG barmoq izlari, macOS Team ID. Manifestda **onlayn o'zgaradigan narsa yo'q**: rollout foizi, to'xtatish, muddat alohida `dk-rollout-2` da. Natija: ONLINE kalit yoki server buzilsa ham yangi binar yetkazib bo'lmaydi (offline `rel` imzosi + ilovadagi imzolovchi pini kerak).

### 12.2. `dk-rollout-2` va oqim

`dk-rollout-2 = {typ, kid, kch, version, force, deadline?, percent, halted, device_id, iat, exp, sig}`, `M(L/rollout, ...)`, `upd` (yoki `srv`) kaliti, qurilmaga xos va qisqa umrli.

1. `POST /api/desktop/v1/update/check` (DSK imzoli: v1 yoki v2 formati) `{platform, arch, channel, distro?, current_version}` -> `{manifest, rollout, rel_kc?, upd_kc?, download: {url: "/api/desktop/v1/update/file/<token 24 B>", expires_in: 300}}` yoki `404 update_unavailable`.
2. Server qarori (`v2-release.json -> check`): siyosat qatori yo'q yoki `halted` -> `update_unavailable`; `current >= version` -> `update_unavailable`; `current < min_version` -> har doim taklif (`force`); aks holda `bucket < rollout_percent` bo'lsagina taklif. `bucket = uint16be(HMAC-SHA256(K_rollout, device_id + "|" + version)[0..2]) mod 100`.
3. `GET /api/desktop/v1/update/file/{token}` (DSK imzoli; token bir martalik, shu `device_id` ga bog'liq, TTL 300 s; ikkinchisi `410 update_token_gone`) -> 200 + `X-Accel-Redirect` (to'liq fayl).
4. Ilova qarori (SHART, tartib normativ; `v2-release.json -> update`): manifest zanjiri ROOT -> kcert(`rel`) -> imzo, `nb <= now <= na`, platforma (`E-UP-1`) -> rollout imzosi, `device_id`, muddat (`wait`), `halted` (`wait`) -> `version > o'rnatilgan` yoki `allow_downgrade` (`E-UP-5`) -> fayl SHA-256 va hajmi (`E-UP-2`) -> OS imzosi: Authenticode `WinVerifyTrust` / GPG / notarization (`E-UP-3`) -> imzolovchi `signers[]` da **va** build'dagi pin ro'yxatida (`E-UP-4`) -> o'rnatish. Xatoda o'rnatmaydi va `POST /api/desktop/v1/update/report {version, result, code}` yuboradi.
5. Zaxira yo'l: brauzer orqali qo'lda yuklash (OneID sessiyasi) qoladi.
6. **Kanal (SHART, 2026-12-11):** ilova manifestdagi `channel` o'z kanaliga mos kelmasa (masalan, `stable` ilova `pilot` manifestini olsa) uni rad etadi: `E-UP-1`.

## 13. Test vektorlari

Generator: `tools/gen_vectors_v2.mjs` (`gen_vectors.mjs` ichidan chaqiriladi; bitta `node tools/gen_vectors.mjs --check` v1 va v2 ni tekshiradi). Deterministik: har v2 kalit, ephemeral seed va nonce `SHA-256("ob-dk-v2-test|" + nom)` (masalan `ShokirjonMK-root-2026`, `MKdev-srv-20261201`, `eph_s`, `eph_c`, `conn`, `n_s`, `n_c`). DSK/AK = `keys.json` test kalitlari. Mustaqil tekshiruvchi: `tools/check_vectors.py` (`cryptography`: Ed25519, X25519, HKDFExpand, AESGCM).

| Fayl | Mazmuni | CONFORMANCE |
|---|---|---|
| `v2-kcert.json` | test ROOT/srv/rel/upd kalitlari, kcert'lar, `kch`, KRL; `cases` (ijobiy va salbiy: boshqa ROOT, env, `MKdev` prod build'da, umr > 30 kun, muddat, KRL, rol), `krl_cases` | V20 |
| `v2-time-resp.json` | imzolangan `/time` va `time_cases`; REST v2 so'rov va javob imzolari, salbiylar | V21 |
| `v2-negotiation.json` | `min_eff` / tanlov / `config.settings.protocol` / sunset ogohlantirishi; `hello` (MITM pasaytirishi); ilova `E-DG-1` | V22 |
| `v2-session.json` | challenge, hello, `chh`, `TH`, `shared`, `PRK`, `S_0`, `S_1`, epoch 0/1 kalitlari (prod va dev), past tartibli nuqtalar, v2 link imzosi | V23 |
| `v2-frames.json` | `hb` zanjiri, AEAD freymlar (rekey bilan), salbiylar | V24 |
| `v2-intent.json` | `eb`, offer-2, intent, quote `extraData`, shifrlangan intent, `decisions` | V25 |
| `v2-release.json` | release-2, rollout-2, bucket, `update` (ilova) va `check` (server) qarorlari | V26 |

## Manbalar

- RFC 7748 (X25519), RFC 5869 (HKDF), RFC 8032 (Ed25519), RFC 8446 (TLS 1.3: `nonce = iv XOR seq` g'oyasi), NIST SP 800-38D (GCM).
- Microsoft CNG: named curves (`BCRYPT_ECC_CURVE_25519`), `BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO`, `BCryptEncrypt` (GCM padding taqiqi).
- `ob-docs/xavfsizlik/desktop/01-AUDIT.md`, `02-TAHDID-MODELI.md`, `03-KRIPTO-PROTOKOL-v2.md`, `04-SERVER-VAZIFALARI.md`, `05-ILOVA-UCHUN-VAZIFALAR.md` (§9 spec patch).
