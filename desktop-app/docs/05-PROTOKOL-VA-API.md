# 05. Protokol va API: kompyuter ilovasi

Sana: 2026-11-25. Loyiha (hali yozilmagan): **barcha nomlar, yo'llar, kodlar shartli** va PoC'da tasdiqlanadi. Mavjud mobil API bilan farq oxirida. Belgilar: **[K]** mavjud kodda, **[T]** yangi/taxmin.

## 1. Umumiy qoidalar

- Ilova <-> server: **TLS 1.3**, domen `gw.<domen>` (alohida host, CDN'siz), sertifikat pinning (ikki pin: joriy + zaxira). HTTPS REST (ro'yxat, versiya) + **WebSocket** (`wss://gw.<domen>/dk/v1/channel`) doimiy kanal uchun.
- Autentifikatsiya: **qurilma kaliti imzosi** (ECDSA P-256 yoki RSA-PSS, TPM'dagi kalit). Mijoz sertifikati (mTLS) o'rniga ilova-darajadagi challenge-javob (1-4 mln sertifikatni boshqarishdan qochish [T]); mTLS ham mumkin variant.
- Barcha so'rov sarlavhalari: `X-DK-Version: 1`, `X-DK-App: <platform>/<app_version>`, `X-DK-Device: <reg raqami (device_id)>` (ro'yxatdan keyin). Vaqt: server soati asos (`/dk/v1/time`), ilova soat siljishini hisobga oladi.
- Imzolanadigan satrlar UTF-8, `|` bilan ajratilgan, prefiks versiyali (mavjud mobil uslubiga mos [K] `ob-phone-*-v1|...`).
- Xatolar: `{"error":{"code":"...","message":"...","retry_after":ms}}`.

## 2. Reg raqami formati

`device_id` = `HMAC-SHA256(pepper, "reg1|desktop|<tur>|<kalit-xeshi>")` ning **birinchi 128 biti, 32 kichik hex belgi** (mavjud `DeviceRegistry::idOf` bilan bir xil format [K]). Tur: `ek` (daraja A), `key` (B), `soft` (C). Foydalanuvchiga ko'rsatiladigan qisqa shakl: `OB-XXXX-XXXX` (device_id ning dastlabki 8 belgisi, katta harf, tekshirish belgisi bilan) [T]: qo'llab-quvvatlash uchun, hisob mantiqida ishlatilmaydi.

## 3. Ro'yxatdan o'tish

### 3.1. `POST /dk/v1/register/begin`

Tana (02-hujjat §6.4 dagi `dk-reg-1`): `platform`, `arch`, `app_version`, `install_nonce`, `tpm{...}`, `enclave{...}`, `params_hashed{...}`, `signals{...}`.

Javob `200`:
```json
{"reg_session":"<ixtiyoriy tasodifiy 128 bit>","ttl":300,"nonce":"<32 bayt b64url>",
 "credential_blob":"<MakeCredential natijasi, TPM bor bo'lsa>","encrypted_secret":"...",
 "trust_pending":"desktop_tpm|desktop_key|desktop_soft"}
```
Server: EK zanjirini (leaf -> ishlab chiqaruvchi CA) tekshiradi; hypervisor/SMBIOS signali; reg limiti (IP/ASN tezligi); `app_version >= min`.

### 3.2. `POST /dk/v1/register/finish`

```json
{"reg_session":"...","activated_secret":"<ActivateCredential natijasi>",
 "quote":{"msg_b64":"...","sig_b64":"...","pcr_sel":[0,2,4,7]},
 "app_sig":"<imzo: ob-dk-reg-v1|reg_session|nonce|ak_name|hash(ek_pub)>"}
```
Javob `201`: `{"device_id":"<32 hex>","short":"OB-ABCD-1234","trust":"desktop_tpm","status":"active","created":true,"settings":{"heartbeat":30,"min_version":"1.0.0"}}`. Bir xil EK ikkinchi marta: `200 created=false` (idempotent, mavjud `DeviceRegistration` kabi [K]).

### 3.3. Hisobga bog'lash

- `POST /api/v1/desktop/pair-code` (sayt, OneID sessiyasi, **mavjud sayt sessiyasi** orqali): `{"initiative_id":"<uuid>?"}` -> `{"code":"483920","expires_in":300}` (6 xonali, bir martalik, faqat SHA-256 saqlanadi, mavjud QR token qoidasiga o'xshash [K] `vote_qr_tokens`).
- `POST /dk/v1/pair` (ilova): `{"code":"483920","sig":"<imzo: ob-dk-pair-v1|device_id|code|server_nonce>"}` -> `200 {"paired":true}`. Server hisob <-> qurilma bog'lanishini yozadi. Xato: `410 pair_gone` (muddati o'tgan/ishlatilgan), `403 device_inactive`, `409 account_device_limit`.

## 4. Doimiy kanal (WebSocket)

`GET wss://gw.<domen>/dk/v1/channel` (Upgrade). Birinchi freym ilovadan `hello`, server `challenge`, ilova `auth`.

| Freym | Yo'nalish | Maydonlar |
|---|---|---|
| `hello` | ilova -> server | `{t:"hello", device:"<id>", ver:"1.2.3", proto:1}` |
| `challenge` | server -> ilova | `{t:"challenge", n:"<nonce 32B>", ts:<ms>}` |
| `auth` | ilova -> server | `{t:"auth", sig:"ob-dk-auth-v1|<device>|<n>|<ts>"}` imzosi; server kalitni registrdan oladi, `status=active` va `app_version >= min` tekshiradi |
| `ready` | server -> ilova | `{t:"ready", hb:30, ttl:75, grace:10, server_ts}` |
| `hb` | ilova -> server | `{t:"hb", seq:N, ts}` har `hb` soniyada; **har 10-chi heartbeat imzolangan** (`ob-dk-hb-v1|device|seq|ts`), qolganlari kanalga bog'liq (kanal o'zi autentifikatsiya qilingan). Javob `{t:"hb_ack", seq}` |
| `want_vote` | server -> ilova | `{t:"want_vote", nonce:"N", initiative_id, title, ttl:60}`: ilova oynada ko'rsatadi |
| `vote_ack` | ilova -> server | `{t:"vote_ack", nonce:"N", approve:true, sig:"ob-dk-vote-v1|<N>|<initiative_id>|<device>"}` (TPM imzo, OS qulfi/Hello tasdig'idan keyin) |
| `revoke` | server -> ilova | `{t:"revoke", reason}`: ilova kanalni yopadi, kalitni o'chiradi (ixtiyoriy) |
| `update_required` | server -> ilova | `{t:"update_required", min:"1.3.0", url}` |
| `bye` | har ikki tomon | `{t:"bye", retry_after_ms}` (drain/deploy) |
| `err` | server -> ilova | `{t:"err", code, message}` |

Server tomonida:
- Ulanish: `dk:pres:<device>` = `<gateway_id>|<conn_id>|<ts>`, TTL = `presence_ttl`; ikkinchi ulanish bo'lsa eski ulanishga `bye` yuboriladi (bitta kanal).
- `vote_ack`: nonce `SETNX dk:nonce:<N>` (bir martalik), imzo tekshiruvi, `dk_ack` yozuvi (`session, device, nonce, initiative_id, exp`) va PHP tomonga `vote_path` yaratish chaqiruvi.
- Ulanish uzilganda: presence o'chiriladi (yoki TTL kutiladi), shu qurilma bilan bog'liq ochiq `vote_path`/`dk_ack` bekor qilinadi.

## 5. Ovoz oqimi: sayt endpointlari (brauzer <-> server)

| Endpoint | Maqsad |
|---|---|
| `GET /{lang}/cabinet/vote/{id}/device/status` | "kompyuteringiz onlayn: ha/yo'q", reg raqami (qisqa), holat (`DESKTOP_OFFLINE`, `DESKTOP_NOT_PAIRED`, `DESKTOP_READY`); sayt har 2-5 s so'raydi (mavjud `/device/phone` kabi [K]) |
| `POST /{lang}/cabinet/vote/{id}/device/desktop-request` | ovoz so'rovi: server `want_vote` yuboradi, `{"nonce":"...","wait":60}` qaytaradi |
| `GET .../device/desktop` | holat so'rovi: `PENDING | APPROVED | REJECTED | EXPIRED | OFFLINE`; `APPROVED` bo'lsa **bir martalik `vote_path`** beriladi (mavjud `vote_paths` [K]) |
| `POST /{lang}/cabinet/vote/{id}` | ovoz (mavjud), `vote_path` bilan; kanal `desktop`; iste'mol paytida presence+ack tekshiruvi |

Javob kodlari (yangi): `403 device_offline`, `403 dk_proof_missing`, `403 device_revoked`, `403 app_outdated`, `403 desktop_disabled` (panel rejimi `off`), `409 vote_path_used`, `410 nonce_gone`. Mavjud kodlar saqlanadi: `device_limit`, `device_unidentified`, `phone_*` [K].

## 6. Brauzer <-> ilova mahalliy protokol (ixtiyoriy qulaylik, C varianti)

Faqat `pair_code` va holatni uzatadi. **Ishonchsiz kanal** hisoblanadi: server hammasini o'zi tekshiradi.

| Element | Qoida |
|---|---|
| Manzil | `ws://127.0.0.1:<port>/dk/local/v1` (faqat loopback; `::1` ham). Brauzerda LNA ruxsati so'raladi (Chrome 142+ [F]) |
| Portlar | 47831 -> 47835 ketma-ket (zaxira). Sayt hammasini sinaydi (500 ms timeout), `hello` javobidagi `app:"ob-desktop"` va `proto` bo'yicha tanlaydi |
| Handshake | brauzer: `{"t":"hello","proto":1,"nonce":"<sayt nonce>"}`; ilova: `{"t":"hello","app":"ob-desktop","proto":1,"ver":"1.2.3","paired":true,"device_short":"OB-ABCD-1234","online":true}` |
| Origin | ilova `Origin` sarlavhasini **allowlist** bilan tekshiradi (rasmiy domenlar). Noma'lum Origin: `403`, ulanish yopiladi |
| Host | `Host: 127.0.0.1:<port>` yoki `localhost:<port>`; boshqa Host: rad (DNS rebinding) |
| Token | ilova oynasi "ulash" bosilganda qisqa muddatli (60 s) tasodifiy `local_token` ko'rsatadi yoki `pair_code` o'zi token vazifasini o'taydi; tokensiz ulanishlar faqat `hello` ga javob oladi |
| Xabarlar | `pair {code}` (sayt -> ilova: kodni avtomatik uzatish), `status` (ilova -> sayt), `focus` (ilovani oldinga olish). **Ovoz, kalit, imzo, tasdiq o'tmaydi** |
| Versiyalash | `proto` butun son; mos kelmasa sayt B yo'liga (kod/deep link) tushadi |
| Deep link | `obdesk://pair?code=483920&origin=https://<domen>` (Windows/macOS/Linux URL sxemasi ro'yxatdan o'tadi); ilova ochiladi va kodni serverga yuboradi |
| Port yopilishi | ilova yopilsa port yopiladi (Zoom saboqi [F] NVD CVE-2019-13450) |
| Safari | `ws://` bloklanadi [F] bugs.webkit.org/show_bug.cgi?id=171934 => faqat deep link + kod yo'li |

## 7. Boshqa endpointlar (server -> yangi, ro'yxat)

| Yo'l | Kim | Maqsad |
|---|---|---|
| `GET /dk/v1/time` | ilova | server vaqti |
| `GET /dk/v1/config` | ilova | `heartbeat`, `ttl`, `min_version`, yangilanish URL |
| `POST /dk/v1/register/begin`, `.../finish` | ilova | reg |
| `POST /dk/v1/pair` | ilova | hisobga bog'lash |
| `WS /dk/v1/channel` | ilova | doimiy kanal |
| `POST /dk/v1/unregister` | ilova | foydalanuvchi qurilmani o'chiradi (imzo bilan) |
| `GET /dk/v1/update/check?v=&os=&arch=` | ilova | yangilanish metama'lumoti (imzolangan manifest) |
| `POST /api/v1/desktop/pair-code` | sayt | kod yaratish |
| `GET/POST .../device/desktop*` | sayt | 5-bo'lim |
| `GET /control/vote/desktop` (panel) | staff | ro'yxat, bekor qilish, statistika |
| `POST /control/vote/desktop/{id}/revoke` | staff | bekor + kanalga `revoke` |
| `POST /control/vote/desktop/kill` | staff | desktop kanalini o'chirish (kill-switch) |
| `GET /.well-known/ob-desktop.json` | hamma | yangilanish kaliti, rasmiy hash, min versiya (ixtiyoriy) |

## 8. OpenAPI parchasi (qisqa, `register/begin`)

```yaml
paths:
  /dk/v1/register/begin:
    post:
      summary: Kompyuterni ro'yxatdan o'tkazishni boshlash (attestatsiya)
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: '#/components/schemas/DkRegBegin' }
      responses:
        '200': { description: challenge (MakeCredential + nonce) }
        '403': { description: tpm_untrusted | vm_detected | app_outdated | reg_rate_limited }
        '429': { description: handshake limit; retry_after }
components:
  schemas:
    DkRegBegin:
      type: object
      required: [schema, platform, app_version, install_nonce]
      properties:
        schema: { type: string, enum: [dk-reg-1] }
        platform: { type: string, enum: [windows, macos, linux] }
        arch: { type: string, enum: [x64, arm64] }
        app_version: { type: string }
        install_nonce: { type: string, pattern: '^[A-Za-z0-9._-]{16,64}$' }
        tpm: { type: object }
        enclave: { type: object }
        params_hashed: { type: object, additionalProperties: { type: string } }
        signals: { type: object }
```

## 9. Xato kodlari (umumiy)

| Kod | HTTP/WS | Ma'nosi |
|---|---|---|
| `device_unidentified` | 403 | qurilma aniqlanmadi (mavjud [K]) |
| `device_not_registered` | 403 | reg yo'q |
| `device_offline` | 403 | kanal uzilgan (presence yo'q) |
| `device_revoked` / `device_blocked` / `device_quarantined` | 403 | holat |
| `tpm_untrusted` | 403 | EK zanjiri tasdiqlanmadi (rejimga qarab rad yoki past trust) |
| `vm_detected` | 403 | VM belgisi + siyosat rad |
| `app_outdated` | 426 | min versiyadan past |
| `desktop_disabled` | 403 | panelda o'chiq |
| `dk_proof_missing` | 403 | ack yo'q |
| `nonce_gone` | 410 | nonce ishlatilgan/muddati o'tgan |
| `pair_gone` | 410 | kod muddati o'tgan |
| `account_device_limit` | 409 | limit (5/mavsum yoki profilga bog'liq) |
| `rate_limited` | 429 | `retry_after` |
| `device_limit` | 403 | qurilma limiti (mavjud [K]) |

## 10. Mavjud mobil API bilan farq

| | Mobil ilova [K] (`mobil-firebase-qurilma.md`, `mobil-telefon-ulash.md`) | Kompyuter ilovasi [T] |
|---|---|---|
| Qurilma isboti | Play Integrity / DeviceCheck / App Check (Google/Apple serveri) | TPM EK zanjiri + AK quote (server o'zi tekshiradi, tashqi xizmat yo'q) |
| Kalit | Android Keystore / Secure Enclave (P-256), biometrik | TPM kalit / macOS Secure Enclave, OS qulfi/Hello |
| Kanal | stateless HTTP; ovoz so'rovlarida sarlavhalar | **doimiy WebSocket** (presence) + HTTP |
| Ovoz | ilova to'g'ridan-to'g'ri `POST /api/v1/vote` | brauzer `POST /vote` + `vote_path`, lekin yo'l ilova ack'isiz yaratilmaydi |
| Hisob | OneID bilan ilova ichida kirish | OneID brauzerda; ilova faqat bog'lash kodi |
| Telefon 2FA | ilova o'zi telefon | kompyuter ovozi ulangan telefonda tasdiqlanadi [K] (o'zgarmaydi) |
| Barqaror ID | `ANDROID_ID`, Keychain UUID (qayta o'rnatishda saqlanadi) | TPM EK (qayta o'rnatishda saqlanadi); macOS'da yo'q |
| Push | FCM | yo'q (kanal o'zi) |
| Limit | `DeviceGuard` 5/mavsum | xuddi shu `DeviceGuard`, reg `device_id` bo'yicha |

## Manbalar

- Repo [K]: `ob-docs/api/mobil-firebase-qurilma.md` (sarlavhalar, kodlar), `ob-docs/api/mobil-telefon-ulash.md` (imzo formatlari `ob-phone-*-v1`), `ob-docs/api/mobil-deeplink.md` (`vote_qr_tokens`, deep link), `src/Modules/Vote/Device/{DeviceRegistry,DeviceRegistration,VotePaths}.php`, `ob-docs/vote/QURILMA-SIYOSATI.md` §2b-2c.
- Chrome LNA: https://developer.chrome.com/blog/local-network-access ; Safari: https://bugs.webkit.org/show_bug.cgi?id=171934 ; Zoom: https://nvd.nist.gov/vuln/detail/cve-2019-13450
- TPM credential activation (TPM 2.0 spetsifikatsiyasi, tpm2-tools): https://tpm2-tools.readthedocs.io/ ; WebAuthn TPM attestation: https://www.w3.org/TR/webauthn-2/#sctn-tpm-attestation ; Keylime: https://keylime.readthedocs.io/en/latest/

## Taxminlar

1. Hamma yo'l, freym nomi, xato kodi, imzo prefikslari yangi va shartli.
2. mTLS o'rniga ilova-darajadagi imzo tavsiyasi: PoC va xavfsizlik auditi bilan tasdiqlanadi.
3. Heartbeat imzolash chastotasi (har 10-chisi) va imzosiz heartbeat'ning xavfsizlik darajasi: kanal autentifikatsiya qilingan deb faraz qilinadi; auditorlar bilan kelishiladi.
4. `OB-XXXX-XXXX` qisqa shakli: tavsiya.
5. TPM buyruqlar ketma-ketligi (MakeCredential/ActivateCredential/Quote) TPM 2.0 standart oqimi; Windows PCP orqali bevosita ActivateCredential mavjudligi va EK sertifikati olish yo'li PoC'da tekshiriladi.
