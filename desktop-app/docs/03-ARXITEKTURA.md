# 03. Arxitektura: kompyuter ilovasi va sayt (variantlar, tavsiya, oqimlar)

Sana: 2026-11-25. TADQIQOT/loyiha, kod yozilmagan. Belgilar: **[K]** kodda bor, **[F]** tashqi manba bilan, **[T]** taxmin/loyiha.

Egasi talabi (mazmuni): ilova o'rnatiladi; kompyuter serverda ro'yxatdan o'tadi (reg raqami); ovoz FAQAT shu reg raqami bo'yicha; sayt ilova bilan doimiy aloqada; aloqa uzilsa ovoz imkoni yo'qoladi (serverda ham, frontdan ham hech qanday yo'l bilan); kompyuter to'liq server tomonda nazorat qilinadi.

## 1. Eng muhim topilma: "sayt <-> ilova mahalliy port" majburiy EMAS va xavfsizlik uchun asos bo'lmasligi kerak

Egasi "sayt ilova bilan bir port orqali doimiy aloqada" degan. Tekshiruv natijasi:

1. Brauzer (sayt) bilan ilova o'rtasidagi mahalliy aloqa **soxtalashtirilishi mumkin va brauzer-turiga bog'liq** (quyida 3-bo'lim): Safari `ws://127.0.0.1` ni bloklaydi, Chrome/Edge/Firefox foydalanuvchidan ruxsat so'raydi (LNA), korporativ siyosat uni o'chirishi mumkin. Bu muhim emas, chunki xavfsizlik uchun mahalliy kanal **hech narsani isbotlamaydi**: kompyuterdagi har qanday dastur (yoki skript) 127.0.0.1 portda "men ilovaman" deb javob bera oladi.
2. Xavfsizlikning haqiqiy asosi **ilova <-> server** kanali: u qurilma kaliti (TPM) bilan imzolangan va mTLS. Sayt serverga "qurilma onlayn" holatini so'raydi, ilova bilan bevosita gaplashmaydi.
3. Shuning uchun tavsiya: **server asosiy (haqiqat manbai); mahalliy port faqat qulaylik** (avtomatik juftlash, "ilova ishlayaptimi" ko'rsatkichi). Mahalliy port ishlamasa ham (Safari, LNA rad etilgan, firewall) tizim ishlaydi: foydalanuvchi 6 xonali kodni ilovaga kiritadi yoki deep link bilan ilovani ochadi.

Bu egasi talabini bajaradi: sayt ilova bilan **doimiy** aloqada bo'lishi "qurilma onlayn" holatini server orqali oladi; aloqa uzilsa server holatni darhol o'zgartiradi (presence TTL).

## 2. Variantlar

![dk-01 umumiy arxitektura](chizmalar/dk-01-umumiy-arxitektura.png)

### A. Faqat mahalliy port (brauzer <-> 127.0.0.1 <-> ilova), ilova serverga so'rov yuboradi

| | |
|---|---|
| Qanday | Sayt JS `ws://127.0.0.1:47831`ga ulanadi, ilova javob beradi va ovoz tasdig'ini imzolab brauzerga qaytaradi; brauzer serverga yuboradi |
| Afzallik | o'rnatish oson ko'rinadi; server minimal o'zgaradi |
| Kamchilik | (1) tasdiq brauzer orqali o'tadi: relay/replay, "front orqali yuborish" mumkin; (2) Safari, LNA, mixed content; (3) ilova bilan server o'rtasida doimiy kanal yo'q => "uzilsa ovoz yo'q" talabi bajarilmaydi (server ilova tirikligini bilmaydi) |
| Hukm | **Rad.** Egasi talabiga (server nazorati, uzilish) mos emas |

### B. Faqat server kanali (ilova <-> server doimiy, brauzer <-> ilova aloqasi yo'q)

| | |
|---|---|
| Qanday | Ilova serverga doimiy wss+mTLS kanal ochadi (heartbeat). Brauzer faqat serverga gaplashadi. Juftlash: sayt bir martalik 6 xonali kod yoki QR/deep link (`obdesk://pair?code=...`) beradi, ilova serverga kodni imzo bilan yuboradi |
| Afzallik | brauzer cheklovlari (Safari, LNA, mixed content, sertifikat) **yo'q**; xavfsizlik to'liq server tomonida; mahalliy port hujumlari yo'q (DNS rebinding, soxta localhost) |
| Kamchilik | juftlash foydalanuvchi uchun bir qadam ko'p (kod kiritish yoki deep link bosish); "ilova ishlayaptimi" ni sayt faqat server orqali biladi (yaxshi) |
| Hukm | **Xavfsizlik uchun eng yaxshi.** UX deep link bilan yaxshilanadi |

### C. Gibrid (TAVSIYA): server asosiy + mahalliy port qulaylik uchun

| | |
|---|---|
| Qanday | B ning hammasi + sayt JS mahalliy portni (Chrome/Edge/Firefox'da, ruxsat berilsa) **faqat juftlash kodini avtomatik uzatish** va "ilova topildi" ko'rsatish uchun ishlatadi. Mahalliy kanal orqali o'tgan hech narsa ishonchli emas: server hamma narsani ilovaning serverga kelgan imzolangan tasdig'idan oladi |
| Afzallik | qulaylik + xavfsizlik; mahalliy port ishlamasa B ga tushadi (graceful) |
| Kamchilik | ikki kanal = ko'proq kod va test (brauzer matritsasi); mahalliy portni xavfsiz qilish (Origin, token, Host) |
| Hukm | **Tavsiya.** 1-reliz: B + deep link; 2-reliz: mahalliy port avto-juftlash |

## 3. Brauzer cheklovlari (mahalliy port uchun)

| Mavzu | Holat | Manba |
|---|---|---|
| **Chrome Local/Loopback Network Access (LNA)** | Chrome 142 da ruxsat so'rovi (prompt) ishga tushgan; 138 da faqat flag. Ikki ruxsat: `local-network` (RFC1918, `.local`) va `loopback-network` (127.0.0.0/8, ::1, localhost). Public sayt loopback'ga `loopback-network` ruxsati bilan ulanadi | [F] developer.chrome.com/blog/local-network-access ; developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access |
| WebSocket | `ws://` ni LNA prompt boshqaradi; mixed content istisnosi: localhost, `*.localhost`, loopback IP, `.local`. Boshqa nom uchun `wss://` kerak | [F] shu manba |
| Prompt faqat secure context'da | `http://` top-level avtomatik rad; iframe uchun Permissions-Policy | [F] shu manba |
| **PNA preflight** (`Access-Control-Request-Private-Network`) | eskirgan, hech qachon majburiy bloklovchi bo'lmagan; LNA uning o'rnini bosdi. Yangi kodga shart emas, lekin zarar ham bermaydi (javob sarlavhasini qo'shish) | [F] shu manba |
| Korporativ siyosat | admin saytga oldindan ruxsat/taqiq bera oladi: prompt chiqmasligi mumkin | [F] developer.chrome.com/blog/local-network-access |
| Edge | Chromium asosida, xuddi shunday bo'lishi kutiladi; Edge hujjati topilmadi | [T] |
| **Firefox** | LNA prompt bor; `about:config`: `network.lna.enabled`, `network.lna.blocking`; admin siyosati `LocalNetworkAccess`; mixed content localhost uchun Firefox 55 dan olib tashlangan | [F] support.mozilla.org/en-US/kb/control-personal-device-local-network-permissions-firefox ; firefox-admin-docs.mozilla.org/reference/policies/localnetworkaccess/ ; bugzilla.mozilla.org/show_bug.cgi?id=903966 |
| **Safari** | https sahifadan `ws://127.0.0.1`/`ws://localhost` mixed content sifatida **bloklanadi**; self-signed `wss://` sertifikat xatosi beradi. WebKit bug 171934 (2026-03 holatida ochiq) | [F] bugs.webkit.org/show_bug.cgi?id=171934 ; developer.apple.com/forums/thread/120869 |
| WebSocket **Origin** | brauzer WebSocket'ga CORS qo'llamaydi, `Origin` yuboradi: ilova **Origin allowlist** majburiy tekshirishi kerak | [T] umumiy bilim |
| **Host** tekshiruvi (DNS rebinding) | faqat `Host: 127.0.0.1:<port>` / `localhost:<port>` qabul qilish | [T] |
| **localhost HTTPS sertifikat** | ommaviy CA `localhost`/IP uchun sertifikat bermaydi [T]. Plex usuli (`*.domen` -> 127.0.0.1 + haqiqiy sertifikat): ilovaga **private key tarqatiladi** => ajratib olinib, boshqalar ham foydalana oladi, sertifikat bekor qilinadi; Plex forumlarida zanjir/"unknown CA" muammolari ko'p [F] forums.plex.tv/t/stuck-plex-direct-certificate-unknown-ca-on-all-https-connections-macos/940582 . **Tavsiya etilmaydi** |
| **Zoom 2019 (CVE-2019-13450)** | Zoom Mac mijozi localhost 19421 portida veb-server ishga tushirgan; istalgan sayt kamerani yoqishi mumkin edi; ilova o'chirilsa ham server qolgan; keyin olib tashlangan | [F] rapid7.com/blog/post/2019/07/10/zoom-video-snooping-what-you-need-to-know/ ; nvd.nist.gov/vuln/detail/cve-2019-13450 |
| **Web eID (Estoniya)** muqobili | brauzer kengaytmasi + native messaging + native ilova; kengaytma ilovaga uzunlik-prefiksli JSON bilan ulanadi; Chrome `allowed_origins`, Firefox `allowed_extensions` | [F] github.com/web-eid/web-eid-system-architecture-doc ; github.com/web-eid/web-eid-webextension ; developer.mozilla.org/Add-ons/WebExtensions/Native_messaging |
| Custom URL protocol (deep link) | brauzer ilovani ishga tushiradi (foydalanuvchi "ochilsinmi" so'rovi), javob kanali yo'q => juftlash uchun mos | [T] |
| Port to'qnashuvi | zaxira portlar (Zoom 19421/19424 misoli): ilova bir nechta port sinaydi, mijoz ketma-ket urinib ilovaning o'ziga xos handshake'i bilan tekshiradi | [F] NVD + [T] |

**Mahalliy portni xavfsiz qilish qoidalari (C varianti uchun):** (1) faqat `127.0.0.1` (IPv6 `::1` ham) ga bind, hech qachon `0.0.0.0`; (2) Origin allowlist (faqat rasmiy domenlar), Host tekshiruvi; (3) har ulanishda ilova tasodifiy **sessiya tokeni** bilan, token faqat ilova oynasida ko'rinadigan yoki server orqali beriladigan kod; (4) mahalliy kanal orqali faqat `pair_code` va `status` o'tadi: ovoz, kalit, tasdiq o'tmaydi; (5) rate limit va yopish: ilova yopilganda port ham yopiladi (Zoom saboqi); (6) versiyalash: `hello {proto: 1}`; (7) brauzer kengaytmasi talab qilinmaydi (Safari va hamma uchun mos).

**Muqobil: Native messaging kengaytmasi (Web eID usuli).** Afzallik: Origin kengaytma manifestida qat'iy cheklanadi, port yo'q, Safari'da ham ishlaydi (paketlangan). Kamchilik: har brauzer uchun alohida kengaytma (Chrome Web Store, AMO, Mac App Store), foydalanuvchi o'rnatadi, ishlab chiqish va nashr xarajati (+8-12 odam-hafta [T]). Hukm: 2-bosqich, agar deep link + kod UX yetarli bo'lmasa.

## 4. Aloqa uzilganda nima bo'ladi (fail-closed, server tomonida)

![dk-03 ovoz oqimi va uzilish](chizmalar/dk-03-ovoz-oqimi-va-uzilish.png)

Talab: aloqa uzilsa ovoz berish imkoniyati yo'qoladi, serverda ham, frontdan ham hech qanday yo'l bilan ovoz yuborib bo'lmaydi.

Mexanizm (to'rt qatlam):

1. **Presence (TTL):** ilova gateway'ga har `heartbeat_interval` da imzolangan heartbeat yuboradi; gateway Redis'da `dk:pres:<device_id>` kalitini `presence_ttl` bilan yangilaydi. TCP uzilishi (FIN/RST) darhol ko'rinadi, "jim" uzilish TTL bilan.
2. **Ovoz yo'li (vote_path) ack bilan bog'liq:** mavjud `vote_paths` [K] (bir martalik, hisob+tashabbus+sessiya+qurilma+kalit, 10 daqiqa) desktop kanalida **faqat ilova ack'i** bilan yaratiladi (`dk_ack` yozuvi: session, device, nonce, imzo). Ack Redis'da, brauzerga ko'rinmaydi.
3. **Iste'mol paytida qayta tekshirish:** `vote_path` iste'mol qilinayotganda (atomik, mavjud `UPDATE ... WHERE used_at IS NULL`) server presence jonli ekanini va ack mavjudligini **yana** tekshiradi (Redis Lua). Uzilgan bo'lsa: `403 device_offline`, hisob o'zgarmaydi, `vote_path` bekor.
4. **Gate:** grant (`vote-gate`) faqat shu tekshiruvdan keyin yaratiladi/sarflanadi; presence yo'q bo'lsa grant berilmaydi. Core'ga yetgan qaror baribir imzolangan, Core'dagi mavjud himoyalar (UNIQUE, manifest, kill-switch) saqlanadi.

**Front orqali aylanib bo'lmasligi:** `POST /vote` so'rovi (brauzer yoki skript) `vote_path` ni tashiydi. `vote_path` ack bo'lmasa **yaratilmagan**; ack ilova imzosi (TPM kaliti) + tirik presence bilan bo'ladi; serverda desktop kanali ovozi `dk` isboti bo'lmasa qabul qilinmaydi (yo'l bo'yicha: `Channel = desktop`). Veb-ovoz (mavjud `web` kanali) kompyuterda panel rejimi `off` yoki `app_only` bo'lsa **umuman rad** (mavjud kanal siyosati [K] `VoteChannelPolicy`: `web` | `app_qr` | `off`). Yangi rejim `desktop_app` qo'shiladi: kompyuterda faqat ro'yxatdan o'tgan ilova.

**Chegara holatlar:**
- *Ovoz yuborilgan, javob kelmasdan kanal uzildi:* ovoz Core'da saqlangan bo'lishi mumkin. Idempotentlik mavjud (`UNIQUE (seasonId, voterKey)` [K], qayta urinish bir xil kvitansiya beradi). Ilova qayta ulangach foydalanuvchiga holat ko'rsatiladi.
- *Grace (kechirim):* `offline_grace` standart 10 s (paneldan 0-60). 0 qat'iy, lekin Wi-Fi uzilib-ulanishda ko'p rad beradi. Grace faqat **ovoz POST'i** uchun, `vote_path` yaratish uchun ack baribir tirik kanal talab qiladi.
- *Reconnect:* ilova eksponentsial backoff + to'liq jitter, `retry_after` ga bo'ysunadi (01-hujjat 1.5).
- *Server tomonda hammasi uzilsa (Redis yo'q):* **fail-closed**: presence tekshiruvi javob bermasa ovoz yo'q (mavjud qoida [M]: javob bermagan ombor = TRY_LATER, hech qachon "ha" emas).

## 5. Ro'yxatdan o'tish (reg) oqimi

![dk-02 reg](chizmalar/dk-02-royxatdan-otish-oqimi.png)

Qadamlar (to'liq protokol 05-hujjatda):
1. Ilova o'rnatiladi; **kalit** TPM/Enclave'da yaratiladi (eksport qilinmaydi), parametrlar xeshlanadi (02-hujjat §6).
2. `register/begin` -> server **EK zanjirini** ishlab chiqaruvchi CA allowlist bilan tekshiradi, MakeCredential challenge yuboradi.
3. Ilova ActivateCredential + Quote bilan javob beradi => AK shu EK'li TPM'da ekani isbotlandi.
4. Server `DeviceRegistry::register()` ga o'xshash mantiq bilan **o'zgarmas imzo** (EK/kalit HMAC) -> `device_id` (reg raqami, 32 hex) yaratadi. Idempotent: bir xil EK ikkinchi reg yaratmaydi. `vote_device_registry` jadvaliga desktop kanali qo'shiladi (migratsiya, trigger qoidalari mavjud: yozilgandan keyin o'zgarmaydi [K]).
5. **Hisobga bog'lash:** sayt (OneID sessiyasi) 6 xonali bir martalik kod beradi (5 daqiqa); ilova kodni qurilma imzosi bilan serverga yuboradi; server hisob <-> qurilma bog'lanishini yozadi. Ilova hech qachon OneID parolini/tokenini ko'rmaydi.
6. Kanal ochiladi, sozlamalar (heartbeat, min versiya) qaytariladi.

Reg raqami **qurilmaga** tegishli, hisobga emas. Bir qurilmaga bir nechta hisob (oila): limit 5 ovoz/mavsum (mavjud `DeviceGuard` [K], panel). Ovoz esa hisobdan keladi (OneID).

## 6. Hisob (OneID) <-> qurilma <-> telefon 2FA o'zaro bog'lanishi

| Qatlam | Nima isbotlaydi | Holat |
|---|---|---|
| OneID | fuqaro shaxsi (PINFL) | [K] mavjud |
| Reg qilingan kompyuter (desktop ilova) | "ovoz haqiqiy apparatdan va ilova orqali" | yangi |
| Telefon 2FA | ovoz profilga ulangan telefonda tasdiqlanadi (biometrik/qulf) | [K] mavjud (`PHONE_CONFIRM`) |
| Qurilma limiti | 5 ovoz/qurilma/mavsum | [K] mavjud |

Tavsiya: **hammasi saqlanadi**. Kompyuter ilovasi telefon 2FA'ni **almashtirmaydi**: u "yig'ilgan OneID loginlari bilan ommaviy ovoz" ga qarshi qo'shimcha qatlam (firibgarga har ovoz uchun alohida haqiqiy kompyuter kerak), telefon 2FA esa "fuqaroning o'z telefoni" omili. Ikkalasi bo'lsa ommaviy hujum narxi ko'tariladi (har hisob uchun telefon + kompyuter). Qaror kutayotgan savol: kompyuterda ovoz uchun telefon 2FA majburiy qoladimi? (00-hujjat, savol 3). Tavsiya: ha, qoladi (egasining 2026-11-24 qarori [M]).

## 7. Server tomonda nazorat

| Imkoniyat | Qanday | Holat |
|---|---|---|
| Qurilma bo'yicha ovoz hisobi | `vote_device_votes`, `vote_device_accounts` + reg `device_id` bo'yicha jamlama (panel: har qurilma, nechta ovoz) | [K] mavjud jadvallar + yangi ko'rinish |
| Limit | 5/mavsum (panel `/control/vote/devices`), trust darajasi bo'yicha qo'shimcha kvota (`desktop_soft` past) | [K] `DeviceRegistryLimits` |
| Bloklash/karantin | `status`: `active|revoked|blocked|quarantined` | [K] |
| Masofadan bekor qilish | panel -> `status=revoked`; gateway kanalga `revoke` buyrug'i yuboradi, ilova kalitni o'chiradi (ixtiyoriy), kanal yopiladi; ochiq `vote_path`/grant bekor | yangi (gateway) |
| Kill-switch | mavjud ovoz kill-switch [K] (`vote_killswitch_events`) + desktop kanalini alohida o'chirish (`desktop_enabled=false`) | [K]+yangi |
| Minimal versiya | `min_app_version`: eski ilova kanal ulanmaydi, "yangilang" xabari | yangi |
| Drift | parametr o'zgarsa jurnal va (panel) karantin | [K] |
| Jurnal | audit_log (`vote.desktop.*`), ulanish/uzilish jurnali (`desktop_session`), `vote:audit` ga qo'shimcha tekshiruv: desktop ovozida ack yo'qligi | yangi |
| Superadmin | to'liq ko'radi, hech qanday ogohlantirish/limit/sabab so'ralmaydi (audit jim) | [M] qaror |

## 8. Mavjud tizim bilan integratsiya nuqtalari

| Nuqta | Fayl/jadval [K] | O'zgarish |
|---|---|---|
| Qurilma registri | `src/Modules/Vote/Device/DeviceRegistry.php`, `vote_device_registry` (immutable_fingerprint, trust_level, param_snapshot, status) | `channel` ga desktop OS'lari; yangi trust qiymatlari; `HARD_DESKTOP`; fingerprint EK'dan |
| Ovoz yo'li | `src/Modules/Vote/Device/VotePaths.php` (`vote.paths.ttl`, atomik iste'mol) | desktop kanalida yaratish sharti: ack; iste'mol sharti: presence |
| Qurilma qo'riqchisi | `DeviceGuard`, `DeviceGate`, `DeviceMiddleware` | desktop kanali uchun `DeviceFacts` ga `presence` maydoni |
| Kanal siyosati | `src/Modules/Vote/Channel/VoteChannelPolicy.php` (`web|app_qr|off`) | yangi rejim `desktop_app` |
| Telefon 2FA | `src/Modules/Vote/Phone/*` | o'zgarmaydi |
| Qurilma limiti sozlamalari | `DeviceRegistryLimits` | yangi kalitlar (06-hujjat §6) |
| Ovoz Gate / Core | `src/Modules/Vote/Gate/*`, `services/vote-core` | Gate: presence jonli sharti; Core o'zgarmaydi |
| `vote_citizen_state` va fuqaro ovoz holati | fuqaro ovoz holati hisoblagichi (2026-11-25 hisobotlari) | kanal belgisi `desktop` qo'shiladi |
| Registr agenti | ob-docs/hisobot/2026-11-25-qurilma-registri.md (hozir boshqa agent ustida; fayl hali yo'q edi) | **bu hujjat unga moslashadi, takrorlamaydi**: desktop = registrning yangi kanali |

## 9. Ilovaga ovoz tanlovi bilan nima uzatiladi, ovoz siri

**Ilovaga (mahalliy kanal yoki server kanali orqali) uzatiladi:** faqat `initiative_id` (ko'rsatish uchun), nonce `N`, `pair_code`. **Uzatilmaydi:** OneID tokeni, PINFL, telefon, ism. Ilova hisob shaxsini bilmaydi: u faqat "qurilma + nonce + tashabbus" ni imzolaydi.

**Ovoz siri (mavjud model saqlanadi [M]):** ovoz yozuvi (Mongo `votes`) `voterKey` (HMAC) bilan bog'langan, qurilma yozuvi (`vote_device_votes`) "bu qurilmadan N ta hisob ovoz berdi" deb saqlaydi, lekin **kim qaysi tashabbusga** degan bog'lanish qurilma jadvalida kvitansiya tokenisiz saqlanmaydi. Desktop ack yozuvi (`dk_ack`) Redis'da qisqa TTL bilan turadi va `session + device + nonce` ni saqlaydi, tashabbus id'si ichida; ovozdan keyin (TTL yoki iste'moldan) o'chiriladi. Ulanish jurnali (`desktop_session`) faqat ulandi/uzildi, ovoz mazmuni va hisob havolasi **yo'q** (qurilma darajasi). **Xavf:** server (va superadmin) hisob + qurilma + vaqt bo'yicha bog'lashi mumkin; bu mavjud tizimda ham shunday (superadmin = to'liq ega [M]); tashqi hujumchi uchun ovoz siri DB'dan tashqari oshkor bo'lmasligi kerak (jurnalda hisob+tashabbus birgalikda yozilmasin).

## 10. Ochiq texnik qarorlar

1. Presence'ni Redis'da (Cluster/Sentinel) saqlash yoki gateway xotirasida + Redis lease: 01-hujjat 1.4.
2. Gateway tili: Go (go-attestation, go-tpm) yoki Rust: 06-hujjat.
3. mTLS yoki imzolangan WebSocket: tavsiya **mTLS emas, TLS 1.3 + qurilma kaliti imzosi** (ilova-darajasidagi challenge), chunki client-cert boshqaruvi (CA, bekor qilish, 1-4 mln sertifikat) og'ir; ikkalasi ham mumkin [T]. 05-hujjatda ikki variant.
4. HTTP/3 (QUIC) yoki WebSocket vs gRPC: WebSocket oddiy va keng qo'llab-quvvatlanadi; gRPC streaming ham mos: [T] tavsiya WebSocket + binar/JSON freymlar.

## Manbalar

- Chrome LNA: https://developer.chrome.com/blog/local-network-access ; https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access
- Firefox LNA: https://support.mozilla.org/en-US/kb/control-personal-device-local-network-permissions-firefox ; https://firefox-admin-docs.mozilla.org/reference/policies/localnetworkaccess/ ; https://bugzilla.mozilla.org/show_bug.cgi?id=903966
- Safari: https://bugs.webkit.org/show_bug.cgi?id=171934 ; https://developer.apple.com/forums/thread/120869 ; https://developer.apple.com/forums/thread/727831
- Zoom: https://www.rapid7.com/blog/post/2019/07/10/zoom-video-snooping-what-you-need-to-know/ ; https://nvd.nist.gov/vuln/detail/cve-2019-13450 ; https://www.bankinfosecurity.com/zoom-reverses-course-removes-local-web-server-a-12760
- Web eID: https://github.com/web-eid/web-eid-system-architecture-doc ; https://github.com/web-eid/web-eid-webextension ; https://developer.mozilla.org/Add-ons/WebExtensions/Native_messaging
- Plex sertifikat tajribasi: https://forums.plex.tv/t/stuck-plex-direct-certificate-unknown-ca-on-all-https-connections-macos/940582
- Repo [K]: `src/Modules/Vote/Device/{DeviceRegistry,VotePaths,DeviceGuard,DeviceGate}.php`, `src/Modules/Vote/Channel/VoteChannelPolicy.php`, `src/Modules/Vote/Phone/*`, `ob-docs/vote/QURILMA-SIYOSATI.md` §2b-2c, §12-14, `ob-docs/api/mobil-deeplink.md`, `mobil-telefon-ulash.md`, `mobil-firebase-qurilma.md`, `ob-docs/arxitektura/MALUMOTLAR-ARXITEKTURASI.md` §2.2, `ob-docs/deploy/50-20MLN-VA-PROD-ARXITEKTURA.md` §3.2.

## Taxminlar

1. Edge LNA xulq-atvori Chrome bilan bir xil deb faraz qilingan; Edge hujjati topilmadi.
2. Origin/Host tekshiruvi qoidalari, WebSocket CORS qo'llamasligi: umumiy bilim, alohida manba keltirilmagan.
3. Public CA localhost/IP uchun sertifikat bermaydi: taxmin (CA/B talablari bo'yicha), tekshirilmagan.
4. TLS+imzo vs mTLS tanlovi, gateway texnologiyasi: loyiha tavsiyasi, PoC bilan tasdiqlanadi.
5. `desktop_app` kanal rejimi, `dk_ack`, `desktop_session`: yangi, hali mavjud emas; nomlar shartli.
6. Bu hujjat yozilganda `2026-11-25-qurilma-registri.md` hisoboti hali yo'q edi; registr kodi (`DeviceRegistry.php`) o'qildi, uning yakuniy shakli o'zgarishi mumkin.
