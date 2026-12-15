# LOCAL-PORT: sayt <-> ilova mahalliy kanali (v1, soddalashtirilgan 2026-11-27)

Holat: **normativ** (2026-11-30: §3.1 chaqiruvchi jarayonni tekshirish, §4.1 brauzer korporativ siyosati, §7 tahdid qatori yangilandi; orqaga mos: xabarlar va sxema o'zgarmagan; 2026-11-27 (5): §5 `link` imzosi v2, §7 yangi tahdid qatori; v1 o'zgarmagan). Sxema: `schemas/local-port.json`. Vektorlar: `test-vectors/misc.json` (`local_origin`, `local_host`), `signatures.json` (`link`). Mahalliy port ishlamaydigan brauzerlar uchun zaxira rejim `url_scheme` (`obvote://link`, server vositachiligida): §8, PROTOCOL §4.4, `test-vectors/link.json` (2026-11-27 (4), orqaga mos: §1-7 o'zgarmagan).

## 1. Vazifa (bitta)

Foydalanuvchi saytda ovoz bosganda sayt **hech narsa kiritilmasdan** shu kompyuterdagi ilovani topadi va uni hisobga bog'laydi: server bir martalik `challenge` beradi, ilova uni TPM DSK bilan imzolaydi, sayt imzoni serverga qaytaradi, server ro'yxatdagi kalit bilan tekshiradi (PROTOCOL §2.6). Kodsiz, seriya raqamsiz, juftlash oynasiz. Boshqa hech narsa (ovoz, taklif, intent, kalit, token) mahalliy kanaldan **o'tmaydi**: ovoz taklifi serverdan WS orqali, imzolangan intent ilovadan to'g'ridan-to'g'ri serverga ketadi. Kanal ishlamasa ovoz berib bo'lmaydi (fail-closed); haqiqat manbai server.

## 2. Tinglash: TASODIFIY port

| Qoida | Qiymat |
|---|---|
| Manzil | faqat `127.0.0.1` (va `::1` alohida soket). `0.0.0.0`, `::`, LAN TAQIQ |
| Port | ilova har ishga tushganda OS bergan **tasodifiy bo'sh port** (`bind 127.0.0.1:0`); qat'iy diapazon YO'Q. Port WS `hello.local_port` bilan serverga e'lon qilinadi (imzo ichida) va ilova yopilsa yoki qayta ishga tushsa o'zgaradi |
| Port kimga beriladi | faqat **autentifikatsiyalangan sayt sessiyasiga** (`POST /api/desktop/v1/site/link/begin`, OneID + CSRF) va (`desktop.link.require_same_ip`, standart yoqiq) faqat shu sessiya bilan **bir xil ommaviy manzildan** ulangan onlayn kompyuterlarga; eng ko'pi 5 ta port |
| Yo'l | `/ob-local/v1` (boshqa yo'l 404) |
| Protokol | WebSocket (RFC 6455), `Sec-WebSocket-Protocol: ob-local.v1`; boshqa HTTP: `OPTIONS` (PNA, §4) |
| Umr | ilova ishlayotganda; yopilsa port yopiladi |

Tashqaridan skanerlash hech narsa bermaydi: handshake `Origin` tekshiruvidan o'tmasa 403; o'tgan taqdirda ham ilova faqat imzolaydi, imzo esa faqat serverning bir martalik `challenge`'ini (muddati `desktop.link.ttl`) o'z hisobiga bog'laydi.

## 3. Handshake tekshiruvlari (ilova, SHART; buzilsa `403`)

1. **Origin**: `desktop.local.origins` (config `local_origins`) dagi qiymatlardan biriga **bayt-bayt teng** (sxema + host + port, kichik harf, oxirgi `/` yo'q). Origin yo'q, `null`, `http://`, katta harf, qo'shimcha yo'l: rad (vektor `local_origin`).
2. **Host** (DNS rebinding): `Host` = `127.0.0.1:<shu port>`, `localhost:<port>` yoki `[::1]:<port>` (aynan shu port) (vektor `local_host`).
3. Subprotocol = `ob-local.v1`.
4. Bir vaqtda ko'pi bilan 2 ulanish; har ulanish 10 s da 10 xabar; 2 KiB dan katta xabar = yopish; birinchi xabar 5 s ichida `hello` bo'lmasa yopish.

### 3.1. Chaqiruvchi jarayonni tekshirish (SHART, 2026-11-30; Windows 1.0.4 dan kodda, endi normativ)

`Origin` sarlavhasi dalil emas: brauzer uni soxtalashtirmaydi, lekin **har qanday mahalliy dastur** portga o'zi ulanib istalgan `Origin` yoza oladi. Shuning uchun §3 dagi tekshiruvlardan **oldin** ilova har qabul qilingan TCP ulanishning narigi uchi (mijoz) qaysi **jarayon**ga tegishli ekanini operatsion tizimdan aniqlaydi va faqat tanilgan brauzerga o'tishga ruxsat beradi.

| # | Qoida | |
|---|---|---|
| 1 | Tekshiruv **har** ulanishda, HTTP so'rovga (Upgrade ham, `OPTIONS` preflight ham) javob berishdan **oldin** bajariladi. Rad etilgan ulanishga **faqat** `403 Forbidden` (tanasiz, CORS/`Allow-*` sarlavhalarisiz) yuboriladi va ulanish yopiladi; WebSocket ochilmaydi, hech qanday xabar o'qilmaydi va ishlanmaydi, hech narsa imzolanmaydi. (HTTP so'rov boshi o'qilishi mumkin, lekin undan chiqarilgan hech narsa (`Origin`, `Host`) qarorga ta'sir qilmaydi.) | SHART |
| 2 | **Fail-closed**: jarayon aniqlanmadi, jadvaldan topilmadi, bir xil to'rtlik bir nechta egaga ko'rindi (noaniq), OS chaqiruvi xato berdi, platforma aniqlovchisi yo'q yoki sozlanmagan = rad. "Aniqlay olmadim, o'tkazaman" TAQIQ | SHART |
| 3 | Ruxsat faqat quyidagilarning **hammasi** bajarilsa: (a) jarayon obrazi ruxsat etilgan brauzer ro'yxatida; (b) platformaga xos ishonch sharti (quyidagi jadval) bajarilgan; (c) jarayon interaktiv foydalanuvchi sessiyasida (Windows: sessiya 0 emas va tizim jarayoni emas) | SHART |
| 4 | Ro'yxat: Chrome, Edge, Firefox, Brave, Opera, Vivaldi, Yandex Browser. **Ro'yxat ilova kodida** (imzolangan config yoki panel kaliti emas), yangi brauzer = yangi ilova relizi. Windows'dagi aniq jadval (fayl nomi -> imzolovchi `O=`) va qaror: `test-vectors/client-rules.json -> caller_windows` | SHART (tarkib) |
| 5 | Natija ulanishdan ulanishga ko'chmaydi: har yangi ulanish qayta aniqlanadi (imzo/paket tekshiruvi natijasi fayl yo'li + o'lcham + o'zgarish vaqti bo'yicha qisqa keshlanishi mumkin) | SHART |
| 6 | Rad sababi faqat mahalliy jurnalga (PII yo'q: `caller_unknown`, `caller_system`, `caller_image`, `caller_not_browser`, `caller_session`, `caller_unsigned`, `caller_signer`, `caller_unverified`, `caller_endpoint`, `caller_error`); sayt va serverga hech narsa yuborilmaydi. Brauzer uchun bu oddiy ulanish xatosi: sayt §8.1-2 bo'yicha `url_scheme` ga tushadi | SHART |

**Platformaga xos usul** (normativ talab: "ulanish egasi jarayonini OS jadvalidan aniq topish" va "brauzer ekanini firibgarlik qiyin bo'lgan mezon bilan tasdiqlash"; quyidagi tafsilotlar ilovalar amaldagi yo'li):

| OS | Jarayonni topish | Ishonch sharti (3b) | Holat |
|---|---|---|---|
| Windows | `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_CONNECTIONS`, IPv4 va IPv6): mijoz uchi (`local` = mijoz manzili, `remote` = bizning tinglovchi) satri -> PID; `QueryFullProcessImageNameW`, `ProcessIdToSessionId` | obraz fayl nomi (kichik harf) ro'yxatda **va** `WinVerifyTrust` bo'yicha haqiqiy Authenticode **va** imzolovchi (leaf) sertifikat subject `O=` aynan ro'yxatdagi qiymat; PID <= 4 yoki sessiya <= 0 = rad | amalda (Windows 1.0.4) |
| Linux | `/proc/net/tcp` va `/proc/net/tcp6` (yoki netlink `sock_diag`): mijoz uchi satri -> **uid** va soket `inode`; `/proc/<pid>/fd/*` ichidan `socket:[inode]` -> PID; `/proc/<pid>/exe` | obraz nomi ro'yxatda **va** `exe` yo'li tizim egaligida: yo'lning har komponenti `root` egali va boshqa foydalanuvchi yoza olmaydigan, hamda yo'l ruxsat etilgan ildizlardan birida (`/usr/bin`, `/usr/lib/<brauzer>`, `/opt/<brauzer>`, `/snap/<brauzer>/...`; Flatpak: `/.flatpak-info` dagi ilova identifikatori). `~/.local`, `/tmp`, `/home` ostidagi brauzer = rad (foydalanuvchi o'rnatishida Windows'dagi side-loading xavfining analogi). Imzo yo'q: shu sababli yo'l egaligi. Mijoz uid'i ilovaning uid'i bo'lishi shart | Linux ilovasi |
| macOS | `proc_listpids(PROC_ALL_PIDS)` + `proc_pidinfo(PROC_PIDLISTFDS)` + `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`: `insi_fport` / `insi_lport` mos soket -> PID (faqat o'z uid'idagi jarayonlar ko'rinadi: yetarli) | `SecCodeCopyGuestWithAttributes(kSecGuestAttributePid)` + `SecCodeCheckValidity` + talab `anchor apple generic and certificate leaf[subject.OU] = "<TeamID>"` (brauzerga xos Team ID; brauzer yordamchi jarayonlari ("Helper"): bir xil Team ID va identifikator prefiksi). Team ID qiymatlari real o'rnatilgan brauzerdan `codesign -dv` bilan tasdiqlanadi, spec'da ro'yxati yo'q | macOS ilovasi |

Qoldiq xavf: bir xil foydalanuvchi huquqidagi zararli dastur haqiqiy brauzer jarayoniga kod kiritsa (injection; foydalanuvchi o'rnatishida DLL side-loading) yoki ishonchli brauzerni o'zi boshqarsa tekshiruvdan o'tadi; shu sababli §7 dagi server tomoni limitlari saqlanadi. Tekshiruv server qoidasi emas (server uni ko'rmaydi): protokol va sxemalar o'zgarmagan, tekshiruvsiz eski ilova nusxalari protokol bo'yicha mos.

## 4. Brauzer cheklovlari

Chrome/Edge (LNA): public sayt `127.0.0.1` ga ulanishdan oldin ruxsat so'raydi; sayt "ilovani ulash" bosilganda (ovoz tugmasi) ulanadi, ruxsat rad etilsa "ilovaga ruxsat bering" yo'riqnomasi. Firefox shunga o'xshash. Safari (https sahifadan `ws://127.0.0.1` bloklanadi) mahalliy kanalni sinamaydi: unda `url_scheme` rejimi (§8); LNA rad etilsa yoki siyosat bloklasa ham shu rejimga tushiladi. `OPTIONS /ob-local/v1/*`: faqat ruxsat etilgan Origin uchun `Access-Control-Allow-Origin: <aynan origin>`, `Access-Control-Allow-Private-Network: true`, `Vary: Origin`; ruxsatsiz Origin `403`. Localhost uchun TLS sertifikat (Plex usuli) TAQIQ.

### 4.1. Brauzer korporativ siyosati (2026-11-30, TAVSIYA)

Egasi qarori: fuqaro hech qanday brauzer oynasini ko'rmasin (LNA ruxsat so'rovi va `obvote://` "Ochish?" so'rovi). Ilova buni brauzerning **korporativ siyosati** orqali bajara oladi (faqat Chromium: Chrome, Edge; Firefox va Safari uchun yo'q):

| Siyosat kaliti | Qiymat |
|---|---|
| `LoopbackNetworkAllowedForUrls` (Chrome/Edge 146+) | `local_origins` |
| `LocalNetworkAccessAllowedForUrls` (142+) | `local_origins` |
| `AutoLaunchProtocolsFromOrigins` | `[{"allowed_origins": [<local_origins>], "protocol": "obvote"}]` |

1. Manba **faqat** imzolangan config `settings.local_origins` (panel `desktop.local.origins`): ilovaning Origin allowlist'i (§3-1) bilan **aynan bir xil**; boshqa sayt qo'shilmaydi. Yozishdan oldin har Origin `^https?://[a-z0-9.-]{1,253}(:[0-9]{1,5})?$` ga tekshiriladi, <= 20 ta (panel diapazoni); begona belgi siyosat JSON'iga tushmaydi.
2. Faqat o'zimiz yozgan qiymatlar boshqariladi; korporativ/boshqa yozuvlarga tegilmaydi; o'chirishda bizniki olib tashlanadi.
3. Kamchilik: brauzer menyusida "Tashkilot tomonidan boshqariladi" yozuvi chiqadi (egasi qabul qilgan); eski brauzer kalitlarni e'tiborsiz qoldiradi. Shu sababli `local_origins` ga faqat ishonchli `https` Origin'lar qo'yiladi.
4. Yozish joyi (amalda/reja): **Windows** `HKLM\SOFTWARE\Policies\{Google\Chrome, Microsoft\Edge}` (xizmat; amalda 1.0.11); **Linux** `/etc/<brauzer>/policies/managed/ob-companion.json` (root yordamchi, alohida fayl; Firefox qamrovdan tashqarida); **macOS** statik `.pkg` postinstall yoki "qo'llab-quvvatlanmaydi (MDM kerak)". Siyosat yozilmasa ilova baribir ishlaydi: brauzer ruxsat so'raydi, `url_scheme` zaxirasi §8.

## 5. Xabarlar (`schemas/local-port.json`)

| Xabar | Yo'nalish | Maydonlar | Ilova nima qiladi |
|---|---|---|---|
| `hello` | sayt -> ilova | `proto: 1` | `hello` javobi: `app: "ob-desktop"`, `proto`, `version` |
| `link` | sayt -> ilova | `challenge` (32 B b64u) | ilova serverga **onlayn va ro'yxatdan o'tgan** bo'lsa, `ts` oladi va `link_result {device_id, ts, sig, assertion?}` qaytaradi, `sig = RS256(DSK)` yoki macOS’da `ES256(DSK)` over `M("ob.dk.link.v1", {device_id, ch: challenge, ts})`; bo'lmasa `error not_ready`; kompyuterda TPM 2.0 yo'q/o'chiq bo'lsa `error no_tpm` (sayt "bu kompyuterdan bo'lmaydi, telefondagi ilovadan bering" matnini ko'rsatadi) |
| `status` (2026-11-27 (6)) | sayt -> ilova (`hello` dan keyin) | - | `status {state, dk, version}`: ilova holati (PROTOCOL §7.1 kodi) va barqaror sabab kodi `dk` (`desktop-app/docs/14-SABAB-KODLARI.md`, masalan `DK-NET-2`); qurilma identifikatori, port, hisob ma'lumoti YO'Q. Sayt "Tekshirish" sahifasi va xato matni uchun |
| `error` | ilova -> sayt | `code`: `bad_origin`, `bad_host`, `bad_message`, `rate_limited`, `proto_unsupported`, `not_ready`, `no_tpm`; ixtiyoriy `dk` (faqat `not_ready` / `no_tpm` bilan: nima uchun tayyor emas) | so'ng yopish |

`sig` maydoni ikkala versiyada ham o‘z nomini saqlaydi. `sig_dsk` faqat sxemadagi tur nomi. Windows va Linux uchun RS256 imzosi bilan `assertion` uzatilmaydi. Mac uchun ES256 imzosi va `assertion` birgalikda majburiy. Server algoritmni ro‘yxatdan o‘tgan qurilma kaliti bo‘yicha tekshiradi.

**`link` imzosi v2** (2026-11-27 (5), xavfsizlik auditi S-12): ilovaning serverga ulanishi **v2** sessiya (`ob-dk.v2`, PROTOCOL §5.6) bo'lsa, `link_result = {t, v: 2, device_id, ts, sig, assertion?}`, `sig = RS256(DSK)` yoki macOS’da `ES256(DSK)` va majburiy `assertion` bilan. Imzolanadigan xabar `M(L/link, {device_id, ch: challenge, ts, conn, origin})`; `L` = `ShokirjonMK/ob-desktop/v2` (prod) yoki `MKdev/ob-desktop/v2` (dev), `conn` = ilovaning **joriy** v2 WS ulanishi id'si (challenge'dagi `conn`), `origin` = shu mahalliy ulanish handshake'idagi `Origin` (§3-1 tekshiruvidan o'tgan, aynan). Sayt `link_result` ni o'zgartirmasdan `site/link/finish` ga `v: 2` bilan uzatadi; server `conn` ni qurilmaning jonli v2 sessiyasidan, `origin` ni `site/link/finish` so'rovining `Origin` sarlavhasidan o'zi qo'yib tekshiradi (mos kelmasa `bad_signature`). Natija: imzo faqat shu jonli ulanish va shu sayt origin'i uchun yaroqli; boshqa ulanishga yoki boshqa origin'ga ko'chirib bo'lmaydi. v1 sessiyada (va `v` yo'q bo'lsa) yuqoridagi v1 imzo o'zgarmaydi. Vektor: `v2-session.json -> link_v2`.

Ilovada **oyna ham, tasdiq ham yo'q**: imzolash avtomatik (tray holati o'zgaradi, xolos). Xavfsizlik shu: imzo faqat serverning bir martalik challenge'iga, faqat ruxsat etilgan sayt Origin'idan, server esa uni faqat shu OneID sessiyasi (+ bir xil manzil) uchun qabul qiladi.

## 6. Sayt algoritmi (ovoz tugmasi bosilganda, kod kiritilmaydi)

1. `GET .../desktop/status`: `DESKTOP_NOT_LINKED` yoki `DESKTOP_READY`.
2. `POST /api/desktop/v1/site/link/begin` -> `{challenge, ports[], expires_in}`. `ports` bo'sh bo'lsa: "ilovani ishga tushiring / yuklab oling" (yuklash rozilik rejimi `site` da shu yerda).
3. Har bir port uchun (500 ms): `ws://127.0.0.1:<port>/ob-local/v1` -> `hello` -> `link {challenge}` -> `link_result`.
4. macOS uchun `link_result` ichida `sig` (ES256) va `assertion` (App Attest, base64url) majburiy. Sayt `assertion`ni o‘zgartirmasdan aynan shu nom bilan yuboradi (APPLE.md §7). `v` kelgan bo‘lsa, u ham uzatiladi. `POST /api/desktop/v1/site/link/finish {challenge, device_id, ts, sig, assertion?, v?}` -> server imzoni ro'yxatdagi DSK bilan tekshiradi, qurilma holati/onlayn/versiya/tamper/manzilni tekshiradi va (user, session, device) ni bir ovoz uchun bog'laydi (`desktop.vote.offer_ttl + desktop.vote.path_ttl`).
5. Shundan keyin `desktop/start` -> `vote_offer` WS orqali -> ilova intentni imzolab serverga yuboradi (oynasiz) -> status `ELIGIBLE` + `confirm` -> yakuniy tasdiq (PROTOCOL §6).

## 7. Tahdidlar

| Tahdid | Chora | Qoldiq |
|---|---|---|
| Begona sayt portga ulanadi | Origin allowlist (brauzer Origin'ni soxtalashtirmaydi), LNA | yo'q |
| Tashqi skaner portni topadi | port tasodifiy va faqat autentifikatsiyalangan sessiyaga beriladi; skaner Origin'siz 403 oladi; imzosiz hech narsa yo'q | past |
| Mahalliy zararli dastur portni egallab "ilova" deydi | sayt javobni baribir serverga yuboradi: server faqat **ro'yxatdagi TPM kaliti** imzosini qabul qiladi; soxta ilova imzo qilolmaydi | yo'q |
| Boshqa odamning challenge'ini ishlatish | challenge sessiya + hisobga bog'liq, bir martalik, qisqa muddat | yo'q |
| Mahalliy jarayon (brauzer emas) `Origin` sarlavhasini soxtalashtirib portga ulanadi va challenge'ni imzolatadi (2026-11-27 (5)) | challenge faqat autentifikatsiyalangan sessiyaga, shu sessiya + ommaviy IP'ga bog'liq, bir martalik, `desktop.link.ttl`; v2 imzo `conn` va `origin` ni o'z ichiga oladi (boshqa ulanishga ko'chirilmaydi); ilova TCP ulanish egasi jarayonini aniqlaydi va faqat ishonchli brauzer jarayonini qabul qiladi (§3.1: Chrome/Edge/Firefox/Brave/Opera/Vivaldi/Yandex; Windows 1.0.4+: Authenticode + ishlab chiqaruvchi, Linux: tizim egaligidagi yo'l, macOS: kod imzosi Team ID), aniqlanmasa yoki boshqa jarayonga `403`, imzo yo'q (fail-closed); qurilma bo'yicha turli hisoblar limiti `desktop.vote.accounts_per_device_season` (panel sozlamasi, standart 5, egasi qarori 2026-11-28); ilova tasdiqsiz imzolaydi (egasi qarori, `desktop.vote.app_confirm` = false); ixtiyoriy `desktop.vote.user_presence = click | hello` (inson harakati) | **bor** (botnet: zararlangan haqiqiy kompyuter o'z egasining IP'sidan hujumchi sessiyasi uchun imzolay oladi; limit va anomaliya qoidalari narxni oshiradi) |
| Ommaviy ovoz: yig'ilgan OneID loginlari + haqiqiy TPMli kompyuterlar (ferma) | telefon 2FA yo'q; qoplanadi: qurilma limiti, tamper va anomaliya qoidalari, bir manzil sharti, karantin | **qoldiq xavf** (egasi qarori) |

## 8. `url_scheme` rejimi: `obvote://link` (server vositachiligida; 2026-11-27 (4), orqaga mos)

Normativ oqim va server tekshiruvi: PROTOCOL §4.4. Bu bo'lim: rejim tanlovi, brauzerlar, ilovadagi URL qoidasi.

### 8.1. Rejim tanlovi (sayt, normativ)

1. Sayt brauzerni aniqlaydi: **Safari** (desktop WebKit, Chrome/Edge/Firefox emas; UA + `navigator.vendor = "Apple Computer, Inc."`) -> `prefer = url_scheme`; qolganlari -> `prefer = local_port` (yoki tanasiz so'rov).
2. `local_port` javobi: §6 algoritmi. Quyidagilardan biri bo'lsa sayt **bir marta** `url_scheme` ga tushadi (yangi `site/link/begin {prefer: "url_scheme"}`; eski challenge server tomonida yoqiladi): `ports` bo'sh (ilova bu IP'dan onlayn emas yoki ishga tushmagan: URL uni ishga tushirishi mumkin); barcha portlarda ulanish xatosi (LNA ruxsati rad etilgan, Edge/Chrome siyosati bloklagan, `ws://` aralash kontent sifatida bloklangan); hech bir port `link_result` bermadi (`error not_ready` dan tashqari: u holda "ilova tayyorlanmoqda" va qayta urinish). `error no_tpm` bo'lsa tushilmaydi (TPMsiz kompyuter `url_scheme` da ham o'tmaydi).
3. Server `url_scheme` ni bermasa (`desktop.link.url_scheme = false` yoki `desktop.link.require_same_ip = false`) javob `local_port` bo'ladi: Safari'da sayt mahalliy portni sinamaydi va "bu brauzerda ishlamaydi: Chrome, Edge yoki Firefox'dan kiring yoki telefon ilovasidan ovoz bering" matnini (+ `mobile` havolalari) ko'rsatadi.
4. `url_scheme` javobi: sayt "Ilovani ochish" tugmasini ko'rsatadi (yoki foydalanuvchi bosgan ovoz tugmasining o'zida `location.href = url`: brauzerlar foydalanuvchi harakatisiz custom sxemani bloklashi mumkin), keyin `site/link/status` ni `poll_ms` da so'raydi (PROTOCOL §4.4 qadam 7). `failed {link_gone, expired}`: "Ilova javob bermadi: o'rnatilganini va ishga tushganini tekshiring" + qayta urinish / yuklab olish; `failed {link_gone, ip_mismatch}`: "Kompyuter va brauzer bir tarmoqda emas (VPN/proksi?)"; boshqa kodlar: kod bo'yicha matn.

### 8.2. Brauzerlar bo'yicha xulq

| Brauzer | Birinchi rejim | Zaxira | Izoh |
|---|---|---|---|
| Chrome (desktop) | `local_port` | `url_scheme` (LNA rad / port javob bermadi) | LNA: public -> `127.0.0.1` ruxsat so'rovi |
| Edge (desktop) | `local_port` | `url_scheme` | korporativ siyosat (`LocalNetworkAccess*` / mahalliy tarmoqqa kirish bloklangan) -> zaxira; `obvote://` ni ham siyosat bloklasa: telefon ilovasi |
| Firefox (desktop) | `local_port` | `url_scheme` | LNA'ga o'xshash ruxsat; custom sxema uchun "ilovani tanlash" so'rovi |
| Safari (macOS) | `url_scheme` | yo'q (telefon ilovasi) | `ws://127.0.0.1` https sahifadan bloklangan; mahalliy kanal sinalmaydi |
| Boshqa Chromium (Opera, Brave, Yandex) | `local_port` | `url_scheme` | Brave "Shields" localhost'ni bloklashi mumkin -> zaxira |
| Telefon/planshet | - | - | `APP_ONLY` (PROTOCOL §4, E34) |

### 8.3. Ilovada URL qoidasi (SHART; vektor `link.json -> url_parse`)

Tartib (birinchi mos kelmaslik = e'tiborsiz qoldirish, sabab faqat jurnalga):

1. Uzunlik <= 256, aks holda `too_long`.
2. Sxema `obvote://` (faqat sxema qismi katta-kichik harfga befarq), aks holda `bad_scheme`.
3. Host `link`, keyin `?` yoki `/?`; aks holda `bad_host` (masalan eski `obvote://pair`).
4. So'rov qismida `#`, `%`, `+`, bo'shliq bo'lsa `bad_param` (qiymatlar b64u: dekodlash yo'q).
5. `&` bo'yicha `k=v`; `=` yo'q yoki bo'sh kalit = `bad_param`; noma'lum kalit e'tiborsiz (oldinga moslik); `l`, `c`, `b` takrorlansa `dup_param`.
6. `l` va `c` shart (`missing_param`); `l` = 22, `c` = 43, `b` = 11 b64u belgi (`bad_param`).
7. `b` bor va `b != b64u(SHA-256("ob-dk-b1" || 0x00 || joriy base_url))[0..8 bayt]` bo'lsa `base_mismatch`.
8. Natija: `claim {link_id = l, challenge = c}` -> PROTOCOL §4.4 qadam 4 (`link_claim`). Config'da `settings.link_url_scheme` true emas bo'lsa ham e'tiborsiz.

Ilova URL tufayli **oyna ochmaydi**, fokus olmaydi, brauzerga hech narsa qaytarmaydi; faqat tray holati ("ulanmoqda" -> `link_claim_ack` natijasi). Mahalliy cheklov: 3 s da ko'pi bilan 1 ta `link_claim`, kutishda faqat oxirgi URL saqlanadi.

**OS ro'yxatdan o'tkazish** (o'rnatuvchi): Windows `HKCU\Software\Classes\obvote` (`URL Protocol`, `shell\open\command` = `"<exe>" --url "%1"`; ishlab turgan nusxaga named pipe orqali uzatiladi, ikkinchi nusxa ochilmaydi); Linux `.desktop` fayli `MimeType=x-scheme-handler/obvote;` + `xdg-mime default`; macOS `Info.plist` `CFBundleURLTypes` (`obvote`) + `NSAppleEventManager` `kAEGetURL` (APPLE.md). Eski `obvote://pair` (2026-11-27 (3) da olib tashlangan) ilovada `bad_host`.

### 8.4. Tahdidlar (`url_scheme` ga xos)

| Tahdid | Chora | Qoldiq |
|---|---|---|
| Begona sayt `obvote://link?...` ochadi (soxta/eski/o'zganing link_id) | ilova faqat serverga da'vo qiladi; server: noma'lum/ishlatilgan/muddati o'tgan = `link_gone`, link faqat bizning origin'dagi sessiyaga bog'langan | yo'q |
| Fishing sayt o'z (yig'ilgan login) sessiyasining linkini qurbon brauzerida ochtiradi ("teskari ulash") | bir xil ommaviy IP sharti (`url_scheme` faqat `require_same_ip = true` da), 60 s TTL, bir martalik, qurilma-hisob limiti, rate limit, `ip_crowd` | umumiy NAT/CGNAT ichida: **qoldiq xavf** |
| `link_id` ni taxmin qilish | >= 128 bit, sessiyaga bog'liq, `link/status` boshqa sessiyaga 410 | yo'q |
| URL spam (ilovani bezovta qilish) | oyna yo'q, mahalliy 3 s cheklov, server `desktop.rate.link_claim_device_min` | past |
| Soxta "ilova" sxemani egallaydi | server faqat ro'yxatdagi DSK imzosini va shu qurilmaning WSS ulanishini qabul qiladi | yo'q |
