# TAMPER: buzishga qarshi signallar, release xeshlari, inson tasdig'i (v1, orqaga mos qo'shimcha)

Sana: 2026-11-27 (yangilangan 2026-11-27 (5): §4 `register_policy`, `blocked_signers`, `pcr_changed`; §6.2/§8 standartlari server bilan moslashtirildi). Holat: **v1 qoralama, normativ** (PROTOCOL.md v1 ga orqaga mos qo'shimcha; `proto` o'zgarmaydi). Asos va tahlil: `desktop-app/docs/10-BUZISHDAN-HIMOYA.md`.

Belgilar: **SHART** / **TAQIQ** / **TAVSIYA** (CRYPTO.md bilan bir xil).

## 1. Tamoyil

1. Ilova **ishonchsiz** (PROTOCOL §1). Egasining kompyuterida to'liq nazorat hujumchida: ilova o'zini himoya qila olmaydi, faqat **kuzatadi va xabar beradi**. Ilova signal sababli o'zini bloklamaydi (bypass oson, yolg'on ijobiy foydalanuvchini jazolaydi): signallar imzolangan holda serverga boradi, **qaror serverda** (panel sozlamasi `desktop.tamper.<signal>`).
2. Signallar faqat narxni oshiradi. Haqiqiy kafolat: kalitlar TPM ichida (eksport qilinmaydi), har ovozda TPM AK quote + DSK imzo, EK sertifikat zanjiri, VM/emulyator rad, klon aniqlash, telefon 2FA + raqam moslash (§7), qurilma limiti, server anomaliya qoidalari (§6).
3. Signal yo'qligi = xavfsizlik isboti EMAS. Signal bori = server siyosati bo'yicha harakat. Hisobot umuman yo'qligi (`report_missing`) ham signal.

## 2. `tamper` obyekti (dk-tamper-1)

`common.json#/$defs/tamper`. Ixtiyoriy maydon sifatida **`hb.tamper`** (har heartbeat) va **`intent_doc.tamper`** (har vote intent) ichida yuboriladi; ikkalasida ham imzo qamrovida (`sig` = RS256(DSK) over `M(label, freym sig'siz)`, maydon kanonik JSON ichida). Eski ilova maydonni yubormaydi: sxema bo'yicha qabul qilinadi, lekin server `report_missing` signalini qo'llaydi (standart `block_vote`).

| Maydon | Tur | Majburiy | Ma'nosi |
|---|---|---|---|
| `v` | `1` | ha | format versiyasi |
| `bin_sha256` | hex64 | ha | ishlayotgan bajariladigan faylning (Windows: `GetModuleFileNameW(NULL)` dagi `.exe`; Linux: `/proc/self/exe`) diskdagi baytlari SHA-256. Ishga tushishda hisoblanadi, inventar oralig'ida qayta |
| `code_sig` | enum | ha | OS kod imzosi holati: `valid` (Windows: `WinVerifyTrust` = 0, zanjir ishonchli ildizga yetdi), `untrusted_root` (imzo kriptografik to'g'ri, lekin ildiz ishonchsiz: dev o'z-imzo), `invalid` (fayl o'zgargan / imzo buzuq / bekor qilingan), `unsigned`, `unsupported` (platformada ishga tushish vaqtidagi kod imzosi yo'q: Linux), `error` (tekshiruv bajarilmadi) |
| `signer` | hex64 | yo'q | imzolovchi leaf sertifikat DER baytlari SHA-256 (o'qib bo'lsa; `valid`/`untrusted_root`/`invalid` da) |
| `flags` | string[] | ha | §3 katalogidagi mijoz signallari; **o'sish tartibida, takrorsiz** (bo'sh ro'yxat ruxsat) |
| `mods` | string[] | yo'q | ishonchli joylardan tashqaridan yuklangan modullar nomi (fayl nomi, kichik harf, yo'lsiz), o'sish tartibida, takrorsiz, <= 16. Bo'sh bo'lsa maydon yuborilmaydi |

Qoidalar: `flags` va `mods` saralash bayt bo'yicha (OB-CJ1 kalit tartibi kabi). Server tartibsiz yoki takrorli ro'yxatni `bad_schema` bilan rad etadi (sxemada `uniqueItems`, tartibni server tekshiradi). Maydon nomlari va qiymatlarida maxfiy yoki shaxsiy ma'lumot TAQIQ (yo'l, foydalanuvchi nomi, jarayon ID).

## 3. Mijoz signallari katalogi (v1)

Noma'lum nom (kelajakdagi ilova) serverda `unknown_flag` bo'ladi. Ilova faqat shu nomlarni yuboradi.

| Nom | Windows (C#) | Linux (Rust) |
|---|---|---|
| `debugger` | `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`: `ProcessDebugPort` != 0, `ProcessDebugFlags` == 0, `ProcessDebugObjectHandle` mavjud | `/proc/self/status` `TracerPid` != 0 |
| `browser_debug` | brauzer jarayoni buyruq qatorida `--remote-debugging-port` / `--remote-debugging-pipe` (W-01 chaqiruvchi tekshiruvidan o'tgan brauzer ham, shu flagli bo'lsa rad etiladi va flag qo'yiladi) | brauzer `/proc/<pid>/cmdline` da shu argumentlar |
| `browser_debug` (macOS, 2026-12-09) | macOS: chaqiruvchi brauzer argumentlari `sysctl KERN_PROCARGS2` dan o'qiladi; `--remote-debugging-port` / `-pipe` / `-address`, `--enable-automation`, `--marionette` bo'lsa rad, mahalliy sabab kodi **`caller_browser_debug`** (jurnal/DK uchun; protokol flag nomi `browser_debug` o'zgarmaydi, heartbeat'ga ulanishi alohida). Argumentlarni o'qib bo'lmasa (Apple platforma binary'sidan boshqa) chaqiruvchi rad (fail-closed) | `ObCore.CallerPolicy.decide`, `ObMac.MacCallerVerifier.processArguments` |
| `hook` | kuzatiladigan API'lar (`WinVerifyTrust`, `NCryptSignHash`, `Tbsip_Submit_Command`, `NtQueryInformationProcess`, `IsDebuggerPresent`, `GetCurrentInputMessageSource`, `BCryptHash`) xotiradagi birinchi baytlarida inline hook naqshi (`E9`, `EB`, `FF 25`, `68 xx xx xx xx C3`, `48 B8 .. FF E0`, `CC`) | (v1 da yo'q) |
| `integrity_fail` | ilovaning o'z exe'si diskdagi/xotiradagi xeshi yoki Authenticode imzosi ishga tushganda yoki davriy tekshiruvda o'zgargan | o'z binari xeshi/imzosi o'zgargan |
| `preload` | `HKLM\...\Windows NT\CurrentVersion\Windows` `LoadAppInit_DLLs` = 1 va `AppInit_DLLs` bo'sh emas | `LD_PRELOAD` yoki `LD_AUDIT` bo'sh emas, yoki `/etc/ld.so.preload` bo'sh emas |
| `remote_session` | `GetSystemMetrics(SM_REMOTESESSION)` != 0 yoki `SM_REMOTECONTROL` (0x2001) != 0 | `SSH_CONNECTION`/`SSH_CLIENT`/`SSH_TTY` o'rnatilgan, `DISPLAY` xost qismi bo'sh emas (`localhost:10.0` = X11 forwarding), `XRDP_SESSION` o'rnatilgan |
| `remote_control` | ishlayotgan jarayonlar ichida masofaviy boshqaruv dasturi (TeamViewer, AnyDesk, RustDesk, Ammyy, RMS `rutserv`, UltraVNC/TightVNC `winvnc`/`tvnserver`, ScreenConnect, Splashtop, `msra`) | `x11vnc`, `vino-server`, `krfb`, `rustdesk`, `anydesk`, `teamviewerd`, `xrdp` jarayonlari |
| `automation_tool` | `AutoHotkey*`, `AutoIt3*`, `pyautogui`/`TinyTask`/`Macro Recorder` jarayonlari | `xdotool`, `ydotool`, `ydotoold`, `xte`, `autokey-*`, `actiona` jarayonlari |
| `injected_input` | **faqat intent**: tasdiq tugmasini bosgan xabar uchun `GetCurrentInputMessageSource` `originId` = `IMO_INJECTED` yoki kirish xabari yo'q (`BM_CLICK`, UI Automation `Invoke`) | v1 da aniqlanmaydi (tasdiq tashqi dialogda; §7 raqam moslash shu sababli) |
| `bin_location` | (v1 da yo'q: per-user o'rnatish) | `/proc/self/exe` != `/usr/bin/ob-companion`, yoki fayl egasi root emas, yoki joriy foydalanuvchi yozishi mumkin |

`mods` (ikkalasi): Windows: `EnumProcessModules` dagi modul `%SystemRoot%` (System32, SysWOW64, WinSxS, `Microsoft.NET`, `assembly`) va ilova papkasidan tashqarida; Linux: `/proc/self/maps` dagi bajariladigan xaritalangan `.so` `/usr/lib`, `/lib`, `/usr/lib64`, `/lib64` dan tashqarida. Server `desktop.tamper.modules_allowed` dan tashqaridagi har modul uchun `injected_module` qo'llaydi (antivirus/IME modullarini panel ruxsat ro'yxatiga qo'shadi).

TAVSIYA (ilova): Linux'da ishga tushishda `prctl(PR_SET_DUMPABLE, 0)` (core dump va boshqa foydalanuvchi ptrace'i yopiladi); Windows'da maxfiy qiymat yo'q (kalitlar TPM'da), DPAPI holat; ikkalasida ham signal tekshiruvlari bitta qisqa funksiyada, AV yolg'on ijobiysiga olib keladigan usullar (anti-debug tuzoqlari, o'z kodini shifrlash, packer, `WH_*_LL` hook) TAQIQ.

## 4. Server signallari (ilova yubormaydi)

| Nom | Qayerda | Qoida |
|---|---|---|
| `report_missing` | hb, intent | `tamper` maydoni yo'q |
| `bin_unknown` | hb, intent | `(os, version, bin_sha256)` `desktop_release_bins` da yo'q yoki bekor qilingan (panel "Versiyalar" -> "Ruxsat etilgan binar xeshlari") |
| `code_sig` | hb, intent | Windows: `signer` `desktop.tamper.signers` da va (`code_sig` = `valid` yoki (`untrusted_root` va `desktop.tamper.dev_signing` = `allow`)) bo'lmasa. Linux/macOS: `code_sig` `unsupported` yoki `valid` bo'lmasa |
| `injected_module` | hb, intent | `mods` da `desktop.tamper.modules_allowed` dan tashqari nom bor |
| `unknown_flag` | hb, intent | `flags` da §3 katalogidan tashqari nom |
| `hb_rhythm` | hb | §6.1 |
| `vote_speed`, `vote_rhythm` | intent | §6.2 |
| `ip_crowd`, `ip_burst`, `asn_burst` | intent | §6.3 |
| `pcr_changed` (2026-11-27 (5)) | intent | PCR0 (firmware) yoki PCR7 (Secure Boot siyosati) qiymati ro'yxatdagi bazaviy qiymatdan farq qiladi (`desktop_keys.pcr0/pcr7`); harakat `desktop.tamper.pcr_changed` (standart **flag**) |

**Ro'yxat paytidagi siyosat (2026-11-27 (5), `register/begin`).** Ilova `begin_request.app_attest` (`tamper` shakli: `bin_sha256`, `code_sig`, `signer`, `flags`; ixtiyoriy) yuboradi. Server: `(platform, version, bin_sha256)` `desktop_release_bins` da yo'q yoki `signer` `desktop.tamper.signers` da yo'q (Windows) yoki `app_attest` umuman yo'q bo'lsa `desktop.tamper.register_policy` qo'llanadi: `flag` (standart **v1 da**, chunki eski ilovalar yubormaydi: faqat jurnal + panel signali) yoki `reject` (v2 ilovalar bilan tavsiya: `403 tamper_blocked`, `details.signals = [bin_unknown | code_sig | report_missing]`). Bloklangan binar (`desktop_blocked_bins`) yoki bloklangan imzolovchi (`desktop.tamper.blocked_signers`, Authenticode leaf SHA-256 / GPG barmoq izi) siyosatdan qat'i nazar rad + mavjud qurilma bo'lsa karantin.

## 5. Hukm (normativ; `test-vectors/tamper.json -> policy`, server SHART)

Kirish: `report` (obyekt yoki null), `ctx = {os, version, release_bins[{os,version,sha256}], signers[], dev_signing, modules_allowed[], server_signals[], actions{signal: action}}`.

1. `S` = bo'sh to'plam. `report` null -> `report_missing`. Aks holda: har `flags` elementi katalogda -> o'zi, yo'q -> `unknown_flag`; release xeshi topilmasa `bin_unknown`; §4 qoidasi bo'yicha `code_sig`; ruxsatsiz modul -> `injected_module`.
2. `S += server_signals`.
3. Har signal harakati: `actions[s]` yoki standart (§8). Harakatlar qattiqlik tartibi: `quarantine` > `block_vote` > `flag` > `ignore`. `ignore` signal natijadan chiqariladi.
4. Natija: `signals` = `[{signal, action}]` signal nomi bo'yicha saralangan; `action` = eng qattiq harakat yoki `none`.

Harakatlar: `quarantine` = registr holati `quarantined` (DeviceActions, sabab `tamper:<signal>`, ochiq takliflar bekor, WS `revoke` + 4030, ovozlari belgilanadi); `block_vote` = qurilma `desktop.tamper.block_hold` soniya ovozga yaroqsiz (offer, intent, path va iste'mol rad: `403 tamper_blocked`, `details.signals`, `details.until`); ulanish va holat oynasi ishlaydi; `flag` = faqat jurnal; `ignore` = hech narsa.

Server `tamper` hodisalarini `desktop_tamper_events` jurnaliga yozadi (bir ulanishda signal to'plami o'zgargandagina; intentda har doim), sirsiz, hisob va tashabbussiz. `hb_ack` ixtiyoriy `vote_block {signals, until}` maydoni bilan ilovaga bloklanganini aytadi (ilova oynada ko'rsatadi; eski ilova e'tiborsiz qoldiradi).

## 6. Anomaliya qoidalari (server)

### 6.1. Heartbeat ritmi (`hb_rhythm`)

Ilova **SHART**: har keyingi heartbeat oralig'ini `hb_s * 1000 * U` ms qilib tanlaydi, `U` har safar `[0.80, 1.00]` oralig'ida tekis tasodifiy (oddiy PRNG yetarli). Server shu ulanishdagi oxirgi `desktop.anomaly.hb_window + 1` (standart 21) heartbeat kelish vaqtidan `hb_window` ta oraliqni oladi: populyatsion standart og'ish `< desktop.anomaly.hb_min_jitter_ms` (standart 150; 0 = o'chiq) yoki o'rtacha `< 0.70 * hb_s * 1000` bo'lsa `hb_rhythm`. To'g'ri ilovada kutilgan og'ish ~ `0.2 * hb_s / sqrt(12)` (15 s da ~866 ms); qat'iy taymerli o'z mijozi (teskari muhandislik) yoki skript ~0-20 ms. Kamida `hb_window` oraliq bo'lmaguncha hukm yo'q. Ilovaning `hb.ts` maydoni emas, server qabul vaqti ishlatiladi.

### 6.2. Tasdiq tezligi (`vote_speed`, `vote_rhythm`)

`confirm_ms` = server `vote_offer` yaratgan vaqtdan intent **serverga kelgan** vaqtgacha (server soati; ilova `ts` emas). `confirm_ms < desktop.anomaly.min_confirm_ms` (standart **0 = o'chiq**, 2026-11-27 (5) da server va PANEL-SETTINGS bilan moslashtirildi: ilova oynasiz avtomatik imzolaydi, shuning uchun tez intent normal; `user_presence = click | hello` yoqilganda panelda masalan 1500 qo'yiladi) -> `vote_speed`. Shu qurilmaning oxirgi `n` (3..5) intentidagi `confirm_ms` (joriysi bilan) populyatsion og'ishi `< desktop.anomaly.confirm_rhythm_ms` (standart **0 = o'chiq**; tavsiya etilgan qiymat 150, shu shart bilan) va `n >= 3` -> `vote_rhythm`.

### 6.3. Tarmoq to'planishi (`ip_crowd`, `ip_burst`, `asn_burst`)

IP = so'rov manzili HMAC'i (IPv6 /64). `ip_crowd`: shu IP'dan oxirgi 1 soatda intent yuborgan **turli** qurilmalar soni `desktop.anomaly.ip_devices_hour` (10) dan oshsa, **oshgan** qurilmalarning intenti (avvalgilar emas). `ip_burst`: shu IP'dan 60 s ichidagi intentlar `desktop.anomaly.ip_intents_min` (5) dan oshsa. `asn_burst`: ASN ma'lum bo'lsa, 60 s ichidagi intentlar `desktop.anomaly.asn_intents_min` (600) dan oshsa. Hisoblagich javob bermasa: `registry_unavailable` (fail-closed).

## 7. (olib tashlandi 2026-11-27) Raqam moslash va telefon tasdig'i yo'q

Ovoz telefon tasdig'isiz beriladi (PROTOCOL §2.6); inson tasdig'i saytda ovoz tugmasi bosilishi, ilova esa oynasiz imzolaydi. Himoya qatlami: signallar (§3-4), anomaliyalar (§6), qurilma limiti, bir manzil sharti.

## 8. Panel sozlamalari (standart = ENG QATTIQ)

Har signal: `desktop.tamper.<signal>`, enum `quarantine | block_vote | flag | ignore`, `loosen: order`, `critical`. Standartlar:

| Signal | Standart | Signal | Standart |
|---|---|---|---|
| `debugger` | **quarantine** | `report_missing` | **block_vote** |
| `hook` | **quarantine** | `bin_unknown` | **block_vote** |
| `browser_debug` | **block_vote** | `integrity_fail` | **block_vote** |
| `preload` | **block_vote** | `code_sig` | **block_vote** |
| `remote_session` | **block_vote** | `injected_module` | **block_vote** |
| `remote_control` | **block_vote** | `unknown_flag` | **block_vote** |
| `automation_tool` | **block_vote** | `hb_rhythm` | **block_vote** |
| `injected_input` | **block_vote** | `vote_speed` | **block_vote** |
| `bin_location` | **block_vote** | `vote_rhythm` | **block_vote** |

Boshqa kalitlar (2026-11-27 (5) da server va PANEL-SETTINGS §14-§15 bilan moslashtirildi): `desktop.tamper.block_hold` (3600 s, 0..86400, loosen down), `desktop.tamper.signers` (bo'sh = hech bir Windows ilovasi o'tmaydi; EV sertifikat leaf SHA-256), `desktop.tamper.dev_signing` (`reject` | `allow`, standart `reject`), `desktop.tamper.modules_allowed` (bo'sh), `desktop.tamper.pcr_changed` (**flag**), `desktop.tamper.register_policy` (`flag` v1 da, v2 bilan `reject`; `loosen: order`), `desktop.tamper.blocked_signers` (bo'sh; olib tashlash yumshatadi), `desktop.anomaly.hb_window` (20), `.hb_min_jitter_ms` (150), `.min_confirm_ms` (**0**), `.confirm_rhythm_ms` (**0**), `.ip_devices_hour` (10), `.ip_intents_min` (5), `.asn_intents_min` (600), `.new_account_gap_s` (86400). (`desktop.vote.match_code` 2026-11-27 (3) da olib tashlangan.) Imzolangan `config_doc.settings` ga ixtiyoriy `code_signers` (= `desktop.tamper.signers`): ilova faqat diagnostikada "rasmiy nusxa" deb ko'rsatadi.

## 9. Yangi xato kodi

`tamper_blocked`: HTTP 403, WS -, qayta urinish yo'q, ilova harakati `show_tamper`. `details.signals` (nomlar), `details.until` (ms). Ilova matni signal bo'yicha yo'riqnoma beradi (masofaviy boshqaruvni yoping, debuggerni uzing va h.k.).

## 10. Moslik

- Hammasi ixtiyoriy maydonlar: eski ilova -> server qabul qiladi (`report_missing` siyosati bilan); yangi ilova -> eski server: `hb.tamper` noma'lum maydon sifatida rad bo'lardi, shu sababli **server avval** yangilanadi (reliz tartibi: server -> ilova).
- Vektorlar: `test-vectors/tamper.json` (imzolangan hb/intent `tamper` bilan; hukm; ritm; tezlik). CONFORMANCE V12, E46-E55.
