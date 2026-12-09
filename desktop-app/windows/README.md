# Open Budget Ovoz: Windows ilovasi (ob-companion)

Kompyuterdan ovoz berish uchun majburiy ilova. **Xizmat + tray** arxitekturasi (2026-11-27): hamma ish `ObOvozSvc` Windows xizmatida (LocalSystem), foydalanuvchi sessiyasida faqat tray belgisi. **Oyna yo'q**: rozilik, juftlash/kod, telefon/raqam, "Ovoz berasizmi?" oynalari va bildirishnomalar olib tashlangan; holat xabarlari SAYTDA. Protokol: `desktop-app/spec/` (PROTOCOL, CRYPTO, LOCAL-PORT, TAMPER, PANEL-SETTINGS, CONFORMANCE).

| | |
|---|---|
| Til / runtime | C# 10, **.NET Framework 4.8** (Windows 10 1903+ / 11 da o'rnatilgan) |
| Natija | bitta `ObOvoz.exe` (~0.33 MB) + `.config`, per-machine MSI (~0.2 MB, bitta UAC) |
| Rejimlar | `ObOvoz.exe --service` (xizmat), `ObOvoz.exe --tray` (tray), `--url "obvote://link?..."` (URL handler) |
| Qaramliklar | yo'q (faqat .NET Framework ichidagi assemblylar) |

## Arxitektura

```
[Brauzer: sayt] --ws://127.0.0.1:<tasodifiy>/ob-local/v1--> [ObOvozSvc, LocalSystem] --REST + WS (base_url)--> [server]
       |  obvote://link?l=&c=  (OS URL handler)                  |  TPM (xom TBS: EK, AK SHA-256, DSK)
       v                                                          |  %ProgramData%\ObOvoz (SYSTEM+Admins, muhrlangan)
[ObOvoz.exe --url] --named pipe--> xizmat <--named pipe-- [ObOvoz.exe --tray: belgi + 3 band menyu]
```

**Xizmat (`ObOvozSvc`)**: TPM bilan hamma ish (`RawAttestorAdapter` -> `IRawTpmAttestor`/`TbsTransport`: AK SHA-256, ActivateCredential EK+PolicySecret, DSK, Certify, Quote; PCP faqat Probe va EK sertifikat zaxirasi), ro'yxat `register/begin|finish` (EK zanjiri NV 0x01C00002 + 0x01C00100/0x01C00101), doimiy WS (`hello {local_port}` imzoli, har heartbeat imzoli, tamper hisoboti), mahalliy port `127.0.0.1:0` (+`::1`) faqat sayt `link` challenge'ini DSK bilan imzolaydi (Origin allowlist config'dan, Host tekshiruvi), `obvote://link` -> WSS `link_claim` (faqat `settings.link_url_scheme = true`), `vote_offer` -> **oynasiz** vote-intent (DSK + AK quote + tamper, `approve = true`), `base_url` almashtirish (§2.4), versiya siyosati, rozilik rejimi (ilovada oyna yo'q; `app_*` rejimida `consent_required` holati).

**Himoya**: `%ProgramData%\ObOvoz` ACL faqat SYSTEM + Administrators (meros o'chirilgan, egasi SYSTEM, oldindan qo'yilgan fayl ACL lari tozalanadi); holat `SealedStore`: DPAPI LocalMachine + HMAC (alohida muhrlangan kalit + MachineGuid/papka bog'lovchisi, fayl nomi HMAC ichida); o'zgartirilgan/ko'chirilgan/kalitsiz holat butunlay tashlanadi va serverdan qayta olinadi (qayta ro'yxat, o'sha EK = o'sha device_id). TPM kalit bloblari `keys\*.key` (TpmKeyStore, DPAPI SYSTEM). Release'da **jurnal fayli yo'q** (`RingLog`: xotira halqasi 512 qator). Crash dump yo'q (WER `WerAddExcludedApplication` + MSI `ExcludedApplications`, `SetErrorMode`). Jarayon mitigation: kengaytma nuqtalari o'chiq, masofaviy/past darajali tasvirlar taqiq, System32 ustun, **faqat Microsoft imzoli DLL** (standart yoqiq; antivirus bilan ziddiyat bo'lsa `HKLM\SOFTWARE\OpenBudget\ObOvoz\SignedDllOnly = 0`). Jarayon DACL: SYSTEM to'liq, Administrators faqat so'rov/sinxronizatsiya. Crash'da qayta tiklash: 5 s / 10 s / 60 s (xizmat o'zi `ChangeServiceConfig2`).

**Tray**: HKLM Run bilan oddiy autostart (har sessiya). Faqat belgi (rang: yashil onlayn, sariq jarayonda, ko'k yangilash, qizil muammo/blok, kulrang xizmat yo'q) va menyu: "Holat: <qisqa matn> (<sabab kodi>)", masalan `Holat: Proksi ulanishga ruxsat bermadi (DK-NET-3)` (kodlar: `desktop-app/docs/14-SABAB-KODLARI.md`; onlayn = kodsiz), "Qayta ulash", "Chiqish (faqat tray)". O'rnatish/yangilash/qayta tiklashdan keyin tray'ni xizmat o'zi faol sessiyalarda ishga tushiradi (`TrayLauncher`). Matn OS tilida (uz/oz/ru/en/kp), til tanlovi yo'q. Pipe `\\.\pipe\ObOvoz-v1` (ACL: SYSTEM/Administrators to'liq, INTERACTIVE o'qish/yozish, NETWORK taqiq) faqat `status`, `reconnect` (10 s da 1), `link` (URL uzatish).

**Yangilash**: standart - brauzer yo'li: "Holat" bandi bosilganda saytning rasmiy yuklash sahifasi ochiladi (imzolangan manifestdagi `download_page` yoki `base_url`; tray hostni bootstrap bilan tekshiradi); ilova OneID login/parol so'ramaydi. **Avtomatik yangilanish** (PROTOCOL §4.5, K7) faqat bootstrap `update {enabled: true, roots: [{kid, pub}], signers: [leaf SHA-256]}` bo'lsa: `update/check` (DSK imzoli) -> KRL -> `dk-release-2` (ROOT -> kcert `rel`) + `dk-rollout-2` -> `update/file/{token}` (faqat base_url, DSK imzoli, `%ProgramData%\ObOvoz\update`) -> SHA-256 + hajm -> Authenticode (prod: faqat ishonchli; dev/LAN: o'z-imzo ham) -> imzolovchi manifestda VA build pinida -> `msiexec /i ... /qn /norestart /l*v` (xizmat, SYSTEM; MSI tranzaksiyasi: xato = eski versiya) -> `update/report` (yangi versiya ishga tushgach `installed`). Ovoz imzolanayotganda o'rnatilmaydi. Server endpointi tayyor bo'lmaguncha `enabled: false` (LAN bootstrap'da shunday).

**Tarmoq** (K9): `WinHttpProxyResolver`: HKLM siyosati `SOFTWARE\OpenBudget\ObOvoz` `Proxy` (`host:port` yoki `direct`, `ProxyBypass`) > `netsh winhttp` (mashina sozlamasi, faqat administrator) > to'g'ridan-to'g'ri. Foydalanuvchi proksisi, PAC va WPAD ataylab o'qilmaydi, proksiga credential (kompyuter hisobi NTLM/Kerberos) yuborilmaydi (audit W-03, 1.0.4); korporativ proksi = HKLM siyosati yoki `netsh winhttp set proxy`. REST: HttpClient proksi (https = CONNECT), WS: o'z HTTP CONNECT tunneli (ws:// uchun ham). Pin tekshiruvi proksidan qat'i nazar (TLS inspeksiya = `DK-NET-2`). Xatolar ajratiladi: `dns`, `timeout`, `refused`, `unreachable`, `pin_mismatch`, `tls_untrusted`, `tls`, `proxy_*`, `ws_*`.

## Tuzilma

```
windows/
  src/ObCompanion.Core/     netstandard2.0: OB-CJ1, Ed25519/RS256, BaseUrl (§2.4), LinkUrl (§4.4), server hujjatlari, versiya siyosati,
                            holat mashinasi, WebSocket, LocalServer (tasodifiy port), SealedStore, PipeProtocol, RingLog, inventar,
                            tamper, TPM tuzilmalari + xom TPM (Tpm/*, TPM agenti), RawAttestorAdapter, CompanionEngine
  src/ObCompanion.Windows/  net48: TbsTransport, TpmKeyStore (TPM agenti), PcpAttestor (Probe/EK sertifikat), WindowsInventory,
                            WindowsTamperProbe, Hardening (ACL, WER, mitigation, DACL, xizmat recovery, tray signali), PipeHost/PipeClient
  src/ObCompanion.App/      net48 exe: Program (rejimlar), ServiceHost (ServiceBase), TrayApp, EngineFactory, Strings/*.txt (5 til)
  tests/ObCompanion.Core.Tests/  xUnit (net8): spec vektorlari (base, link, signatures, tamper, ...) + pipe, SealedStore, LocalServer, oynasiz intent
  tests/ObCompanion.E2E/    SoftTpm + mock server: ro'yxat, WS, link (local_port va obvote), oynasiz intent, revoke, LAN (http/ws)
  tools/mock-server/        Node soxta server (HTTPS + HTTP), tekshiruvlar /__report da
  installer/ObOvoz.wxs      per-machine x64 MSI (wixl): ServiceInstall/ServiceControl, HKLM Run, obvote://, WER exclusion, cleanup
  build/bootstrap.*.json    dev (placeholder), local (https://localhost), lan (http://172.28.83.82:8090, dev_allow_http), demo (https://demo.openbudget.uz, ISRG X1+X2 pinlari, key_channel=dev)
```

## Yig'ish (hammasi Docker ichida, `--memory 3g`, bittadan)

```bash
bash desktop-app/windows/scripts/build.sh                                                     # prod nomlari (dist/ObOvoz.exe)
OB_BOOTSTRAP=/work/windows/build/bootstrap.lan.json bash desktop-app/windows/scripts/build.sh  # LAN: dist/ObOvoz-lan.exe, ObOvoz-1.0.0-lan.msi, SHA256SUMS-lan
OB_BOOTSTRAP=/work/windows/build/bootstrap.demo.json bash desktop-app/windows/scripts/build.sh # DEMO: dist/ObOvoz-demo.exe, ObOvoz-1.0.0-demo.msi, RELEASE-demo.json
OB_BOOTSTRAP=/work/windows/build/bootstrap.local.json bash .../build.sh                         # local (OB_DEBUG: fayl jurnal, --diag, --console)
```

Flavor bootstrap nomidan: `lan` = `OB_ALLOW_HTTP` (http base faqat shu exe da; prod exe `dev_allow_http` li bootstrap'ni rad etadi), jurnal fayli yo'q; `local` = `OB_DEBUG`; `demo` = prod TLS qoidalari (W6 tekshiruvi: http/self-signed yo'q, pin majburiy), faqat kalit kanali dev (`"key_channel":"dev"`, haqiqiy prod build bu bayroqni rad etadi). Prod bootstrap (`base_url` https, >= 2 pin, kalitlar) repoga kiritilmaydi; EV imzo `OB_SIGN_MODE=ev`.

## O'rnatish va tekshirish

```powershell
Start-Process msiexec -Verb RunAs -ArgumentList '/i dist\ObOvoz-1.0.0-lan.msi /qn /l*v C:\Temp\obovoz-install.log' -Wait
sc.exe query ObOvozSvc                       # RUNNING
sc.exe qfailure ObOvozSvc                    # RESTART 5000/10000/60000
"C:\Program Files\ObOvoz\ObOvoz.exe" --status  # {"ok":true,"state":"online",...}
"C:\Program Files\ObOvoz\ObOvoz.exe" --tray    # (o'rnatgan sessiyada, /qn bo'lsa) tray belgisi
```

O'chirish: "Ilovalar" yoki `msiexec /x`: tray'lar to'xtaydi, xizmat to'xtatiladi/o'chiriladi, `%ProgramData%\ObOvoz` (holat + TPM kalit bloblari) o'chadi; yangilashda saqlanadi.

## Testlar

- `tests/ObCompanion.Core.Tests`: spec vektorlarining hammasi (canonical, normalization, fingerprint, drift, reg_number, credential, signatures (`link` bilan), attestation, keys, misc, errors (yangi katalog: `not_linked`, `link_gone`), tamper, **base** (url_rules, derive, config_decisions, fallback), **link** (url_parse, claim imzosi)) + pipe protokoli, SealedStore (o'zgartirish, ko'chirish, almashtirish, kalitsiz), mahalliy kanal haqiqiy soketda (hello/link/not_ready/403/hajm), oynasiz intent, xom TPM (TPM agenti).
- `tests/ObCompanion.Core.Tests/SeniorTests.cs`: `v2-kcert.json` (kcert/KRL), `v2-release.json -> update` (E-UP-1..5), proksi tanlash va CONNECT (200/407), xato tasnifi, sabab kodlari, EK zanjiri (PTT CA NV 0x01C00100/0x01C00101 chegarasini kesib o'tadi).
- `tests/ObCompanion.E2E` (qo'shimcha): avtomatik yangilanish (404, E-UP-2 rad + report, o'rnatish, yangi versiya `installed`), proksi orqali REST + WSS, 4050 (`DK-SRV-1`, backoff), TLS inspeksiya (`DK-NET-2`), `registration_paused` (`DK-REG-PAUSED`), mahalliy `status`.
- `tests/ObCompanion.E2E`: TPM yo'q -> NoTpm/`no_tpm`; ro'yxat (consent'siz) -> WS (`hello.local_port`) -> hb zanjiri -> sayt link (begin -> mahalliy port -> DSK imzo -> finish, bir martalik) -> `obvote://link` -> `link_claim` -> `link_claim_ack` (takror rad, kanal ochiq) -> `desktop/start` -> oynasiz intent (`site_confirm`) -> `vote_block` -> jitter -> revoke -> LAN (http/ws). Mock serverning 25+ tekshiruvi.

## Ma'lum cheklovlar

`ob-docs/hisobot/2026-11-27-desktop-windows-100.md` -> "Qolgan to'siqlar".
