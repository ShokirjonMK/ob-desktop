# Open Budget: Linux kompyuter ilovasi (`ob-companion`)

Rust, protokol v1 (yagona spetsifikatsiya: `desktop-app/spec`). Ilova kompyuterni **TPM 2.0** bilan serverda ro'yxatdan
o'tkazadi (EK + ishlab chiqaruvchi sertifikati, AK, DSK), serverga doimiy WebSocket (presence) ushlaydi. Ilovada **faqat
tray belgisi** bor (rangi = holat) va menyu: "Holat: <matn> (DK-...)" / "Versiya: ..." / "Qayta ulash" / "Til" (5 til) / "Ilova haqida" / "Chiqish". Oyna, rozilik oynasi, juftlash kodi,
telefon tasdig'i, ovoz tasdiq oynasi va bildirishnomalar **yo'q**: rozilik va holat saytda (spec PROTOCOL.md 2.5, 2.6).
Ovozni foydalanuvchi saytda bosadi; ilova faqat TPM bilan imzolaydi. **TPMsiz kompyuterdan ovoz berib bo'lmaydi.** Barcha qoidalar serverdagi paneldan
(Ed25519 imzolangan config va release manifest); imzolangan config yo'q bo'lsa eng qattiq holat (ovoz yo'q).

## Qo'llab-quvvatlanadigan distributivlar (1-reliz)

| Distro | Paket | Tekshirilgan (konteynerda) |
|---|---|---|
| Ubuntu 22.04, 24.04 | `.deb` | o'rnatish + ishga tushirish + swtpm bilan ro'yxat + presence + toza o'chirish |
| Debian 12 | `.deb` | shu (to'liq) |
| Kali rolling (tpm2-tss 4.2.0) | `.deb` | shu (to'liq) |
| RHEL 9 (Rocky 9 sinovda; Alma) | `.rpm` | shu (to'liq) |

OS allowlist (server `os_allow`, 1.0.11 tuzatishi): ilova `distro_id` / `distro_id_like` ni `/etc/os-release` dan o'zgartirmay
yuboradi, server qatorni `ID` yoki `ID_LIKE` ning birinchi mos so'zi bo'yicha tanlaydi. Ubuntu asosidagi distrolar (Mint, Pop!_OS,
Zorin, elementary) `ubuntu` qatoriga tushadi va **versiya sifatida asos Ubuntu versiyasi** yuboriladi (`UBUNTU_VERSION_ID` yoki
`UBUNTU_CODENAME` -> masalan `noble` = 24.04; Mint 22.1 -> `24.04`). Rocky/Alma/CentOS -> `rhel` (`ID_LIKE` da `rhel` bor).
**Fedora qo'llab-quvvatlanmaydi** (egasi qarori 2026-12-12): Fedora `rhel` deb hisoblanmaydi (`ID_LIKE` da `rhel` yo'q), server `os_unsupported` bilan rad etadi. Panelga Fedora qatori qo'shilmaydi.
Astra/Debian asosidagilar `ID_LIKE=debian` bo'lsa `debian` qatoriga tushadi.

Bitta binar hammasi uchun: Debian 11 (glibc 2.31, tpm2-tss 3.0.3) ustida yig'iladi, `libtss2-esys.so.0` paket bog'liqligi
(dinamik); tpm2-tss 3.0 ... 4.2 bilan sinalgan (AK/DSK sessiyalarida parametr shifrlash ishlatilmaydi: 4.2 dagi
farq shu yerda edi, hisobotga qarang). AppImage 1-relizda yo'q (ixtiyoriy edi).

## O'rnatish (egasi / foydalanuvchi)

```
sudo apt install ./ob-companion_1.0.11-1_amd64.deb        # Ubuntu / Debian / Kali
sudo dnf install ./ob-companion-1.0.11-1.x86_64.rpm       # RHEL 9 / Rocky / Alma
```

LAN / dev server uchun paketlar: `dist/ob-companion_1.0.11-1_amd64-lan.deb`, `dist/ob-companion-1.0.11-1.x86_64-lan.rpm`.
1.0.11 dan LAN paketining **nomi `ob-companion-lan`** (production `ob-companion` bilan `Conflicts`/`Replaces`: deb'da biri ikkinchisini
almashtiradi; rpm'da avval `dnf remove` kerak); o'chirish: `sudo apt purge ob-companion-lan` / `sudo dnf remove ob-companion-lan`
(binar `--features lan` bilan, config = `packaging/config-lan.json`: `base_url` `http://172.28.83.82:8090`, `allow_http`,
dev kalitlari `dk-srv-1-dev` / `dk-rel-1-dev`). Production binar `http://` manzilni **hech qachon** qabul qilmaydi (faqat
HTTPS + kamida 2 TLS pin); LAN binar ham `http` ni faqat config'dagi `allow_http: true` bilan qabul qiladi.

O'rnatgich: `/usr/bin/ob-companion`, `/etc/ob-companion/config.json` (bootstrap `base_url`, pinlar, server kalitlari; ops
yozadi), udev qoidasi `70-ob-companion-tpm.rules`, menyu yorlig'i, XDG autostart (`/etc/xdg/autostart`), systemd user unit.

**TPM ruxsati avtomatik**, foydalanuvchidan hech narsa so'ralmaydi (audit L-02, 1.0.2): faqat `/dev/tpmrm0` (kernel resource
manager) ishlatiladi, udev qoidasi uni `root:tss 0660` qiladi (`uaccess` YO'Q, xom `/dev/tpm0` ga tegilmaydi). Foydalanuvchi
`tss` guruhiga qo'shilmaydi: `/usr/bin/ob-companion` setgid `tss` (`root:tss 2755`; deb: `dpkg-statoverride`, rpm: `%post`),
ya'ni TPM'ga faqat ilova jarayoni kiradi. Sabab: `uaccess` faol o'rindiqdagi har bir foydalanuvchiga (mehmon ham) to'liq TPM
beradi (bo'sh owner auth bilan `TPM2_Clear`, `HierarchyChangeAuth`, NV to'ldirish, DA lockout: LUKS/systemd-cryptenroll
buziladi). Jarayon non-dumpable (bir xil foydalanuvchining boshqa jarayonlari ptrace qila olmaydi), o'zi ishga tushiradigan
bolalar (`xdg-mime`, `systemctl`) `tss` guruhini tashlab ishga tushadi. Shu sababli systemd user unit'da sandbox direktivalari
yo'q (user menejerida ular no_new_privs / user namespace'ni majburlaydi va setgid bekor bo'ladi); ekvivalentini ilova o'zi
qo'yadi (umask 077, non-dumpable, core 0, no_new_privs, seccomp). `tss` guruhi yo'q bo'lsa postinst yaratadi. Ilova keyingi
kirishda avtomatik ishga tushadi (yoki menyudan "Open Budget").
GNOME (Ubuntu'dan tashqari: Debian, RHEL, Kali GNOME): tray belgisi uchun "AppIndicator and KStatusNotifierItem
Support" kengaytmasi kerak; usiz ham ilova fonda ishlaydi (holat saytda).

## Buyruqlar

```
ob-companion                 # (autostart) tray + presence; ikkinchi ishga tushirish hech narsa qilmaydi (bitta nusxa)
ob-companion status [--json]            # holat, DK sabab kodi, versiya, latest (json: dk, version, latest, lang)
ob-companion lang <uz|oz|ru|en|kp>      # tray tili (saqlanadi; ishlab turgan nusxa darhol almashadi)
ob-companion policy-sync [--remove]     # (root, paket skriptlari / systemd) brauzer siyosati fayllari, P-13
ob-companion --url [URL]     # obvote:// handler (.desktop %u): ilovani ishga tushiradi (kerak bo'lsa), URL'ni beradi; hech narsa chiqarmaydi
ob-companion reset [--unregister]   # foydalanuvchi holati va TPM kalit bloblarini o'chirish (toza o'chirish)
```

Toza o'chirish: `ob-companion reset --unregister` (serverga "uninstall" revoke), so'ng `sudo apt purge ob-companion` /
`sudo dnf remove ob-companion`. Paket o'chirilganda ishlab turgan nusxalar to'xtatiladi (mahalliy port yopiladi).

## Arxitektura

```
crates/ob-core            protokol v1: OB-CJ1, M(label,doc), RS256/Ed25519 (ring), TPM tuzilmalari, inventar->wire, tamper,
                          fingerprint (22 komponent), drift, server hujjatlari, base_url (2.4), REST (imzolangan so'rov),
                          WebSocket, mahalliy port (tasodifiy port, faqat site/link challenge imzosi)
crates/ob-platform-linux  `callers.rs` (mahalliy port chaqiruvchisi, P-01); tss-esapi (tpm2-tss): EK/AK/DSK, ActivateCredential, Certify, Quote, PCR; sysfs/procfs/udev-db inventar; tamper probe;
                          virtualizatsiya (CPUID, DMI, konteyner/WSL); XDG yo'llar
crates/ob-app             `ob-companion`: daemon, tray (ksni, StatusNotifierItem; 6 menyu bandi), boshqaruv soketi
                          (status/reconnect/lang/url/quit), bitta nusxa (flock), 5 til (uz/oz/ru/en/kp; matnlar Windows
                          `Strings/*.txt` dan `scripts/gen-i18n.py` bilan), DK sabab kodlari (`reason.rs`), brauzer
                          siyosati yordamchisi (`policy.rs`)
tools/mock-gw             FAQAT TEST: server tomoni (MakeCredential, EK zanjiri, quote/certify tekshiruvi, WS gateway)
packaging/                deb/rpm skriptlari, udev, .desktop, ikonka, standart config
spec-vectors/             desktop-app/spec test vektorlari + sxemalar nusxasi (scripts/sync-spec.sh)
```

## Protokol versiyasi (2026-11-27 holati): ilova v1 da qoladi

Spec CRYPTO-v2 (`ob-dk.v2`: X25519 + HKDF + AES-256-GCM, kcert/KRL, imzolangan vaqt, intent v2, yangilanish) ni normativ qildi;
asosiy sessiya server va v2 qatlamini tayyorlayapti, **o'tish davrida v1 parallel ishlaydi** (`desktop.protocol.min_version` = 1).
Shu sabab bu ilova **v1** da: `Sec-WebSocket-Protocol: ob-dk.v1`, `register/begin.proto = 1`. v2 qatlami (ring X25519/HKDF/AES-GCM,
`Zeroizing`, `hc` zanjiri, pasaytirish taqiqi `E-DG-1`, `link_result.v = 2`, updater apt/rpm GPG barmoq izi) keyingi reliz; v1 vektorlari
(V01-V13) bayt-bayt o'zgarmagan va yashil. Spec bilan moslik 2026-11-27 (5) bo'yicha:

| Band | Holat |
|---|---|
| PROTOCOL §2.4 `base_url` (bitta manzil, almashtirish, prod faqat https + pin) | bor (v1) |
| PROTOCOL §4.4 `obvote://link` + `link_claim` (`settings.link_url_scheme` bo'lsa; bir vaqtda bitta; oxirgi URL) | bor; config bayrog'i yo'q bo'lsa URL e'tiborsiz |
| LOCAL-PORT §8 (URL qoidalari, oyna ochilmaydi) | bor |
| AK = RSASSA + SHA-256 (CRYPTO §5.3, `keys.json -> ak_scheme_cases`) | bor (tss-esapi shabloni shunday) |
| Xato katalogi V11 (6 yangi kod: `aead_failed`, `rekey_required`, `entry_required`, `session_unbound`, `update_unavailable`, `update_token_gone`) | qo'shildi (`errors.rs`), test yashil |
| `hb_ack.proto_warn`, `settings.protocol`, `settings.user_presence` | ixtiyoriy; e'tiborsiz (v1 ilova uchun to'g'ri) |
| `register/begin.app_attest` (TAMPER §4 `register_policy`) | **yuborilmaydi**: server bu qatlamni hali chiqarmagan (`register_policy` serverda yo'q), eski sxemali server noma'lum maydonni rad etishi mumkin. Server relizidan keyin yoqiladi (bitta qator: `probe.report()`) |
| v2 (WS, REST v2, intent v2, updater) | keyingi reliz (v2 vektorlari `spec-vectors/` da, hozircha ishlatilmaydi) |

## 1.0.11: review tuzatmalari (H1, H2, M1-M3, L1-L4)

- **H1 prod-final himoyasi:** `OB_PROD_FINAL=1 bash scripts/package.sh` (yoki `OB_PROD_FINAL=1 cargo build -p ob-app`) production
  reliz: `crates/ob-app/build.rs` (`src/prodguard.rs`) `packaging/config.json` dagi ishonch langarlarini tekshiradi va quyidagilarda
  build'ni **to'xtatadi**: `-dev`/`test`/`local` yoki `MKdev-` kid; DEV OpenPGP kaliti (user-id "not for production" / "DEV") yoki DEV
  imzolovchi barmoq izi; `spec-vectors/test-vectors/*.json` dagi istalgan 32 baytli kalit (kid emas, **kalit baytlari** solishtiriladi);
  `https` bo'lmagan manzil, `allow_http`, bo'sh kalit ro'yxati; vektorlar o'qilmasa ham rad (fail-closed). LAN / `debug-log` feature bilan
  prod-final build ham rad. `OB_PROD_FINAL` siz build ishlaydi, lekin `DEMO build, not for production` ogohlantirishi chiqadi.
  `scripts/test.sh` buni har safar tekshiradi (demo config prod-final'da 5 sabab bilan rad etilishi shart). Prod kalitlari repoda yo'q.
- **H2 TCG o'lchangan yuklash jurnali (`register/finish.tcg_log`, W4):** Windows bilan bir xil shakl `{fmt:"wbcl", alg:"sha256",
  gz: base64url(gzip(xom)), size}` (xom <= 256 KiB, gzip <= 96 KiB, aks holda maydon umuman yuborilmaydi). Manba: kernelning
  `/sys/kernel/security/tpm0/binary_bios_measurements` (odatda faqat root o'qiydi), shuning uchun root oneshot
  `ob-companion-tcglog.service` (`ob-companion tcg-log-sync`, har yuklanishda + o'rnatishda) uni `/run/ob-companion/tcg-log.bin`
  ga (root 0644, O_NOFOLLOW + rename) ko'chiradi. Nusxaga ishonish shart emas: server jurnalni imzolangan quote PCR'lariga qayta
  hisoblaydi. Jurnal bo'lmasa ro'yxat maydonsiz davom etadi (server siyosati hal qiladi). `ob_core::tcglog` serverning `TcgLog.php`
  tahlilchisi va replay'ining nusxasi (testlar, mock). Sinov: unit (tahlil, chegaralar, StartupLocality, gzip <-> `gzip -dc`), E2E (W):
  swtpm quote'iga mos jurnal = `ok`, PCR 0 hodisasi qo'shilgani = `mismatch`, jurnalsiz = `missing`, root nusxasi o'qiladi.
- **M2 yangilash yordamchisi:** drop box'da faqat `<id>.json|.pkg` va `.<id>.tmp` oddiy fayllari; boshqasi darhol o'chiriladi
  (havola kuzatilmaydi). Har foydalanuvchiga eng yangi bitta to'liq ish, bayt chegaralari (foydalanuvchiga ~96 MiB, jami 3 baravar,
  64 yozuv), 10 daqiqadan eski yarim yuklamalar o'chadi. Faol mahalliy grafik sessiya (logind `/run/systemd/sessions`) egasining
  ishi birinchi. Natija har ish uchun alohida `/run/ob-companion/update-status/<id>.json` (+ eski `update-status.json`).
  **KRL endi root tomonida ham:** ilova tekshirilgan KRL hujjatini har ishga qo'shadi; yordamchi uni ROOT imzosi va `seq` bo'yicha
  qayta tekshiradi, eng yuqori `seq` ni `/var/lib/ob-companion/krl.json` (0600) da saqlaydi va bekor qilingan `rel` kalitini rad etadi
  (`E-UP-1`); KRL'siz yoki eski KRL'li ish bekor qilishni qaytara olmaydi. Server KRL'siz `404 update_unavailable` qaytarsa ilova
  saqlangan ro'yxatni qoldiradi.
- **M3 / L1 paketning o'zi:** `dpkg -i` dan oldin `dpkg-deb -f` bilan paket nomi (shu build'niki: `ob-companion` yoki
  `ob-companion-lan`) va versiyasi (manifestdagi bilan teng) tekshiriladi (`upd_pkg_mismatch`), `Depends`/`Pre-Depends` dpkg
  bazasidagi o'rnatilgan paketlar bilan (versiya solishtirish dpkg qoidasi bo'yicha, virtual `Provides` hisobga olinadi) — yetishmasa
  `upd_deps` va dpkg ishga tushmaydi. rpm: `rpm -qp --queryformat` + `rpm -U --test`. E2E (U8, U9).
- **L2 rpm setgid:** `/usr/bin/ob-companion` rpm ichida `root:tss 2755` (asset `mode`/`group`), `pre.sh` `tss` guruhini oldindan
  yaratadi, `post.sh` chmod qilmaydi (faqat guruh yo'q bo'lsa setgid'ni olib tashlaydi: setgid-root hech qachon qolmasin).
- **L3 / L4:** V27 `client-rules.json` endi testlarda o'qiladi (backoff, ro'yxat kutishi, WS rad, config yangilash, intent qayta
  yuborish); `scripts/sync-spec.sh` `SPEC-VERSION.txt` ga spec CHANGELOG'ning eng yangi sarlavhasi va spec commit'ini ham yozadi.

## 1.0.8: Retry-After'siz 502/504 = transport xatosi (spec S9; hisobot `ob-docs/hisobot/2026-12-04-desktop-linux-108.md`)

- PROTOCOL §2.4 6-band (S9, 2026-12-04): halqa endi **Retry-After'siz 502/504** da ham aylanadi (nginx backend o'chganda 502 qaytaradi, Cloudflare 52x emas).
  503 va Retry-After'li 502/504 (sarlavha yoki tana `error.retry_after` > 0) transport xatosi emas; Cloudflare 520..530 Retry-After bo'lsa ham sanaladi.
- `base::transport_failure(status, retry_after_s)`; sanash joylari: `time` (sync_time), `register/begin|finish`, imzolangan `config` so'rovi, WS upgrade (`End::Unavailable { status, retry_after_ms }`).
  Kutish o'zgarmagan (sync_time 30 s, WS 5xx = oddiy backoff, §2.7.4). Vektorlar: `base.json` `transport_failure` (`retry_after_s` maydoni). E2E (R2)/(R3).
- CRYPTO §8.2 config `seq` qoidasi (V28 `config-seq.json`): teng `seq` + bir xil `settings` + yangiroq `issued_at` = qabul (server har `GET /config` da qayta imzolaydi);
  teng `seq` + boshqa `settings` = `DocError::SeqConflict`; kichik `seq` yoki yangi bo'lmagan `issued_at` = `Stale`. 1.0.7 gacha teng `seq` faqat bir xil baytlar bilan qabul qilinardi.

## 1.0.7: demo domen, zaxira manzillar halqasi, ildiz pinlari (hisobot `ob-docs/hisobot/2026-12-04-desktop-linux-demo.md`)

- **Asosiy paket (`packaging/config.json`)**: `base_url` = `https://demo.openbudget.uz` (Let's Encrypt; WS `wss://demo.openbudget.uz/api/desktop/v1/ws`
  base'dan hosil bo'ladi). Pinlar: ISRG Root X2, ISRG Root X1, Root YE, YE2 (oraliq) SPKI; **leaf pinlanmaydi**. Kalitlar hozircha dev to'plami
  (`dk-srv-1-dev`, `dk-rel-1-dev`) - demo server dev kalitlari bilan imzolaydi; TLS esa prod darajasida (binar `lan` feature'siz: http, o'z-imzoli
  sertifikat va pinsiz ulanish yo'q). `packaged_production_config_is_strict_and_ready` testi paketdagi config'ni prod binar kabi tekshiradi.
- **Zaxira (`alt_bases`, PROTOCOL §2.4 6-band)**: Cloudflare tunneli `https://assumes-the-testing-albuquerque.trycloudflare.com`
  (pinlar GTS WE1 + GTS Root R4, Windows `bootstrap.lan.json` bilan bir xil). Halqa = [bootstrap, alt_bases..., oxirgi config bilan ko'chgan manzil];
  ketma-ket 2 transport xatosi (tarmoq/TLS/pin yoki Cloudflare 520..530; 500/502/503/504 emas) -> keyingi manzil; ko'pi bilan 4 ta zaxira,
  https zaxirada kamida 1 pin; noto'g'ri zaxira = butun config yaroqsiz. Vektorlar: `base.json` `alt_bases`, `transport_failure`, `ring_rotation`,
  `ring_sequences` (eski `fallback` vektorlari spec'dan o'chirilgan). E2E (R): bootstrap yetib bo'lmasa ilova zaxira manzilda ro'yxatdan o'tadi.
- **Pin tekshiruvi zanjir bo'yicha (tuzatish)**: 1.0.6 gacha pin faqat server YUBORGAN sertifikatlarga (leaf + oraliqlar) solishtirilardi,
  shuning uchun ildiz pini (server ildizni yubormaydi) hech qachon mos kelmasdi. Endi `net/tls.rs::pinned_path_exists`: webpki tekshirilgan
  yo'l (leaf -> yo'ldagi oraliqlar -> ishonch omboridagi ildiz) ichida pinlangan kalit bo'lishi shart; yo'lda ishlatilmagan yuborilgan sertifikat hisoblanmaydi.
- LAN paketi (`config-lan.json`, `-lan` fayllar) o'zgarmagan.

## 1.0.6: tamper katalogi 10 ta bayroq (spec 6ee8e01, TAMPER.md 3; hisobot `ob-docs/hisobot/2026-11-30-desktop-linux-106.md`)

- `FLAGS` 10 ta: `automation_tool, bin_location, browser_debug, debugger, hook, injected_input, integrity_fail, preload, remote_control, remote_session` (`hook`, `injected_input` Linux v1 da yuborilmaydi). `tests/vectors.rs` shu ro'yxatni `tamper.json` bilan solishtiradi.
- `browser_debug`: ishlayotgan brauzer jarayoni (mahalliy port chaqiruvchisi uchun `BROWSER_NAMES` bilan bir xil nomlar, argv[0] basename) `/proc/<pid>/cmdline` da `--remote-debugging-port` / `--remote-debugging-pipe` / `--remote-debugging-address` (yalang'och yoki `=qiymat`) bo'lsa. Klassifikator `ob-core::tamper::browser_debug_cmdline` (toza), `/proc` o'qish `ob-platform-linux::tamper::Probe::browser_debug`. Faqat KUZATADI: ilova o'zi hech narsani bloklamaydi, server `desktop.tamper.browser_debug` (standart block_vote) bo'yicha hukm qiladi.
- `integrity_fail`: ishga tushganda (va har hb da, SHA-256 keshlangan) `/proc/self/exe` xeshi `/usr/lib/ob-companion/binary.sha256` (paket yig'ilganda yoziladi, `sha256sum` formati, root egali, g/o yozolmaydigan) bilan solishtiriladi. Mos kelmasa yoki manifest root egali bo'lmasa / g/o yoza oladigan bo'lsa flag. Manifest YO'Q (developer build, qo'lda nusxa) = flag yo'q; o'qib bo'lmaydigan (bo'sh) manifest = flag yo'q; ishlayotgan binar paket yangilanishida almashtirilgan (`/proc/self/exe` ` (deleted)`) = tekshirilmaydi. Crash yo'q, ovoz imzolash to'xtamaydi.
- `scripts/package.sh` har variant (oddiy, lan) uchun `packaging/generated/binary[-lan].sha256` yozadi va deb/rpm ga `/usr/lib/ob-companion/binary.sha256` qilib soladi; paketdagi manifest = paketdagi binar tekshiriladi.
- E2E (T, E): ikkala bayroq `diag --json` da, hb va intent (`intent_refused`) da yuboriladi; `scripts/distro-test.sh` o'rnatilgan paketda manifest = binar va `hb.tamper` da `integrity_fail` yo'qligini tekshiradi.

## 1.0.5: Windows 1.0.16 paritet (hisobot `ob-docs/hisobot/2026-11-30-desktop-linux-105.md`)

- `hold_wait` matni (5 til): ro'yxatdan o'tish 4xx dan keyingi kutish davomida holat satri "... HH:mm dan keyin o'zi qayta urinadi (DK-SRV-2)"; `ob-companion status` da `hold_s`.
- WS upgrade 4xx: `X-DK-Error` + `Retry-After` o'qiladi (tana bo'sh bo'lishi mumkin), server javobi sifatida (tarmoq xatosi emas, manzil almashtirish hisobiga qo'shilmaydi), 429 -> `rate_limited`.
- "Qayta ulash" ro'yxat kutishini aylanib o'tmaydi; kutish "Qayta ulash"/to'xtatish bilan uziladi (`nap`).
- Fon inventar xatosi onlayn holatni buzmaydi (2/10/30 s qayta urinish); `bad_signature` 3 marta ketma-ket bo'lsa qayta ro'yxat.
- Vote intent: tarmoq xatosi / 5xx da bir xil tana bilan 2 marta qayta yuboriladi (offer muddati ichida, `offer_cancel` hurmat qilinadi).
- Config muddatidan 3 soat oldin o'zi yangilanadi (5 daqiqada tekshiruv).
- Retry-After 1 soat bilan cheklanadi + 0..20% jitter.

## 1.0.4: Windows 1.0.4 - 1.0.15 o'zgarishlarining Linux'ga ko'chirilishi (hujjat `desktop-app/docs/15-PARITET-MATRITSASI.md`)

Hisobot: `ob-docs/hisobot/2026-11-30-desktop-linux-paritet.md`. P-18 (avtomatik yangilash) bu bosqichda YO'Q.

**P-01 mahalliy port chaqiruvchisi (P0).** Mahalliy portga ulangan jarayon aniqlanadi va faqat brauzer o'tadi; aniqlanmasa so'rov
o'qilmasdan 403 (fail-closed). `Origin` yolg'on yozilsa ham begona dastur challenge imzolata olmaydi. Yo'l: `/proc/net/tcp{,6}`
(mijoz soketining inode'i va uid'i) -> `/proc/<pid>/fd` -> `/proc/<pid>/exe`. Qaror (`ob-core/src/local/caller.rs`, Windows
`CallerPolicy` bilan bir xil jadval): ijrochi nomi brauzer ro'yxatida (chrome, chromium, firefox, msedge/microsoft-edge, brave, opera,
vivaldi, yandex) **va** yo'l ruxsat etilgan ildizlardan birida (`/usr/bin`, `/usr/lib/{firefox,chromium,...}`, `/opt/google/chrome`,
`/opt/microsoft/msedge`, `/opt/brave.com`, `/opt/vivaldi`, `/opt/opera`, `/snap/<brauzer>/<rev>/`, `/var/lib/snapd/snap/...`) **va**
yo'lning har bir komponenti root egali, guruh/boshqalar yoza olmaydigan. `$HOME`, `/tmp`, `/usr/local` ostidagi brauzer nomli nusxa rad
etiladi. Flatpak: `/proc/<pid>/root/.flatpak-info` dagi ilova identifikatori ro'yxatda (`org.mozilla.firefox`, `com.google.Chrome`, ...)
va ijrochi `/app/` ostida. `dpkg -S`/`rpm -qf` paket egaligi **tekshirilmaydi** (qaror: root egali o'zgarmas yo'l bir xil foydalanuvchi
dasturi almashtira olmaydigan joy; paket so'rovi esa har ulanishda jarayon ishga tushirishni talab qiladi).

*Setgid `tss` muammosi: prototip natijasi (2026-11-30, konteyner, paketdagi tartib: `root:tss 2755`, oddiy foydalanuvchi).* Yadro
boshqa jarayonning `/proc/<pid>/{fd,exe}` ini faqat chaqiruvchining **fs** uid/gid'i nishonning barcha uid/gid'lariga teng bo'lsa
ochadi; egid = `tss` bo'lgani uchun `readlink /proc/<pid>/exe` EACCES beradi. Egid'ni TPM ochilgach tashlash TPM'ni yo'qotadi
(keyingi ESYS operatsiyalari va qayta ro'yxat). **Qaror: `setfsgid(getgid())` faqat qisqa umrli alohida oqimda** (fs gid har oqimga
xos): oqimda `exe`/`fd` o'qiladi, jarayonning egid'i va TPM oqimlari `tss` da qoladi. Tekshirildi: C prototip (oqimda o'qiladi,
asosiy oqimda yo'q, egid o'zgarmaydi) va E2E (I): haqiqiy setgid binar, oddiy foydalanuvchi, brauzer 204, begona jarayon 403,
TPM ishlaydi. Cheklov: nishon o'zini `PR_SET_DUMPABLE 0` qilgan bo'lsa (Chrome sandbox jarayonlarida mumkin) root bo'lmagan hech kim
o'qiy olmaydi: bunda rad etiladi. **Haqiqiy Chrome/Firefox'da WebSocket'ni qaysi jarayon ochishi va dumpable ekani tekshirilishi shart**
(hisobot "Haqiqiy Linux'da tekshiriladi"). LAN/dev yig'masida config `caller_check: "off"` vaqtincha o'chiradi; productionda yo'q.

**P-17 ro'yxatdan o'tish 4xx dan keyin >= 5 daqiqa kutish (P0).** `register/begin|finish` 4xx qaytarsa keyingi urinish >= 5 daqiqadan
keyin (`ob-core/src/backoff.rs::registration_wait`; Windows `RegistrationRefusalMinMs`). Kutish `store` da saqlanadi (qayta ishga
tushirish va "Qayta ulash" uni aylanib o'tmaydi). 5xx/tarmoq: oddiy backoff (5..60 s, jitter); `Retry-After` 1 soat bilan cheklangan;
`registration_paused`: 15 daqiqa .. 6 soat. LAN yig'masida `reg_refusal_min_ms` (test uchun) kutishni qisqartiradi; productionda e'tiborsiz.

**P-19 WS upgrade 5xx = `ws_unavailable` -> DK-SRV-2** ("Server bilan aloqa vaqtincha yo'q, ilova o'zi qayta ulanadi"), "bloklangan"
(DK-NET-5) emas. Uzilish sababi `ws_dns`, `ws_timeout`, `ws_refused`, `ws_pin_mismatch`, `ws_proxy_auth`, `ws_blocked`, ... kodlarida
saqlanadi va tray kodiga aylanadi.

**P-07/P-21 DK sabab kodlari.** `ob-app/src/reason.rs` = Windows `ReasonCodes.From` (xuddi shu ustuvorlik va 35 ta test vektori),
5 tildagi matnlar Windows `Strings/*.txt` dan (`scripts/gen-i18n.py`; Linux farqlari: `DK-SVC-1` yo'q, `DK-OS-1` "operatsion tizim").
Tray: `Holat: <matn> (DK-...)` (onlayn kodsiz); `status --json`: `dk`. TPM'ga ruxsat yo'q / TPM xatosi = `DK-TPM-2` (docs/linux
`SPEC-QOSHIMCHA.md` 2: yangi kod taklifi). Mahalliy port `status {state, dk, version}` (LOCAL-PORT §5) ham javob beradi.

**P-09/P-10 tray: versiya va til.** `Versiya: 1.0.4 - oxirgi versiya` / `... - yangi versiya bor: X` / `... - yangilash majburiy (X)`
(imzolangan release `latest`, har soat yangilanadi; Windows `VersionText` vektorlari). Yangi versiya bo'lsa "Holat" va "Versiya"
qatorlari bosilganda rasmiy sahifa (held `base_url`) `xdg-open` bilan ochiladi. "Til" (uz/oz/ru/en/kp, tanlov
`~/.local/state/ob-companion/lang` da saqlanadi) va "Ilova haqida".

**P-02 proksi.** Faqat root egali `/etc/ob-companion/config.json`: `"proxy": "host:port" | "http://host:port" | "direct"`,
`"proxy_bypass": ["*.lan", "<local>"]`. Foydalanuvchi muhiti (`HTTPS_PROXY`), PAC va ish stoli sozlamalari **o'qilmaydi**; proksiga
hech qachon credential yuborilmaydi (407 = `proxy_auth` = DK-NET-3); loopback doim to'g'ridan-to'g'ri. REST (`ureq` CONNECT) va WS
(o'z CONNECT tunneli) proksi orqali; TLS pinlari va imzolar o'zgarmaydi (tekshiruvchi proksi = DK-NET-2).

**P-05 masofaviy sessiya.** `logind` sessiya fayllari (`/run/systemd/sessions/*`: shu foydalanuvchining jonli sessiyasi `REMOTE=1` yoki
ssh/xrdp/gnome-remote-desktop xizmati) va RDP/VNC server portlarida (3389, 5900-5909) ulangan TCP `remote_session` signalini beradi
(env belgilari ustiga). logind yo'q (headless, konteyner) = signal yo'q. Siyosat serverda (`flag`/`block_vote`).

**P-13 brauzer siyosati (egasi qarori: oyna yo'q).** Root yordamchi `ob-companion policy-sync` (`ob-companion-policy.path/.service`,
postinst/%post ham chaqiradi) o'rnatilgan Chrome (`/etc/opt/chrome/policies/managed`), Edge (`/etc/opt/edge/...`), Chromium
(`/etc/chromium/...`, `/etc/chromium-browser/...`) va Brave (`/etc/brave/...`) uchun **alohida** `ob-companion.json` yozadi (boshqa
fayllarga tegilmaydi; o'chirishda faqat u olib tashlanadi): `LoopbackNetworkAllowedForUrls`, `LocalNetworkAccessAllowedForUrls`,
`AutoLaunchProtocolsFromOrigins` (Windows `BrowserPolicy.cs` bilan bir xil kalit/qiymat). Origin'lar: bootstrap `base_url` origin'i +
imzolangan config'dagi `local_origins`. **Yordamchi foydalanuvchiga ishonmaydi**: ilova imzolangan config'ni `/run/ob-companion/config-in/`
(sticky 1733) ga tashlaydi, yordamchi Ed25519 imzosini `/etc/ob-companion/config.json` kalitlari bilan o'zi qayta tekshiradi
(forged/unsigned/symlink/eskirgan fayl hisobga olinmaydi). Faqat `^https://[a-z0-9.-]+(:port)?$` (LAN yig'masida http ham), <= 20.
Qamrovdan tashqarida: Firefox (`policies.json` bitta umumiy fayl, kalit tasdiqlanmagan), Snap/Flatpak brauzerlar, Vivaldi/Opera.
Kamchilik: brauzerda "Tashkilot tomonidan boshqariladi" yozuvi chiqadi. Policy'ni faqat Chrome/Edge 146+ (Loopback) / 142+ (LNA) qo'llaydi.

**P-14 yangilashdan keyin eski nusxa.** Ilova har 5 daqiqada o'z ijrochi fayli almashtirilganini tekshiradi (`/proc/self/exe` "(deleted)"
yoki inode farqi) va status 1 bilan chiqadi: systemd user unit `Restart=on-failure` yangisini ishga tushiradi. postinst/%post
kirgan foydalanuvchilar uchun `systemctl --user -M <uid>@ try-restart` qiladi. Skriptlar hech qachon o'rnatishni yiqitmaydi (P-15,
`|| true`, `exit 0`).

Haqiqiy Linux (TPM, GNOME/KDE, Chrome/Firefox) da qo'lda tekshiriladigan narsalar: hisobotdagi "Haqiqiy Linux'da tekshiriladi" ro'yxati.

## Maydon sinovi va test variantlari

- `scripts/field-test.sh`: Linux mashinada (haqiqiy yoki VM) o'qiydi, o'zgartirmaydi: `/dev/tpmrm0`, TPM ruxsati, paket, `base_url`, ilova holati (`ob-companion status --json`), `obvote://` ishlovchisi, server `/api/desktop/v1/time`; natija: matn + bitta JSON (serial/MAC/IP/token yo'q).
- `scripts/hyperv-ubuntu-vm.ps1`: Windows 11 Pro'da Hyper-V Gen2 Ubuntu VM + vTPM yaratadi (admin; avval `-DryRun`; ISO yo'li parametr, hech narsa yuklamaydi).
- Variantlar (swtpm, Hyper-V, USB live + haqiqiy TPM, ikkinchi qo'l noutbuk, bulut), narx va qabul chek-listi: `desktop-app/docs/13-TEST-VARIANTLARI.md`.

## Yig'ish va test (hammasi Docker ichida, kompyuterga hech narsa o'rnatilmaydi)

Papka mustaqil: testlar `spec-vectors/` dagi nusxani o'qiydi (`desktop-app/spec` dan). Spec yangilansa:
`bash scripts/sync-spec.sh` (qayta nusxalaydi va farqni ko'rsatadi), keyin `scripts/test.sh`.

```
bash scripts/test.sh       # fmt, clippy -D warnings, unit + spec vektorlari, swtpm integratsiya, E2E (ilova + mock + swtpm)
bash scripts/package.sh    # release binar + .deb + .rpm, hamda LAN paketlar (*-lan.deb / *-lan.rpm) -> dist/
bash scripts/distro-test.sh  # LAN paketlarni distrolarda o'rnatib sinash (DISTROS="ubuntu:24.04 kalilinux/kali-rolling" ...)
bash scripts/live-dev-test.sh  # o'rnatilgan LAN .deb + swtpm bilan jonli dev serverga ulanish (server ildizlari o'zgarmaydi)
bash scripts/sign-release.sh [--self-test]   # paket imzosi (pastga qarang)
```

E2E binarlari `--features lan` bilan yig'iladi (mock `http://127.0.0.1`). Konteynerlar `oblin-` prefiksli, bittadan, `--memory 3g`, tugagach o'chiriladi; cargo keshi `oblin-cargo` volume'da.

## Loglar, mahalliy ma'lumot va jarayon himoyasi (release)

Egasi talabi: "loglar va ilova ma'lumotlarini hech kim ololmasligi kerak". Mahalliy holatga ishonch yo'q: haqiqat manbai server.

| Qism | Release xulqi |
|---|---|
| Log | **fayl yo'q, stderr yo'q**: redaksiyalangan qatorlar faqat xotiradagi halqa buferida (256 qator), hech qayerga yozilmaydi (spec'da hodisa yuklash endpointi hali yo'q). tpm2-tss'ning o'z stderr loglari ham o'chiriladi (`TSS2_LOG=all+NONE`). Eski `companion.log` ishga tushishda o'chiriladi |
| Diagnostika | `diag` buyrug'i va log ochish **yo'q** (kompilyatsiya qilinmaydi); faqat `--features debug-log` dasturchi yig'masida (log fayli + stderr + `diag`), paketga hech qachon kirmaydi |
| Mahalliy holat | `~/.local/state/ob-companion/state.bin`: AES-256-GCM (shifr + yaxlitlik), kalit faqat **shu TPM'da sealed** (EK ostidagi keyed-hash obyekt, `fixedTPM/fixedParent`; `tpm-statekey.json` da faqat TPM o'ragan blob), xotirada `mlock` + zeroize; AAD = uid + `machine-id` xeshi. O'zgartirilgan / boshqa foydalanuvchi yoki kompyuterdan ko'chirilgan / boshqa TPM fayli **tashlanadi**, ilova serverdan qayta sinxronlanadi (o'sha EK = o'sha device_id, config qayta olinadi), `local_state_tampered` faqat xotiradagi halqaga yoziladi (spec'da bunday signal hali yo'q). TPMsiz holat faqat xotirada |
| Ruxsatlar | umask 077, papka 0700, fayllar 0600; tizim config `/etc/ob-companion/config.json` root'niki |
| Jarayon | `PR_SET_DUMPABLE=0` (core dump yo'q, `/proc/<pid>/mem`, `maps`, `environ` root'ga o'tadi, boshqa jarayon ptrace/`process_vm_readv` qila olmaydi), `RLIMIT_CORE=0`, `PR_SET_NO_NEW_PRIVS=1`, seccomp filtri (`ptrace`, `process_vm_readv`, `process_vm_writev` -> EPERM), Yama `ptrace_scope` o'qiladi (dev diag'da) |
| systemd | `/usr/lib/systemd/user/ob-companion.service` (Type=exec, UMask=0077, LimitCORE=0, NoNewPrivileges, ProtectSystem=full, MemoryDenyWriteExecute, SystemCallFilter=~@debug ..., RestrictAddressFamilies, ProtectKernel*, ProtectClock/Hostname); XDG autostart avval `systemctl --user start` qiladi, imkon bo'lmasa to'g'ridan-to'g'ri ishga tushiradi. |

Cheklov (halol): root (yoki CAP_SYS_PTRACE) bu himoyalarning hammasini aylanib o'tadi; o'z kompyuterida root bo'lgan firibgarni
mijoz to'xtata olmaydi: himoya serverda (TPM kalitlari eksport qilinmaydi, quote, EK zanjiri, tamper signallari).

## Buzishga qarshi signallar (spec `TAMPER.md`)

Ilova o'zini **kuzatadi va xabar beradi**, o'zini bloklamaydi: `tamper` obyekti (`v`, `bin_sha256`, `code_sig`, `flags`,
`mods`) **har** heartbeat'da va har vote intent'da imzo ichida yuboriladi, qarorni server (panel `desktop.tamper.*`) qiladi.
Heartbeat oralig'i `hb_s * U`, `U` tekis `[0.80, 1.00]` (`hb_rhythm` qoidasi); `hb_ack` 2 x `hb_s` kelmasa: offline.

| Signal | Linux usuli | Ma'lum yolg'on ijobiy / cheklov |
|---|---|---|
| `debugger` | `/proc/self/status` `TracerPid` != 0 | `strace`/`gdb` ostida ishga tushirish (ataylab); root ptrace'ni yashira oladi |
| `preload` | `LD_PRELOAD`/`LD_AUDIT` bo'sh emas yoki `/etc/ld.so.preload` da yozuv | gtk3-nocsd, Steam overlay, libeatmydata, jemalloc'ni global yoqish |
| `remote_session` | `SSH_CONNECTION`/`SSH_CLIENT`/`SSH_TTY`/`XRDP_SESSION`, `DISPLAY` xost qismi (`localhost:10.0`) | o'z kompyuteriga SSH orqali kirib ishga tushirish; X2Go/NoMachine (`:50`) aniqlanmaydi |
| `remote_control` | `/proc/<pid>/comm`: `x11vnc vino-server krfb rustdesk anydesk teamviewerd xrdp xrdp-*` | o'rnatilgan, lekin ishlatilmayotgan demon (teamviewerd, xrdp) ham signal; `hidepid=2` boshqa foydalanuvchi jarayonlarini yashiradi; nomini o'zgartirgan dastur ko'rinmaydi |
| `automation_tool` | shu: `xdotool ydotool ydotoold xte autokey-* actiona` | bir martalik `xdotool` chaqiruvi faqat ishlab turgan paytda ko'rinadi |
| `bin_location` | `/proc/self/exe` != `/usr/bin/ob-companion`, egasi root emas, guruh/hamma yozadi yoki joriy foydalanuvchi yoza oladi (`access(W_OK)`) | ilovani **root** sifatida ishga tushirish doim signal (root hamma narsaga yozadi); dev/test yig'ma |
| `mods` | `/proc/self/maps` dagi bajariladigan `.so` `/usr/lib`, `/lib`, `/usr/lib64`, `/lib64` dan tashqarida (kichik harfli fayl nomi) | `/usr/local/lib`, `/opt` dagi kutubxonalar, Nix/Guix tizimlari; GUI toolkit yo'q, shu sabab IME/tema modullari yuklanmaydi |
| `bin_sha256` | `/proc/self/exe` baytlari SHA-256 (ishlab turgan inode; 60 s kesh, inventar oralig'ida qayta) | yangilash paytida eski nusxa (paket skriptlari to'xtatadi) |
| `code_sig` | doim `unsupported` | Linux'da ishga tushish vaqtidagi kod imzosi yo'q; paket imzosini apt/dnf o'rnatishda tekshiradi |
| `hook`, `injected_input` | yuborilmaydi | ilovada tasdiq oynasi yo'q (ovoz saytda bosiladi): kiritishni ushlash ilova tomonida ma'nosiz |

Ishga tushishda `prctl(PR_SET_DUMPABLE, 0)` (core dump va boshqa jarayon ptrace'i yopiladi); `/proc/self` root'ga o'tadi,
lekin o'z `status`/`maps`/`exe` o'qishlari ishlaydi (E2E tekshiradi), uid `/proc/self/status` dan olinadi. Server javoblari:
`hb_ack.vote_block` yoki intent `403 tamper_blocked` -> tray qizil, "Holat: Ovoz berish vaqtincha bloklangan" (sabab va
yo'riqnoma saytda). `config.settings.code_signers` (Windows Authenticode) Linux'da e'tiborsiz.
Dasturchi yig'masida (`--features debug-log`, paketga kirmaydi) `ob-companion diag --json` -> `tamper` (serverga yuboriladigan
aynan shu hisobot), `dumpable`, `harden`.

## Paket imzosi

apt `.deb` ichidagi imzoni (dpkg-sig/debsigs) tekshirmaydi: u **repozitoriy** imzosini tekshiradi (`InRelease` /
`Release.gpg` -> `Packages` -> har `.deb` SHA-256). dnf/rpm esa **paket ichidagi** RPM imzosini tekshiradi (`gpgcheck=1`).
Shu sabab `scripts/sign-release.sh`: `.rpm` ga `rpmsign --addsign` (`%_gpg_name`), dnf repo (`createrepo_c` +
`repomd.xml.asc`), imzolangan apt repo (`dists/stable/{Release,InRelease,Release.gpg}`), `SHA256SUMS.asc` (to'g'ridan-to'g'ri
yuklab olish uchun) va ochiq kalit `ob-companion-release.asc` -> `dist/signed/`.

```
OB_SIGN_KEY_FILE=/secure/ob-release.sec.asc OB_SIGN_KEY_ID=<fingerprint> [OB_SIGN_PASS_FILE=/secure/pass] bash scripts/package.sh
bash scripts/sign-release.sh --self-test   # vaqtinchalik kalit bilan imzolab, rpm -K / apt-get update / gpgv bilan tekshiradi
```

Kalit fayli konteynerga faqat o'qish uchun ulanadi, tmpfs `GNUPGHOME` ga import qilinadi, `dist/` ga faqat ochiq kalit chiqadi.
Kalitsiz `package.sh` imzosiz dev yig'ma beradi (aniq yozib qo'yadi). Har relizda `package.sh` release binar SHA-256 ni
chiqaradi: panelga "Ruxsat etilgan binar xeshlari" (`os=linux`, versiya) qo'shiladi, aks holda `bin_unknown`.

Production kaliti: offline imzolash kompyuterida yoki HSM/smartkartada (GPG subkey, faqat imzo), repoga **hech qachon**
qo'shilmaydi; repoda va saytda faqat ochiq kalit + fingerprint (HTTPS sahifa va rasmiy kanal). Tekshirish (foydalanuvchi/ops):

```
# apt
curl -fsSL https://<download-host>/linux/ob-companion-release.asc | gpg --dearmor | sudo tee /usr/share/keyrings/ob-companion.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/ob-companion.gpg] https://<download-host>/linux/apt stable main" | sudo tee /etc/apt/sources.list.d/ob-companion.list
# dnf: /etc/yum.repos.d/ob-companion.repo -> baseurl=https://<download-host>/linux/rpm, gpgcheck=1, repo_gpgcheck=1, gpgkey=.../ob-companion-release.asc
sudo rpm --import ob-companion-release.asc && rpm -K ob-companion-*.rpm      # "digests signatures OK"
gpg --show-keys ob-companion-release.asc   # fingerprint saytdagisi bilan bir xil bo'lsin
gpgv --keyring ./ob-companion.gpg SHA256SUMS.asc && sha256sum -c SHA256SUMS
```

## Xavfsizlik eslatmalari

- swtpm (dasturiy TPM) EK sertifikati ishlab chiqaruvchi CA'ga zanjirlanmaydi va ishlab chiqaruvchisi `IBM`: qat'iy server uni
  `tpm_untrusted` bilan rad etadi (E2E A ssenariysi). `--trust-ca`/`--allow-mfr IBM` faqat test mock'ida.
- `OB_TCTI` (simulyatorga ulanish) va `OB_CONFIG` faqat debug build va LAN/dev paketda (feature `dev-env`); production binarda kod umuman yo'q (audit L-01/L-06): TPM doim `device:/dev/tpmrm0`, config doim `/etc/ob-companion/config.json`.
- Mahalliy kanal (`127.0.0.1:<tasodifiy port>/ob-local/v1`) faqat serverning bir martalik `challenge`'ini DSK bilan imzolaydi
  (`ob.dk.link.v1`); Origin bayt-bayt allowlist (imzolangan config `local_origins`), Host = loopback:port, 2 ulanish,
  10 xabar / 10 s, 2 KiB. Port imzolangan WS `hello.local_port` bilan serverga e'lon qilinadi.
- `obvote://link?l=&c=[&b=]` (PROTOCOL.md 4.4, LOCAL-PORT.md 8; mahalliy port ishlamaydigan brauzerlar uchun zaxira):
  .desktop `MimeType=x-scheme-handler/obvote;` (ilova har ishga tushganda `xdg-mime default` ni foydalanuvchi uchun qo'yadi).
  URL ishonchsiz: qat'iy tahlil (§8.3, `b` = joriy base belgisi), faqat `link_id` + `challenge` olinadi, DSK bilan
  `ob.dk.link.claim.v1` imzolanib o'z WSS kanali orqali `link_claim` yuboriladi (faqat imzolangan config'da
  `link_url_scheme = true` bo'lsa); brauzerga hech narsa qaytmaydi, oyna yo'q; bir vaqtda bitta da'vo, 3 s da 1 ta.
  Eski `obvote://pair` e'tiborsiz (`bad_host`).
- `base_url` (PROTOCOL.md 2.4): bootstrap manzil + pinlar hech qachon o'chmaydi; faqat imzosi to'g'ri config `settings.base`
  ni o'zgartira oladi; yangi manzil `time` + `version` ga javob bersagina o'tiladi. 1.0.7 dan zaxira manzillar halqasi
  (§2.4 6-band): ketma-ket 2 transport xatosi -> halqadagi keyingi manzil (eski "3 xato -> bootstrap" o'rniga).
- Jurnal va diagnostika: 2-bo'limga qarang (release'da log fayli va `diag` yo'q).

## Avtomatik yangilanish (1.0.10)

Server yangi versiyani taklif qilsa (panel: rollout foizi, to'xtatish, majburiylik; `update/check`, CRYPTO-v2 §12) ilova uni 6 soatda bir tekshiradi, yuklaydi, tekshiradi va o'rnatadi. Menyuda **"Yangilanishni tekshirish"** va (taklif bor bo'lsa) **"Yangilash: X"** (5 til), terminalda `ob-companion update check|apply`. Ovoz berish so'rovi ochiq bo'lsa o'rnatilmaydi.

Tekshiruv tartibi (har biri rad etsa o'rnatilmaydi, `update/report` ketadi): manifest zanjiri ROOT -> `rel` kcert -> `dk-release-2` va oynasi, platforma (`E-UP-1`) -> rollout (kutish) -> versiya pasaytirish taqiqi (`E-UP-5`) -> SHA-256 va hajm (`E-UP-2`) -> paketning o'z OpenPGP imzosi (`E-UP-3`) -> imzolovchi manifest `signers[]` da VA dasturga qotirilgan `update.signers` da (`E-UP-4`).

- **Paket imzosi:** deb — ar a'zosi `_gpgobv` (boshqa a'zolar tanasi ustidan detached imzo, RSA/SHA-256; dpkg `_` bilan boshlanuvchi a'zolarni e'tiborsiz qoldiradi); rpm — `rpmsign` ning `RSAHEADER` imzosi. Ilova imzoni o'zi tekshiradi (`gpg`/`rpm` kerak emas); kalitlar `packaging/config.json -> update` da (build'ga qotirilgan, `/etc` dan o'zgartirib bo'lmaydi). Imzolash: `bash scripts/sign-update-pkg.sh dist/<fayl>` (kalit repoda emas: `OB_UPDATE_KEY_DIR`, standart `~/.ob-keys/linux-update-dev`). Tekshirish: `ob-companion update-verify FAYL`.
- **O'rnatuvchi:** foydalanuvchi ilovasi paketni `/run/ob-companion/update-in` ga qo'yadi (sticky 1733); `ob-companion-update.path` root yordamchini (`ob-companion update-apply`) ishga tushiradi. U foydalanuvchiga ishonmaydi: manifest zanjiri, versiya, SHA-256, imzo va imzolovchini QAYTA tekshiradi (1.0.11: root saqlagan KRL bilan ham), tekshirilgan baytlarni root-only faylga yozadi, paket nomi/versiyasi va bog'liqliklarini tekshiradi va `dpkg -i` / `rpm -U` ni toza muhitda ishga tushiradi. Natija `/run/ob-companion/update-status/<id>.json` (1.0.11) va `/run/ob-companion/update-status.json`. Drop box qoidalari va KRL: "1.0.11" bo'limi.
- **Cheklovlar:** bir ishga bitta o'rnatish; boshqa foydalanuvchining kutayotgan ishi keyingi ishga tushishda olinadi (path unit drop box o'zgarganda qayta ishga tushiradi); 1.0.9 va undan eski o'rnatilgan kompyuterlarda yangilovchi yo'q (1.0.10 ni bir marta qo'lda o'rnatish kerak); jonli serverda sinalmagan.
