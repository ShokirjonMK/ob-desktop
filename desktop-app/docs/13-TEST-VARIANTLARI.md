# 13. Linux va macOS ilovalarini sinash variantlari

Sana: 2026-11-27. Maqsad: egasiga har OS uchun aniq tanlov: nima isbotlanadi, qancha turadi, nima kerak, qaysi biri birinchi.
Ilovalar: Linux `ob-companion` (Rust, `desktop-app/linux`), macOS `ObOvoz` (Swift, `desktop-app/macos`). Ikkalasi ham protokol v1 da
(CRYPTO-v2 o'tish davri tugaguncha shunday qoladi, qarang `desktop-app/linux/README.md` "Protokol versiyasi").

**Asosiy fakt.** Ro'yxatdan o'tish "haqiqiy apparat kafolati"ga tayanadi: Linux'da TPM EK sertifikati ishlab chiqaruvchi zanjiri
bilan, macOS'da App Attest (Secure Enclave). Shu sababli **virtual/simulyatsiya variantlari serverni "aldamaydi"**: ular faqat
ilovaning o'zini (o'rnatish, tray, protokol, presence, ovoz oqimi, rad xatolari) sinaydi. Haqiqiy apparat isboti uchun faqat
haqiqiy qurilma ishlaydi.

Narxlar taxminiy (2026-11 holati, ta'rif o'zgaradi: buyurtma oldidan sotuvchi sahifasida tekshiring).

## 1. Umumiy qabul mezoni (har variantda bir xil)

Har variant uchun shu 8 qadam bajariladi va belgilanadi (`OK` / `RAD` kutilgan / `XATO`):

| # | Qadam | Kutilgan natija | Tekshiruv |
|---|---|---|---|
| 1 | O'rnatish | paket/pkg xatosiz o'rnatiladi | `field-test.sh` "Paket / Ilova o'rnatilgan" |
| 2 | Menyu satri / tray belgisi | belgi ko'rinadi (oyna yo'q) | ko'z bilan; rang = holat |
| 3 | Ro'yxatdan o'tish | panelda "Kompyuterlar" ro'yxatida qurilma, `reg_number` | panel (Superadmin) |
| 4 | Onlayn (presence) | holat `online`, panelda "onlayn" | `ob-companion status` / belgi yashil |
| 5 | Saytdan ovoz | Chrome/Firefox: mahalliy port; Safari: `obvote://link`; ovoz qabul | sayt + panel jurnali |
| 6 | Uzilish | tarmoq o'chirilsa 2 x heartbeat ichida belgi sariq, saytda ovoz yo'q (`DESKTOP_OFFLINE`); yoqilsa o'zi ulanadi | ko'z bilan + sayt |
| 7 | Qayta o'rnatish | o'chirib qayta o'rnatilsa `reg_number` **o'sha** | panel |
| 8 | O'chirish | toza o'chirish; serverga `uninstall` revoke, qurilma panelda "olib tashlandi" | panel |

Har sessiyadan keyin mashinada `field-test.sh` (maxfiy qiymatsiz JSON) ishga tushiriladi va natija yuboriladi:
Linux `desktop-app/linux/scripts/field-test.sh`, Mac `desktop-app/macos/scripts/field-test.sh` (+ `ObOvoz --selfcheck` DEV yig'mada).

---

## 2. LINUX

### 2.1 Variantlar jadvali

| | Variant | Nima isbotlaydi | Real TPM / EK | Narx | Vaqt | Egasidan kerak | Tavsiya |
|---|---|---|---|---|---|---|---|
| a | Docker + swtpm (hozirgi, avtomatik) | kod, paket, 6 distro, protokol, presence, ovoz oqimi (mock) | yo'q (swtpm EK rad) | 0 | tayyor (~15 daq) | hech narsa | 1 (regressiya, doim) |
| b | Hyper-V Gen2 Ubuntu VM + vTPM | haqiqiy Ubuntu GUI: tray, `.deb`, `obvote://`, systemd user, **jonli server bilan** to'liq oqim (dev istisno bilan) | yo'q (vTPM zanjirsiz) | 0 | ~1 soat | Windows 11 Pro, Ubuntu ISO, dev panel ruxsati | 2 |
| c | USB Live Ubuntu 24.04, shu kompyuterning Intel PTT TPM'i | **haqiqiy TPM + EK sertifikati zanjiri**, haqiqiy ro'yxatdan o'tish | ha (Intel PTT, fTPM) | 0 (USB 8 GB bor bo'lsa) | ~1-2 soat | USB, BitLocker kalitini zaxiralash, restart | 3 (haqiqiy isbot, ehtiyotkorlik bilan) |
| d | Alohida Linux noutbuk / mini-PC (ikkinchi qo'l) | hammasi: o'rnatish, autostart, uyqu/uyg'onish, qayta o'rnatish, uzoq muddatli presence | ha (diskret yoki fTPM) | ~150-400 USD (ikkinchi qo'l, TPM 2.0 bilan) | 1 kun + yetkazish | byudjet, buyurtma | 2-3 (eng to'liq; qaror: c ishlasa shart emas) |
| e | Bulut bare-metal (Hetzner/Equinix) | faqat o'rnatish/tarmoq | ko'pincha YO'Q | soatiga ~0.5-2 USD+ | 1-2 soat | karta, hisob | tavsiya etilmaydi |

### 2.2 Variantlar tafsiloti

**(a) Docker + swtpm (hozirgi).** `bash desktop-app/linux/scripts/test.sh` (fmt, clippy `-D warnings`, unit, vektorlar, swtpm integratsiya, E2E),
`scripts/distro-test.sh` (Ubuntu 22.04/24.04, Debian 12, Kali, Rocky 9, Fedora 41: o'rnatish, ishga tushirish, ro'yxat, presence, toza o'chirish),
`scripts/live-dev-test.sh` (jonli dev server, swtpm EK **rad etilishi** tekshiriladi).
- Isbotlaydi: protokol v1 mosligi, paketlar, TPM kodi (swtpm), ilova xatolik yo'llari.
- Isbotlamaydi: haqiqiy EK sertifikat zanjiri, GUI tray, brauzer, `obvote://` ishlovchisi, uyqu, haqiqiy TPM nomuvofiqliklari.
- To'liq jonli oqim uchun (faqat DEV): dev panelda `desktop.ek.roots` ga swtpm test CA `SHA-256(DER)` qo'shiladi
  (`desktop-app/linux/target/swtpm-issuercert.pem` dan: `openssl x509 -in swtpm-issuercert.pem -outform der | sha256sum`).
  **Bu dev sozlamasi: prod `desktop.ek.roots` ga hech qachon swtpm/VM ildizi qo'shilmaydi**; sinovdan keyin darhol olib tashlanadi.
- Kamchilik: GUI yo'q, "tirik" tekshiruv emas.

**(b) Hyper-V Generation 2 Ubuntu VM + vTPM.**
- Skript: `desktop-app/linux/scripts/hyperv-ubuntu-vm.ps1` (admin PowerShell; **avval `-DryRun`**; ISO yo'li parametr; hech narsa yuklamaydi, mavjud VM'ga tegmaydi).
  U Gen2 VM yaratadi, Secure Boot shabloni `MicrosoftUEFICertificateAuthority`, vTPM (`Set-VMKeyProtector -NewLocalKeyProtector` + `Enable-VMTPM`), ISO'ni DVD qiladi, checkpoint'larni o'chiradi.
- Qadamlar: skript -> `Start-VM` -> Ubuntu o'rnatish -> `sudo apt install ./ob-companion_1.0.0-1_amd64-lan.deb` -> `bash field-test.sh` -> ro'yxat.
- vTPM sertifikati ishlab chiqaruvchi zanjirisiz va `systemd-detect-virt` = `microsoft`: server `vm_detected` / EK zanjiri xatosi bilan **rad etadi** (bu to'g'ri xulq: qabul testi "rad xatosi to'g'ri ko'rsatildi").
  To'liq oqim uchun dev panelda **vaqtincha**: shu vTPM EK emitenti `desktop.ek.roots` ga va `vm` bloki uchun dev istisno. Faqat LAN dev serverda, sinovdan keyin qaytariladi.
- Isbotlaydi: haqiqiy Ubuntu GUI (GNOME), `.deb`, systemd user unit, autostart, tray (AppIndicator), `obvote://` (Firefox/Chrome snap), brauzer -> mahalliy port, to'liq ovoz oqimi (dev istisno bilan).
- Isbotlamaydi: haqiqiy TPM/EK, VM aniqlash prod'da rad etishini (u allaqachon rad etadi), BitLocker bilan o'zaro ta'sir.
- Xost xotirasi: VM uchun 4 GB; xostda <6 GB bo'sh bo'lsa 3 GB (skript ogohlantiradi). Hyper-V tarmoqda `Default Switch` (NAT) LAN serverga (`172.28.83.82:8090`) chiqadi.

**(c) USB Live Ubuntu 24.04 (o'rnatmasdan, shu kompyuterning haqiqiy TPM'i).**

> **XAVFSIZLIK OGOHLANTIRISHI: BitLocker.** Windows 11 odatda BitLocker/Device Encryption yoqilgan bo'ladi.
> 1. **Boshlashdan oldin** BitLocker **tiklash kalitini zaxiralang** (Sozlamalar > Maxfiylik va xavfsizlik > Device encryption yoki `manage-bde -protectors -get C:`; kalitni Microsoft hisobi/bosma/USB'ga, **boshqa qurilmada** ham ko'ring). Kalitsiz tiklash so'ralsa disk ma'lumotiga kirish yo'qoladi.
> 2. Live Ubuntu TPM'ni **faqat o'qiydi/kalit yaratadi**, BitLocker kalitini o'zgartirmaydi va PCR'larni doimiy o'zgartirmaydi (PCR'lar har qayta yuklashda nolga qaytadi). Ilova TPM'da `tpm2_clear`, NV yozish yoki doimiy tutqichni o'chirishni **bajarmaydi** (kod tekshirilgan). Lekin boshqa OS'dan yuklash zanjiri o'zgargani uchun Windows'ga qaytganda **tiklash kaliti so'ralishi mumkin** (ayniqsa BIOS/Secure Boot sozlamasi o'zgartirilsa).
> 3. **Secure Boot'ni o'chirmang** (Ubuntu imzolangan shim bilan Secure Boot ostida yuklanadi). BIOS'da doimiy yuklash tartibini o'zgartirmang: bir martalik yuklash menyusi (F12/F9/Esc) ishlating. TPM'ni BIOS'dan "Clear/Reset" **qilmang**.
> 4. Live sessiya diskka tegmasligi uchun diskni ulamang/o'rnatmang (Ubuntu "Try Ubuntu"; disklarni avtomatik mount qilmaydi).
> 5. Eng xavfsiz yo'l: sinovdan oldin BitLocker'ni vaqtincha to'xtatish (`Suspend-BitLocker -MountPoint C: -RebootCount 1`), yoki ishonch bo'lmasa variant (d) ni tanlang.

- USB yaratish: Ubuntu 24.04.x desktop ISO (rasmiy ubuntu.com, SHA-256 ni tekshiring). **Rufus** (Windows): ISO -> USB (GPT, UEFI, "ISO rejimi" yoki DD rejimi), 8 GB+. Linux'da: `sudo dd if=ubuntu.iso of=/dev/sdX bs=4M status=progress conv=fsync` (`/dev/sdX` ni **qayta tekshiring**: noto'g'ri qurilma diskni o'chiradi).
- Paketni USB'ga yoki boshqa flashga ko'chiring: `dist/ob-companion_1.0.0-1_amd64-lan.deb` (+ `dist/SHA256SUMS`).
- Yuklash: bir martalik yuklash menyusi -> USB (UEFI) -> "Try Ubuntu". Tarmoq (Wi-Fi/Ethernet) LAN serverga (`172.28.83.82:8090`) chiqishi kerak.
- Live sessiyada: `sudo apt update && sudo apt install ./ob-companion_1.0.0-1_amd64-lan.deb` (live RAM'ga o'rnatadi, qayta yuklashda yo'qoladi; `universe` kerak bo'lsa yoqing).
- TPM/udev: `ls -l /dev/tpmrm0` (mavjud bo'lishi kerak; yo'q bo'lsa BIOS'da "Intel PTT / fTPM" yoqilganini tekshiring). Paket udev `uaccess` qoidasini o'zi qo'yadi; live foydalanuvchi lokal faol sessiyada, shuning uchun `tss` guruhi shart emas. Aks holda: `sudo udevadm control --reload && sudo udevadm trigger /dev/tpmrm0`, yoki zaxira `sudo usermod -aG tss ubuntu` va qayta kirish.
- Ishga tushirish: menyudan "Open Budget" yoki `ob-companion &`; `bash field-test.sh`; `ob-companion status`.
- Server tomoni: kompyuter **haqiqiy Intel PTT** -> EK sertifikati Intel zanjiri bilan; server (`desktop.ek.roots` da Intel ildizi bo'lishi kerak: panel sozlamasi, dev'da to'ldirilgan bo'lishi kerak) qabul qiladi. Live Ubuntu `systemd-detect-virt` = `none`.
- Eslatma: live sessiya o'chganda holat yo'qoladi; **ro'yxatdan o'tgan qurilma panelda qoladi**. Sinovdan keyin `ob-companion reset --unregister` (server revoke) qiling yoki panelda qurilmani qo'lda olib tashlang. Keyingi live yuklashda TPM kalitlari (EK o'sha, AK/DSK yangidan) -> `reg_number` o'sha qolishi mumkin (EK/inventar xeshi) - bu "qayta o'rnatish" testi (qadam 7) bo'ladi.
- Isbotlaydi: haqiqiy TPM + haqiqiy EK zanjiri + ro'yxat + presence + Chrome/Firefox ovoz oqimi. Isbotlamaydi: doimiy o'rnatish, autostart reboot, uyqu.
- Kamchilik: BitLocker xavfi (yuqorida), RAM'dagi tizim sekin, qayta yuklashlar.

**(d) Alohida Linux noutbuk / mini-PC (ikkinchi qo'l).** Talab: TPM 2.0 (Intel PTT/AMD fTPM yoki diskret SLB9670/ST33), UEFI Secure Boot, Ubuntu 24.04 o'rnatish. ThinkPad T/X (8-avlod+), Dell Latitude 5xxx+, HP EliteBook 8xx G6+ tavsiya.
- Eng to'liq: haqiqiy doimiy o'rnatish, autostart, tray, uyqu/uyg'onish, uzoq muddatli presence, qayta o'rnatish (`sudo apt purge` -> qayta o'rnatish -> `reg_number` o'sha), turli brauzerlar (Chrome/Firefox/Edge), Wi-Fi uzilishi.
- Qo'shimcha: Debian 12 / Fedora / Rocky ni ikkinchi diskka yoki almashinuvchi SSD'ga o'rnatib distribyutiv matritsasi.
- Narx: ~150-400 USD; vaqt: 1 kun (sotib olish) + 2 soat sinov. Egasidan: byudjet va TPM 2.0 modeli tasdig'i (sotuvchidan "TPM 2.0 yoqilgan" so'rang, BIOS'da tekshiring).
- Kamchilik: pul va vaqt. Afzallik: variant (c) dagi BitLocker xavfi yo'q, ish kompyuteriga tegmaydi.

**(e) Bulut bare-metal (Hetzner/Equinix Metal/OVH).** Serverlarda TPM ko'pincha **yo'q** (yoki o'chirilgan, `/dev/tpmrm0` yo'q), bor bo'lsa ham masofaviy BIOS'siz yoqib/boshqarib bo'lmaydi, EK sertifikati va oyna/GUI (tray, brauzer) yo'q, narx soatbay. Natija: "TPM topilmadi" holati xolos (u (a) da ham sinalgan). **Tavsiya etilmaydi.**

### 2.3 Linux: tavsiya tartibi

1. (a) har o'zgarishda (avtomatik; allaqachon).
2. (b) Hyper-V: bir soatda GUI + brauzer + `obvote://` + jonli server (dev istisno bilan). Xarajatsiz, xavfsiz.
3. (c) haqiqiy TPM: BitLocker zaxirasi bilan **yoki** (d) ikkinchi qo'l noutbuk. Egasi xavf qilmasa va byudjet bo'lsa (d) afzal; (c) tez va bepul.
4. (e) o'tkazib yuboring.

Linux qabul chek-listi (har variantda, `field-test.sh` bilan):
`o'rnatish (deb) -> tray belgisi -> ro'yxat (panelda qurilma) -> status online -> saytdan ovoz (Chrome/Firefox mahalliy port; obvote:// fallback) -> tarmoqni o'chirish (ovoz yo'q) -> qayta o'rnatish (reg o'sha) -> purge`.

---

## 3. macOS

macOS ilovasi **faqat Apple Silicon + macOS 27+** da ro'yxatdan o'ta oladi (App Attest `isSupported` faqat shu yerda true: 09-MACOS-TAHLIL). Kodni Windows'da kompilyatsiya qilib bo'lmaydi: yadro Linux'da Swift bilan testlanadi (`scripts/test-core-linux.sh`), Mac'ga xos manbalar `swiftc -parse` bilan sintaksis bo'yicha (`scripts/parse-mac-sources.sh`). To'liq kompilyatsiya, imzo, App Attest: faqat Mac'da (`scripts/build-mac.sh`).

### 3.1 Variantlar jadvali

| | Variant | Nima isbotlaydi | Real App Attest / SE | Narx | Vaqt | Egasidan kerak | Tavsiya |
|---|---|---|---|---|---|---|---|
| a | Egasining Apple Silicon Mac'i + Xcode | **hammasi**: qurish, imzo, App Attest, SE, menyu satri, login item, `obvote://`, ovoz | ha | 0 (Mac bor bo'lsa) + Apple Developer 99 USD/yil | 0.5-1 kun (birinchi marta hisob/profil) | Mac (macOS 27+), Apple Developer tashkilot hisobi, Team ID, profil | 1 (asosiy) |
| b | GitHub Actions macOS runner | qurish, `swift test`, imzo/notarizatsiya jarayoni (maxfiylar bilan) | yo'q (runner = VM) | public repo bepul; private: daqiqa ko'paytirgichi | ~2-4 soat sozlash | GitHub repo, sirlar (sertifikat .p12, notary), hisob | 3 (CI, qurish regressiyasi) |
| c | Bulut Apple Silicon (AWS EC2 Mac `mac2.metal`, MacStadium, Scaleway) | real apparat: qurish + App Attest ehtimoli | ehtimol ha (kafolat yo'q) | AWS: ~0.65-1 USD/soat, **minimum 24 soat** (dedicated host) ~16-24 USD/sutka; MacStadium oylik ~100+ USD; Scaleway soatbay ~0.1 EUR + 24 soat minimum | 2-3 soat sozlash | karta, hisob, VNC mijozi | 2 (Mac yo'q bo'lsa) |
| d | Mac VM (UTM / Parallels / VirtualBuddy) | rad testi: `isSupported=false` / `apple_vm`, ilova "Mos emas" holati | yo'q | 0 (UTM) / ~100 USD (Parallels) | 1 soat | Mac xost | 4 (faqat rad testi) |
| e | Intel Mac | rad testi: ishga tushmaydi / "Mos emas (intel)" | App Attest yo'q (macOS 27 Intel'ni qo'llamaydi) | 0 (bor bo'lsa) | 15 daq | eski Mac | 5 (ixtiyoriy) |

### 3.2 Variantlar tafsiloti

**(a) Egasining Apple Silicon Mac'i + Xcode (asosiy, tavsiya).** Qadamlar `desktop-app/macos/README.md` "Mac'da qurish (egasi)":
1. Talab: Apple Silicon, macOS 27+, Xcode 27+, `brew install xcodegen`, Apple Developer tashkilot hisobi (Team ID).
2. Portal: App ID `uz.openbudget.desktop` + **App Attest** capability; Developer ID Application/Installer sertifikatlari; Developer ID provisioning profile; `xcrun notarytool store-credentials ob-notary ...`.
3. Dev server paneli: `desktop.attestation.apple_se = allow`, `desktop.apple.team_id`, `desktop.apple.bundle_id = uz.openbudget.desktop`, `desktop.apple.environment = development`, `desktop.apple.root_pem`, `desktop.link.url_scheme = true`.
4. LAN/Dev yig'ma (`http://172.28.83.82:8090`, development App Attest):
   `OB_TEAM_ID=XXXXXXXXXX OB_PROFILE="ObOvoz Developer ID" OB_CONFIG=Dev bash scripts/build-mac.sh`.
5. `.pkg` o'rnating -> `ObOvoz.app/Contents/MacOS/ObOvoz --selfcheck=attest` (DEV yig'ma: bitta JSON, `verdict` = `ok`) -> `bash scripts/field-test.sh`.
6. Qabul chek-listi (1-bo'lim) + README "Haqiqiy sinov ro'yxati" 16 qator (SIP o'chiq, VM, Rosetta, debugger, remote control, proksi, revoke).
- Isbotlaydi: hamma narsa. Kamchilik: Apple Developer hisobi va birinchi sozlash vaqti (profil/notarizatsiya).

**(b) GitHub Actions macOS runner.** `runs-on: macos-15` (yoki Apple Silicon: `macos-15` / `macos-14` arm64 tasvirlari; mavjud yorliqni tekshiring). Sinaydigan narsa: `swift test`, `xcodegen generate`, `xcodebuild archive`, `codesign`, `notarytool submit`, `.pkg` hajmi (< 3 MB). **Real App Attest/SE yo'q** (runner virtual): ro'yxatdan o'tish sinalmaydi; faqat `--selfcheck` ning kutilgan "fail (vm, app_attest_unsupported)" natijasi chiqishini ko'rsatadi.
- Sirlar: sertifikat .p12 va notary parolini repo **sirlari**ga qo'yish xavfi bor (spec 09 §6.3: kalitlar CI sirlarida emas, Mac keychain/HSM'da). Shu sababli faqat **imzosiz** qurish va testlar tavsiya; imzolash va notarizatsiya egasining Mac'ida.
- Narx: public repo bepul; private repoda macOS daqiqasi ~10 x. Kamchilik: ro'yxat sinalmaydi.

**(c) Bulut Apple Silicon.**
- AWS EC2 Mac (`mac2.metal` M1, `mac2-m2.metal` M2): Dedicated Host, **minimum 24 soat ajratish**, soatbay hisob; Mac mini apparati (haqiqiy). GUI uchun VNC/Screen Sharing (`sudo launchctl enable system/com.apple.screensharing`, SSH tunnel; parol belgilash kerak).
- MacStadium / Scaleway Apple silicon: real Mac mini, oylik/soatbay, VNC tayyor.
- **Kritik tekshiruv**: macOS 27 tasviri mavjudmi (bulut tasvirlari ko'pincha 1-2 versiya orqada bo'ladi). macOS < 27 da `isSupported = false` bo'ladi: sinov mazmunsiz. Buyurtmadan oldin provayderdan so'rang.
- Cheklovlar: bulutdagi Mac'da Apple ID/iCloud, Secure Enclave, "Full Security" holati provayder sozlamasiga bog'liq: App Attest ishlashi **kafolatlanmaydi**, avval `--selfcheck` bilan tekshiring (arzon: bir soatlik sinov). Login item/`obvote://` uchun VNC kerak (GUI sessiya bo'lishi shart); xavfsizlik: ochiq Screen Sharing portini tarmoqqa chiqarmang, faqat SSH tunnel.
- Kamchilik: 24 soat minimum narx, VNC sekin, Safari/brauzer sinovi noqulay, profilni Mac'ga yuklash.

**(d) Mac VM (UTM / Parallels / VirtualBuddy).** Apple Silicon Mac xostida `Virtualization.framework` mehmoni. `App Attest isSupported = false`, SE yo'q, `hw.model = VirtualMac...` -> ilova menyuda "Mos emas" holatini ko'rsatadi, serverga ro'yxat o'tmaydi (`apple_vm`). Faqat rad testi (README #9). Xost sifatida (a) variantidagi Mac bo'lishi shart.

**(e) Intel Mac.** Ilova arm64-only (`LSArchitecturePriority`, `LSRequiresNativeExecution`): ishga tushmaydi yoki "Mos emas (intel)". README #10/#11 (Rosetta). Ixtiyoriy.

### 3.3 macOS: tavsiya tartibi

1. (a) egasining Mac'i: yagona real isbot. Bo'lmasa:
2. (c) bulut Apple Silicon bir kunlik sinov (macOS 27 tasviri bo'lsa).
3. (b) CI: faqat qurish/test regressiyasi (imzosiz).
4. (d), (e): rad testlari, ixtiyoriy.

macOS qabul chek-listi: `o'rnatish (.pkg) -> menyu satri belgisi -> ro'yxat (panelda qurilma apple_se) -> online -> saytdan ovoz (Chrome/Firefox mahalliy port; Safari obvote://) -> Wi-Fi o'chirish (ovoz yo'q) -> qayta o'rnatish (reg o'sha) -> uninstall.sh`.

---

## 4. Egasidan kerak narsalar (jamlama)

| Nima | Qaysi variant | Izoh |
|---|---|---|
| Dev panelda `desktop.ek.roots` ga vaqtincha swtpm/Hyper-V EK emitenti (faqat dev) | Linux a, b | sinovdan keyin olib tashlanadi; prod'ga tegilmaydi |
| Intel (yoki haqiqiy) EK ildiz sertifikati dev panelda ishonchli | Linux c, d | `desktop.ek.roots` da bo'lishi shart |
| BitLocker tiklash kalitini zaxiralash | Linux c | **majburiy**, boshlashdan oldin |
| USB 8 GB+, Ubuntu 24.04 ISO | Linux b, c | rasmiy manba, SHA-256 tekshiruvi |
| Ikkinchi qo'l noutbuk (TPM 2.0), ~150-400 USD | Linux d | ixtiyoriy |
| Apple Silicon Mac (macOS 27+), Xcode 27+ | Mac a | yo'q bo'lsa c |
| Apple Developer tashkilot hisobi (99 USD/yil), Team ID, App ID, App Attest, Developer ID sertifikat + profil, notary | Mac a, b, c | imzo/notarizatsiya uchun majburiy |
| Dev panel: `desktop.apple.*`, `desktop.attestation.apple_se = allow`, `desktop.link.url_scheme = true` | Mac a, c | README 2-band |
| Bulut Mac uchun karta/hisob, 24 soatlik byudjet (~16-24 USD) | Mac c | macOS 27 tasviri bor-yo'qligini avval so'rang |
| Natijalarni qaytarish: `field-test.sh` JSON + panel skrinshoti (maxfiy qiymatsiz) | hammasi | |

## 5. Maxfiylik

`field-test.sh` va `--selfcheck` serial, UUID, MAC, IP, token, kalit chop etmaydi (faqat holat kodlari, `reg_number`, versiya, qisqa xesh). Natijani yuborishdan oldin baribir ko'zdan kechiring. Parol, notary, sertifikat `.p12` hech qachon chatga/repoga yozilmaydi.
