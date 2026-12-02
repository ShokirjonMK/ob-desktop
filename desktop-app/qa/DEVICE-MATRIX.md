# Qurilma matritsasi (K8 / Y6): qaysi kompyuterlar o'tadi

Sana: 2026-11-27. Maqsad: qamrovni **raqam bilan** bilish (13-SENIOR-PM-TAHLIL K8: faqat Intel PTT sinalgan). Chiqish mezoni (13 §5, bosqich 1): **>= 10 xil kompyuter, muvaffaqiyat >= 90 %** qo'llab-quvvatlanadigan qatorlarda; pilotga o'tish uchun har P0 qatorida kamida 1 ta "ok".

Vositalar: `collect-windows.ps1` (administrator kerak emas), `collect-linux.sh` (root kerak emas), yig'ma: `node desktop-app/qa/summarize.mjs <natijalar papkasi> --matrix desktop-app/qa/DEVICE-MATRIX.md --out yigma.md --csv yigma.csv`.

"Kutilgan natija" = **v1 standart panel sozlamalari** bilan (spec PANEL-SETTINGS: `desktop.ek.manufacturers = IFX, STM, NTC, INTC, AMD`, `desktop.arch.allowed = x64`, `desktop.os.allowed` standart ro'yxati, `desktop.tls.min_version = 1.3`, `desktop.vm.policy = reject`) va `desktop.ek.roots` to'ldirilgan deb. Belgilar: **[F]** sinovda tasdiqlangan, **[T]** taxmin.

## 1. Matritsa

Natija ustuni: `ok` / `fail (<sabab kodi>)` / `partial` (masalan ro'yxat bor, ovoz yo'q). Bo'sh = sinalmagan.

### 1.1. Windows: TPM turlari (asosiy OS: Windows 11 24H2 yoki yangiroq, x64)

| ID | Ustuvorlik | Platforma | TPM | Kutilgan natija | Nimaga e'tibor | Natija | Testchi / sana |
|---|---|---|---|---|---|---|---|
| W-PTT | P0 | Intel Core (8-avlod+), Win 11 | Intel PTT (firmware, `INTC`) | ro'yxat, ulanish, ovoz OK **[F]** (Intel PTT, build 26300, EK sertifikati NV'da RSA + ECC) | VBS/HVCI yoqiq (gipervizor biti) bo'lsa ham o'tishi shart (K2) | | |
| W-FTPM | P0 | AMD Ryzen (2000+), Win 11 | AMD fTPM (`AMD`) | OK [T] | EK sertifikati NV'da bo'lmasligi mumkin (AMD onlayn xizmati) -> `ek_cert_missing`; fTPM tezligi (Quote/Certify vaqti) | | |
| W-IFX | P0 | korporativ noutbuk/PC (Dell/HP/Lenovo) | Infineon dTPM (`IFX`, SLB9670/9672) | OK [T] | EK ildizi `desktop.ek.roots` da; eski firmware (ROCA, 2017) bo'lsa `tpm_untrusted` kutiladi | | |
| W-NTC | P0 | PC/noutbuk | Nuvoton dTPM (`NTC`, NPCT6xx/75x) | OK [T] | Nuvoton EK zanjiri oraliqlari (`desktop.ek.intermediates`) | | |
| W-STM | P1 | PC/noutbuk | STMicro dTPM (`STM`, ST33) | OK [T] | EK ildizi | | |
| W-PLUTON | P0 | AMD Ryzen 6000+ / Intel Core Ultra 200V / Snapdragon X, Pluton yoqiq | Microsoft Pluton (`MSFT`) | **rad** hozircha: `tpm_untrusted` (`MSFT` ruxsat ro'yxatida emas; spec README ochiq savol 2) [T] | EK issuer va ildizini yig'ish (Pluton va Hyper-V vTPM ni ajratish uchun asosiy dalil); BIOS'da Pluton o'rniga fTPM tanlansa W-FTPM kabi | | |
| W-VBS | P0 | istalgan W-PTT/W-FTPM, VBS + HVCI + WSL2/Docker yoqiq | firmware | OK (gipervizor biti = signal, rad sababi emas) | K2 regressiya sinovi: `virt.hv_root_partition = true` yuborilishi | | |

### 1.2. Windows: versiyalar va arxitektura

| ID | Ustuvorlik | OS | TPM | Kutilgan natija | Nimaga e'tibor | Natija | Testchi / sana |
|---|---|---|---|---|---|---|---|
| W10-22H2 | P0 | Windows 10 22H2 (build 19045) | PTT/fTPM/dTPM | ro'yxat **o'tmaydi**: SChannel'da TLS 1.3 yo'q, `desktop.tls.min_version = 1.3` (standart) [T]; panelda 1.2 bo'lsa OK | `os.allowed` `windows-10:19045` bor; TLS xatosi foydalanuvchiga tushunarli ko'rinishi (Y3 sabab kodi) | | |
| W11-23H2 | P1 | Windows 11 23H2 (22631) | firmware | OK (minimal ruxsat etilgan build) | 23H2 Home/Pro qo'llab-quvvatlashi tugagan [T]: minimalni 26100 ga ko'tarish taklifi (spec README ochiq savol 7) | | |
| W11-24H2 | P0 | Windows 11 24H2 (26100) | firmware/dTPM | OK | asosiy maqsad versiya | | |
| W11-25H2 | P0 | Windows 11 25H2 (26200) | firmware/dTPM | OK [T] | yangi build: `RtlGetVersion`/`UBR` o'qilishi | | |
| W-ARM64 | P1 | Windows 11 24H2 ARM64 (Snapdragon X) | Pluton (`MSFT`) yoki `QCOM` | **rad**: `desktop.arch.allowed = x64` (ARM64 PoC'dan keyin) [T] | .NET Framework 4.8.1 ARM64'da ilova ishga tushadimi, EK sertifikati bormi: faqat ma'lumot yig'ish | | |

### 1.3. Linux

Ilova foydalanuvchi sessiyasida ishlaydi (root emas, spec INVENTORY §8.1): `/dev/tpmrm0` ga kirish (guruh `tss`) muhim.

| ID | Ustuvorlik | OS | TPM | Kutilgan natija | Nimaga e'tibor | Natija | Testchi / sana |
|---|---|---|---|---|---|---|---|
| L-UBU2404 | P0 | Ubuntu 24.04 LTS, x64 | PTT/fTPM/dTPM | OK [T] (real TPM'da hali sinalmagan, K8) | `/dev/tpmrm0` huquqi, tray (GNOME: AppIndicator kengaytmasi), Wayland | | |
| L-UBU2204 | P0 | Ubuntu 22.04 LTS | shu | OK [T] | tpm2-tss 3.2, glibc 2.35 | | |
| L-DEB12 | P1 | Debian 12 | shu | OK [T] | `tss` guruhi | | |
| L-KALI | P1 | Kali (rolling) | shu | OK [T] (`kali:rolling`) | Kali tuzatishlari (README "Kali tuzatilmoqda"); root sifatida ishlatish odati | | |
| L-RHEL9 | P1 | RHEL 9.x | shu | OK [T] | SELinux enforcing, rpm GPG imzosi (`rpm -K`) | | |
| L-ROCKY9 | P1 | Rocky / Alma 9 | shu | OK [T]: `ID_LIKE` -> `rhel:9` | `distro_id_like` moslashi | | |
| L-NOTSS | P1 | istalgan, foydalanuvchi `tss` guruhida emas | shu | **o'tmaydi**: TPM'ga kirish yo'q [T] | paket udev qoidasi/guruhni sozlaydimi; xabar tushunarlimi | | |

### 1.4. macOS

| ID | Ustuvorlik | OS | Kalit | Kutilgan natija | Nimaga e'tibor | Natija | Testchi / sana |
|---|---|---|---|---|---|---|---|
| M-AS27 | P2 | Apple Silicon (M1+), macOS 27 | Secure Enclave + App Attest | **rad** v1 da: `attestation_kind_unsupported` (`desktop.attestation.apple_se = reject`) | faqat ma'lumot: `sw_vers`, `system_profiler SPHardwareDataType` (seriya raqamini YOZMANG), ilova ishga tushishi, App Attest mavjudligi | | |

### 1.5. Salbiy nazorat (rad etilishi SHART)

| ID | Ustuvorlik | Holat | Kutilgan natija | Natija | Testchi / sana |
|---|---|---|---|---|---|
| N-NOTPM | P0 | BIOS'da TPM o'chirilgan | `tpm_required` | | |
| N-HYPERV | P0 | Hyper-V Gen2 VM, vTPM yoqiq | `vm_detected` yoki `tpm_untrusted` (`MSFT`) | | |
| N-VBOX | P1 | VirtualBox/VMware VM (vTPM bilan) | `vm_detected` | | |
| N-SWTPM | P1 | Linux + swtpm | `tpm_untrusted` (swtpm-localca ildizi yo'q) | | |
| N-RDP | P1 | ovoz masofaviy sessiyadan (RDP) | panel siyosati bo'yicha (`remote` signal / tamper) | | |
| N-CLONE | P2 | bir kompyuterda TPM tozalandi (Clear TPM) va qayta ro'yxat | yangi EK = yangi `device_id`; eski bilan `fp_hard` bir xil -> `device_clone_suspect` (`quarantine_both`) | | |

## 2. Sinov qadamlari (har qator uchun)

1. **Tayyorlash**: kompyuter egasining roziligi; testchi taxallusi (`t01`, `t02`, ...), haqiqiy ism yozilmaydi. Staging server (docs/17 §4), sinov OneID hisobi.
2. **Yig'ish (ilovadan oldin)**: Windows: `powershell -ExecutionPolicy Bypass -File collect-windows.ps1 -MatrixId <ID> -Tester <t..>`; Linux: `bash collect-linux.sh --matrix-id <ID> --tester <t..>`. Natija JSON'ni ochib ko'rib chiqing (kompyuter nomi, foydalanuvchi, IP yo'q).
3. **O'rnatish**: saytdan pilot havolasi orqali yuklash, oddiy (interaktiv) o'rnatish; UAC oynasi ko'rindimi, necha soniya (K4).
4. **Ro'yxat**: ilova tray holati "ro'yxatdan o'tdi", reg raqami; vaqt (o'rnatishdan to ro'yxatgacha).
5. **Ulanish va ovoz**: saytga kirish -> sinov tashabbusi -> ovoz (avtomatik ulash, `local_port` yoki `url_scheme`); natija va sayt matni.
6. **Uzilish**: tarmoqni uzish -> sayt "kompyuter oflayn" ko'rsatadimi, ovoz bloklanadimi (grace 0).
7. **Qayta ishga tushirish**: kompyuter restart -> ilova o'zi ulanadimi.
8. **Yakuniy yig'ish**: 2-qadam buyrug'ini natija bilan qayta ishga tushiring: `-AppResult ok|fail|partial -ReasonCode <kod> -Note "<qisqa izoh>"` (Linux: `--result`, `--reason`, `--note`). Sabab kodi: sayt/ilova ko'rsatgan kod (`vm_detected`, `tpm_untrusted`, `ek_cert_missing`, ...) yoki panel "Hodisalar"dagi kod.
9. **Yuborish**: JSON faylni QA papkasiga (ichki ulashish); faylda maxfiy ma'lumot yo'qligini 2-qadamda tekshirgansiz.

## 3. Yig'ish vositalari nimani o'qiydi

| Ma'lumot | Windows (oddiy foydalanuvchi) | Linux (root'siz) | Simda |
|---|---|---|---|
| OS, build, arxitektura | registr `CurrentVersion`, `Win32_OperatingSystem` | `/etc/os-release`, `uname` | xom |
| CPU, ishlab chiqaruvchi, model | `Win32_Processor`, `Win32_ComputerSystem`, `Win32_BaseBoard` | `/proc/cpuinfo`, `/sys/class/dmi/id/*` | xom |
| TPM versiyasi, ishlab chiqaruvchi, firmware | TBS `Tbsi_GetDeviceInfo` + `TPM2_GetCapability` (lokalizatsiyaga bog'liq emas), `tpmtool` | `/sys/class/tpm`, `tpm2_getcap` (bo'lsa) | xom |
| EK sertifikati | TPM NV `0x01C00002`/`0x01C0000A` (bo'sh parol sessiyasi), Windows `EKCertStore` | `tpm2_nvread` (bo'lsa) | issuer xom, sertifikat **xesh** |
| EK ochiq kaliti | registr `Endorsement\EkPub` | yo'q | **xesh** |
| VBS / HVCI / gipervizor | `Win32_DeviceGuard`, `HypervisorPresent`, `vmcompute` xizmati | `/proc/cpuinfo hypervisor`, `systemd-detect-virt` | xom |
| Secure Boot, UEFI | registr `SecureBoot\State`, `GetFirmwareType` | efivars, `mokutil` | xom |
| SMBIOS UUID, seriyalar | `Win32_ComputerSystemProduct`, `Win32_BIOS`, `Win32_BaseBoard` | `/sys/class/dmi/id` (root'siz odatda yo'q) | **xesh** |
| O'rnatilgan ilova | uninstall registri, `ObOvozSvc` holati | `dpkg-query` / `rpm -q`, jarayon | xom |
| **Yig'ilmaydi** | kompyuter nomi, foydalanuvchi nomi, IP/MAC, Wi-Fi, fayl yo'llari, dasturlar ro'yxati | shu | - |

`Get-Tpm`, `Get-TpmEndorsementKeyInfo`, `Win32_Tpm` ishlatilmaydi (administrator talab qiladi; tekshirildi: oddiy foydalanuvchida `Get-Tpm` "Administrator privilege is required", `Win32_Tpm` "Access denied"). Xesh: `qa-h1:` + `SHA-256("ob-qa-h1|<salt>|<maydon>|<qiymat>")` birinchi 16 hex; salt standart `ob-qa-2026` (kampaniya bo'yicha bir xil: bitta kompyuter qayta sinalganini ko'rish uchun). Past entropiyali seriyalarni ochiq salt bilan taxmin qilish nazariy jihatdan mumkin: natija fayllari faqat QA jamoasida, sinov tugagach o'chiriladi (docs/15 §4 "QA" qatori).

## 4. Natija JSON formati (`ob-qa-device-1`)

| Maydon | Tur | Ma'nosi |
|---|---|---|
| `schema`, `collector`, `collected_at` | string | `ob-qa-device-1`, vosita versiyasi, UTC vaqt |
| `matrix_id`, `tester` | string | matritsa ID (yuqoridagi jadval), testchi taxallusi |
| `os` | obyekt | Windows: `product, display_version, edition, build, ubr, caption, win11, tls13_native, allowed_by_default`; Linux: `distro_id, distro_version, distro_id_like, pretty, kernel, glibc, libtss2_esys, matched_distro, allowed_by_default, session_type, desktop` |
| `arch` | string | `x64` / `arm64` |
| `cpu[]` | massiv | `vendor, model, cores, threads` |
| `system`, `firmware` | obyekt | ishlab chiqaruvchi/model/plata; `type (uefi/bios), vendor, version, secure_boot` |
| `tpm` | obyekt | `present, family/version_major, manufacturer_id, vendor_string, fw_version, spec_revision, ek_cert_nv{rsa,ecc}{present, issuer, key_alg, cert_h}, ek_cert_store[] (Windows), ek_pub_h, devices[] (Windows PnP), pluton_device, dev_tpmrm0 / dev_group / user_in_group (Linux), kind_guess` |
| `virt` | obyekt | `hypervisor_present, vbs_status, hvci_running, credential_guard_running, hyperv_host_services, wsl_installed, vm_guess, remote_session` (Linux: `systemd_virt, container`) |
| `ids_h` | obyekt | `smbios_uuid, system_serial, board_serial` (xesh yoki `null`) |
| `app` | obyekt | `installed {name, version}`, `service`/`running`, `result` (`ok/fail/partial/not_run`), `reason_code` |
| `note` | string | testchi izohi |

`kind_guess` (faqat QA uchun; qarorni server EK zanjiri bilan qiladi): `firmware_intel_ptt`, `firmware_amd_ftpm`, `discrete`, `pluton`, `virtual_hyperv`, `msft_unknown`, `virtual_swtpm`, `unknown`, `none`.

## 5. Tekshirilgan (2026-11-27)

- `collect-windows.ps1`: shu ish kompyuterida oddiy foydalanuvchi (Medium IL) bilan: Intel PTT `INTC`, fw `700.19.0.1726`, EK sertifikati NV'da (RSA 913 B, ECC 711 B) va Windows omborida bir xil, VBS + HVCI ishlayapti, gipervizor biti bor, VM emas (`oem`).
- `collect-linux.sh`: `oblin-swtpm:1` konteynerida (Debian 12 + swtpm, `TPM2TOOLS_TCTI` laboratoriya rejimi): `IBM`/`SWTPM`, EK issuer `swtpm-localca`; `debian:12` da TPM'siz holat.
- `summarize.mjs`: ikkala namunaviy fayl bilan.
