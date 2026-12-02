# 07. Egasi jarayoni (1 -> 4), OS bo'yicha o'zgarmas parametrlar, OS bo'yicha ilovalar, inventar va yuklash reyestri

Sana: 2026-11-26. TADQIQOT/loyiha, kod yozilmagan, commit yo'q. Belgilar: **[K]** repoda kodda bor, **[F]** tashqi manba, **[T]** taxmin/loyiha (PoC'da tasdiqlanadi). Bu hujjat 00-06 ga **qo'shimcha**: ularni takrorlamaydi, qarama-qarshi kelmaydi; farq bo'lsa shu joyda aytiladi.

![dk-06 jarayon](chizmalar/dk-06-jarayon-1-4.png)

## 0. Egasi aniqlashtirgan jarayon (aynan mazmuni) va xulosa

1. **Yuklash:** ovoz berish joyida ovoz tugmasi chiqmaydi, "ilovani yuklang va o'rnating" chiqadi. Foydalanuvchi yuklaydi, o'rnatadi. **Yuklash reyestri** yuritiladi: user bo'yicha, brauzer, qurilma fingerprint va hokazo (D bo'lim).
2. **Ro'yxat:** ilova avtomatik ishga tushadi, server bilan aloqa o'rnatadi, ro'yxatdan o'tadi va **o'ziga ID** oladi; soxtalashtirish va almashtirishga yo'l qo'ymaslik (02, 05; F bo'limda halol baho).
3. **Inventar:** ilova real IP (chiqish va ichki), qurilma va qo'shimcha qurilmalar, CPU, GPU, RAM, SSD/HDD, anakart va h.k. ni yig'ib serverga yuboradi; o'zgarish = drift = soxtalashtirish urinishi = **karantin** (shu qurilmaning ovozlari va ma'lumotlari alohida ko'rsatiladi) (C bo'lim).
4. **Ovoz:** sayt ilova bilan aloqa qiladi; aloqa bo'lsa server **bir martalik, faqat shu user uchun** ovoz URL beradi; shu URLga qurilma reg ID bilan tasdiq yuboriladi; server ID, user, qurilma ma'lumotlarini **qayta tekshiradi**, limit va ruxsat bo'lsa ovozni qabul qiladi (E bo'lim). "Server" = loyihaning shu monoliti (Yii3 + vote-gate/Core) va unga ulangan gateway.

Qisqa javoblar:

| Savol | Javob |
|---|---|
| "O'zgartirib bo'lmaydigan parametr" bormi? | **Mutlaq yo'q.** Eng yaqini: apparat TPM EK + ishlab chiqaruvchi sertifikati zanjiri (02 §1). Qolganlari qismlar to'plami: faqat drift uchun (A) |
| Windows har versiyasi uchun alohida ilova kerakmi? | **Yo'q.** Bitta Windows ilovasi (x64 + ARM64 ikki native build, bitta o'rnatgich paketi); Win10 22H2/TPMsiz uchun cheklangan rejim, ilova bir xil (B) |
| Boshqa OS'lar? | Ha, har biri alohida o'rnatgich: macOS (universal binary), Linux (deb/rpm/AppImage); umumiy yadro + OS modullari (B) |
| Yuklash reyestri? | `desktop_downloads` + funnel; o'rnatgich umumiy, foydalanuvchiga bog'lash ilova birinchi ishga tushganda juftlash kodi bilan (D) |
| Soxtalashtirish imkoni umuman bo'lmasinmi? | Erishilmaydi; narx ko'tariladi, qoldiq xavf ochiq yozilgan (F) |

---

## A. OS bo'yicha o'zgarmas parametrlar: faqat O'QISH usuli, o'zgartirish qiyinligi

Bu bo'lim 02 (§2-4) ning **qisqa, ilovaga yo'naltirilgan** shakli: har parametr uchun faqat-o'qish API nomi, qiyinlik va maqsad. 02 bilan farq yo'q; ko'proq parametr (RAM modul, ekran, USB) qo'shilgan.

**Qiyinlik (1-5)** 02 shkalasi bilan bir xil: 1 = oddiy foydalanuvchi bir amalda o'zgartiradi; 2 = dasturiy hook/VM sozlamasi/firmware flash; 3 = haqiqiy apparatni almashtirish kerak (arzon, oddiy); 4 = qimmat/maxsus apparat yoki ishlab chiqaruvchi kaliti; 5 = faqat chipni jismonan almashtirish (yoki emulyator, lekin u ishlab chiqaruvchi imzosini ololmaydi).
**Maqsad:** **I** = identifikatsiya (reg ID shunga bog'lanadi); **DH** = drift, hard (o'zgarsa karantin); **DS** = drift, soft (o'zgarsa flag); **S** = signal (VM, xavf; qaror emas).

**Ilova hech narsani YOZMAYDI:** faqat quyidagi o'qish chaqiruvlari; hech bir parametr "o'rnatilmaydi". Hamma qiymat mijozda soxtalashtirilishi mumkin bo'lgani uchun server ularga **identifikatsiya sifatida emas, drift sifatida** ishonadi (02 §6 prinsipi).

### A.1. Windows 10 22H2 / Windows 11, x64 va ARM64

| Parametr | Faqat-o'qish API (aniq nom) | Qiyinlik | Maqsad |
|---|---|---|---|
| TPM EK public + EK sertifikati | `Get-TpmEndorsementKeyInfo -HashAlgorithm Sha256` [F]; past daraja: TBS `Tbsi_Context_Create` + `TPM2_ReadPublic`/NV 0x01C00002 (RSA) va 0x01C0000A (ECC) [F-doc] | **5** (haqiqiy TPM + zanjir) | **I** |
| AK + Quote (attestatsiya) | CNG "Microsoft Platform Crypto Provider": `NCryptCreatePersistedKey`, `NCRYPT_PCP_KEY_ATTESTATION`; `TPM2_Quote` [F-doc] | 5 | I (isbot) |
| TPM ishlab chiqaruvchi / firmware | `Get-Tpm` (`ManufacturerIdTxt`, `ManufacturerVersion`); `TPM2_GetCapability(TPM_PT_MANUFACTURER, FIRMWARE_VERSION_1)` | 4 (firmware yangilanishi bilan o'zgaradi) | DH |
| Secure Boot / measured boot | `Confirm-SecureBootUEFI`; PCR 0,2,4,7 `TPM2_Quote` [F] tpm-recommendations | 3 holat (quote imzolangan) | S |
| SMBIOS UUID, seriya | WMI `Win32_ComputerSystemProduct.UUID`, `Win32_BIOS.SerialNumber`; `GetSystemFirmwareTable('RSMB')` [F-doc] | 2 (fizik 3) | DH |
| Anakart ishlab chiqaruvchi/model/seriya | WMI `Win32_BaseBoard` (`Manufacturer`, `Product`, `SerialNumber`) | 2-3 | DH |
| BIOS/UEFI versiya, sana | WMI `Win32_BIOS` | 2 (flash) | DS |
| CPU | `CPUID` leaf 0/1/0x80000002-4 (x64); ARM64'da `CPUID` yo'q: registr `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0` (`ProcessorNameString`, `VendorIdentifier`, `Identifier`) [T]; WMI `Win32_Processor` | 3 (haqiqiy); VM'da 2 | DH |
| GPU(lar) | DXGI `IDXGIFactory1::EnumAdapters1` -> `DXGI_ADAPTER_DESC1` (`VendorId`, `DeviceId`, `SubSysId`, `DedicatedVideoMemory`); WMI `Win32_VideoController` | 2-3 | DS |
| RAM modullari | WMI `Win32_PhysicalMemory` (`Manufacturer`, `PartNumber`, `SerialNumber`, `Capacity`, `Speed`); `GlobalMemoryStatusEx` | 2 (qo'shish normal) | DS |
| SSD/HDD | `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceProperty`: seriya, model), NVMe `IOCTL_STORAGE_PROTOCOL_COMMAND`; `Get-PhysicalDisk` (`MediaType`, `BusType`, `SerialNumber`); `Win32_DiskDrive` | 2 (tizim disk almashtirish = real) | DH (tizim disk) / DS (qolgan) |
| Tarmoq adapterlari (MAC, virtual) | `GetAdaptersAddresses`; doimiy MAC: `OID_802_3_PERMANENT_ADDRESS`; `Get-NetAdapter` (`HardwareInterface`, `Virtual`) | **1** | S / DS |
| Ichki IP, shlyuz, DNS | `GetAdaptersAddresses` (`FirstUnicastAddress`, `FirstGatewayAddress`, `FirstDnsServerAddress`) | 1 | S |
| Ekran(lar) | EDID: `HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\*\*\Device Parameters\EDID`; WMI `root\wmi:WmiMonitorID`; `EnumDisplayMonitors` | 3 | DS |
| USB / qo'shimcha qurilmalar | SetupAPI `SetupDiGetClassDevs` / `CM_Get_Device_ID`; `Win32_PnPEntity` (VID/PID) | 1 | DS |
| MachineGuid | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` [F-doc] | **1** | S |
| Virtualizatsiya | `CPUID` leaf 1 ECX bit 31 va leaf `0x40000000` (hypervisor nomi); `Win32_ComputerSystem.HypervisorPresent`; SMBIOS ishlab chiqaruvchi "VMware/QEMU/Microsoft Corporation (Virtual Machine)" | 2 (yashirish mumkin) | S |
| OS, build, arxitektura | `RtlGetVersion`, `GetNativeSystemInfo`, `IsWow64Process2` | 1 | DS/statistika |
| Masofaviy sessiya | `GetSystemMetrics(SM_REMOTESESSION)` | 1 | S |

Farq (Win10 / Win11): Win11 da TPM 2.0 majburiy [F]; Win10 22H2 qo'llab-quvvatlash 2025-10-14 da tugagan [F]. Ikkalasida ham yuqoridagi API'lar bir xil; farq faqat TPM mavjudligi/yoqilganligida (A.4 va B.2). ARM64: Snapdragon va boshqa ARM kompyuterlarda TPM fTPM/Pluton orqali; 2026 yangi AMD/Qualcomm platformalarida Pluton endi TPM vazifasini bajarmay, vendor fTPM yoki diskret TPM beradi degan xabar bor [F-ikkilamchi] windowslatest.com/2026/10/27/..., Microsoft hujjatida tasdig'i topilmadi: ARM64 EK sertifikati qamrovi PoC'da o'lchanadi [T].

### A.2. macOS (Intel T2 va Apple Silicon)

| Parametr | Faqat-o'qish API | Qiyinlik | Maqsad |
|---|---|---|---|
| Secure Enclave kaliti (P-256) | `SecKeyCreateRandomKey` + `kSecAttrTokenIDSecureEnclave`; CryptoKit `SecureEnclave.P256` [F-doc] | 4; **qayta o'rnatishda yo'qoladi** | I (kuchsiz, 02 §3) |
| App Attest | `DCAppAttestService.shared.isSupported`, `attestKey` [F] forums 682488 (ayrim Mac'larda `false`) | 3 (ishonib bo'lmaydi) | S/I (yordamchi) |
| IOPlatformUUID, seriya | IOKit `IORegistryEntryCreateCFProperty` (`IOPlatformUUID`, `IOPlatformSerialNumber`); `ioreg -rd1 -c IOPlatformExpertDevice` [T] | 3 haqiqiy Mac; VM/Hackintosh'da 1-2 | DH |
| Model, chip, yadrolar | `sysctl hw.model`, `hw.machine`, `machdep.cpu.brand_string`, `hw.ncpu`; `system_profiler SPHardwareDataType -json` | 3 | DH |
| RAM | `sysctl hw.memsize`; Intel: `system_profiler SPMemoryDataType` (modul); **Apple Silicon: unified, modul yo'q** | 4 (Apple Silicon: lehimlangan) | DS |
| SSD | `system_profiler SPNVMeDataType`, `diskutil info -plist /` (model, hajm), IORegistry `Device Characteristics` -> `Serial Number` [T]; Apple Silicon'da ichki SSD lehimlangan | 4 (ichki), 2 (tashqi) | DH (ichki) / DS (tashqi) |
| GPU | `system_profiler SPDisplaysDataType`; IOKit `IOAccelerator` | 3-4 | DS |
| Tarmoq, MAC | `getifaddrs`; `networksetup -listallhardwareports` (Wi-Fi uchun "private address" tasodifiy bo'lishi mumkin) [T] | 1 | S |
| Ekran | `CGDisplayVendorNumber`, `CGDisplayModelNumber`, `CGDisplaySerialNumber`; `NSScreen` | 3 | DS |
| SIP / Secure Boot | `csrutil status`; T2: `system_profiler SPiBridgeDataType`; Apple Silicon: `bputil -d` (admin autentifikatsiyasi talab qilishi mumkin; aniq o'qish usuli PoC'da tekshiriladi [T]) | 2-3 | S |
| Virtualizatsiya, Rosetta | `sysctl kern.hv_vmm_present`, `sysctl sysctl.proc_translated`; `machdep.cpu.features` "VMM" [T] | 2 | S |
| OS, yadro | `sw_vers`, `uname -m`, `kern.osversion` | 1 | DS |

TPM **yo'q**: macOS'da EK analogi yo'q, shuning uchun macOS trust 02 §6.1 bo'yicha `desktop_soft` (kvota past). T2'siz eski Intel Mac'larda Secure Enclave ham yo'q. Intel Mac'lar uchun macOS 26 Tahoe oxirgi versiya, macOS 27 faqat Apple Silicon [F] techradar.com / macrumors.com/2026/04/18/macos-27-compatibility-change/: universal binary'dagi Intel qismi 2027 dan keyin kamayuvchi segment.

### A.3. Linux (Debian/Ubuntu, RHEL/Fedora, Arch; TPM `/dev/tpmrm0`)

| Parametr | Faqat-o'qish usuli | Qiyinlik | Maqsad |
|---|---|---|---|
| TPM EK + sertifikat | `/dev/tpmrm0` (kernel resource manager); `tpm2_createek -c ek.ctx`, `tpm2_readpublic`, `tpm2_getekcertificate` [F] (NV'dan; Intel fTPM'da Intel serveridan) ; kutubxona tpm2-tss (`Esys_*`); `tss` guruhi yoki root [T] | **5** (zanjir bilan) | **I** |
| AK + Quote | `tpm2_createak`, `tpm2_quote`, `tpm2_makecredential`/`tpm2_activatecredential` | 5 | I (isbot) |
| TPM versiya/ishlab chiqaruvchi | `/sys/class/tpm/tpm0/tpm_version_major`, `tpm2_getcap properties-fixed` (`TPM2_PT_MANUFACTURER`) | 4 | DH |
| SMBIOS | `/sys/class/dmi/id/product_uuid` (root 0400), `product_serial`, `board_serial`, `board_vendor`, `board_name`, `bios_version`, `sys_vendor` [T] | 2-3 | DH |
| `machine-id` | `/etc/machine-id` (hamma o'qiydi) | **1** | S |
| CPU | `/proc/cpuinfo`, `lscpu -J`, `CPUID` (cpuid crate); `flags: hypervisor` | 3 (VM: 2) | DH |
| RAM modullari | `dmidecode -t 17` yoki `/sys/firmware/dmi/entries/17-*` (root); root'siz: `/proc/meminfo` `MemTotal` (faqat hajm) | 2 | DS |
| SSD/HDD | `/sys/block/*/device/{model,serial,wwid}`, `/sys/class/nvme/nvme0/{serial,model}`, `lsblk -J -o NAME,MODEL,SERIAL,WWN,ROTA,SIZE` (`ROTA=1` = HDD) | 2 | DH (tizim disk) / DS |
| GPU | `/sys/class/drm/card*/device/{vendor,device,subsystem_vendor,subsystem_device}`; `lspci -nn -k` | 2-3 | DS |
| Tarmoq (MAC, virtual) | `/sys/class/net/*/address`; `ethtool -P` (doimiy MAC); `/sys/class/net/<if>/device` yo'q = virtual; `ip -j addr` | **1** | S / DS |
| Ekran (EDID) | `/sys/class/drm/card*-*/edid` | 3 | DS |
| USB | `/sys/bus/usb/devices/*/{idVendor,idProduct,serial,manufacturer}`; `lsusb` | 1 | DS |
| Secure Boot / UEFI | `mokutil --sb-state`; `/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c`; `/sys/firmware/efi` bor-yo'q | 2-3 | S |
| Virtualizatsiya, konteyner | `systemd-detect-virt`; DMI `sys_vendor`; `/proc/1/cgroup`, `/.dockerenv` | 2 | S |
| OS/yadro | `/etc/os-release`, `uname -r` | 1 | DS |

Distributivga bog'liq: `tpm2-tss` versiyalari, `tss` guruh ruxsatlari va udev qoidalari (Debian/Ubuntu: `tpm-udev`/`tss`; Fedora/RHEL: `tss` foydalanuvchi) [T]; root'siz ishlaganda DMI seriyalar va `dmidecode` o'qilmaydi: ilova bir martalik root yordamchisi (polkit) yoki tizim xizmati sifatida ishlashi kerak (B.3).

### A.4. HALOL xulosa

1. **Mutlaq o'zgarmas narsa yo'q.** Fizik kirishi bor odam firmware'ni flash qiladi, chipni almashtiradi, VM'ga haqiqiy TPM'ni ulaydi. Savol "o'zgaradimi" emas, "qanchaga tushadi va ommaviy qilsa bo'ladimi".
2. **Eng yaqini:** apparat **TPM EK + ishlab chiqaruvchi CA sertifikati zanjiri** (qiyinlik 5): private qism chiqmaydi, TPM Clear ham o'zgartirmaydi [T], emulyator ishlab chiqaruvchi imzosini yarata olmaydi [T]. Bu **yagona** parametr, identifikatsiya unga bog'lanadi.
3. **Qolganlari (SMBIOS, anakart, CPU, disk, GPU, RAM, MAC, machine-id, MachineGuid, ekran) qismlar to'plami (composite).** Birontasi ham alohida yetarli emas (qiyinlik 1-3), lekin **hammasi birga o'zgarmay turishi** drift aniqlash uchun juda foydali: ommaviy "klon" yoki VM qismi qismlab o'zgartirilsa, to'plam o'zgaradi va server buni ko'radi (C.4).
4. Natija: "soxtalashtirish imkoni YO'Q" emas, balki "**soxtalashtirish qimmat va izsiz o'tmaydi**" (F).
5. Qaysi parametr aniq qaysi ovoz limitiga ta'sir qilishi: 02 §6 (reg = EK, qismlar = drift). Bu hujjat uni o'zgartirmaydi.

---

## B. OS bo'yicha ILOVA strategiyasi

### B.1. Savol: bitta ilovami yoki har OS/versiya uchun alohida?

| Variant | Mazmuni | Hukm |
|---|---|---|
| 1. Bitta kod bazasi, **uchta OS uchun alohida o'rnatgich**, har birida OS-maxsus modullar | Windows / macOS / Linux alohida paket; umumiy yadro (protokol, kanal, siyosat, yangilash) | **Tavsiya** |
| 2. Har OS **versiyasi** uchun alohida ilova (Win10, Win11, Win ARM...) | ko'p build, ko'p test | **Kerak emas**: API'lar versiyalar orasida mos (TBS/CNG, WMI, DXGI); farq faqat TPM mavjudligida, bu ish vaqtida aniqlanadi |
| 3. Bitta universal paket hamma OS uchun (masalan Electron/Java) | yagona fayl | **Rad**: TPM/Secure Enclave baribir native modul kerak; 06 §1 (Electron tavsiya etilmaydi) |

### B.2. Windows: bitta ilova, ikki build

| Masala | Qaror [T] |
|---|---|
| Arxitektura | **x64 va ARM64 native build**, bitta o'rnatgich paketi: MSIX bundle (`.msixbundle`) yoki WiX Burn bundle, ichida ikkala build; sayt `navigator.userAgentData.getHighEntropyValues(['architecture','bitness'])` bilan to'g'risini taklif qiladi, o'rnatgich ham o'zi tanlaydi. ARM64'da x64 emulyatsiya ishlaydi, lekin TPM/inventar chaqiruvlari native ARM64'da to'g'ri ishlashi uchun native tavsiya etiladi |
| Qo'llab-quvvatlanadigan OS | **Windows 10 22H2** (build 19045) va **Windows 11**; Microsoft hayot sikli bo'yicha qo'llab-quvvatlanayotgan Windows 11 versiyalari to'liq, eskilari best effort. Windows 10 2025-10-14 da qo'llab-quvvatlash tugagan [F] learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro ; aniq minimal build PoC va o'rnatilgan baza statistikasidan keyin qat'iylanadi |
| Versiya bo'yicha alohida ilova? | **Kerak emas.** Win10 va Win11 da bir xil ilova; TPM bor-yo'qligi va EK sertifikati ish vaqtida aniqlanadi |
| TPM 2.0 bor | `desktop_tpm` (to'liq trust, 5 ovoz) |
| TPM 1.2 / yo'q / BIOS'da o'chirilgan (ko'p Win10) | **cheklangan rejim** `desktop_soft`: dasturiy kalit, kvota 1-2/mavsum, telefon 2FA majburiy, qo'shimcha signallar; yoki rad (egasi qarori, 00 savol 2). Ilova foydalanuvchiga "BIOS'da TPM/PTT/fTPM yoqing" yo'riqnomasini ko'rsatadi |
| Nega | bitta ilova: bitta test yuzasi, bitta imzo, kichik qo'llab-quvvatlash; farq trust darajasida, kod tarmog'ida emas |

### B.3. OS bo'yicha o'rnatgichlar, kanal va imzo

| OS | Paket | Imzo | Tarqatish kanali | Fon xizmati | Yangilash |
|---|---|---|---|---|---|
| **Windows** | MSIX bundle (Store/ommaviy) + MSI (korporativ/administratsiya) | OV/EV yoki Artifact Signing (06 §3) [F]; SmartScreen obro'si yig'iladi (04 §3) | rasmiy sayt (`/desktop`), ixtiyoriy Microsoft Store | Windows xizmati (LocalSystem yoki foydalanuvchi) + foydalanuvchi sessiyasidagi UI; bir martalik UAC | imzolangan manifest (`/dk/v1/update/check`); MSIX App Installer imkoniyati; monoton versiya |
| **macOS** | `.pkg`/`.dmg`, **universal binary (x86_64 + arm64)** | Apple Developer ID + notarizatsiya + staple (`notarytool`) [F] developer.apple.com/support/compare-memberships ($99/yil) | rasmiy sayt (Mac App Store alohida: App Attest/Enclave imkoniyatlari shart emas) | `LaunchAgent` (foydalanuvchi) / `SMAppService`; Secure Enclave kaliti **ilova bundle'iga** bog'liq (02 §3) | imzolangan manifest; Gatekeeper |
| **Linux** | `.deb` (Debian/Ubuntu), `.rpm` (Fedora/RHEL), **AppImage** (universal, Arch ham), Arch uchun `PKGBUILD`/AUR [T] | GPG imzo (APT/DNF omborlari), AppImage uchun imzo + SHA-256 | rasmiy sayt + o'z APT/DNF ombori | `systemd` tizim xizmati (root DMI/TPM uchun) yoki `--user` + `tss` guruhi; polkit yordamchi | ombor orqali (`apt/dnf`), AppImage: ichki yangilash |

### B.4. Umumiy yadro + OS-maxsus modullar

```
ob-desktop/
  core/            (Rust)  protokol (05), kanal, heartbeat, siyosat, yangilash mijozi, jurnal (PII siz)
  inventory-core/  (Rust)  dk-inv-1 sxema, xeshlash, drift-fayl, imzolash
  os-win/          windows-rs: TBS/PCP (EK/AK), WMI/SetupAPI/DXGI inventar, xizmat, MSIX/MSI
  os-mac/          Swift (FFI): Secure Enclave, IOKit/CG inventar, LaunchAgent, notarizatsiya
  os-linux/        tss-esapi: /dev/tpmrm0, sysfs/DMI inventar, systemd, deb/rpm/AppImage
  ui/              Tauri (oyna): holat, juftlash kodi, 'ovoz berasizmi?', diagnostika
```

Bitta kod bazasi, bitta protokol, bitta server; OS modullari ikkita interfeysni bajaradi: `Attestor` (kalit, EK, quote) va `InventoryProbe` (A bo'lim). 06 §1 tavsiyasiga mos (Rust + Tauri).

### B.5. Chiqarish tartibi va test matritsasi

| Bosqich | OS | Nima uchun | Test matritsasi (minimal) |
|---|---|---|---|
| 1 | **Windows** x64 (keyin ARM64) | eng katta auditoriya, TPM kuchli | Win10 22H2 + Win11 (TPM 2.0, TPM'siz, fTPM Intel PTT/AMD, diskret Infineon/STM), UAC/standart user, SmartScreen, antivirus (Defender + 2-3 mahalliy), ARM64 (Snapdragon), VM (Hyper-V/VMware: **rad** bo'lishi kerak), swtpm (**rad**) |
| 2 | **macOS** (egasi tartibi) | katta daromadli auditoriya; lekin trust past | Apple Silicon (M1+), Intel T2, Intel T2'siz (Secure Enclave yo'q), Gatekeeper/notarizatsiya, FileVault, Rosetta, Parallels/UTM (VM aniqlash) |
| 3 | **Linux** | kichik ulush, TPM kuchli, ochiq kod talabi | Ubuntu LTS, Debian, Fedora, RHEL/Alma, Arch; `tss` ruxsat, Wayland/X11, TPMsiz, konteyner/WSL (**rad**) |

Eslatma: 00 §Tavsiya "avval Windows, keyin Linux, macOS oxirgi" degan edi (Linux TPM bilan kuchli, macOS kuchsiz). Egasi tartibi (Windows -> macOS -> Linux) trust emas, auditoriya mantig'i. **Qaror egasida (G, 3)**; ikkala tartib texnik jihatdan mumkin, farq: macOS birinchi bo'lsa ko'p foydalanuvchi `desktop_soft` kvotasi bilan qoladi.

---

## C. TO'LIQ INVENTAR: nima yig'iladi, nima xom, nima faqat xesh

### C.1. Tamoyil va egasi talabi bilan to'qnashuv

Egasi: "hammasini umumlashtirib serverga yuboradi". 02 §6.4 da qaror boshqacha edi: xom serial/MAC/UUID serverga ham yetmaydi. Bu yerda egasining yangi talabi bajariladi, lekin **ma'lumot minimizatsiyasi** saqlanadi: har maydon uchta sinfdan biriga qo'yiladi.

| Sinf | Qoida | Misol |
|---|---|---|
| **R** (xom, saqlanadi) | yagona o'zi shaxsni aniqlamaydi, model darajasi | CPU model nomi, GPU model, RAM hajmi/tezligi/ishlab chiqaruvchi, disk model/hajm/tur, anakart ishlab chiqaruvchi/model, BIOS versiya, OS/yadro, TPM ishlab chiqaruvchi/versiya, ekran soni/o'lchami, Secure Boot, virtualizatsiya belgilari, adapter soni va turi (virtual/fizik) |
| **H** (faqat xesh) | har birini aniqlovchi seriya/ID: mijozda xeshlanadi, serverda HMAC (pepper) bilan `param_snapshot` ga (mavjud `DeviceRegistry::snapshotOf` [K]) | SMBIOS UUID, board/RAM/disk/GPU seriyalari, MAC, EDID seriya, USB seriya, MachineGuid/machine-id, EK public |
| **X** (hech qachon) | yig'ilmaydi | hostname, foydalanuvchi nomi, fayl yo'llari, Wi-Fi SSID, brauzer tarixi, ro'yxatdan o'tgan dasturlar ro'yxati, ekran tasviri, kontaktlar |
| **IP** (alohida qoida) | quyida C.2 | chiqish IP, ichki IP |

**Ikki variant (egasi tanlaydi, G):**
- **V1 (tavsiya):** H sinf faqat xesh. Panelda "qaysi disk almashdi" ko'rinmaydi, faqat "disk0 o'zgardi"; hisob-kitob va drift uchun yetarli.
- **V2 (egasi talabiga to'liq):** H sinf xom qiymatlari **maydon darajasida shifrlab** (envelope: KMS/HSM kalit) saqlanadi, ochish faqat superadmin (audit jim, memory qarori) va qo'llab-quvvatlash nizosi uchun, saqlash muddati cheklangan (C.5). Xavf: baza sizib chiqsa xom seriyalar + PINFL bog'lanishi = to'liq shaxsiy ma'lumot sizishi.

### C.2. Real IP manzillar

| Maqsad | Qanday | Saqlash |
|---|---|---|
| **Chiqish (public) IP** | ilova aytmaydi: **server ko'radi** (gateway ulanishidan, sayt so'rovidan); ilova yolg'on aytishi mumkin, shuning uchun server ko'rgani asos | IP + ASN + mamlakat; har ulanish/uzilishda jurnal; saqlash muddati panelda |
| **Ichki (LAN) IP** | ilova `GetAdaptersAddresses` / `getifaddrs` / `ip -j addr` dan o'qib yuboradi (RFC1918, link-local, ULA) | xom qiymat qisqa muddat (tavsiya 30 kun: xavf tahlili), keyin `/24` prefiks + xesh; **shlyuz, DNS, SSID yuborilmaydi** |
| Nima uchun | NAT orqasida ko'p qurilma bir IP'da: ichki subnet + chiqish IP juftligi "bir uy/ofis" ni ko'rsatadi; kompyuter ichki IP'si keskin o'zgarsa signal | |
| Cheklov | ichki IP **soxtalashtiriladi** (ilova yuboradi) va tarmoq topologiyasini ochadi: faqat signal | |

### C.3. Inventar JSON sxemasi `dk-inv-1` (02 §6.4 `dk-reg-1` ni kengaytiradi)

`dk-reg-1` dagi `params_hashed` va `signals` ni **almashtirmaydi**; reg paytida ham, keyin har ishga tushishda (va o'zgarish bo'lganda) `POST /dk/v1/inventory` (imzolangan) yuboradi. Maydon sinflari: `r` = xom, `h` = mijoz xeshi.

```json
{
  "schema": "dk-inv-1",
  "device": "<reg device_id, 32 hex>",
  "seq": 17,
  "collected_at": "2026-11-26T09:12:00Z",
  "platform": {"os": "windows", "os_ver": "10.0.26100", "os_edition": "Pro", "arch": "arm64", "kernel": "10.0.26100.1"},
  "app": {"version": "1.2.3", "build": "abc123"},
  "tpm": {"present": true, "spec": "2.0", "manufacturer": "IFX", "fw_hash": "<h>", "ek_hash": "<h>", "ek_cert_chain_ok": null,
          "pcr_quote_ok": null, "kind": "discrete|firmware|virtual"},
  "firmware": {"vendor": "<r>", "version": "<r>", "date": "<r>", "uefi": true, "secure_boot": true, "smbios_uuid": "<h>"},
  "board": {"vendor": "<r>", "model": "<r>", "serial": "<h>", "chassis_type": "laptop"},
  "cpu": {"vendor": "<r>", "model": "<r>", "family_model_stepping": "6-186-2", "cores": 14, "threads": 20, "id_hash": "<h>"},
  "gpu": [{"vendor_id": "10de", "device_id": "2684", "name": "<r>", "vram_mb": 24576, "serial": "<h>"}],
  "ram": {"total_mb": 32768, "modules": [{"slot": "DIMM_A1", "mfr": "<r>", "part": "<r>", "size_mb": 16384, "speed": 5600, "serial": "<h>"}]},
  "storage": [{"idx": 0, "system": true, "type": "ssd|hdd|nvme|usb|virtual", "bus": "nvme", "model": "<r>", "size_gb": 953, "serial": "<h>", "wwn": "<h>"}],
  "network": {
    "adapters": [{"kind": "ethernet|wifi|virtual|vpn|bluetooth", "mac_hash": "<h>", "perm_mac_hash": "<h>", "up": true, "virtual": false}],
    "lan": [{"ip": "192.168.1.23", "prefix": 24}],
    "lan_hash": "<h>"
  },
  "displays": [{"mfr": "DEL", "product": "<r>", "size_cm": [53, 30], "res": "2560x1440", "serial": "<h>"}],
  "peripherals": [{"class": "usb", "vid": "046d", "pid": "c52b", "serial": "<h>"}],
  "virt": {"hypervisor_bit": false, "vendor_class": "oem|vm|unknown", "container": false, "remote_session": false, "emulation": "none|rosetta|prism"},
  "ids": {"machine_guid": "<h>", "machine_id": "<h>"},
  "sig": "<TPM/AK imzosi: ob-dk-inv-v1|device|seq|sha256(kanonik JSON)>"
}
```

Qoidalar: (1) imzo bilan; `seq` monoton (replay yo'q); (2) maydon ro'yxati serverda **allowlist** (noma'lum maydon rad, X sinf kelsa rad); (3) hajm limiti (masalan 64 KB); (4) `lan[].ip` xom faqat C.2 muddati ichida; (5) server o'zi qo'shadi: chiqish IP, ASN, vaqt, RTT; (6) mijoz yolg'on yuborishi mumkin, shuning uchun inventar **hech qachon identifikatsiya** emas, drift/signal.

### C.4. Drift siyosati: hard / soft

Qaror yagona: `DeviceRegistry::register()` / `drift()` [K] — o'zgarmaydi; faqat desktop uchun parametrlar ro'yxati kengayadi.

| Sinf | Parametrlar | O'zgarsa | Natija |
|---|---|---|---|
| **Hard** | TPM EK (`ek_hash`), anakart, SMBIOS UUID, CPU, tizim disk (idx 0), TPM ishlab chiqaruvchi, `os_family`/`arch` | **EK o'zgarsa = yangi `device_id`** (reg fingerprint EK'dan), eski yozuv tegilmaydi; shu bilan qolgan hard parametrlar eski klasterga mos bo'lsa -> **"EK almashtirish/klon" signali: yangi qurilma ham, eski ham karantin**. EK bir xil, lekin anakart/UUID/CPU o'zgardi -> **soxtalashtirish urinishi (VM-klon, TPM ko'chirish, relay)** | `status = quarantined` (mavjud holat [K], sabab majburiy, jurnal zanjiri); yangi ovoz berilmaydi; panelda **"Karantin" ko'rinishi** |
| **Soft** | GPU, qo'shimcha disk, RAM qo'shish/almashtirish, ekran, USB, adapter soni, ichki IP, OS yangilanishi, BIOS versiya | flag: `drift_count++`, jurnal; blok yo'q | 24 soatda N dan ko'p (soft burst, panelda) yoki hard bilan birga bo'lsa **hard ga ko'tariladi** |
| **Signal** | virt belgilari, remote session, MAC, machine-id, MachineGuid | yozuv; qaror emas | xavf bahosi (RiskSignals [K]) |

Eslatma (02 bilan moslik): 02 §6.3 da `ram_gb` hard edi, kod `HARD_DESKTOP` ham `ram`, `screen`, `serial`, `os`, `model` ni o'z ichiga oladi [K] `DeviceRegistry.php:54`. Egasi endi "RAM qo'shish/GPU almashtirish/disk = flag" dedi, shuning uchun **`ram`, `screen`, GPU, ikkilamchi disk soft ga o'tkazilishi** kerak: `HARD_DESKTOP` ro'yxatini kengaytirilgan sinflarga moslash (06 vazifa). Hozircha kodga tegilmagan.

**Karantin "alohida taqdim":** `quarantined` qurilma uchun panelda alohida bo'lim: (1) qurilma kartasi (reg raqami, trust, hard/soft drift tarixi: **nima o'zgardi, qachon**, eski/yangi xesh); (2) shu qurilmadan berilgan **ovozlar soni va hisoblar** (`vote_device_votes`, `vote_device_accounts` [K]; kim qaysi tashabbusga — **yo'q**, ovoz siri 03 §9); (3) bog'liq hisoblar va IP tarixi; (4) amallar: qayta faollashtirish (superadmin), bloklash, qurilmani uzish. Karantindan **oldingi** ovozlar avtomatik bekor qilinmaydi (qaror egasida, G, 5); ular `device_quarantined` bayrog'i bilan hisobotda alohida sanaladi.

### C.5. HUQUQIY va MAXFIYLIK (xavf ochiq)

Egasining talabi bajariladi, lekin quyidagi xavflar bor va yozib qo'yiladi:

| Xavf | Izoh | Tadbir |
|---|---|---|
| Bunday to'liq inventar + ichki IP + hisob bog'lanishi **shaxsiy ma'lumotga yaqin/shaxsiy ma'lumot** | OneID/PINFL bilan bog'langan qurilma ma'lumoti shaxsga tegishli; qonunda "qurilma identifikatori" so'zi yo'q, lekin "aniqlash imkonini beradigan axborot" ta'rifi qo'llanadi (ZRU-547, 4-modda) [F] lex.uz/docs/4831939 | 02 §7 ga to'liq havola; yurist tasdig'i **majburiy** |
| Rozilik | o'rnatishda aniq, tasdiqlanadigan (21-modda) | **Rozilik matni** (qisqa, uz/oz/ru/kp): nima o'qiladi (ro'yxat), nima uchun (ovoz yaxlitligi), nima yuboriladi (xom/xesh), qancha saqlanadi, kim ko'radi, qanday o'chirtirish; rozilik berilmasa ilova ishlamaydi (ovoz = telefon ilovasi orqali) |
| Maqsad cheklangan | faqat ovoz yaxlitligi, marketing/boshqa maqsad yo'q | texnik chegara: allowlist maydon, X sinf yo'q |
| Saqlash muddati | cheksiz emas | tavsiya [T]: xom ichki IP 30 kun; chiqish IP/ASN jurnali 12 oy; inventar tarixi mavsum + 1 yil; xom seriyalar (V2) mavsum tugagach o'chirish yoki yo'q qilinadi; reestr yozuvi (EK xeshi) o'zgarmas bo'lgani uchun uzoq (xeshdir) |
| Minimizatsiya | to'plamni kamaytirish: V1 (xesh) | C.1; yig'ish ro'yxati yurist bilan qisqartirilishi mumkin |
| Joylashuv | O'zbekiston DM (27-1-modda biometrikaga, qolganiga ehtiyot) | barcha reyestr va jurnal DM'da |
| Foydalanuvchi huquqi | ko'rish, o'chirish (qurilmani uzish) | kabinetda "mening kompyuterlarim": nima yuborilgani, uzish tugmasi; uzishda ovoz hisobi saqlanadi (limit teshigi bo'lmasligi uchun reg yozuvi o'chmaydi, faqat bog'lanish) |
| Superadmin | to'liq ko'radi, ogohlantirishsiz (memory qarori) | audit jim yoziladi; huquqiy tomondan ichki nazorat tavsiya |
| Sizish | xom seriyalar + PINFL | V1 afzal; V2 da KMS, maydon shifri, kirish jurnali |
| Qo'shimcha qurilmalar (USB, ekran) | ba'zi USB ma'lumotlar shaxsiy (telefon, naushnik modeli) | faqat VID/PID + xesh; qurilma nomi (marketing nomi) yuborilmaydi |

---

## D. YUKLAB OLISH REYESTRI

### D.1. Tamoyil

**O'rnatgich fayli umumiy** (hamma uchun bir xil, bitta SHA-256, bitta imzo): shaxsiylashtirilgan o'rnatgich (har foydalanuvchiga alohida imzolangan fayl) xavfli (imzolash kaliti har safar ishlatiladi/oqadi), qimmat (million nusxa, imzo/notarizatsiya kvotasi, kesh yo'q) va soxtalashtirishga qarshi foydasiz (server TPMga ishonadi, fayl tarkibiga emas). Foydalanuvchi bilan bog'lash **ikki qadam**:
1. **Yuklash tokeni** (user-bound, bir martalik): kim, qachon, qayerdan yuklaganini yozadi va yuklashni cheklaydi (reyestr).
2. **Juftlash kodi** (ilova birinchi ishga tushganda): OneID sessiyasidagi foydalanuvchi ilovani **o'zi** bog'laydi; kod bir martalik, yuklash yozuviga bog'langan.

### D.2. Oqim

| # | Qadam | Server yozadi |
|---|---|---|
| 1 | Foydalanuvchi ovoz blokida "Ilovani yuklab oling" bosadi (OneID sessiyasi bor) | `desktop_downloads` qatori (`status=issued`), **bir martalik yuklash tokeni** (192 bit; faqat SHA-256 saqlanadi) |
| 2 | `GET /desktop/download/<token>`: server tokenni atomik sarflaydi (`UPDATE ... WHERE used_at IS NULL AND expires_at > now()` — `VotePaths::consume` uslubi [K]), OS/arxitektura bo'yicha fayl tanlaydi, qisqa muddatli imzolangan URL (CDN/obyekt ombor) beradi | `served_at`, `file_name`, `file_sha256`, `app_version`, bayt |
| 3 | Foydalanuvchi o'rnatadi, ilova birinchi ishga tushadi | ilova `install_nonce` (02 §6.4) yuboradi: `installed_at` (yuklash qatoriga hali bog'lanmagan) |
| 4 | Ilova ro'yxatdan o'tadi (reg ID) | `registered_at`, `device_id` (qatorga yo'q, bog'lash pastda) |
| 5 | **Juftlash:** ilova "Saytga qayting, 'Ulash' ni bosing" deydi; sayt (OneID) 6 xonali bir martalik kodni beradi (05 §3.3), kod **foydalanuvchining eng so'nggi ochiq yuklash qatoriga** (`download_id`) bog'lanadi; ilova kodni qurilma imzosi bilan serverga yuboradi | `paired_at`, `user_ref <-> device_id <-> download_id`; kod sarflanadi |
| 6 | Birinchi doimiy aloqa (ready), birinchi ovoz | `first_contact_at`, `first_vote_at` |

Agar foydalanuvchi o'rnatgichni boshqa manbadan (do'st, umumiy havola) olgan bo'lsa: `download_id` bo'sh, `source_unknown=true`. Bu normal (fayl umumiy), reyestr buni statistika sifatida ko'rsatadi, xavf emas.

### D.3. Jadval sxemasi (taklif, nomlar shartli)

`desktop_downloads` (har yuklash urinishi):

| Ustun | Tur | Izoh |
|---|---|---|
| `id` | uuid PK | |
| `acct_ref` | text | hisob ma'lumotnomasi (`vote_paths.acct_ref` kabi, PINFL emas) |
| `requested_at`, `served_at`, `expires_at`, `used_at` | timestamptz | token muddati va sarflanishi |
| `token_hash` | char(64) UNIQUE | bir martalik yuklash tokeni SHA-256 |
| `ip`, `asn`, `country` | inet, int, char(2) | yuklagan IP |
| `user_agent`, `browser`, `browser_ver`, `ua_os`, `ua_arch` | text | UA + UA-CH |
| `browser_device_id` | text | brauzer qurilma ID: mavjud `DeviceIdentity` (`ob_did`) / `vote_devices` [K] |
| `browser_fp` | text | brauzer fingerprint xeshi (mavjud web signallari [K] `DeviceSignals`) |
| `session_hash` | char(64) | sayt sessiyasi xeshi (`VotePaths` bilan bir xil [K]) |
| `lang`, `referrer` | text | |
| `app_os`, `app_arch`, `app_channel` | text | `windows/macos/linux`, `x64/arm64`, `stable/pilot` |
| `app_version`, `file_name`, `file_sha256` | text | qaysi fayl berildi |
| `installer_sig` | text | imzo/notarizatsiya holati (build metama'lumoti) |
| `status` | text | `issued | downloaded | installed | registered | paired | active | expired | abused` |
| `installed_at`, `registered_at`, `paired_at`, `first_contact_at`, `first_vote_at` | timestamptz | **funnel** |
| `device_id` | char(32) NULL | juftlangach registr `device_id` (FK-mantiq; registr jadvali o'zgarmas [K]) |
| `source_unknown` | bool | |

`desktop_pair_codes`: `code_hash`, `acct_ref`, `download_id NULL`, `expires_at`, `used_at`, `attempts` (5 daqiqa, brute-force limiti).
Registr (`vote_device_registry`) va yuklash reyestri **alohida**: reyestr o'zgarmas (trigger [K]), yuklash reyestri kuzatuv jadvali.

### D.4. Funnel (hisob-kitob uchun, 01 §4.4 ga ulanadi)

`ko'rsatildi (blok)` -> `bosildi` -> `yuklandi` -> `ishga tushdi (installed)` -> `ro'yxatdan o'tdi` -> `juftlandi` -> `birinchi aloqa` -> `birinchi ovoz`. Har bosqich o'tish foizi, OS/brauzer/arxitektura bo'yicha, vaqt (median) — panelda. Bu 01 dagi kutilgan 40-65% muvaffaqiyatni **o'lchaydi** (taxmin o'rniga haqiqiy).

### D.5. Panel bo'limi

`/control/vote/desktop/downloads` [T]: ro'yxat (filtr: sana, OS, arxitektura, brauzer, versiya, holat, `source_unknown`, IP/ASN, foydalanuvchi, `device_id`), funnel diagramma, yuklash anomaliyalari (bir user > N yuklash/kun, bir IP ko'p user, SHA-256 mos kelmasligi hisobotlari), eksport (CSV, audit bilan). Sozlamalar paneldan: token muddati (tavsiya 15 daq), max yuklash/user/kun, kod urinishi limiti, saqlash muddati, minimal versiya. **Panel qo'llanmasi yangilanishi shart** (memory: har panel o'zgarishida).

### D.6. Tarqatish xavfsizligi, soxta o'rnatgichlar

| Tahdid | Chora |
|---|---|
| Soxta o'rnatgich / phishing sayt | faqat rasmiy domen (`openbudget.uz/app`); sahifada SHA-256 va imzo ko'rsatilgan; kod imzolash (OV/EV/Artifact Signing, Apple Developer ID); domen monitoringi va takedown; ilova faqat pinned `gw.<domen>` ga ulanadi |
| Soxta ilova ovoz beradi | server TPM/EK va imzoga ishonadi: **reg bo'lmaydi** (04 #11); lekin foydalanuvchini aldab OneID parolini olishi mumkin: ilova hech qachon OneID parolini so'ramaydi |
| Yuklash tokenini ko'chirish | bir martalik, qisqa muddat, user-bound; ko'chirilsa baribir umumiy fayl (zarar yo'q), faqat reyestrda boshqa user yozuvi sarflanadi |
| Fayl tarkibi almashtirilgan (CDN) | yuklashdan keyin SHA-256 (ilova ichida o'z-o'zini tekshirish), imzo, SmartScreen/Gatekeeper |
| Ommaviy yuklash (bot) | rate limit, captcha/PoW (mavjud `ProofOfWork` [K] uslubi), OneID sessiyasi shart |

---

## E. SAYT <-> ILOVA <-> SERVER oqimi (egasining 4-qadami)

### E.1. Ovoz bloki holatlari

Sayt "kompyuterdan ovoz" blokida server holatini so'raydi (`GET /{lang}/cabinet/vote/{id}/device/status`, 05 §5, har 2-5 s). Holatlar:

| Holat | Shart (server tomonda) | Sayt ko'rsatadi |
|---|---|---|
| `DESKTOP_NOT_INSTALLED` | foydalanuvchining juftlangan faol desktop qurilmasi yo'q | **ovoz tugmasi yo'q**; "Ilovani yuklang va o'rnating" + yuklash tugmasi (D) |
| `DESKTOP_NOT_PAIRED` | o'rnatilgan/yuklangan, lekin bu hisobga juftlanmagan | "Ilova o'rnatilgan, ulash kodini kiriting" + kod/deep link |
| `DESKTOP_OFFLINE` | juftlangan qurilma bor, presence yo'q | "Ilovani ishga tushiring" (+ diagnostika) |
| `DESKTOP_QUARANTINED` / `REVOKED` / `LIMIT` | registr holati yoki 5/mavsum | tegishli matn; ovoz yo'q |
| `DESKTOP_OUTDATED` | `app_version < min` | "Ilovani yangilang" |
| `DESKTOP_READY` | presence jonli, qurilma `active`, drift hard yo'q, limit bor | **ovoz tugmasi faol** |

Qaysi qurilma "shu brauzer bilan bir kompyuterda": (1) mahalliy port/deep link (qulaylik, ishonchsiz, 03 §3); (2) ishonchli yo'l: ovoz boshlanganda sayt **sessiya-bog'liq nonce** beradi, ilova uni kanal orqali TPM imzosi bilan serverga qaytaradi; server "bu sessiya shu qurilmaga bog'landi" deb yozadi. Safari/LNA rad etilsa kod yoki deep link ishlaydi.

### E.2. Qadamlar

1. Foydalanuvchi ovoz tugmasini bosadi (`DESKTOP_READY`).
2. Sayt `POST .../device/desktop-request` yuboradi (initiative, sessiya nonce).
3. Server tekshiradi: presence jonli (Redis, fail-closed), qurilma `active`, `quarantined` emas, hard drift yo'q, hisob-qurilma bog'lanishi, `desktop_enabled`, `VoteChannelPolicy` rejimi.
4. Server kanalga `want_vote {nonce, initiative_id}` yuboradi (05 §4); ilova oynada "Ovoz berasizmi?" ko'rsatadi + OS qulfi.
5. Ilova `vote_ack` yuboradi: `sig = ob-dk-vote-v1|N|initiative|device_id|sha256(vote_path)`. Imzo TPM'dagi AK/kalit bilan; nonce bir martalik.
6. Server `dk_ack` yozadi (Redis, qisqa TTL), **ovoz URL** (`vote_path`) yaratadi: **bir martalik, unique, 192 bit tasodifiy, faqat shu user + qurilma reg ID + mavsum + tashabbus + sessiya uchun**. Mavjud `VotePaths::issue($acctRef, $initiativeId, $sessionHash, $deviceId, $keyHash)` shu bog'lanishlarni saqlaydi [K]; `deviceId` = desktop reg ID, `keyHash` = AK kalit xeshi; TTL `vote.paths.ttl` (tavsiya desktop uchun qisqartirilsin, 2-3 daq, panel).
7. **URL faqat ilova presence bor bo'lganda beriladi**: presence yo'q = `403 device_offline`, `vote_path` yaratilmaydi.
8. Sayt URL'ni oladi (`APPROVED`); foydalanuvchi sahifada ovozni tasdiqlaydi: `POST` URL'ga **reg ID** (`X-DK-Device`) bilan.
9. **Serverning qayta tekshiruvi** (iste'mol paytida, atomik): `VotePaths::consume` (hisob, tashabbus, sessiya, qurilma, kalit mosligi, muddat, bir martalik) + presence jonli + `dk_ack` bor va imzosi `DeviceRegistry::publicKey($deviceId)` bilan mos [K] + qurilma `active` va **drift holati** (hard yo'q) + qurilma limiti (`DeviceGuard::reserve`: 5/mavsum, trust bo'yicha kvota) + fuqaro holati (`vote_citizen_state`/`VoteGate::stateRefusal`: allaqachon ovoz bergan/annulyatsiya) + telefon 2FA (mavjud `PHONE_CONFIRM`, 03 §6) + kill-switch.
10. Hammasi yaxshi: `VoteGate::voteNow` -> grant -> Core (Mongo UNIQUE, kvitansiya) -> `vote_citizen_state` voted, `vote_device_votes` +1. Javob: kvitansiya.
11. Rad bo'lsa: kod (E.4); hisob o'zgarmaydi; URL sarflangan hisoblanadi (qayta urinish uchun yangi so'rov).
12. Ovozdan keyin `dk_ack` o'chadi; ulanish jurnalida ovoz mazmuni yo'q.

### E.3. Aloqa uzilsa va "front orqali yuborib bo'lmaydi"

- Aloqa (presence) uzildi: ochiq `vote_path` va `dk_ack` bekor; iste'molda presence qayta tekshiriladi: `403 device_offline`.
- Front'dan to'g'ridan-to'g'ri: `POST /vote` ni brauzer yoki skript yuborsa, **desktop kanalida server `dk_ack` (ilova TPM imzosi) bo'lmasa qabul qilmaydi**; ack kalitini brauzer bilmaydi; URL bir martalik va qurilma/sessiyaga bog'liq. `VoteChannelPolicy` (`web | app_qr | off` [K]) ga yangi `desktop_app` rejimi: kompyuterda veb-ovoz yopiladi, faqat ro'yxatdan o'tgan ilova orqali (03 §4; registrda `vote.registry.computer_vote = desktop_app_required` [K] ishga tushadi).
- Qaror: faqat ilova presence + imzo + registr; brauzer "tarjimon", isbot emas.

### E.4. Qabul/rad kodlari

Mavjud (saqlanadi [K]): `device_limit`, `device_unidentified`, `device_registry_blocked`, `device_quarantined`, `device_revoked`, `device_unregistered`, `computer_closed`, `phone_*`. 05 §5 dagi yangilari: `device_offline`, `dk_proof_missing`, `app_outdated`, `desktop_disabled`, `vote_path_used`, `nonce_gone`. Bu hujjat qo'shadi (shartli): `dk_sig_invalid` (ack imzosi kalitga mos emas), `device_drift_hard` (karantinga olinmagan, lekin hard drift kutilmoqda), `account_not_paired` (hisob-qurilma bog'lanishi yo'q), `path_expired`, `dk_session_mismatch` (nonce boshqa sessiyaga). Qabul: `200 receipt`.

### E.5. Mavjud kod bilan integratsiya nuqtalari [K] (03 §8, 05 §5 ga havola)

| Nuqta | Fayl | Qo'shiladigan |
|---|---|---|
| Registr | `src/Modules/Vote/Device/DeviceRegistry.php` (`register`, `drift`, `publicKey`, `states`, `setStatus`, `HARD_DESKTOP` satr 54) | desktop hard/soft sinflari (C.4), inventar snapshot; `reg_number` bor [K] |
| Ovoz yo'li | `src/Modules/Vote/Device/VotePaths.php` (`issue`, `consume`) | desktop kanalida yaratish sharti: `dk_ack` + presence; iste'mol sharti: presence + ack imzosi |
| Qo'riqchi | `Device/DeviceGuard.php` (`reserve`, `check`), `Gate/DeviceGate.php`, `Device/DeviceMiddleware.php` | `DeviceFacts` ga `presence`, `drift_state` |
| Veb attestatsiya (analog) | `src/Modules/Vote/Site/DeviceAttestController.php` | desktop analogi: `desktop-request` / `device/desktop` endpointlari |
| Ilova API (analog) | `src/Modules/Vote/Api/DeviceRegistryController.php` | `register/begin|finish`, `inventory` (gateway orqali) |
| Kanal siyosati | `src/Modules/Vote/Channel/VoteChannelPolicy.php` | `desktop_app` rejimi |
| Gate / Core | `src/Modules/Vote/Gate/VoteGate.php` (`voteNow`, `stateRefusal`) | presence shart; Core o'zgarmaydi |
| Fuqaro holati | `src/Modules/Vote/Application/CitizenVoteState.php` (`vote_citizen_state`) | kanal `desktop` belgisi; mazmun tegilmaydi |
| Telefon 2FA | `src/Modules/Vote/Phone/*` | o'zgarmaydi |

---

## F. Egasi jarayonidagi bo'shliqlar va xavflar (halol)

| # | Bo'shliq/xavf | Izoh | Qoldiq | Qo'shimcha himoya qatlami |
|---|---|---|---|---|
| 1 | **Kompyuter VM'da/emulyatorda** | VM ichida inventar to'liq "haqiqiy" ko'rinadi; hypervisor belgilarini yashirsa signal yo'q; vTPM sertifikatsiz | **Q** | EK ishlab chiqaruvchi CA allowlist (asosiy); bulut CA kiritilmaydi; PCI passthrough: bitta TPM = bitta reg; IP/ASN bulut belgisi; VM'dan ovoz `desktop_soft` yoki rad |
| 2 | **Bir haqiqiy kompyuterda ko'p foydalanuvchi** | oila/ofis; yoki firibgar bitta kompyuterdan ko'p hisob | **Q** (limit 5/mavsum) | qurilma limiti [K], hisoblar soni signali, telefon 2FA (har hisob uchun o'z telefoni) |
| 3 | **TPMsiz kompyuter** (ko'p Win10) | EK yo'q; dasturiy kalit tekin | **B** (past trust) | `desktop_soft` kvota 1-2, telefon 2FA, rad variantida ham egasi qarori (G) |
| 4 | **Ilovani buzish / o'z ilovasini yozish** | server kodga emas, TPM imzosiga ishonadi | **Y/Q** | AK attestatsiyasi, nonce, ack; patch qilingan ilova haqiqiy TPM'dan imzo olishi mumkin = bitta haqiqiy qurilma (limit 5) |
| 5 | **Yuklash reyestri yolg'on bo'lishi** | bot yuklaydi, UA/IP/brauzer fp soxta, o'rnatgich umumiy | **Q** (reyestr = statistika va audit, xavfsizlik chegarasi **emas**) | reyestrga hech qaysi ovoz qarori tayanmaydi; qarorlar faqat registr + TPM; yuklash anomaliyalari signal |
| 6 | **Inventar soxtalashtirilishi** | ilova yuborgan hamma narsa mijozda qalbaki bo'lishi mumkin (ichki IP, GPU, RAM) | **Q** | identifikatsiya EK'ga; inventar = drift/signal; PCR quote bilan firmware holati (Windows/Linux) |
| 7 | **"Soxtalashtirish imkoni umuman bo'lmasin"** | **erishilmaydi** (A.4) | **B** | narxni ko'tarish: har ovoz = haqiqiy apparat + telefon; drift + karantin; ommaviy hujum iqtisodiy ma'nosiz |
| 8 | RDP / masofaviy boshqarish | boshqa odamning kompyuteridan ovoz | **B** | OS qulfi/Hello, telefon 2FA, `SM_REMOTESESSION` signal (04 #10) |
| 9 | TPM-relay (uzoq haqiqiy TPM) | imzo uzoqdan | **B** | RTT/IP signali, qisqa nonce oynasi (04 #7) |
| 10 | EK allowlist xatosi / imzo kaliti | eng og'ir yagona nuqtalar | **Q** | HSM, ikki kishilik tasdiq, rotatsiya (04 #14) |
| 11 | Maxfiylik/huquqiy | C.5 | — | yurist tasdig'i, rozilik, V1 xesh |
| 12 | Yuklash tokeni bilan foydalanuvchi shaxsi isbotlanadi deb o'ylash | token faqat yuklashga | — | shaxs = OneID + juftlash kodi |
| 13 | Karantin noto'g'ri ishlashi (haqiqiy foydalanuvchi RAM almashtirdi) | soft/hard chegarasi noto'g'ri | — | soft = flag; hard faqat EK/anakart/CPU/tizim disk; qo'llab-quvvatlash orqali tiklash (qurilma uzish + kutish) |

**Tavsiya etilgan qo'shimcha qatlamlar:** (1) telefon 2FA majburiy; (2) reg tezligi anomaliyasi (bir ASN/IP ko'p yangi reg); (3) ovoz ritmi (bir qurilmadan ketma-ket ko'p hisob); (4) bulut/proksi IP signali; (5) EK sertifikati qamrovi statistikasi (PoC); (6) kill-switch va masofaviy `revoke`; (7) bug bounty va pentest (06).

---

## G. Egasi qarorlari va tayyorgarlik vazifalari

### G.1. Qarorlar (egasi)

| # | Qaror | Tavsiya |
|---|---|---|
| 1 | Inventar variantlari: V1 (faqat xesh) yoki V2 (xom, shifrlangan) | V1; V2 faqat aniq ehtiyoj bo'lsa va yurist ruxsati bilan |
| 2 | Ichki IP xom saqlash muddati (30 kun?) va `/24` ga qisqartirish | 30 kun |
| 3 | Chiqarish tartibi: Windows -> macOS -> Linux (egasi) yoki Windows -> Linux -> macOS (00) | Windows birinchi; ikkinchisini PoC'dan keyin |
| 4 | TPMsiz/Win10: rad yoki `desktop_soft` (kvota 1-2) | cheklangan holat |
| 5 | Karantindan oldingi ovozlar: tegilmaydi yoki ko'rib chiqishga yuboriladi | tegilmaydi, alohida sanaladi |
| 6 | Desktop ovozi majburiymi (`desktop_app_required`) yoki ixtiyoriy | ixtiyoriy pilot, keyin majburiy |
| 7 | Yuklash tokeni muddati, max yuklash/kun | 15 daq, 5/kun |
| 8 | Hard/soft ro'yxati (ram/screen/GPU soft ga o'tishi) | C.4 |
| 9 | Windows minimal versiya (Win10 22H2 + Win11) | B.2 |
| 10 | Rozilik matni va saqlash muddatlari yurist tasdig'i | majburiy |
| 11 | Imzolash: Artifact Signing yoki OV/EV, Apple Developer hisobi kim nomida | 06 §3 |

### G.2. Tayyorgarlik vazifalari (PoC bilan, 06 E0 ga qo'shimcha)

| Vazifa | Natija |
|---|---|
| PoC-A: 10-20 xil kompyuterda EK sertifikati qamrovi (Intel PTT, AMD fTPM, Infineon, STM, Snapdragon ARM64) va Windows `ActivateCredential` | statistika, stack tanlovi |
| PoC-B: `InventoryProbe` har OS'da (A jadvallari), root'siz/root bilan o'qiladigan maydonlar ro'yxati | haqiqiy o'qiladigan maydonlar matritsasi |
| PoC-C: `dk-inv-1` imzo + server allowlist + drift (hard/soft) 20 kompyuterda: tabiiy drift darajasi (yangilanish, dock, VPN) | soxta ijobiy karantin foizi |
| PoC-D: yuklash reyestri + juftlash kodi (`desktop_downloads`) prototipi: funnel o'lchash | haqiqiy muvaffaqiyat foizi |
| PoC-E: bir martalik URL + `dk_ack` + `VotePaths` presence sharti (e2e: ack yo'q = ovoz yo'q) | 03/05 mezonlari |
| Hujjat/qo'llanma: rozilik matni (4 til), panel qo'llanmasi, IT admin hujjati | yurist tasdig'iga |
| Panel: yuklash reyestri, karantin ko'rinishi, sozlamalar (hammasi paneldan) | E9 ga qo'shimcha |
| Kod o'zgarishlari (hozir QILINMAGAN): `HARD_DESKTOP` qayta tasnifi, `desktop_downloads` migratsiyasi, `desktop_app` rejimi | E8 ga qo'shimcha |

---

## Qisqa xulosa

1. **Mutlaq o'zgarmas parametr yo'q**; apparat TPM EK + ishlab chiqaruvchi CA zanjiri eng yaqini, qolganlari drift uchun to'plam (A).
2. **Windows uchun bitta ilova** (x64+ARM64, Win10 22H2+Win11, TPMsiz = cheklangan rejim); macOS va Linux alohida o'rnatgich, umumiy yadro (B).
3. To'liq inventar yig'iladi; seriyalar xeshlanadi (V1) yoki shifrlanadi (V2); hard o'zgarish = karantin, soft = flag; **huquqiy xavf ochiq** va yurist tasdig'i shart (C).
4. **Yuklash reyestri** + funnel; o'rnatgich umumiy, bog'lash juftlash kodi bilan (D).
5. **Ovoz:** presence bor bo'lsa bir martalik unique URL, ilova imzolangan tasdiq, serverning qayta tekshiruvi; front orqali yuborib bo'lmaydi (E).
6. "Soxtalashtirish imkoni umuman yo'q" talabi **erishilmaydi**: narx ko'tariladi, qoldiq xavf yuqorida yozilgan (F).

## Manbalar

- 02-06 hujjatlar va ularning manbalari (Windows 10 hayot sikli, TPM tavsiyalari, Get-TpmEndorsementKeyInfo, tpm2-tools, Apple Secure Enclave/App Attest, lex.uz ZRU-547).
- macOS Intel qo'llab-quvvatlashi tugashi (Tahoe 26 oxirgi): https://www.techradar.com/computing/mac-os/its-official-your-intel-mac-wont-get-macos-27-with-macos-tahoe-26-marking-the-end-of-an-era ; https://www.macrumors.com/2026/04/18/macos-27-compatibility-change/ ; https://www.tomshardware.com/software/macos/macos-tahoe-is-the-last-release-for-intel-macs-apple-silicon-exclusivity-will-mark-end-of-hackintoshes
- Windows 10 22H2 tugashi: https://learn.microsoft.com/en-us/lifecycle/announcements/windows-10-22h2-end-of-support-update ; Windows 11 22H2 xizmat tugashi: https://support.microsoft.com/en-us/help/5072246
- Pluton/ARM TPM (ikkilamchi): https://www.windowslatest.com/2026/10/27/windows-11-still-needs-tpm-2-0-but-microsoft-quietly-changed-who-provides-it-on-new-amd-and-qualcomm-pcs-without-explaining-why/
- Repo [K]: `src/Modules/Vote/Device/{DeviceRegistry,VotePaths,DeviceGuard,DeviceIdentity,DeviceSignals}.php`, `Gate/{VoteGate,DeviceGate}.php`, `Channel/VoteChannelPolicy.php`, `Application/CitizenVoteState.php`, `Site/DeviceAttestController.php`, `Api/DeviceRegistryController.php`, `ob-docs/hisobot/2026-11-25-qurilma-registri.md`, `ob-docs/api/mobil-qurilma-registri.md`.

## Taxminlar

1. A jadvallaridagi API nomlari: Windows (`Get-TpmEndorsementKeyInfo`, TBS/PCP, WMI sinflari, DXGI) [F/F-doc]; macOS (`sysctl`, `ioreg`, `system_profiler`, `csrutil`, `kern.hv_vmm_present`, `proc_translated`) va Linux (`sysfs`, `dmidecode`, `lsblk`, `mokutil`, `systemd-detect-virt`) umumiy bilim [T]; bu seansda alohida sahifalar ochilmagan va hech bir buyruq ishga tushirilmagan.
2. Qiyinlik 1-5 baholari 02 shkalasidan olingan va umumiy bilimga tayanadi [T]; ARM64 TPM qamrovi o'lchanmagan.
3. `desktop_downloads`, `desktop_pair_codes`, `dk-inv-1`, kod nomlari (`dk_sig_invalid`, `device_drift_hard` va h.k.), endpointlar, panel yo'llari: shartli loyiha.
4. Saqlash muddatlari, token muddati, limitlar: tavsiya [T], yurist va panel bilan qat'iylanadi.
5. Windows minimal build, Win11 versiyalarining hozirgi hayot sikli holati aniq tekshirilmagan; MSIX bundle va WiX Burn bir paketda ikki arxitektura qo'llashi umumiy bilim [T].
6. Hech narsa o'lchanmagan, kod o'zgartirilmagan; faqat chizma generatori (`dk_charts.py`, `dk_build.py`) kengaytirilgan.
