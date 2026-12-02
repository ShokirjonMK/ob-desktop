# 02. O'zgarmas parametrlar: kompyuterda nimani o'zgartirib bo'lmaydi va qanday "o'ziga xoslik" olish mumkin

Sana: 2026-11-25. TADQIQOT. Egasi savoli: "kompyuterda umuman o'zgartirib bo'lmaydigan, hech qanday imkoni yo'q narsalar ro'yxati va har kompyuterning o'ziga xos parametrlari".

Belgilar: **[F]** tashqi manba ochilib tekshirilgan, **[F-doc]** rasmiy hujjat deb tanilgan lekin bu seansda to'liq o'qilmagan, **[K]** repoda kodda bor, **[T]** taxmin/umumiy bilim (tekshirilishi kerak). Ishonchlilik 1-5: 5 = aldab bo'lmaydi, 1 = oddiy foydalanuvchi ham o'zgartiradi.

## 1. Halol xulosa (avval javob)

1. **"Hech qanday imkoni yo'q" darajada o'zgarmas narsa YO'Q.** Fizik kompyuterga to'liq kirish huquqi bor odam (jumladan firmware flash, apparat almashtirish) har qanday identifikatorni o'zgartira yoki almashtira oladi. Savol "o'zgartirib bo'ladimi" emas, "qanchaga tushadi" va "bir martalik/ommaviy" ekanligi.
2. **Eng yaqini: apparat TPM 2.0 ning Endorsement Key (EK) juftligi + ishlab chiqaruvchi imzolagan EK sertifikati zanjiri.** EK private qismi TPM'dan chiqmaydi, administrator/root uni o'qiy ham, almashtira ham olmaydi [F] learn.microsoft.com/.../tpm-fundamentals. TPM tozalanganda (Clear) ham EK saqlanadi, chunki u ishlab chiqaruvchi tomonidan o'rnatilgan Endorsement Primary Seed'dan hosil bo'ladi [T]. Faqat quyidagilar uni "o'zgartiradi": (a) TPM chipini jismonan almashtirish (diskret TPM modullar), (b) firmware darajasida EPS'ni qayta yaratish (fTPM da ayrim ishlab chiqaruvchi yangilanishlari, platform huquqi kerak) [F] tpm2-tools hujjati "firmware yangilanishidan keyin EK o'zgarishi mumkin" deydi, (c) **TPM emulyatori** (swtpm, IBM simulyatori): bu har qanday EK yarata oladi, lekin ishlab chiqaruvchi CA imzolagan sertifikat yarata OLMAYDI [T].
3. Demak himoya "EK o'zgarmas" emas, **"yangi soxta kompyuter yaratish qimmat"**. Firibgar har yangi hisob uchun yangi haqiqiy TPM'li kompyuter (yoki ishlatilgan TPM moduli) topishi kerak: bu veb-brauzer (anti-detect profil, bepul) bilan solishtirganda o'n barobar qimmat, lekin imkonsiz emas.
4. **Qaysilari spoof qilinadi (oddiy foydalanuvchi ham):** MachineGuid, `/etc/machine-id`, MAC, hostname, disk seriyasi (dastur darajasida), SMBIOS UUID/serial (VM sozlamasi yoki firmware flash), CPUID (VM'da). Bular **yordamchi signal va drift aniqlash** uchun, identifikatsiya uchun emas.
5. **macOS'da TPM yo'q.** Secure Enclave kaliti eksport qilinmaydi [F-doc], lekin u ilova o'chirilsa/keychain tozalansa yo'qoladi va Mac'ning ishlab chiqaruvchi sertifikat zanjiriga ulangan "EK" analogi (Apple App Attest) macOS'da hamma qurilmada ishonchli emas [F] developer.apple.com/forums/thread/682488 (ayrim Mac'larda `isSupported` doim `false`). macOS ishonchi Windows/Linux TPM'dan **past** bo'ladi.
6. **Virtual mashina:** vTPM mavjud (Azure Trusted Launch, Hyper-V, VMware, QEMU), lekin ishlab chiqaruvchi (Infineon, STM, Intel, AMD, Nuvoton...) CA'dan EK sertifikati odatda yo'q. Bulutlarning vTPM'ida sertifikat bulut CA'sidan bo'ladi: "ishlab chiqaruvchi CA ro'yxati" (allowlist) bulut CA'larini **kiritmaydi** va VM'lar rad etiladi [T, tekshirilishi kerak].
7. Registerdan keyin o'zgarsa: parametr **drift** sifatida aniqlanadi (mavjud mexanizm [K] `DeviceRegistry::drift`); qattiq parametr o'zgarsa qurilma karantinga olinishi mumkin (panel).

![dk-02 reg](chizmalar/dk-02-royxatdan-otish-oqimi.png)

## 2. Jadval: Windows 10/11

| Parametr | Qanday o'qiladi | O'zgartirish mumkinmi (haqiqatan) | Ishonch | Xavfsizlik qiymati |
|---|---|---|---|---|
| **TPM 2.0 EK public key** | `Get-TpmEndorsementKeyInfo -HashAlgorithm Sha256` (`PublicKey`, `PublicKeyHash`) [F] learn.microsoft.com/en-us/powershell/module/trustedplatformmodule/get-tpmendorsementkeyinfo ; past daraja: TBS API (`Tbsi_*`), CNG "Microsoft Platform Crypto Provider" (PCP) [F-doc] | private chiqmaydi; admin almashtira olmaydi; TPM modulini fizik almashtirish yoki emulyator | **5** (haqiqiy TPM + zanjir bilan) | **asosiy kalit**: reg raqami shu bilan bog'lanadi |
| **EK sertifikati (ishlab chiqaruvchi imzolagan)** | `Get-TpmEndorsementKeyInfo` -> `ManufacturerCertificates`, `AdditionalCertificates` [F]; NV indekslari RSA 0x01C00002, ECC 0x01C0000A [F-doc] TCG EK Profile | ommaviy hujjat, o'zgartirib bo'lmaydi (imzolangan). Intel fTPM'da NV bo'sh bo'lib, sertifikat Intel serveridan olinadi [F] tpm2-tools | **5**, lekin ba'zi qurilmada sertifikat YO'Q (fTPM, eski, arzon) | VM/emulyatordan ajratadi (CA ro'yxati bilan) |
| **AK + TPM2_Quote (attestatsiya)** | TPM2_Create (restricted signing key) + MakeCredential/ActivateCredential: AK shu EK'li TPM'da ekanini isbotlaydi [T] TPM 2.0 spetsifikatsiyasi; Windows: NCrypt PCP key attestation [F-doc] | admin yangi AK yarata oladi, lekin EK'siz credential'ni ocha olmaydi | **5** | "kalit haqiqatan apparatda" isboti |
| Measured boot / PCR / Secure Boot | TPM2_Quote PCR 0-7, 11; `Confirm-SecureBootUEFI`; Measured Boot log [F] MS Learn tpm-recommendations | log'ni admin o'zgartira olmaydi (imzolangan quote), lekin holat faqat isbot, yagonalik emas | 4 (holat uchun) | ilova/OS buzilganligini aniqlash |
| **MachineGuid** | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` [F-doc] | admin: bitta registr yozuvi; imidjdan klonlanganda takrorlanadi | **1** | faqat yordamchi |
| **SMBIOS UUID / serial** | WMI `Win32_ComputerSystemProduct.UUID`, `Win32_BIOS.SerialNumber`, `GetSystemFirmwareTable('RSMB')` [F-doc] | firmware flash, VM sozlamasi, hook; arzon qurilmalarda bo'sh yoki "To be filled" [T] | **2** (fizik 3) | drift uchun yaxshi, identifikatsiya uchun zaif |
| Anakart seriyasi, BIOS versiya | WMI `Win32_BaseBoard`, `Win32_BIOS` | firmware flash | 2-3 | drift |
| Disk seriya | `IOCTL_STORAGE_QUERY_PROPERTY`, `Get-PhysicalDisk` | dastur hook; diskni almashtirish (haqiqiy o'zgarish) | 2 | drift (disk almashtirilsa ham aniq) |
| MAC manzillar | `GetAdaptersAddresses` | dastur bilan osonlik bilan o'zgaradi; VPN virtual adapterlar | **1** | tashlab yuboriladi |
| CPUID (vendor, family/model/stepping, hypervisor bit) | `CPUID` leaf 0/1 (ECX bit 31 = hypervisor) | VM'da hypervisor sozlaydi, yashirish mumkin | 2 | VM belgisi (yordamchi) |
| GPU (nom, device id) | DXGI/`Win32_VideoController` | VM'da virtual GPU; haqiqiy almashtirish | 2 | soft drift |
| RAM hajmi, ekran | `GlobalMemoryStatusEx` | RAM qo'shilishi normal | 1-2 | soft |
| OS versiyasi, build | `RtlGetVersion` | yangilanish bilan o'zgaradi | 1 | faqat statistika |

Qo'shimcha (Windows): **Windows 11 yangi qurilmalarda TPM 2.0 majburiy**: 2016-07-28 dan yangi modellar TPM 2.0 yoqilgan holda berilishi shart [F] learn.microsoft.com/en-us/windows/security/hardware-security/tpm/tpm-recommendations . Windows 10 qo'llab-quvvatlash 2025-10-14 da tugagan [F] learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro : ko'p eski kompyuterlarda TPM 1.2, yo'q yoki o'chirilgan (BIOS) bo'ladi; TPM 2.0 BIOS'ning Legacy/CSM rejimida ishlamaydi, faqat UEFI [F] shu manba. O'zbekiston kompyuter parkida TPM 2.0 ulushi **o'lchanmagan** [T].

## 3. Jadval: macOS (Intel T2 va Apple Silicon)

| Parametr | Qanday o'qiladi | O'zgartirish | Ishonch | Qiymat |
|---|---|---|---|---|
| **Secure Enclave kaliti** (P-256) | `SecKeyCreateRandomKey` + `kSecAttrTokenIDSecureEnclave`; eksport qilinmaydi [F-doc] developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave ; CryptoKit `SecureEnclave.P256` (faqat P-256) [F] | kalit ilova/keychain o'chirilsa yo'qoladi (yangi kalit = "yangi" qurilma); jismoniy Mac'dan chiqmaydi | 4 | imzo kaliti; lekin **qayta o'rnatishda saqlanmaydi** |
| **App Attest** (`DCAppAttestService`) | `generateKey`, `attestKey` (Apple serveri tasdig'i) | hujjatda macOS 11+ ko'rsatilgan, lekin ayrim Mac'larda (masalan T2'li 2018 MBP) `isSupported = false` [F] developer.apple.com/forums/thread/682488 ; macOS 27 da faqat to'liq foydalanuvchi ilovalarida, daemon/extension'da yo'q [F] developer.apple.com/forums/thread/831492 | 3 (ishonib bo'lmaydi) | Apple tasdig'li "haqiqiy qurilma" isboti |
| **IOPlatformUUID** | `ioreg -rd1 -c IOPlatformExpertDevice` yoki IOKit [T] | SIP yoqilgan haqiqiy Mac'da qiyin; VM/Hackintosh'da sozlanadi [T] | 3 | drift + yordamchi id |
| **IOPlatformSerialNumber** | shu `ioreg` | haqiqiy Mac'da o'zgarmaydi; VM'da soxta [T] | 3-4 | yordamchi id (xesh) |
| Hardware model (`hw.model`), CPU brendi | `sysctl` | haqiqiy o'zgarmaydi | 3 | drift |
| Secure Boot / SIP holati | `csrutil status`, `bputil` | admin o'zgartiradi (recovery'da); o'zgarsa quote'da ko'rinmaydi (TPM yo'q) | 2-3 | holat |
| TPM | **yo'q** [T] | - | - | macOS'da EK analogi yo'q |

Apple Silicon va T2'li Intel'da Secure Enclave bor; T2'siz eski Intel Mac'larda **Secure Enclave umuman yo'q** [T]: u yerda faqat dasturiy Keychain kalit (ishonch 2).

## 4. Jadval: Linux

| Parametr | Qanday o'qiladi | O'zgartirish | Ishonch | Qiymat |
|---|---|---|---|---|
| **TPM 2.0 EK** | `/dev/tpmrm0` (resource manager), `tpm2_createek`, `tpm2_getekcertificate` (tpm2-tools); kutubxona tpm2-tss; foydalanuvchi `tss` guruhida bo'lsa root'siz [F] tpm2-tools.readthedocs.io/en/latest/man/tpm2_getekcertificate.1/ ; [T] | Windows bilan bir xil | **5** (zanjir bilan) | asosiy |
| EK sertifikati | `tpm2_getekcertificate`: NV'dan (TCG indekslari), Intel fTPM'da Intel serveridan, `-E a` AMD kodlash [F] | o'zgartirib bo'lmaydi | 5; ko'p fTPM'da NV bo'sh | VM'dan ajratish |
| `/sys/class/dmi/id/product_uuid`, `product_serial`, `board_serial` | root kerak (0400) [T] | firmware flash, VM sozlamasi | 2-3 | drift |
| `/etc/machine-id` | hamma o'qiydi [T] | oddiy fayl; klon imidjda takrorlanadi | **1** | faqat yordamchi |
| Disk seriya | `lsblk -o SERIAL`, `udevadm info` [T] | virtual diskda sintetik | 2 | drift |
| CPU (`/proc/cpuinfo`, `hypervisor` bayrog'i) | | VM'da boshqariladi | 2 | VM belgisi |
| Secure Boot | `mokutil --sb-state` [T] | firmware sozlamasi | 2-3 | holat |

Linux xilma-xilligi (muammo): konteyner, WSL, ba'zi serverlarda DMI/TPM umuman bo'lmaydi [T]; distributivga bog'liq `tpm2-tss` versiyalari va `tss` guruh ruxsatlari. Linux foydalanuvchilar ulushi kichik (taxmin <2-3 %), lekin audit va shaffoflik talabi yuqori: manba kodi ochiq bo'lishi tavsiya.

## 5. vTPM, virtualizatsiya, emulyator: aylanib o'tish va aniqlash

| Hujum | Qanday ishlaydi | Aniqlash / qarshi chora | Qoldiq xavf |
|---|---|---|---|
| **Software TPM emulyatori** (swtpm, IBM TPM sim) | har qanday EK/AK yaratadi, istalgan sondagi "qurilma" | EK sertifikati ishlab chiqaruvchi CA zanjiri **majburiy**; zanjirsiz EK rad yoki past ishonch (`desktop_soft`, ovoz cheklangan) | CA ro'yxati to'g'ri bo'lsa deyarli yo'q [T] |
| **Hypervisor vTPM** (Hyper-V, VMware, QEMU) | host TPM o'rniga virtual; kalit host xotirasida | EK sertifikati yo'q yoki host/bulut CA'sidan: allowlist'da yo'q => rad; `CPUID` hypervisor biti, SMBIOS ("VMware", "QEMU", "Virtual Machine") belgilar [T] | hypervisor CPUID/SMBIOS'ni yashirsa belgi yo'qoladi; asosiy himoya CA allowlist |
| **Bulut vTPM** (Azure Trusted Launch, GCP Shielded VM) | sertifikat bor (bulut CA) [F] learn.microsoft.com/en-us/azure/virtual-machines/trusted-launch | bulut CA'lar allowlist'da bo'lmaydi; bulut IP/ASN signal | **bulut CA'ni kiritmaslik kerak** |
| **PCI passthrough / fizik TPM'ni VM'ga ulash** | VM haqiqiy TPM'dan foydalanadi | tashqi ko'rinishda haqiqiy qurilma; HYPERVISOR belgisi + SMBIOS orqali signal | bitta fizik TPM = bitta reg raqami: ko'p VM bitta TPM'ni bo'lishsa baribir 1 reg (EK bir xil) => limit 5 |
| **Diskret TPM modulini almashtirish** | har modul alohida EK | har biri alohida qurilma, lekin narxi bor | bartaraf etilmaydi (iqtisodiy to'siq) |
| **TPM-relay** (haqiqiy TPM'ga tarmoq orqali ulanish, uzoq PC) | attestatsiya boshqa joydan | qiyin (TPM buyruqlari vaqtga sezgir), kanal IP/RTT signali | **bartaraf etilmaydi**, bahosi yuqori |
| `MachineGuid`/MAC/machine-id spoof | dastur | bu parametrlarga identifikatsiya tayanmaydi; faqat drift signali | yo'q |

## 6. Har kompyuterning "o'ziga xos" to'plami (composite fingerprint): tavsiya

Prinsip (mavjud registr qoidasiga mos [K] `DeviceRegistry`): **identifikatsiya KALITGA tayanadi, parametrlar qatorlariga emas.** Mijoz ixtiyoriy qatorni yubora oladi, shuning uchun parametr o'zgartirib yangi shaxs yaratib bo'lmasligi kerak. Parametrlar faqat **drift** va **xavf signali** uchun.

### 6.1. Ierarxiya

| Daraja | Ichki ID | Tarkib | Reg raqami hosil qilish |
|---|---|---|---|
| **A: `desktop_tpm`** | `ek_hash` | TPM EK public SHA-256, EK sertifikati ishlab chiqaruvchi CA zanjiri tekshirilgan, credential activation o'tgan | `fingerprint = HMAC(pepper, "reg1|desktop|ek|" + ek_hash)` |
| **B: `desktop_key`** | `key_hash` | TPM bor, EK sertifikati yo'q/tekshirilmadi; kalit TPM'da (non-migratable) | `HMAC(pepper, "reg1|desktop|key|" + key_hash)` (qayta o'rnatishda o'zgarishi mumkin, 6.3 ga qarang) |
| **C: `desktop_soft`** | `key_hash` | dasturiy kalit (TPM yo'q) yoki macOS Secure Enclave | A/B ga o'xshash; **ovoz kvotasi past** (masalan 1-2/mavsum), qo'shimcha tasdiq (panel) |

Mavjud trust darajalari: `app_attested`, `app_key`, `web_key`, `web_weak` [K]. Desktop uchun ularga mos yangi qiymatlar: `desktop_tpm` (EK zanjiri tasdiqlangan), `desktop_key`, `desktop_soft`; mavjud `vote_device_registry.channel` ga `windows|macos|linux` qo'shiladi (yoki `desktop` + `os` parametri). Kvota mavjud mexanizm bilan: trust darajasi bo'yicha qo'shimcha limit ("kichigi qo'llanadi") [K] `DeviceRegistryLimits`.

### 6.2. Muhim konstruktiv xulosa: reg raqami qayta o'rnatishda o'zgarmasligi uchun EK'ga bog'lanadi

Agar reg raqami ilova yaratgan kalitdan hosil bo'lsa, **ilovani o'chirib qayta o'rnatish yangi kalit va yangi reg beradi** (limitni nolga qaytarish teshigi). Shuning uchun A darajada fingerprint ilova kalitidan emas, **TPM EK'dan** olinadi; ilova kalitlari (AK, imzo kaliti) EK bilan credential activation orqali bog'lanadi. macOS'da shunday kuchli tayanch yo'q: Secure Enclave kaliti qayta o'rnatishda yo'qoladi, App Attest ishonchsiz; shuning uchun macOS limitni IOPlatformUUID/serial xeshi (yordamchi klaster) va server hisobi bilan qo'shimcha ushlaydi (mavjud "taxminiy moslik" klaster mexanizmiga o'xshash [K]). Bu macOS uchun **ochiq qoldiq xavf**.

### 6.3. Hard / soft parametrlar (drift)

| Guruh | Parametrlar | Drift qoidasi |
|---|---|---|
| Hard (o'zgarsa karantin yoki flag; panelda) | `smbios_uuid`, `board`, `cpu` (vendor/family/model), `disk0`, `ram_gb`, `os_family`, `tpm_manuf`, `tpm_fw` | o'zgarsa: drift yoziladi; `quarantine` rejimida qurilma bloklanadi va qo'lda ko'riladi [K] mexanizm |
| Soft (faqat jurnal) | `gpu`, `os_build`, `screen`, `tz`, `lang`, `mac_hash` | o'zgarsa yozuv, blok yo'q (noutbuk monitor, sayohat, VPN) |
| Hech qachon saqlanmaydi | hostname, foydalanuvchi nomi, fayl yo'llari, IP (faqat server tomonida jurnal), xom serial/MAC/UUID | - |

Eslatma: TPM firmware yangilanishidan keyin EK o'zgarishi mumkin [F] (tpm2-tools): bunday holda yangi reg bo'ladi va **kontingent tiklash jarayoni** (qo'llab-quvvatlash) kerak (qurilmani almashtirish: eskisini uzish + kutish, telefon qoidasiga o'xshash [M]).

### 6.4. Ro'yxatdan o'tish formati (JSON sxema, `POST /dk/v1/register/begin`)

```json
{
  "schema": "dk-reg-1",
  "platform": "windows|macos|linux",
  "arch": "x64|arm64",
  "app_version": "1.2.3",
  "install_nonce": "<16-64 belgi, [A-Za-z0-9._-]>",
  "tpm": {
    "present": true,
    "spec_version": "2.0",
    "manufacturer": "IFX",
    "fw_version_hash": "<12 hex>",
    "ek_public_der_b64": "<ochiq kalit; serverga yuboriladi, saqlanmaydi: faqat HMAC>",
    "ek_cert_chain_der_b64": ["<leaf>", "<intermediate>"],
    "ak_public_b64": "...",
    "ak_name": "..."
  },
  "enclave": { "present": false },
  "params_hashed": {
    "smbios_uuid": "<HMAC>",
    "board": "<HMAC>",
    "cpu": "<HMAC>",
    "disk0": "<HMAC>",
    "ram_gb": 16,
    "os_family": "windows-11",
    "gpu": "<HMAC>"
  },
  "signals": {
    "hypervisor_bit": false,
    "smbios_vendor_class": "oem|vm|unknown",
    "secure_boot": true,
    "remote_session": false
  }
}
```

Qoidalar:
- **Mijoz tomonida xesh:** `params_hashed` qiymatlari mijozda **mijoz-yarim xesh** (SHA-256 + ilova doimiy tuzi) bilan yuboriladi; serverda qo'shimcha **pepper** bilan HMAC qilib `param_snapshot` ga 12 hex belgi bo'lib saqlanadi (mavjud `DeviceRegistry::snapshotOf`, `rp1|name|value` [K]). Xom serial, MAC, UUID, hostname **serverga ham yetib bormaydi, saqlanmaydi**.
- **EK ochiq kaliti** server tomonida faqat HMAC (`reg1|desktop|ek|...`) ko'rinishida; EK sertifikat zanjiri tekshirib bo'lingach **tashlanadi** yoki faqat sertifikat seriyasi + CA nomi (statistika uchun) saqlanadi. EK ochiq kaliti jismoniy qurilmani yagona aniqlaydi: bu **shaxsiy ma'lumotga yaqin** (7-bo'lim).
- `signals` faqat server qaroriga va statistikaga (VM nisbati), foydalanuvchiga ko'rsatilmaydi.
- Versiyalash: `schema` maydoni; eski sxema majburan rad etilmaydi, lekin min versiya bilan (panel) yangilanishga yo'naltiriladi.

## 7. Huquqiy va maxfiylik jihatlari

| Masala | Holat |
|---|---|
| O'zbekiston "Shaxsiy ma'lumotlar to'g'risida"gi qonun (ZRU-547, 2019-07-02) | shaxsiy ma'lumot = aniq shaxsga tegishli yoki uni aniqlash imkonini beradigan axborot (4-modda); rozilik har qanday shaklda, lekin tasdiqlanadigan bo'lishi kerak (21-modda); biometrik/genetik ma'lumot O'zbekiston hududida saqlanishi shart (27-1-modda) [F] lex.uz/docs/4831939 |
| Qurilma identifikatori shaxsiy ma'lumotmi | OneID/PINFL bilan **bog'langanda** bevosita shaxsga tegishli bo'ladi: EK'dan HMAC + hisob havolasi = shaxsiy ma'lumot sifatida ishlov berish [T, yurist tasdig'i kerak]. Qonunda aniq "qurilma identifikatori" so'zi yo'q [T] |
| GDPR/ePrivacy (taqqoslash) | EDPB 2/2023: qurilma fingerprinting ePrivacy 5(3) doirasida, rozilik talab qiladi [F-doc] edpb.europa.eu/system/files/2024-10/edpb_guidelines_202302_technical_scope_art_53_eprivacy_directive_en.pdf (to'liq o'qilmagan) |
| Tavsiya | (1) o'rnatishda aniq rozilik matni (nima o'qiladi, nima uchun, qancha saqlanadi); (2) xom ma'lumot yo'q, faqat kalitli xesh; (3) saqlash O'zbekiston DM; (4) maqsad cheklangan: faqat ovoz yaxlitligi; (5) foydalanuvchi "qurilmani o'chirish" huquqi (qo'llab-quvvatlash orqali); (6) superadmin ko'rishi audit bilan (jim, ogohlantirishsiz [M] qaror) |
| Hisob bilan bog'lanish | reg raqami "ovoz siri" bilan aralashmasligi kerak: qurilma yozuvida **kim qaysi tashabbusga ovoz berganini** saqlamaslik (mavjud ovoz yozuvi ajratilgan [M]) |

## Manbalar

- Get-TpmEndorsementKeyInfo: https://learn.microsoft.com/en-us/powershell/module/trustedplatformmodule/get-tpmendorsementkeyinfo
- TPM asoslari, PCP: https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/tpm-fundamentals
- TPM tavsiyalari (Windows 11, measured boot): https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/tpm-recommendations
- tpm2_getekcertificate: https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_getekcertificate.1/
- TCG EK Credential Profile: https://trustedcomputinggroup.org/resource/tcg-ek-credential-profile-for-tpm-family-2-0/
- Azure Trusted Launch: https://learn.microsoft.com/en-us/azure/virtual-machines/trusted-launch
- Apple: Secure Enclave kalitlari https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave ; App Attest forumlari https://developer.apple.com/forums/thread/682488 , https://developer.apple.com/forums/thread/831492 ; WWDC26 https://developer.apple.com/videos/play/wwdc2026/201
- Windows 10 hayot sikli: https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro
- Keylime: https://keylime.readthedocs.io/en/latest/
- WebAuthn TPM attestation: https://www.w3.org/TR/webauthn-2/#sctn-tpm-attestation
- Qonun: https://lex.uz/docs/4831939
- Repo [K]: `src/Modules/Vote/Device/DeviceRegistry.php`, `DeviceRegistration.php`, `src/Modules/Vote/DeviceRegistryLimits.php`, `ob-docs/vote/QURILMA-SIYOSATI.md`, `ob-docs/api/mobil-firebase-qurilma.md`.

## Taxminlar

1. TPM Clear EK'ni o'zgartirmaydi (EPS'dan hosil bo'ladi), firmware yangilanishi uni o'zgartirishi mumkin: ikkinchisi tpm2-tools hujjatidan [F], birinchisi umumiy TPM bilimi [T].
2. VM/bulut vTPM EK sertifikati ishlab chiqaruvchi CA'dan bo'lmaydi: umumiy bilim [T]; Azure'da vTPM bor [F], uning sertifikatini kim imzolashi manbada topilmadi.
3. macOS'da IOPlatformUUID/serial xatti-harakati, Secure Enclave'siz Intel Mac'lar, `ioreg` buyrug'i: [T], Apple hujjati bu seansda to'liq o'qilmagan.
4. Linux DMI fayl ruxsatlari, `machine-id`, `tss` guruhi: [T].
5. Windows MachineGuid, WMI sinflari, SMBIOS jadvali: [F-doc], bu seansda alohida sahifa ochilmagan.
6. O'zbekiston kompyuter parkida TPM 2.0 / Windows 10 ulushi: ma'lumot yo'q.
7. Qonuniy izoh yurist tasdig'isiz yakuniy emas.
8. EK sertifikati qaysi ishlab chiqaruvchilarda mavjudligi (Intel PTT, AMD fTPM, Infineon, STM, Nuvoton): taxmin; PoC'da real kompyuter namunasida o'lchanishi kerak (10-20 xil model).
