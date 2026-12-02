# INVENTORY: dk-inv-1, normalizatsiya, fingerprint, drift (protokol v1)

Sana: 2026-11-26. Holat: **v1 qoralama, normativ**. Sxema: `schemas/inventory.json`. Vektorlar: `test-vectors/normalization.json`, `fingerprint.json`, `drift.json`. Bajariladigan ta'rif: `tools/gen_vectors.mjs` (`toWire`, `COMPONENTS`, `fingerprint`, `classifyDrift`), mustaqil tekshiruvchi `tools/check_vectors.py`.

## 1. Tamoyil

1. **Identifikatsiya = TPM EK** (CRYPTO.md §7). Inventar **hech qachon** identifikatsiya emas: u mijozda yig'iladi va soxtalashtirilishi mumkin (07 A.4, F.6). Inventarning vazifasi: **drift** (o'zgarish) va **signal** (VM, masofaviy sessiya), hamda **klon** gumonini topish.
2. Inventar har doim TPM bilan bog'lanadi: ro'yxatda quote'ning qualifyingData'si inventar xeshini o'z ichiga oladi (CRYPTO.md §6.5); keyingi hisobotlar DSK bilan imzolangan so'rovda.
3. Server **allowlist** qiladi: sxemada yo'q maydon = rad (`inventory_invalid`). X-sinf ma'lumot uchun maydon umuman yo'q.
4. Server mijoz hisoblagan fingerprint'ni **qayta hisoblaydi**; farq = `inventory_fp_mismatch` (implementatsiya xatosi yoki soxta mijoz).

## 2. Maydon sinflari (07 C.1)

| Sinf | Qoida | Simda |
|---|---|---|
| **R** (xom) | model darajasidagi, shaxsni yolg'iz aniqlamaydigan qiymat | display-normallashtirilgan satr (§4.2), son, bool, enum |
| **H** (xesh) | seriya, UUID, MAC, mashina ID | `<nom>_h` = mijoz xeshi `H(path, type, raw)` (§4.4) yoki `null`. Serverda yana HMAC (§4.5) |
| **E** (shifrlangan) | V2 varianti (xom seriyani shifrlab saqlash) | **v1 da yo'q** (`desktop.inventory.raw_serials = off`); maydon nomlari v2 uchun band |
| **X** (hech qachon) | hostname, foydalanuvchi nomi, fayl yo'llari, Wi-Fi SSID, shlyuz, DNS, dasturlar ro'yxati, brauzer tarixi, ekran tasviri | maydoni yo'q; kelsa rad |
| **IP** | ichki IP: R (xom, qisqa saqlanadi); chiqish (public) IP'ni **ilova yubormaydi**, server o'zi ko'radi | `network.lan[]` |

V1 tanlangan (07 G.1 tavsiyasi): panelda "qaysi disk almashdi" emas, "disk komponenti o'zgardi" ko'rinadi.

## 3. dk-inv-1 maydonlari

Majburiy bo'limlar: `schema`, `collected_at`, `platform`, `tpm`, `firmware`, `system`, `board`, `cpu`, `storage`, `virt`. Ixtiyoriy (panel `desktop.inventory.*` yoqsa yig'iladi va yuboriladi): `gpu`, `ram`, `network` (`lan` alohida kalit), `displays`, `peripherals`, `ids`. Bo'lim yoqilgan, lekin o'qib bo'lmadi: bo'lim yuboriladi, maydon `null` (yoki ro'yxat bo'sh). Bo'lim o'chirilgan: kalit **umuman yo'q** (komponent "absent").

| Maydon | Sinf | Windows (faqat o'qish) | Linux | Izoh |
|---|---|---|---|---|
| `platform.os`, `arch` | R enum | `RtlGetVersion`, `GetNativeSystemInfo`, `IsWow64Process2` | `uname -m` | `windows/linux/macos`, `x64/arm64` |
| `platform.os_name`, `os_version`, `os_build`, `kernel` | R | `RtlGetVersion` + `UBR` registr | `/etc/os-release`, `uname -r` | Windows: `os_version = 10.0.<build>`, `os_build = <build>.<UBR>` |
| `platform.distro_id`, `distro_version` | R | yo'q | `/etc/os-release` `ID`, `VERSION_ID` (Kali: `kali-rolling` -> `kali`, `rolling` ham ruxsat) | OS allowlist (PANEL) shu bo'yicha |
| `platform.distro_id_like` | R (ixtiyoriy) | yo'q | `/etc/os-release` `ID_LIKE` (masalan Rocky/Alma: `rhel centos fedora`) | server noma'lum `ID` ni `ID_LIKE` ning panelda bor birinchi so'zi bilan moslaydi (Rocky 9 -> `rhel:9`); fingerprint komponenti emas |
| `tpm.present`, `spec`, `kind` | R | TBS `Tbsi_GetDeviceInfo`, `Get-Tpm` | `/sys/class/tpm/tpm0/tpm_version_major` | `kind`: `discrete/firmware/virtual/unknown` |
| `tpm.manufacturer` | R | `TPM2_GetCapability(TPM_PT_MANUFACTURER)` -> 4 ASCII | `tpm2_getcap properties-fixed` | `IFX`, `INTC`, `AMD`, `NTC`, `STM`... (NUL olib tashlanadi) |
| `tpm.vendor_string`, `fw_version` | R | `TPM_PT_VENDOR_STRING_1..4`, `TPM_PT_FIRMWARE_VERSION_1/2` | shu | |
| `firmware.vendor`, `version`, `date` | R | WMI `Win32_BIOS` / SMBIOS type 0 | `/sys/class/dmi/id/bios_*` | `date` = `YYYY-MM-DD` |
| `firmware.uefi`, `secure_boot` | R | `GetFirmwareType`, `Confirm-SecureBootUEFI` (registr `SecureBoot\State`) | `/sys/firmware/efi`, efivar `SecureBoot-8be4...` | |
| `firmware.smbios_uuid_h` | H uuid | `Win32_ComputerSystemProduct.UUID` / SMBIOS type 1 | `/sys/class/dmi/id/product_uuid` (root) | SMBIOS >= 2.6 matn shakli ikkala OS da bir xil [T] |
| `system.manufacturer`, `product`, `family`, `chassis` | R | SMBIOS type 1/3 | `sys_vendor`, `product_name`, `product_family`, `chassis_type` | |
| `system.serial_h` | H serial | SMBIOS type 1 `SerialNumber` | `product_serial` (root) | |
| `board.vendor`, `product`, `version` | R | `Win32_BaseBoard` | `board_vendor`, `board_name`, `board_version` | |
| `board.serial_h` | H serial | `Win32_BaseBoard.SerialNumber` | `board_serial` (root) | |
| `cpu[]` | R + H | CPUID leaf 0/1/0x80000002-4; ARM64: registr `CentralProcessor\0` | `/proc/cpuinfo`, CPUID | `family`, `model_id`, `stepping` = CPUID qiymatlari (ARM64: MIDR maydonlari) |
| `cpu[].id_h` | H serial | `Win32_Processor.ProcessorId` | yo'q (`null`) | **unikal emas** (protsessor imzosi + flaglar): faqat drift uchun |
| `gpu[]` | R + H | DXGI `DXGI_ADAPTER_DESC1` (`VendorId`, `DeviceId`, `SubSysId`, `DedicatedVideoMemory`) | `/sys/class/drm/card*/device/{vendor,device,subsystem_*}` | hex kichik harf, `0x` siz; dasturiy adapterlar (Microsoft Basic Render) yuborilmaydi |
| `ram.total_mb` | R | `GlobalMemoryStatusEx` | `/proc/meminfo` | |
| `ram.modules[]` | R + H | `Win32_PhysicalMemory` | `/sys/firmware/dmi/entries/17-*` (root) | root'siz o'qilmasa `modules` kaliti yo'q |
| `storage[]` | R + H | `IOCTL_STORAGE_QUERY_PROPERTY`, `Get-PhysicalDisk` | `/sys/block/*/device/{model,serial,wwid}`, `/sys/class/nvme/*` | **aynan bitta** `system: true` (OS turgan disk) |
| `network.adapters[]` | R + H | `GetAdaptersAddresses`; doimiy MAC `OID_802_3_PERMANENT_ADDRESS` | `/sys/class/net/*/address`, `ethtool -P` | virtual adapter (`/sys/class/net/<if>/device` yo'q) `virtual: true` |
| `network.lan[]` | IP (R) | `GetAdaptersAddresses` `FirstUnicastAddress` | `ip -j addr` | faqat ichki diapazonlar (sxema izohi); shlyuz/DNS/SSID **TAQIQ** |
| `displays[]` | R + H | EDID (registr `Enum\DISPLAY\...\EDID`) | `/sys/class/drm/card*-*/edid` | `manufacturer` = 3 harfli PNP, `product_code` = 4 hex |
| `peripherals[]` | R + H | SetupAPI / `Win32_PnPEntity` (VID/PID) | `/sys/bus/usb/devices/*` | marketing nomi yuborilmaydi (07 C.5) |
| `virt.*` | R | CPUID leaf 1 ECX[31], leaf 0x40000000; `SM_REMOTESESSION` | `systemd-detect-virt`, `/proc/1/cgroup`, WSL belgisi | |
| `virt.hv_root_partition` (2026-11-27; 2026-12-01 dan har doim yuboriladi, noma'lum = `false`; `hypervisor_vendor` ham har doim, bo'sh = `""`; server yo'q/null ni mehmon VM deb hisoblaydi) | R | `NtQuerySystemInformation(SystemHypervisorDetailInformation)`: leaf 0x40000000 maks. barg >= 0x40000003 va leaf 0x40000003 EBX bit0 (`CreatePartitions`); `hypervisor_vendor` = leaf 0x40000000 vendor (`Microsoft Hv`) | (v1 da yo'q) | `true` = Hyper-V **host/root** partition (VBS/Hyper-V/WSL2 yoqilgan jismoniy kompyuter): `hypervisor_bit = 1` bo'lsa ham mehmon VM emas. Signal (`virt` komponenti formulasiga kirmaydi, fingerprint o'zgarmaydi); server `desktop.vm.policy` da `hypervisor_bit && !hv_root_partition` (+ SMBIOS `system.manufacturer/product`, `vm_vendor_class`) bo'yicha qaror qiladi |
| `ids.machine_guid_h` | H uuid | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` | yo'q | |
| `ids.machine_id_h` | H hexid | yo'q | `/etc/machine-id` | |

Hajm: kanonik inventar <= `desktop.inventory.max_bytes` (64 KiB). Linux'da DMI seriyalar root talab qiladi. **v1 Linux ilovasi foydalanuvchi sessiyasida ishlaydi (root xizmati emas)**, shuning uchun root talab qiladigan maydonlar (`firmware.smbios_uuid_h`, `system.serial_h`, `board.serial_h`, `ram.modules`) Linux'da doimiy `null` / yo'q keladi (§8.1); Windows'da xizmat `LocalSystem` (07 B.3). macOS: v1 da inventar manbalari belgilanmagan (07 A.2 asos), chunki `apple_se` qabul qilinmaydi.

## 4. Normalizatsiya

### 4.1. Bo'shliq sinfi

"Bo'shliq sinfi" = U+0000..U+0020, U+007F..U+00A0, U+1680, U+2000..U+200A, U+2028, U+2029, U+202F, U+205F, U+3000, U+FEFF (C0, DEL, C1 va Unicode bo'shliqlari). Kod nuqtalari bo'yicha ishlanadi.

### 4.2. Display shakli `N_disp(raw)` (R maydonlar simda)

Bo'shliq sinfidagi har bir ketma-ketlik bitta U+0020 ga aylanadi, bosh va oxirdagi bo'shliq olib tashlanadi. Katta-kichik harf saqlanadi. **Unicode normalizatsiyasi (NFC) qilinmaydi.** Agar `N_text(raw) = null` bo'lsa simda `null`.

### 4.3. Solishtirish shakllari

| Funksiya | Qoida | `null` qachon |
|---|---|---|
| `N_text(raw)` | `N_disp`, keyin **faqat ASCII** `a-z` -> `A-Z` | bo'sh; yoki natija `invalid_values` ro'yxatida (`normalization.json`, 57 qiymat: `TO BE FILLED BY O.E.M.`, `DEFAULT STRING`, `SYSTEM SERIAL NUMBER`, `N/A`, `0`, `123456789`...) |
| `N_serial(raw)` | `N_text`; `core` = ` -._:/` olib tashlangan | `N_text` null; `core` uzunligi (kod nuqtada) < 3; `core` bir xil belgidan iborat (`00000000`, `FFFF`, `....`) |
| `N_uuid(raw)` | `N_text`; bosh `{` va oxirgi `}` olib tashlanadi, `-` olib tashlanadi; 32 hex -> `8-4-4-4-12` | 32 hex emas; hammasi `0` yoki `F`; `bogus_uuids` ro'yxatida (`03000200-0400-0500-0006-000700080009` va b.) |
| `N_mac(raw)` | `N_text`; `- : .` va bo'shliq olib tashlanadi; 12 hex | 12 hex emas; hammasi `0` yoki `F` |
| `N_hexid(raw)` | `N_text`; 32 hex | 32 hex emas; hammasi `0` |

Ro'yxatlar (`invalid_values`, `bogus_uuids`) **protokol versiyasining bir qismi**: o'zgarsa fingerprint o'zgaradi, shuning uchun ular panelda emas; yangilash = `ob-dk-h2` / `fp.v2` (README §versiyalash).

### 4.4. Mijoz xeshi `H` (H-sinf)

```
H(path, type, raw) = hex(SHA-256(UTF8("ob-dk-h1|" + path + "|" + N_type(raw))))     ;  N_type(raw) = null  =>  H = null
```

`path` qat'iy: `firmware.smbios_uuid` (uuid), `system.serial`, `board.serial`, `cpu.id`, `gpu.serial`, `ram.modules.serial`, `storage.serial`, `storage.wwn`, `displays.serial`, `peripherals.serial` (serial), `network.adapters.mac`, `network.adapters.perm_mac` (mac), `ids.machine_guid` (uuid), `ids.machine_id` (hexid). Ro'yxat elementlarida indeks yo'q.

### 4.5. HMAC kaliti qayerda

Mijoz xeshi **kalitsiz** (domen ajratilgan SHA-256): shu sababli bir xil seriya turli qurilmalarda bir xil xesh beradi va server **klonni** ko'radi. Past entropiyali seriyalarni brute-force qilish mumkinligi sababli serverda saqlashdan oldin **server kaliti bilan HMAC** qilinadi: komponent digestlari `DeviceRegistry::snapshotOf` orqali `HMAC(K_device, "rp1|" + name + "|" + digest)` (12 hex) bo'lib `param_snapshot` ga yoziladi; to'liq inventar tarixi (V1) ham H maydonlarini `HMAC(K_inv, value)` qilib saqlaydi (`K_inv` = `Encrypter::hmac(..., 'desktop-inventory')`). **HMAC kaliti faqat serverda**, ilovada hech qanday sir yo'q.

## 5. Komponentlar

### 5.1. Ro'yxat va standart sinf

| Komponent | Proyeksiya (simdagi maydonlardan) | Standart |
|---|---|---|
| `manufacturer` | `[T(system.manufacturer)]` | **hard** |
| `model` | `[T(system.product)]` | **hard** |
| `board` | `[T(board.vendor), T(board.product), board.serial_h]` | **hard** |
| `serial` | `[firmware.smbios_uuid_h, system.serial_h]` | **hard** |
| `cpu` | har CPU: `[T(vendor), T(model), family, model_id, stepping, cores, threads, id_h]`, saralangan | **hard** |
| `os` | `[platform.os, platform.arch]` | **hard** |
| `tpm_mfr` | `[T(tpm.manufacturer), tpm.kind]` | **hard** |
| `sysdisk` | `system: true` disk: `[T(model), serial_h, type]`; aynan bitta bo'lmasa absent | **hard** |
| `ram` | `[total_mb, modules yo'q bo'lsa null, aks holda har modul [T(slot), T(manufacturer), T(part), size_mb, serial_h] saralangan]` | soft |
| `gpu` | har GPU: `[vendor_id, device_id, subsys_id, serial_h]`, saralangan | soft |
| `disk` | `system != true` va `type != usb` disklar: `[T(model), serial_h, type, size_gb]`, saralangan | soft |
| `screen` | har ekran: `[T(manufacturer), T(product_code), serial_h, internal]`, saralangan | soft |
| `usb` | har qurilma: `[bus, vid, pid, serial_h]`, saralangan | soft |
| `net` | `virtual != true` adapterlar: `[kind, perm_mac_h ?? mac_h]`, saralangan | soft |
| `bios` | `[T(firmware.vendor), T(firmware.version), T(firmware.date)]` | soft |
| `os_build` | `[T(platform.os_version), T(platform.os_build)]` | soft |
| `tpm_fw` | `[T(tpm.fw_version)]` | soft |
| `lan` | har manzil: `[prefix]`; IPv4 -> `a.b.c.0/24`; IPv6 -> birinchi 4 guruh (bosh nollarsiz, kichik hex) + `::/64`; noto'g'ri -> `null` | signal |
| `virt` | `[hypervisor_bit, T(hypervisor_vendor), vm_vendor_class, container, wsl, emulation]` | signal |
| `remote` | `[virt.remote_session]` | signal |
| `machine_id` | `[ids.machine_guid_h, ids.machine_id_h]` | signal |
| `secure_boot` | `[firmware.uefi, firmware.secure_boot]` | signal |

`T(x) = N_text(x)`. Yo'q maydon = `null`. Hard/soft ro'yxatlari PANELDA (`vote.registry.hard.desktop`, `desktop.drift.soft`); ikkalasida ham bo'lmagan komponent = signal. Komponent nomlari `^[a-z_]{1,16}$` (mavjud `snapshotOf` cheklovi).

### 5.2. Absent qoidasi

- Bo'lim kaliti yo'q (yig'ilmagan / panelda o'chiq) -> komponent **absent** (`null`).
- Skalyar proyeksiyada hamma element `null` -> absent.
- Ro'yxat bo'limi bor, lekin bo'sh (`peripherals: []`) -> **mavjud**, proyeksiya `[]`.
- `serial` ikki bo'limdan: ikkalasi ham null/yo'q -> absent.

### 5.3. Saralash

Ro'yxat elementlari (har biri massiv) **OB-CJ1 kanonik matnining baytlari** bo'yicha o'sish tartibida saralanadi; takrorlar saqlanadi.

## 6. Fingerprint

```
cd[name] = proj = null ? null : hex(SHA-256(M("ob.dk.fp.v1", {"c": name, "v": proj})))
fp_all   = hex(SHA-256(M("ob.dk.fp.v1", {"c": "_all",  "v": [[name, cd[name]] for name in ALL  sorted]})))
fp_hard  = hex(SHA-256(M("ob.dk.fp.v1", {"c": "_hard", "v": [[name, cd[name]] for name in HARD sorted]})))   // HARD = panel ro'yxati; faqat server
```

- Ilova `fp = {"v": 1, "components": {...22 ta...}, "all": fp_all}` yuboradi (ro'yxat, inventar hisoboti); `hb` va vote intent'da `fp_all`.
- `fp_hard` panel ro'yxatiga bog'liq: uni **faqat server** hisoblaydi (vektorlarda standart ro'yxat bilan).
- EK komponent emas: shuning uchun bir xil apparatda TPM almashtirilsa `fp_hard` o'zgarmaydi -> klon/EK almashtirish aniqlanadi (§7.3).

Vektorlar (`fingerprint.json`, 7 holat): Win11 Intel+Infineon (to'liq), Win10 AMD fTPM (yaroqsiz qiymatlar bilan to'la), Ubuntu 24.04 Nuvoton (root'siz, RAM modullari yo'q), RAM+GPU yangilanishi, anakart almashtirish, tizim diski yo'qolishi, Kali QEMU VM. Har holatda: `raw` -> `wire` -> `projections` -> `components` -> `fp_all`, `fp_hard`.

## 7. Drift

### 7.1. Tasnif algoritmi (server)

Kirish: oldingi qabul qilingan `old` va yangi `new` komponent digestlari, siyosat (`hard`, `soft`, `hard_missing`, `hard_action`, `soft_burst`, `prior_soft_24h`).

```
for name in sorted(keys(old) ∪ keys(new)):
    o, n = old[name], new[name]            // yo'q = null
    if o == n: continue
    if name in hard:
        if o != null and n != null: HARD += name
        elif o != null and n == null: (hard_missing == "soft" ? SOFT : HARD) += name    // standart: hard
        else: SOFT += name                                                              // paydo bo'ldi
    elif name in soft: SOFT += name
    else: SIGNAL += name
verdict =
    HARD  non-empty -> hard_action ("quarantine" standart | "flag"),           reason hard_drift
    SOFT  non-empty -> prior_soft_24h + |SOFT| > soft_burst (soft_burst > 0) ? "quarantine" (soft_burst) : "flag" (soft_drift)
    SIGNAL non-empty -> "note"
    else -> "none"
```

Vektorlar: `drift.json` (9 holat, standart va maxsus siyosatlar).

### 7.2. Harakatlar

| Verdict | Server qiladi | Ilova va sayt |
|---|---|---|
| `quarantine` | `DeviceRegistry::setStatus(QUARANTINED, "auto: <reason>: <komponentlar>", "system")`, jurnal, kritik hodisa; ochiq offer/path bekor; WS `revoke` (`reason: quarantined`) va yopish `4030` | ilova `QUARANTINED` holati; sayt `DESKTOP_QUARANTINED`; ovoz yo'q; karantindan oldingi ovozlar alohida belgilanadi (07 C.4) |
| `flag` | jurnal `soft_change` (mavjud `DeviceRegistry::softChange` uslubi), `drift_count` emas | hech narsa |
| `note` | signal jurnali (xavf bahosi) | hech narsa |

Asos (`old`) qachon yangilanadi: `flag`/`note` dan keyin yangi digestlar asos bo'ladi (soft o'zgarish qayta-qayta flag bermaydi); `quarantine` da asos **o'zgarmaydi** (xodim ko'rib chiqadi; qayta faollashtirishda yangi asos qabul qilinadi).

### 7.3. Klon va EK almashtirish

Server `fp_hard` ni (HMAC qilib) indekslaydi. Yangi `device_id` (yangi EK) ro'yxatdan o'tganda uning `fp_hard` boshqa EK'li `active` qurilmaniki bilan bir xil bo'lsa: `device_clone_suspect` -> panel `desktop.drift.clone_action` (standart `quarantine_both`: ikkala qurilma karantin). Bu "TPM almashtirildi / VM klonlandi / bitta anakart, bir nechta diskret TPM" holatlarini ushlaydi.

### 7.4. Registr bilan integratsiya

- `DeviceRegistry::register('desktop', ek_hash, AK_SPKI_b64, 'desktop_attested', params = cd)` (`cd` 64 hex digestlar, `null` lar tashlab yuboriladi): yangi qurilma uchun qator va `param_snapshot` (HMAC) yaratadi, ma'lum qurilma uchun `last_seen`.
- Mavjud `register()` ichidagi drift `vote.registry.drift_action` (global, standart `flag`) ga bog'liq va "yo'qolgan = drift emas" qoidasini qo'llaydi. Desktop moduli §7.1 ni **o'zi** bajaradi va karantinni `setStatus` bilan qo'yadi; `register()` ning o'z drift jurnali ikkinchi yozuv sifatida qoladi (zarari yo'q).
- `vote.registry.hard.desktop` standarti (hozir `manufacturer, model, board, cpu, serial, os`) `board, cpu, manufacturer, model, os, serial, sysdisk, tpm_mfr` ga yangilanishi kerak (kod o'zgarishi, bu spetsifikatsiya doirasidan tashqari).

## 8. Yig'ish va yuborish qoidalari

| Qachon | Nima |
|---|---|
| Ro'yxat (`register/begin`) | to'liq inventar + `fp` |
| Har ishga tushish va har `desktop.inventory.interval` (24 soat) | `POST /inventory` (`seq` +1) |
| `inventory_request` freymi | darhol `POST /inventory` |
| Mahalliy o'zgarish aniqlansa (USB/ekran ulanishi) | `fp_all` keyingi `hb` da yangi; server farqni ko'rsa `inventory_request` |
| Ovoz intent'i | `fp_all` intent ichida; server oxirgi qabul qilingan inventar `fp_all` bilan solishtiradi: farq -> avval `POST /inventory` talab qilinadi (`offer_mismatch`, `details.reason = inventory_stale`) |

`seq` qurilma bo'yicha qat'iy o'sadi (takror/eski `seq` = `nonce_replayed`). Server inventarga o'zi qo'shadi: chiqish IP, ASN, mamlakat, qabul vaqti (simda emas).

### 8.1. Linux: root'siz yig'ish (2026-11-26 qo'shildi, normativ)

1. Ilova bir qurilmada inventarni **har doim bir xil rejimda** yig'adi (v1 Linux: foydalanuvchi sessiyasi, root'siz). Root talab qiladigan maydonlar `null` (H-sinf) yoki kalit yo'q (`ram.modules`) bo'ladi; bu holat **drift emas**: §7.1 algoritmi ikkala tomonda `null` ni teng deb biladi.
2. Natijada Linux'da `serial` komponenti odatda **absent**, `board` = `[vendor, product, null]`, `ram` = `[total_mb, null]`. Hard ro'yxat baribir ishlaydi (manufacturer, model, board, cpu, os, sysdisk, tpm_mfr); qurilma **identifikatsiyasi faqat TPM EK** (CRYPTO §7), seriyalarga tayanmaydi.
3. Rejim o'zgarsa (keyinroq root xizmati bilan ishga tushirilsa) seriya **paydo bo'lishi** = soft (algoritmning "paydo bo'ldi" qoidasi), qaytib **yo'qolishi** = `desktop.drift.hard_missing` (standart `hard` -> karantin). Shuning uchun ilova rejimni o'zgartirmaydi; o'zgartirish kerak bo'lsa qayta ro'yxat (`register/begin`) yangi asos beradi.
4. Klon tekshiruvi (§7.3) Linux'da seriyasiz `fp_hard` bilan ishlaydi: bir xil model/CPU/diskli ikki kompyuter (masalan sinf xonasi) ehtimoliy to'qnashuvi sysdisk `serial_h` (root'siz o'qiladi: `/sys/block/*/device/serial` yoki NVMe) bilan ajratiladi; disk seriyasi ham `null` bo'lsa server `desktop.drift.clone_action` ni qo'llaydi - PoC'da o'lchanadi [T].

## 9. Saqlash muddatlari

Paneldan (`desktop.retention.*`, PANEL-SETTINGS.md): xom ichki IP 30 kun (keyin `/24` prefiks + xesh), chiqish IP/ASN jurnali 365 kun, inventar tarixi 730 kun, yuklash reyestri 730 kun. Registr qatori va uning jurnali o'zgarmas (mavjud trigger qoidasi).

## Manbalar

- `desktop-app/docs/07` (A, C bo'limlari), `02` §6; `src/Modules/Vote/Device/DeviceRegistry.php` (`snapshotOf`, `drift`, `softChange`, `HARD_DESKTOP`, `SOFT`), `src/Modules/Vote/DeviceRegistryLimits.php`; Rust qoralamasi `desktop-app/crates/ob-core/src/{inventory,drift,hash,sensitive}.rs` (sinflar va drift g'oyasi olindi; xesh prefiksi `ob-dk-h1`, `lowercase` o'rniga ASCII upper, komponent ro'yxati va absent qoidasi shu hujjatda qat'iylandi).
