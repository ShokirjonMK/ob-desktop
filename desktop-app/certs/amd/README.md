# AMD fTPM EK PKI ochiq sertifikatlari (ildiz + oraliq CA)

Manba: faqat `ftpm.amd.com` (AMD), HTTPS GET (`curl -f`, TLS tekshiruvi yoqilgan), 2026-11-28. Bular OCHIQ sertifikatlar (maxfiy qiymat yo'q).
Format: hammasi DER (`.cer`). PEM kerak bo'lsa: `openssl x509 -inform DER -in X.cer -out X.pem`.

## Fon

Dev serverda AMD kompyuter rad etilgan: `tpm_untrusted`, `issuer_not_found`. EK leaf emitenti:
`OU=Engineering, C=US, L=Santa Clara, ST=CA, O=Advanced Micro Devices, CN=PRG-GNR`.
**PRG-GNR sertifikati bu yerda YO'Q** (pastdagi "Topilmagan" bo'limiga qarang).

## AIA manzil formati (aniqlangan)

`http://ftpm.amd.com/pki/aia/<32 hex>` - `<32 hex>` = **emitent sertifikatning seriya raqami** (128 bit, katta harf).
Tasdiq: AMDTPM RSA ildiz seriyasi `264D39A2...D121` = URL nomi; AMDTPM ECC ildiz seriyasi `23452201...8FEF` = URL nomi;
TPMINTRM seriyasi `83F3AC1A...CFB6` = URL nomi. Istisno: PRG-RN (ECC) seriyasi `4A6EA09E...73BF`, URL esa `CA6EA09E...73BF`
(birinchi bayt yuqori biti farq qiladi) - ya'ni nomni seriyadan ishonchli hisoblab bo'lmaydi; **har doim leaf'ning AIA (CA Issuers) maydonidan oling.**
ID sertifikat/kalit xeshidan hosil qilinmaydi (md5/sha1/sha256 DER, SPKI, subject bo'yicha tekshirildi - mos kelmadi), shuning uchun noma'lum PRG-* larni sanab/topib bo'lmaydi.
Shu yo'lning o'zi EK leaf'larni ham beradi: `/pki/aia/<SHA-256(00002222||e||n) ning birinchi 16 bayti>` (RSA EK) yoki `00004444||X||Y` (ECC EK) - tpm2-tools #3158.
Boshqa endpointlar (sertifikatlardan): OCSP `http://ftpm.amd.com/pki/ocsp`, CRL `http://ftpm.amd.com/pki/crl` (GET -> HTTP 400, tpm2-tss #3162), CPS `https://ftpm.amd.com/pki/cps`.

## Fayllar

Umumiy subject prefiksi: `OU=Engineering, C=US, ST=CA, O=Advanced Micro Devices` (+ `L=Sunnyvale` ildiz/TPMINTRM, `L=Santa Clara` PRG-RN).

| Fayl | Rol | CN | Issuer | Kalit / imzo | Muddat | SHA-256 (DER) |
|---|---|---|---|---|---|---|
| `AMDTPM_Root_RSA_264D39A23CEB5D5B49D610044EEBD121.cer` (1168 b) | **ROOT** (self-signed) | AMDTPM | o'zi | RSA-2048 / sha256WithRSA | 2014-10-23 .. 2039-10-23 | `67bd2472a546751caca5f358a78f80727531671338960a9bcfdfbe6a34d0c6a1` |
| `AMDTPM_Root_ECC_23452201D41C5AB064032BD23F158FEF.cer` (777 b) | **ROOT** (self-signed) | AMDTPM | o'zi | ECC P-256 / ecdsa-with-SHA256 | 2016-01-01 .. 2041-01-01 | `14aac9fd58471a612afd75d8c0955daf99f091b1863702f9e0d4113faf234f9d` |
| `TPMINTRM_ICA_RSA_83F3AC1A6FBB594759712561229ACFB6.cer` (1241 b) | ICA | TPMINTRM | AMDTPM (RSA) | RSA-2048 / sha256WithRSA | 2017-02-20 .. 2042-02-20 | `cfbf3f05919b9632e7755b79a3b436d9bd1f6322d7ca38118dff236d08030622` |
| `PRG-RN_ICA_ECC_CA6EA09EB84853EC720CD9BE5AAE73BF.cer` (888 b) | ICA | PRG-RN | AMDTPM (ECC) | ECC P-256 / ecdsa-with-SHA256 | 2019-01-01 .. 2044-01-01 | `38d1c2d2597901876b731e644d6c48835a7af602bebf2f2a14a5d0ccafde2346` |

Manba URL'lar:
- RSA ildiz: https://ftpm.amd.com/pki/aia/264D39A23CEB5D5B49D610044EEBD121 (TPMINTRM AIA'sidan)
- ECC ildiz: https://ftpm.amd.com/pki/aia/23452201D41C5AB064032BD23F158FEF (PRG-RN AIA'sidan)
- TPMINTRM: https://ftpm.amd.com/pki/aia/83F3AC1A6FBB594759712561229ACFB6 (URL: github.com/Manouchehri/AMD-fTPM dagi EK leaf AIA'si)
- PRG-RN (ECC): https://ftpm.amd.com/pki/aia/CA6EA09EB84853EC720CD9BE5AAE73BF (URL: tpm2-software/tpm2-tss issue #3162 dagi EK leaf AIA'si)

Kengaytmalar / identifikatorlar:
- RSA ildiz: keyUsage critical `keyCertSign, cRLSign`; basicConstraints critical `CA:TRUE`; SKI `57:8C:54:5F:79:69:51:42:12:21:A4:A5:78:AC:DB:5F:68:2F:89:C8`; AIA faqat OCSP.
- ECC ildiz: keyUsage critical `keyCertSign, cRLSign`; basicConstraints critical `CA:TRUE`; SKI `F2:1A:D0:F8:E8:A3:06:E9:CB:CD:38:7E:86:72:63:17:DB:C1:BE:B9`; AIA faqat OCSP.
- TPMINTRM: keyUsage critical `keyCertSign`; `CA:TRUE, pathlen:0`; SKI `3C:6E:BA:92:...:34:E7`; AKI = RSA ildiz SKI.
- PRG-RN (ECC): keyUsage critical `keyCertSign, cRLSign`; `CA:TRUE, pathlen:0`; SKI `45:14:AE:70:73:58:07:F1:E4:90:07:A3:2C:5E:0E:07:13:79:FA:DA`; AKI = ECC ildiz SKI.

Diqqat: ikkala ildiz bir xil subject (`CN=AMDTPM`) ga ega, lekin kalitlari boshqa. Server zanjir qurishda issuer nomi emas, AKI/SKI (yoki imzo) bo'yicha moslashi kerak, va `desktop.ek.roots` ga **ikkala** ildiz xeshi qo'yilishi kerak.

## Zanjir tekshiruvi (openssl 3, `-x509_strict`)

```
openssl verify -CAfile root_rsa.pem root_rsa.pem          -> OK  (self-signed)
openssl verify -CAfile root_ecc.pem root_ecc.pem          -> OK  (self-signed)
openssl verify -x509_strict -CAfile root_rsa.pem tpmintrm.pem -> OK
openssl verify -x509_strict -CAfile root_ecc.pem prg-rn.pem   -> OK
openssl verify -CAfile root_rsa.pem prg-rn.pem            -> XATO (kutilgan: boshqa ildiz)
openssl verify -CAfile root_ecc.pem tpmintrm.pem          -> XATO (kutilgan: boshqa ildiz)
```

## Qamrov

Qamralgan:
- AMDTPM RSA va ECC ildizlari (topilgan barcha ICA'lar shu ikkalasidan biriga boradi; PRG-GNR ham shularga borishi kutiladi, lekin uning sertifikatisiz bu tasdiqlanmagan).
- TPMINTRM (eski/umumiy RSA ICA, 2017).
- PRG-RN, ECC varianti (Renoir/Cezanne davri Ryzen; 5600X da kuzatilgan).

**Topilmagan** (ochiq manbada AIA ID e'lon qilinmagan, ID'ni hisoblab bo'lmaydi):
- **PRG-GNR** (dev serverda rad etilgan qurilma emitenti) - URL topilmadi; `ftpm.amd.com/pki/aia/PRG-GNR` kabi taxminlar -> HTTP 400.
- PRG-RN ning RSA varianti (`AMD-fTPM-RSA-ICA-RNFamily`, SKI `52fb59e2...751e`, call4cloud.nl da tilga olingan) - URL noma'lum.
- PRG-SSP, PRG-CZN, PRG-RMB, PRG-PHX va boshqa PRG-* oilalari - URL noma'lum.

Tavsiya (PRG-GNR va boshqalar uchun): server `aia_fetch` ni yoqing va `desktop.ek.fetch_hosts` ga `ftpm.amd.com` ni qo'shing - server leaf'ning AIA (CA Issuers) URL'idan oraliq CA'ni o'zi yuklaydi, so'ng uni shu yerdagi ildizlardan biriga (AKI/SKI bo'yicha) tekshiradi. Faqat ildizlar statik ishonch langari bo'lsin. Muqobil: rad etilgan AMD qurilmadan EK leaf'ni olib (`certutil`/TBS orqali), uning AIA URL'idan PRG-GNR ni qo'lda yuklab, shu papkaga qo'shish.

## Ishga tushirishdan oldin

Ildiz fingerprint'lari faqat `ftpm.amd.com` ning o'z TLS kanali orqali olingan; AMD tomonidan e'lon qilingan mustaqil fingerprint ro'yxati topilmadi (AMD rasmiy hujjatida bu PKI tavsiflanmagan, URL formatlari ham hamjamiyat manbalaridan). Prod `desktop.ek.roots` ga qo'yishdan oldin fingerprint'larni ikkinchi kanal orqali solishtiring (masalan, boshqa tarmoqdan qayta yuklab, yoki Windows `certutil`/Microsoft AIK servisi orqali haqiqiy AMD qurilma zanjiri bilan).

Hamjamiyat manbalari (URL'larni topish uchun ishlatildi, sertifikatlarning o'zi faqat ftpm.amd.com dan):
- https://github.com/tpm2-software/tpm2-tss/issues/3162
- https://github.com/tpm2-software/tpm2-tools/issues/3158
- https://github.com/Manouchehri/AMD-fTPM
- https://call4cloud.nl/2021/11/the-pursuit-of-happy-uhhh-tpm-amd-happyness-part-3/

## Server holati (2026-11-28)

AMD ildizlari (`AMDTPM_Root_ECC`, `AMDTPM_Root_RSA`) server `desktop.ek.roots` ga, ma'lum oraliqlar (`PRG-RN_ICA_ECC`, `TPMINTRM_ICA_RSA`) `desktop.ek.intermediates` ga qo'shildi. DEV'da `aia_fetch` yoqilgan va `desktop.ek.fetch_hosts` ga `ftpm.amd.com` qo'shilgan: URL'i topilmagan oilalar (masalan PRG-GNR) uchun server oraliq CA'ni leaf'ning AIA havolasidan o'zi yuklaydi. Prod'da `aia_fetch` ni yoqishdan oldin har oila uchun oraliq CA'ni oldindan yuklab hovuzga qo'shish afzal (tarmoqqa bog'liqlik va kechikish yo'q).
