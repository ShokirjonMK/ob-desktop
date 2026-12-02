# Intel OnDie CA ochiq sertifikatlari (Intel PTT EK zanjiri)

Manba: faqat `tsci.intel.com` (Intel), HTTPS GET, 2026-11-26. Bular OCHIQ sertifikatlar (maxfiy qiymat yo'q).
URL'lar sertifikatlarning o'zidagi AIA/CRL maydonlaridan olingan.

| Fayl | Subject | Issuer | Muddat | SHA-256 (DER) |
|---|---|---|---|---|
| `OnDie_CA_RootCA_Certificate.cer` (702 bayt) | `C=US, ST=CA, L=Santa Clara, O=Intel Corporation, OU=OnDie CA Root Cert Signing, CN=www.intel.com` | o'zi (self-signed) | 2019-04-03 .. 2049-12-31 | `beb40bb7507b33967226aa80e084749fbb6593893c642e818d682e9a8d07fc24` |
| `ODCA_CA2_CSME_Intermediate.cer` (807 bayt) | `OU=ODCA CA2 CSME Intermediate CA, CN=www.intel.com` | OnDie CA Root | 2020-03-04 .. 2049-12-31 | `c001df02b31a60a2b37130365956400a2afcfd147e8552fd7ea3f17f2ab0d457` |

Ikkalasi ECDSA P-384 (secp384r1), imzo ecdsa-with-SHA384. Intermediate: `CA:TRUE`, keyCertSign+cRLSign, AKI/SKI: `01:C0:5C:C8:...:6E:E1`.
Root SKI: `B4:58:C9:F6:E4:08:40:A3:F2:58:C8:39:78:6E:AE:8E:0A:8D:9C:38`.

URL'lar:
- https://tsci.intel.com/content/OnDieCA/certs/OnDie_CA_RootCA_Certificate.cer
- https://tsci.intel.com/content/OnDieCA/certs/ODCA_CA2_CSME_Intermediate.cer (AIA: root)
- CRL (indirect, intermediate imzosi): https://tsci.intel.com/content/OnDieCA/crls/ODCA_CA2_CSME_Indirect.crl (nextUpdate 2027-01-01, bekor qilinganlar yo'q)

## Tekshiruv (openssl)

```
openssl verify -CAfile root.pem int.pem                        -> OK   (intermediate -> root)
openssl verify -CAfile root.pem -untrusted int.pem leaf.pem    -> XATO: unable to get local issuer certificate
```

Ildiz haqiqiyligi: subject `OU=OnDie CA Root Cert Signing, O=Intel Corporation, CN=www.intel.com`, intel.com'ning o'z TLS (tsci.intel.com) orqali olingan; mustaqil tasdiq uchun fingerprint'ni Intel hujjati (Intel OnDie CA / PTT EK sertifikat hujjatlari) bilan solishtiring (bu sessiyada Intel'ning ildiz fingerprint'i ikkinchi manbadan tasdiqlanmadi).

## TO'LIQ ZANJIR (2026-11-27): TPM NV'dan + Intel tsci

Oldingi "topilmagan halqa" topildi: **Intel PTT oraliq sertifikatlari TPM NV'ning o'zida** (TBS orqali standart foydalanuvchi o'qiydi, xom `NV_ReadPublic` + `NV_Read`, indeks o'zi avtorizatsiya, bo'sh parol):
`0x01C00100` (2048 bayt) + `0x01C00101` (123 bayt) = 3 ta DER ketma-ket: ROM CA (807), SVN 01 Kernel CA (676), SVN 01 PTT CA (688; 0x01C00100 oxirida kesilib 0x01C00101 da davom etadi). ROM CA'ning AIA'si yetishmagan oxirgi halqani ko'rsatdi: `https://tsci.intel.com/content/OnDieCA/certs/MTP_00003145_ODCA_CA2.cer`.

Zanjir (leaf yuqoridan pastga, hammasi `openssl verify` bilan tekshirildi: **OK**, ildiz = Intel OnDie CA Root):

| # | Subject | SHA-256 (DER) | Fayl |
|---|---|---|---|
| 0 | EK leaf (qurilmaga xos, repoga kirmaydi) | `9c0d5169edf6ab4af37004acf63ce40a910e98787075bf9e211c11d4d0491a9d` | `../local/ek-leaf.cer` |
| 1 | ODCA 2 CSME MTP PCH SVN 01 PTT   CA (SKI 3088FF89...) | `46413cd39b5438f224771a00a4cf87f0b6b03d08322728ff8be2012fbd90c464` | `TPM_NV_ODCA_2_CSME_MTP_PCH_SVN_01_PTT_CA.cer` |
| 2 | ODCA 2 CSME MTP PCH SVN 01 Kernel CA | `175f5643d8a2acec0ab43e40243c366d6b6daa2bf0c029e822f926b1fdbb1bb2` | `TPM_NV_ODCA_2_CSME_MTP_PCH_SVN_01_Kernel_CA.cer` |
| 3 | ODCA 2 CSME MTP PCH ROM CA | `f1d90cbfb7d09493ca0f21cec1ca0b0f3984ef6b6aa225d9649823ce61499dc0` | `TPM_NV_ODCA_2_CSME_MTP_PCH_ROM_CA.cer` |
| 4 | OU=ODCA 2 CSME P_MTP PCH 00003145 Issuing CA | `28556f26645b156f41aa1e38905a0dd52ce9c70653f3c271eeb23bcab6570634` | `MTP_00003145_ODCA_CA2.cer` (tsci.intel.com) |
| 5 | OU=ODCA CA2 CSME Intermediate CA | `c001df02b31a60a2b37130365956400a2afcfd147e8552fd7ea3f17f2ab0d457` | `ODCA_CA2_CSME_Intermediate.cer` |
| 6 | Intel OnDie CA Root (self-signed) | `beb40bb7507b33967226aa80e084749fbb6593893c642e818d682e9a8d07fc24` | `OnDie_CA_RootCA_Certificate.cer` |

Server uchun: `desktop.ek.roots` = #6 xeshi; #1..#5 oraliqlar server tomonida (yoki ilova NV'dan o'qib `ek_certs` da yuborgan zanjir) bilan quriladi. Ilova hozir faqat leaf'ni yuboradi; NV 0x01C00100/101 dan oraliqlarni ham yuborish (maks 5 sertifikat) keyingi qadam. Boshqa PTT avlodlarida (ADL va h.k.) Issuing CA nomi/URL boshqacha: har avlodning ROM CA AIA'si orqali ko'tariladi.
