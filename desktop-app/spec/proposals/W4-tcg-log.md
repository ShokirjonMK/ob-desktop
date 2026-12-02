# W4 taklif: ro'yxatda TCG measured-boot log (VM'ni apparatga bog'lash)

Holat: TAKLIF (server kelishgach spec'ga kiradi). Muallif: Windows ilova sessiyasi, 2026-12-01.

## Maqsad
Server TCG log'ni quote'dagi PCR'larga replay qilib, firmware'ni ilova xabariga tayanmasdan aniqlaydi (Hyper-V UEFI, OVMF/EDK II, VMware, VirtualBox).

## Ilova tomoni (Windows)
- Manba: `Tbsi_Get_TCG_Log(hContext, pOutput, &size)` (tbs.dll) = WBCL (TCG PC Client crypto-agile log: TCG_PCR_EVENT2 ro'yxati, birinchi yozuv Spec ID Event03). Faqat o'qish, admin kerak emas (xizmat LocalSystem).
- PCR ro'yxatini hozirgidek SERVER beradi (`register/begin.pcrs`); server `[0,1,7]` ni (yoki ko'proq) so'rasin. Ilova o'zgartirmaydi.

## Sxema o'zgarishi (register/finish, ixtiyoriy maydon)
```json
"tcg_log": {
  "fmt": "wbcl",            // enum, hozircha faqat "wbcl"
  "alg": "sha256",          // log'dagi replay banki; quote bilan bir xil bank
  "gz": "<base64url>",      // gzip(WBCL bayt) — xom log
  "size": 41234             // gzip OLDIDAN uzunlik, <= 262144
}
```
- Cheklov: `gz` <= 96 KiB (base64url ~ 128 KiB); server `bad_schema` qaytaradi.
- Log yo'q/o'qilmadi (TPM yo'q, TBS xato) => maydon YUBORILMAYDI (null emas); server qarori: `desktop.vm.policy` da "log yo'q" ni qattiq/yumshoq deb belgilaydi (ilova fail-closed emas, chunki ba'zi haqiqiy kompyuterlarda log bo'sh bo'lishi mumkin).
- Log imzolanmaydi: ishonch quote orqali — server log'ni replay qilib, hosil bo'lgan PCR qiymatlari quote'dagi `pcr_values` bilan TENG ekanini tekshiradi (teng bo'lmasa log soxta).
- `qualifying data` (Registration.RegQualifyingData) hash'i o'zgarmaydi; log `inv_hash` ga kirmaydi (yangi maydon, eski serverlar tashlab yuboradi — `additionalProperties:false` sababli server sxemasi avval yangilanishi SHART).

## Savollar serverga
1. Server PCR ro'yxatiga 0,1,7 ni qo'shadimi (hozir `begin.pcrs` qaysi)?
2. Log har qayta ro'yxatda (re-register) yuboriladimi yoki faqat birinchi marta?
3. Replay natijasi (firmware sinfi) server tomonda qaysi qoida bilan "decisive vm_*" ga aylanadi?
