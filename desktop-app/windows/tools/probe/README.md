# TPM probe'lari (haqiqiy TPM)

## Xom TBS yo'li (PCP'siz) — ASOSIY (2026-11-27, Intel PTT + Windows 11 da yashil)

    # yig'ish (Docker, faqat TPM qatlami manbalari):
    docker run --rm -v "<repo>\desktop-app\windows:/work/windows" -v obwin-nuget:/root/.nuget/packages obwin-builder:1 \
      bash -c "cd /work/windows && dotnet build tools/probe/rawtpm-probe -c Release -o tools/probe/rawtpm-probe/out"
    # ishga tushirish (oddiy foydalanuvchi; oxirida BITTA UAC: ActivateCredential):
    powershell -ExecutionPolicy Bypass -File .\act-raw2.ps1 [-Dir <papka>] [-NoAdmin]

`act-raw2.ps1`: `rawtpm-probe prepare` (EK/SRK, AK+DSK, Certify, Quote, Sign, qayta yuklash) -> MakeCredential uch manbadan
(C# `TpmCredential`, Node `act-gen.mjs`, server PHP `Credential.php` Docker `yep-php:dev` orqali `act-php.php`) -> `rawtpm-probe activate`
administrator huquqida. Doimiy TPM obyekti yaratilmaydi (faqat transient; kalit bloblari `-Dir` papkada).

Kutilgan: hamma qator `OK`, `ActivateCredential[...] rc=0x0 secret match=True`, noto'g'ri nom/HMAC uchun `TPM_RC_INTEGRITY (0x9F)`.
Oddiy foydalanuvchida ActivateCredential javob kodi `0x80280400` (TBS bloklaydi; StartAuthSession/PolicySecret o'tadi).

## Eski PCP yo'li (yaroqsiz)

`act-pcp.ps1`: `PCP_TPM12_IDACTIVATION` admin'da ham `0x80280084`. `act-raw.ps1`: PCP AIK + PCP TBS konteksti bilan xom
ActivateCredential admin'da `0x9F`. Ishlatilmaydi; tarix uchun qoldirilgan.
