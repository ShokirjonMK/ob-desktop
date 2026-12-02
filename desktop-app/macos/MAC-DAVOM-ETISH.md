# macOS ilovani Mac'ning o'zida davom ettirish (boshlang'ich prompt)

Bu faylni Mac'dagi Claude Code sessiyasiga prompt sifatida bering (yoki "shu faylni o'qi va bajar" deng).

## Prompt (nusxalang)

```
Siz Open Budget kompyuter ilovasining macOS qismini (Swift) Mac'ning o'zida tugatasiz va to'liq ishga tushirasiz.
Repo: https://github.com/ShokirjonMK/ob-desktop.git (ildizda desktop-app/ papkasi). Mac lokal tarmoqqa (Gitea) kira olmaydi, hamma ish shu GitHub repo orqali.

1) Boshlash
- git clone https://github.com/ShokirjonMK/ob-desktop.git && cd ob-desktop
- O'qing (shu tartibda): ildiz README.md, desktop-app/macos/README.md, desktop-app/macos/CHANGELOG.md,
  desktop-app/macos/docs/SPEC-QOSHIMCHA.md, desktop-app/spec/PROTOCOL.md (+ LOCAL-PORT, TAMPER, CONFORMANCE), desktop-app/docs/14-SABAB-KODLARI.md,
  desktop-app/docs/15-PARITET-MATRITSASI.md, oxirgi hisobotlar (agar repoda bo'lsa).
- Hozirgi holat: macOS 1.1.8 (build 10). Kod ObCore (platformadan mustaqil yadro) Linux Dockerda 223 test bilan yashil. Mac qatlami (ObMac, ObOvozApp:
  menyu, NWListener, App Attest, Secure Enclave, Keychain, SMAppService) HECH QACHON Mac'da kompilyatsiya qilinmagan, ishga tushmagan, imzolanmagan,
  notarizatsiyadan o'tmagan. Aynan shuni siz birinchi marta qilasiz: kompilyatsiya xatolarini tuzating, ishlating, tekshiring.

2) Egasining doimiy qarorlari (o'zgartirmang, savol bo'lsa so'rang)
- Apple Silicon + macOS 27+, App Attest + serial/UUID xesh (`apple_se`), Team ID V845339WXU, bundle id uz.openbudget.desktop.
- Ilovada oyna/dialog YO'Q: faqat menu bar (Holat / Qayta ulash / Chiqish + Til, Ilova haqida, Diagnostika). Obvote havola tasdig'i ham menyuda.
- Ilova imzolashni tasdiqsiz qiladi (app_confirm panelda), telefon/SMS yo'q. Barcha qoidalar paneldan, standartlar eng qattiq.
- Loglar va ilova ma'lumotlari hech kimga olinmaydigan bo'lsin. Maxfiy narsa (kalit, parol, sertifikat) repoga HECH QACHON kirmasin.
- Protokol/spec (desktop-app/spec) kontrakt: o'zgartirmang. Yetishmovchilik/ziddiyat topsangiz commit ichida emas, alohida "SPEC-SAVOL.md" faylga yozing.

3) Tayyorlik (egasi qiladi/beradi; yo'q bo'lsa to'xtab so'rang, o'zingiz hisob ochmang)
- Xcode (macOS 27 SDK), xcodegen (project.yml), Swift toolchain. Apple Developer: App ID uz.openbudget.desktop (App Attest yoqilgan),
  Developer ID Application + Installer sertifikatlari (Keychain'da), provisioning profile, notarytool saqlangan profil (`xcrun notarytool store-credentials`).
- Parol/kalitni chatga yozdirmang: ularni egasi Keychain'ga o'zi qo'yadi.

4) Ish tartibi
a) `bash desktop-app/macos/scripts/parse-mac-sources.sh` va, agar Docker bo'lsa, `bash desktop-app/macos/scripts/test-core-linux.sh` (yadro testlari yashil bo'lsin); Mac'da `swift test` ham.
b) xcodegen generate; Debug (Dev) build: `desktop-app/macos/scripts/build-mac.sh` (OB_CONFIG=Dev) — kompilyatsiya xatolarini birin-ketin tuzating (ObMac, ObOvozApp).
   Har tuzatishni kichik commit qiling (xabar o'zbekcha, atributsiya qatorlarisiz).
c) `--selfcheck` (ObOvozApp) ishga tushirib natijani tekshiring: Secure Enclave kaliti, App Attest (Dev=development), inventar (hv_vmm_present, serial/UUID xesh).
d) Dev serverga ro'yxatdan o'tish: Resources/bootstrap.dev.json (LAN http base + https tunnel alt_base). Mac LAN'ga kira olmasa tunnel alt_base ishlatiladi
   (halqa: bootstrap -> alt_bases -> oxirgi ishlagan, 2 ketma-ket transport xatosidan keyin keyingisi). Tunnel manzili vaqtinchalik, o'zgarishi mumkin:
   yangisini egasidan so'rang. Pinlar (oraliq+ildiz SPKI) tunnel o'zgarsa ham qoladi.
e) Qo'lda tekshiruv ro'yxati (natijalarni jadvalga yozing: o'tdi/yiqildi/izoh): menu bar belgisi va holatlar; menyu bandlari 5 tilda (uz/oz/ru/en/kp);
   NWListener lokal port (127.0.0.1) va Origin/Host himoyasi; Safari obvote:// havolasi -> menyuda "Ulash so'rovi/Tasdiqlash/Rad etish" -> hisob ko'rsatkichi "…1234";
   Chrome bilan bog'lash; ulanish uzilishi/tiklanishi (DK-NET), tamper bloki matni, Diagnostika (POST /api/desktop/v1/diag shifrlangan envelope);
   login item (SMAppService) va qayta ishga tushish; o'chirish (installer/uninstall.sh); parity matritsasidagi P-01/05/14/19.
f) Release: OB_CONFIG=Release (Developer ID, hardened runtime, App Attest production, notarizatsiya MAJBURIY), `scripts/check-release.py` OK bo'lsin,
   .pkg yarating, `spctl -a -vv` "Notarized Developer ID" bo'lsin. Natija: .pkg sha256, hajmi, versiya.

5) Hisobot va sinxronlash
- Har bosqichdan keyin desktop-app/macos/CHANGELOG.md ga yozuv (versiya, sana, 2-5 qator oddiy tilda, holat) va ob-docs-ga emas, shu repodagi desktop-app/macos/docs/ ga "MAC-SINOV-HISOBOTI.md" (jadval: nima ishladi/yiqildi).
- Kod/tuzatishlarni `git push origin main` (GitHub). Gitea (monorepo) ga o'tkazishni Windows tomondagi sessiya `desktop-app/scripts/sync-github.sh from-github --commit` bilan qiladi — siz faqat GitHub'ga yuborasiz.
- Spec yoki server tomonini o'zgartirish kerak bo'lsa: desktop-app/macos/docs/SPEC-SAVOL.md ga yozing, o'zingiz o'zgartirmang.
- Ish tugagach: yakuniy holat (qaysi sinovlar o'tdi, qaysilari qoldi), release .pkg sha256 + hajmi, ochiq masalalar ro'yxati.

6) Halollik qoidasi
Faqat Mac'da haqiqatan ishga tushirib ko'rganingizni "ishlaydi" deng. Ko'rmaganingizni "tekshirilmagan" deb yozing. Testlar yiqilsa natijani o'zgartirmay yozing.
```

## Egasi uchun qisqa tartib
1. Mac'da: Xcode + xcodegen, Developer ID sertifikatlari Keychain'da, `notarytool store-credentials`.
2. Mac'da Claude Code oching, yuqoridagi promptni bering.
3. Windows'da (har kuni yoki Mac ish bergach): `bash desktop-app/scripts/sync-github.sh from-github --commit` — GitHub'dagi Mac ishi Gitea'ga o'tadi.
4. Windows/Linux/spec o'zgarsa: `bash desktop-app/scripts/sync-github.sh to-github` — GitHub yangilanadi (Mac `git pull`).
