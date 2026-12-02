# Open Budget: kompyuter ilovasi (desktop-app)

Kompyuterdan ovoz berish faqat shu ilova orqali (egasi qarori, 2026-11-26). Ilova kompyuterni server registrida TPM 2.0 bilan ro'yxatdan o'tkazadi, server bilan doimiy aloqada turadi; aloqa uzilsa ovoz berib bo'lmaydi. Barcha qoidalar serverdagi paneldan boshqariladi (standart = eng qattiq).

## Tuzilma (har OS papkasi mustaqil, bir-biriga bog'liq emas)

| Papka | Nima | Til | Holat |
|---|---|---|---|
| `spec/` | Yagona protokol spetsifikatsiyasi, JSON sxemalar, test vektorlari (kod emas, kontrakt) | — | v1 |
| `windows/` | Windows 10 22H2 / 11 ilovasi: `ObOvoz.exe` (~316 KB), per-user MSI (~169 KB) | C#, .NET Framework 4.8 | dev build, haqiqiy TPM'da sinalmagan |
| `linux/` | Ubuntu (asosiy), Debian, Kali, RHEL: binar (~5 MB), `.deb`, `.rpm` | Rust | dev build, Kali tuzatilmoqda |
| `macos/` | macOS (Apple Silicon, macOS 27+, App Attest) | Swift | yadro Linux Dockerda sinalgan (32 test); Mac qatlami Mac/Xcode da quriladi |
| `docs/` | Tahlil, hisob-kitob, arxitektura, xavflar, til tanlovi, macOS tahlili, buzishdan himoya (10), chizmalar | — | |

Har OS papkasida o'z `spec/` (yoki `spec-vectors/`) nusxasi bor; umumiy spec o'zgarsa `scripts/sync-spec.sh` bilan yangilanadi. Build va testlar faqat o'sha papkaning o'zidan, Docker ichida ishlaydi (kompyuterga hech narsa o'rnatilmaydi).

Server tomoni (sayt, API, WebSocket gateway, panel) loyiha kodida: `src/Modules/Desktop/` (README va `INTEGRATION-PATCH.md` u yerda).

## Qurish
- Windows: `bash desktop-app/windows/scripts/build.sh` (exe + MSI, testlar, E2E)
- Linux: `bash desktop-app/linux/scripts/test.sh` va `scripts/package.sh` (deb/rpm)

## Imzolash
Prod imzo: vazirlik nomidagi EV sertifikat (Windows), GPG (Linux paketlari), Developer ID (macOS). Kalitlar repoga kirmaydi (`.gitignore`).

## Buzishdan himoya
Ilovani mutlaq buzib bo'lmaydigan qilish mumkin emas; ilova faqat ko'rgan signallarini TPM kaliti bilan imzolab yuboradi, qarorni server panel sozlamalari bilan qiladi (`spec/TAMPER.md`, `docs/10-BUZISHDAN-HIMOYA.md`). Har relizdan keyin exe / binar SHA-256 xeshi panel "Versiyalar" -> "Ruxsat etilgan ilova fayllari" ga qo'shiladi (aks holda `bin_unknown`: ovoz yo'q).
