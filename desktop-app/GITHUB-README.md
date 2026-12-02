# ob-desktop: Open Budget kompyuter ilovasi (desktop-app)

Bu repo asosiy loyiha (Gitea monorepo `ob`) ichidagi `desktop-app/` papkasining GitHub nusxasi. Yo'llar monorepo bilan bir xil (`desktop-app/...`). Sabab: macOS mashinasi lokal tarmoqqa kira olmaydi, shuning uchun Mac ishi shu repodan yuradi.

- `desktop-app/macos/` — Swift (macOS 27+, Apple Silicon, App Attest). **Mac sessiyasi shu yerda ishlaydi.** Boshlash: `desktop-app/macos/MAC-DAVOM-ETISH.md`.
- `desktop-app/windows/` (C#), `desktop-app/linux/` (Rust) — boshqa sessiyalar yuritadi.
- `desktop-app/spec/` — yagona protokol spetsifikatsiyasi (kontrakt). Mac'da o'zgartirmang: o'zgarish kerak bo'lsa asosiy sessiyaga yozing.
- `desktop-app/docs/` — hujjatlar; `desktop-app/scripts/sync-github.sh` — GitHub <-> monorepo sinxronlash.

Maxfiy narsalar (imzo kalitlari, sertifikatlar, parollar) repoda YO'Q va bo'lmasligi kerak.
