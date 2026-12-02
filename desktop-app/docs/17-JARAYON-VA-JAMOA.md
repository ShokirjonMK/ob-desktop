# 17. Jarayon va jamoa: ko'p sessiya / agent bilan ishlash qoidalari (K13)

Sana: 2026-11-27. Holat: **taklif** (egasi tasdiqlaydi). Muammo (13-SENIOR-PM-TAHLIL K13): bitta repoda 3 sessiya + ko'p agent, umumiy fayllar to'qnashuvi, test jonli dev sozlamalarini buzdi (K5: e2e `computer_vote` ni `web` ga qaytardi, integration test `desktop_versions` ni tozaladi), 31 GB xotirada ~2 GB bo'sh, rebuild 6 soatgacha kechikdi. Belgilar: **[F]** kuzatilgan, **[T]** taxmin.

## 1. Asosiy qoidalar (qisqa)

1. **Har fayl/papkaning bitta egasi bor** (§2). Boshqa egadagi faylga yozish = egasiga topshiriq (hisobot orqali), o'zi tahrirlamaslik.
2. **Umumiy fayllar** (§2.2) faqat bitta sessiya tomonidan, qisqa, orqaga mos o'zgarish bilan, darhol tekshiruv bilan.
3. **Og'ir Docker build bir vaqtda bittadan**, `--memory 3g` (§3). Qulf: `desktop-app/.release.lock`.
4. **E2E va integration testlar faqat alohida test stekda** (§4); jonli dev bazasi va sozlamalariga tegmaydi.
5. **Reliz egasi bitta odam** (§6); prod'ga faqat imzolangan manifest orqali (release/RELEASE.md).
6. **Git commit / push faqat egasi aniq aytganda** (umumiy qoida). Agentlar ishni fayl ko'rinishida qoldiradi va hisobot yozadi.
7. Har sessiya ish oxirida `ob-docs/hisobot/<sana>-<mavzu>.md` (+ HTML) yozadi: nima o'zgardi, qaysi fayllar, kimga topshiriq.

## 2. Fayl egaligi

### 2.1. Egalar jadvali

| Joy | Egasi | Boshqalar uchun qoida |
|---|---|---|
| `src/Modules/Desktop/**`, `config/**`, migratsiyalar, panel | **asosiy sessiya** (server) | faqat topshiriq; desktop agentlari server kodiga tegmaydi |
| `desktop-app/spec/**` | spec egasi (asosiy sessiya yoki tayinlangan agent) | faqat **orqaga mos qo'shimcha**; `node desktop-app/spec/tools/gen_vectors.mjs --check` va `python -I desktop-app/spec/tools/check_vectors.py` yashil; mavjud vektor baytlari o'zgarmaydi; CHANGELOG/README ga sana bilan |
| `desktop-app/windows/**` | Windows agenti | spec nusxasi `scripts/sync-spec.sh` bilan, qo'lda emas |
| `desktop-app/linux/**` | Linux agenti | shu |
| `desktop-app/macos/**` | macOS agenti | shu |
| `desktop-app/release/**`, `desktop-app/qa/**` | reliz egasi | build skriptlarini chaqiradi, o'zgartirmaydi |
| `desktop-app/docs/NN-*.md` | yaratgan sessiya (raqam band qilinadi: §2.3) | boshqa hujjatga faqat havola |
| `ob-docs/hisobot/**` | hamma (faqat **yangi** fayl) | mavjud hisobotni tahrirlamaslik |

### 2.2. Umumiy fayllar (to'qnashuv xavfi yuqori)

`desktop-app/README.md`, `desktop-app/spec/README.md`, `spec/CHANGELOG.md`, `spec/schemas/common.json`, `spec/test-vectors/*.json` (generator chiqishi), `config/common/settings.php`, `composer.json` / `composer.lock`, `docker-compose*.yml`, migratsiya raqamlari, ildiz `.gitignore`, `ob-docs/hisobot/INDEX` (bo'lsa).

Tartib: (1) hisobotda "X faylni o'zgartiraman" deb e'lon (yoki qulf fayli `desktop-app/.locks/<fayl-nomi>.lock`: ichida sessiya nomi, vaqt, sabab); (2) faylni **qayta o'qib** (boshqa sessiya o'zgartirgan bo'lishi mumkin), minimal o'zgarish; (3) tegishli tekshiruv (generator `--check`, testlar); (4) qulfni olib tashlash. Generator chiqishlari (`test-vectors/*.json`) qo'lda tahrirlanmaydi.

### 2.3. Yangi hujjat raqamlari

`desktop-app/docs/` raqamlari band qilinadi: topshiriqda raqam beriladi (masalan bu ish: 15, 16, 17). Ikki sessiya bir raqamni olsa (masalan hozir `13-SENIOR-PM-TAHLIL` va `13-TEST-VARIANTLARI` [F]), keyingi qayta nomlash egasi qarori bilan, havolalar bilan birga.

### 2.4. Ish daraxtlari

Har uzoq ishlaydigan agent uchun alohida **git worktree** (bir repo, alohida ishchi papka) tavsiya: bir agentning yarim tahriri boshqasining build/testini buzmaydi. Birlashtirish egasi aytganda.

## 3. Rebuild qulfi va resurslar

| Qoida | Tafsilot |
|---|---|
| Qulf | `desktop-app/.release.lock` (katalog, `mkdir` atomik; ichida `owner`: pid, muhit, vaqt). `release/build-all.sh` uni oladi va tugaganda o'chiradi [F]. Windows/Linux build skriptlari ham shu qulfni tekshirishi kerak (Windows/Linux agentlariga taklif; bu ishda ularga tegilmadi) |
| Bir vaqtda | bitta og'ir build (Windows `obwin-build`, Linux `oblin-package`, server image build); yengil konteynerlar (swtpm, tekshiruv, `--memory 1g`) parallel mumkin |
| Xotira | har build `--memory 3g` (`OB_DOCKER_MEM`), `--cpus 4`; tekshiruv konteynerlari `--memory 1g --cpus 2` |
| Nomlar | prefikslar: `obwin-*`, `oblin-*`, `obrel-*`, `obqa-*`; tugaganda `--rm`; osilib qolgan konteynerni faqat egasi to'xtatadi |
| Oldin tekshirish | `docker ps` (ishlayotgan build bormi), bo'sh xotira (Windows: Vazifalar menejeri yoki `Get-Counter '\Memory\Available MBytes'`) >= 4 GB |
| Kesh | `obwin-nuget`, `oblin-cargo` volume'lari o'chirilmaydi (rebuild vaqtini qisqartiradi) |
| Server rebuild | server konteynerlarini qayta qurish ham qulf bilan: `desktop-app/.locks/server-rebuild.lock` (taklif); desktop build bilan bir vaqtda emas |
| Navbat | qulf band bo'lsa kutish (sessiya boshqa ish bilan shug'ullanadi), majburan olib tashlash faqat egasi jarayon yo'qligini tekshirgandan keyin |

## 4. E2E faqat test stekda

| Talab | Tafsilot |
|---|---|
| Alohida stek | `docker compose -p ob-test` (o'z tarmog'i, o'z PostgreSQL/Redis, o'z portlari), `APP_ENV=test` |
| Alohida baza | baza nomi `*_test`; test yordamchisi baza nomi `_test` bilan tugamasa **ishga tushmaydi** (server kodiga taklif) |
| Sozlamalar | test har ishga tushishda o'z sozlamalarini yozadi va oxirida o'z bazasini tashlaydi; jonli dev sozlamalari (`vote.registry.computer_vote`, `desktop_versions`, `desktop.*`) testdan o'zgarmaydi [K5 F] |
| Desktop E2E | Windows `e2e-inner.sh` (mock gateway, soxta TPM), Linux swtpm sidecar: o'z konteynerlarida (hozirgidek [F]) |
| Haqiqiy TPM sinovi | faqat staging yoki dev serverga, reliz egasi bilan kelishib; sinov hisoblari va sinov tashabbusi |
| Ma'lumot | sintetik foydalanuvchilar; haqiqiy fuqaro ma'lumoti test stekka ko'chirilmaydi |

## 5. Staging muhiti talablari

| # | Talab | Nima uchun |
|---|---|---|
| 1 | Prod bilan bir xil topologiya: sayt, API, WS gateway, panel, Redis, PostgreSQL, fayl xosti | xatolar staging'da chiqsin |
| 2 | **Haqiqiy HTTPS**: alohida domen (masalan `staging.<rasmiy domen>`), ishonchli sertifikat, TLS 1.3 + (kerak bo'lsa) 1.2 prod bilan bir xil sozlama; HTTP yo'q | ilova TLS pinning va `base_url` qoidalari (spec PROTOCOL §2.4) prod kabi sinalsin; LAN `http://` build'lar faqat dev |
| 3 | SPKI pinlari: staging sertifikati uchun alohida juft (joriy + zaxira), staging bootstrap (`bootstrap.staging.json`, Windows/Linux agentlariga yangi flavor taklifi) | prod pinlari staging'da ishlatilmaydi |
| 4 | **Alohida baza va sirlar** (K_device, K_inv, HMAC kalitlari, server Ed25519 kalitlari): prod bilan hech narsa umumiy emas | sizish yoki xato prodga ta'sir qilmasin |
| 5 | Panel profili "pilot/prod" (13-tahlil Y8), `desktop.ek.roots` prod bilan bir xil, `desktop.vm.policy = reject` | haqiqiy qarorlar sinalsin |
| 6 | Release kalitlari: dev kalit (`dk-rel-dev-*`) **va** prod ochiq kaliti pinlangan (prod manifestni importdan oldin staging'da "repetitsiya") | RELEASE.md §5 |
| 7 | OneID test muhiti yoki sinov hisoblari; sinov tashabbuslari va mavsum | to'liq ovoz oqimi |
| 8 | Monitoring va jurnallar prod kabi (Y4), alertlar alohida kanalda | |
| 9 | Qayta tiklash: kuniga bir marta toza holatga qaytarish skripti, sinov ma'lumotlari | testlar takrorlanuvchan |
| 10 | Kirish: VPN yoki IP allowlist, panel MFA | staging ham hujum maqsadi |

## 6. Reliz egasi

| Ish | Reliz egasi | Server sessiyasi | OS agentlari | Imzo egalari A/B | Egasi (product owner) |
|---|---|---|---|---|---|
| Versiya, reliz rejasi | **javobgar** | maslahat | maslahat | - | tasdiqlaydi |
| OS build va testlar | nazorat | - | **bajaradi** | - | - |
| EV / GPG / Developer ID imzo | nazorat | - | - | **bajaradi** | - |
| Manifest (oflayn marosim) | **javobgar** | - | - | **bajaradi** | xabardor |
| Staging/prod import | so'raydi | **bajaradi** | - | - | prod uchun tasdiqlaydi |
| Pilot -> stable -> rollout qarori | **javobgar** | ma'lumot beradi | - | - | tasdiqlaydi |
| Orqaga qaytarish | **qaror** | bajaradi | tuzatish | kalit almashtirish (kerak bo'lsa) | xabardor |

Reliz egasi har relizda nomi bilan yoziladi (RELEASE.md §9 varag'i). Ovoz kunlarida reliz muzlatiladi.

## 7. Resurs talablari

### 7.1. Ishchi kompyuter (hozirgi, 31 GB)

| Jarayon | Xotira | Eslatma |
|---|---|---|
| Windows build (`obwin-builder`, .NET SDK + wixl) | 3 GB limit | ~5-10 daqiqa [T], test + E2E bilan ko'proq |
| Linux build (`oblin-builder`, Rust release x2) | 3 GB limit | birinchi marta uzoq (kesh volume bilan tez) |
| swtpm / tekshiruv konteynerlari | 1 GB | parallel mumkin |
| Server stek (PHP, PostgreSQL, Redis, gateway) | [T] 4-6 GB | doimiy |
| Brauzer, IDE, agent sessiyalari | qolgani | sessiyalar soni xotiraga qarab cheklanadi |

Qoida: bo'sh xotira < 4 GB bo'lsa yangi build boshlanmaydi; 3 dan ortiq parallel agent sessiyasi tavsiya etilmaydi.

### 7.2. CI runner (release/ci/gitlab-ci.yml)

| Runner | Talab | Vazifa |
|---|---|---|
| `desktop-docker` | Linux, Docker, >= 4 vCPU, >= 8 GB RAM, >= 40 GB SSD (kesh: NuGet ~1 GB, Cargo ~3-5 GB [T]), tarmoq (paket manbalari) | lint, spec vektorlari, release selftest, Windows (cross: wixl/osslsigncode) va Linux build'lari, manifest; `resource_group` bilan ketma-ket |
| `desktop-ev` | jismoniy kompyuter, EV USB token (PKCS#11), himoyalangan, faqat qo'lda ishga tushadigan joblar, tarmoq cheklangan | prod Windows imzo |
| `desktop-gpg` | himoyalangan runner, GPG imzo subkey'i faqat o'qish uchun ulanadi | Linux paketlar imzosi |
| (Mac) | macOS + Xcode, Developer ID, notarytool hisob ma'lumotlari | macOS (pilotdan keyin) |
| Oflayn kompyuter | tarmoqsiz, shifrlangan disk, Node >= 20 | manifest imzosi (RELEASE.md §4); CI'ga ulanmaydi |

## 8. Agent uchun qisqa eslatma (topshiriq boshida o'qiladi)

- Qaysi papkalarda ishlashing aniq yozilgan; boshqasiga yozma, faqat o'qi.
- Umumiy faylni o'zgartirishdan oldin qayta o'qi, keyin minimal o'zgarish, keyin tekshiruv.
- Docker: bittadan, `--memory 3g`, qulfni tekshir; test faqat test stekda.
- Commit / push / Telegram: faqat topshiriqda aytilgan bo'lsa.
- Oxirida hisobot: qilingan ish, fayllar (to'liq yo'l), ochiq savollar, boshqalarga topshiriqlar.
