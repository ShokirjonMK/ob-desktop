# W5 2-bosqich taklif: link_preview (hisob oxiri "…1234" tasdiq menyusida)

Holat: TAKLIF (Mac sessiyasi bilan kelishilishi kerak; server tomonini asosiy sessiya yozadi). Muallif: Windows sessiyasi, 2026-12-01.

## Oqim
1. Foydalanuvchi sayt'dan `obvote://link?...` ni ochadi; ilova havolani tekshiradi (b, link_url_scheme) va tasdiq so'raydi (1-bosqich, tayyor).
2. 2-bosqich: tasdiq so'rovi ko'rsatilishidan OLDIN ilova ochiq WSS kanalida so'raydi:
   - ilova -> server: `{"t":"link_preview","link_id":"<l>"}` (imzosiz: ma'lumot o'zgartirmaydi; DSK imzosi shart emas, kanal allaqachon autentifikatsiyalangan)
   - server -> ilova: `{"t":"link_preview_ack","link_id":"<l>","acct_hint":"1234","expires_in":42}` yoki `{"t":"link_preview_ack","link_id":"<l>","error":"link_gone"}`
3. Menyu matni: "Bu kompyuterni hisob …1234 ga ulaysizmi?" [Tasdiqlash] [Rad etish]. Tasdiq bosilgach `link_claim` (o'zgarishsiz).

## Maydonlar
- `acct_hint`: faqat oxirgi 4 belgi (raqam/harf), `^[0-9A-Za-z]{1,6}$`; to'liq hisob identifikatori hech qachon yuborilmaydi.
- `expires_in`: soniya, 0..600; ilova tasdiq muddatini `min(60, expires_in)` bilan cheklaydi.
- `error`: `link_gone` | `link_used` | `link_expired` (ilova so'rovni yopadi, DK-LINK-2).
- Tezlik chegarasi: bir link_id ga <= 2 so'rov; server ortig'iga `rate_limited`.
- Eski server `link_preview` ni bilmasa: freym e'tiborsiz (spec README oldinga moslik) => ilova 2 s kutib hisob ko'rsatkichisiz tasdiq so'raydi (1-bosqich xulqi).

## Savol
Mac/Linux bir xil freymni ishlatadi (platformadan mustaqil, `acct_hint` matni tray/menu bar'da).
