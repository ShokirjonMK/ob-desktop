#!/usr/bin/env python3
"""Release/Dev yig'ma sozlamalarini STATIK tekshiradi (Linux'da ishlaydi, Mac kerak emas). Mac'da haqiqiy imzo/notarizatsiyani build-mac.sh tekshiradi
(codesign/spctl/stapler); bu skript esa manba fayllardagi sozlama xatolari (masalan Release'ga development entitlement yoki OB_DEV tushib qolishi)
Mac'da build bo'lishidan OLDIN to'xtatadi.

  python3 -I scripts/check-release.py [--root <macos papkasi>] [Release|Dev|AppStore|all]     (standart: all)

Chiqish 0 = hammasi joyida, 1 = xato(lar) (stderr: faqat qoida nomi; maxfiy qiymat yo'q), 2 = foydalanish xatosi.

Release qoidalari (server preflight: App Attest `development` muhiti prodda rad etiladi; M2 2026-12-01):
  1. entitlements: com.apple.developer.devicecheck.appattest-environment = production; faqat ruxsat etilgan kalitlar; hardened runtime istisnolari,
     get-task-allow, sandbox YO'Q.
  2. project.yml Release: Developer ID Application, Resources/ObOvoz.entitlements, Resources/Info.plist, bootstrap.prod.json, OB_DEV/DEBUG YO'Q,
     hardened runtime (ENABLE_HARDENED_RUNTIME YES va `--options runtime` + `--timestamp`), qo'lda imzo, base entitlement inject yo'q, -Osize, strip.
  3. Info.plist (Release): NSAppTransportSecurity YO'Q (http/ws faqat Dev'da: Info-Dev.plist), LSUIElement, obvote sxemasi, arm64.
  4. manba: BuildConfig prod'da http base/Origin ruxsat bermaydi (`prod: !dev`, `allowHTTP: dev`); OB_DEV faqat #if OB_DEV ichida; MacNetwork http'ni policy bilan rad etadi.
  5. build-mac.sh: Release'da notarizatsiya MAJBURIY (OB_ALLOW_UNNOTARIZED Release'da ishlamaydi), hardened runtime/Developer ID/Team/entitlement muhiti tekshiruvi,
     bu skriptni chaqirishi.
Dev: appattest-environment = development (server dev muhiti), Developer ID + hardened runtime + notarizatsiya (Dev ham notarizatsiyalanadi).
AppStore (1.1.10, docs/APP-STORE.md): Apple Distribution, ObOvoz-AppStore.entitlements (AYNAN sandbox + network.client + production
  App Attest + keychain), ENABLE_APP_SANDBOX YES, OB_MAS (OB_DEV/DEBUG yo'q), bundle ID uz.openbudget.desktop, macOS 27.0, arm64, alohida
  scheme ObOvoz-AppStore (archive = AppStore), Store kanali fail-closed (AppStoreChannel), build-appstore.sh yuklamaydi.
Hamma konfiguratsiya: login item faqat rozilik bilan (register faqat LoginItem.toggle ichida, xato yutilmaydi), AppIcon, PrivacyInfo.xcprivacy.
"""
import json, os, plistlib, re, sys

ALLOWED_ENT = {"com.apple.developer.devicecheck.appattest-environment", "keychain-access-groups",
               "com.apple.application-identifier", "com.apple.developer.team-identifier"}
FORBIDDEN_ENT_PREFIX = ("com.apple.security.cs.",)
FORBIDDEN_ENT = {"com.apple.security.get-task-allow", "com.apple.security.app-sandbox", "com.apple.security.cs.disable-library-validation",
                 "com.apple.security.cs.allow-jit", "com.apple.security.cs.allow-unsigned-executable-memory",
                 "com.apple.security.cs.allow-dyld-environment-variables", "com.apple.security.cs.disable-executable-page-protection",
                 "com.apple.security.cs.debugger"}
APPATTEST = "com.apple.developer.devicecheck.appattest-environment"


def read(root, rel):
    with open(os.path.join(root, rel), "rb") as f:
        return f.read().decode("utf-8")


def yaml_block(text, path):
    """Minimal indentatsiyali YAML: `path` = ["targets","ObOvoz","settings","configs","Release"] -> shu kalit ostidagi {kalit: qiymat} (faqat skalyar satrlar)."""
    lines = text.split("\n")
    start, indent = 0, -1
    for n, key in enumerate(path):
        found = None
        for i in range(start, len(lines)):
            ln = lines[i]
            if not ln.strip() or ln.lstrip().startswith("#"):
                continue
            ind = len(ln) - len(ln.lstrip())
            if ind <= indent and i > start:
                break
            if ind > indent and (n > 0 or ind == 0) and ln.strip().rstrip(":") == key and ln.strip().endswith(":"):
                found = (i, ind); break
        if not found:
            return None
        start, indent = found[0] + 1, found[1]
    out = {}
    for ln in lines[start:]:
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        ind = len(ln) - len(ln.lstrip())
        if ind <= indent:
            break
        m = re.match(r"\s*([A-Za-z0-9_]+):\s*(.*?)\s*(?:#.*)?$", ln)
        if m and m.group(2) != "":
            v = m.group(2)
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            out[m.group(1)] = v
    return out


def ents(root, rel):
    try:
        return plistlib.loads(read(root, rel).replace("$(AppIdentifierPrefix)", "TEAMID.").encode("utf-8"))
    except Exception as e:  # noqa
        return None


def check_entitlements(root, rel, expect_env, tag, errs):
    d = ents(root, rel)
    if d is None:
        errs.append("%s: %s o'qilmadi/plist emas" % (tag, rel)); return
    if d.get(APPATTEST) != expect_env:
        errs.append("%s: %s appattest-environment '%s' bo'lishi shart" % (tag, rel, expect_env))
    for k in d:
        if k in FORBIDDEN_ENT or k.startswith(FORBIDDEN_ENT_PREFIX) or k not in ALLOWED_ENT:
            errs.append("%s: %s taqiqlangan/kutilmagan entitlement (%s)" % (tag, rel, k))


def check_config(root, cfg, errs):
    """cfg: Release | Dev"""
    yml = read(root, "project.yml")
    base = yaml_block(yml, ["targets", "ObOvoz", "settings", "base"]) or {}
    top = yaml_block(yml, ["settings", "base"]) or {}
    blk = yaml_block(yml, ["targets", "ObOvoz", "settings", "configs", cfg])
    tag = cfg
    if cfg == "Release" and dev_kids(root, "Resources/bootstrap.prod.json"):
        if demo_only_bootstrap(root, "Resources/bootstrap.prod.json"):
            # egasi qarori 2026-12-16: AYNAN demo domen uchun ochiq istisno (boshqa domen = rad). Paket prod uchun emas.
            print("OGOHLANTIRISH: DEMO Release: -dev kalitlar (%s), prod uchun emas" % ", ".join(dev_kids(root, "Resources/bootstrap.prod.json")), file=sys.stderr)
        else:
            errs.append("Release: bootstrap.prod.json da -dev kalit ID'lari: %s" % ", ".join(dev_kids(root, "Resources/bootstrap.prod.json")))
    if cfg == "Release" and os.path.isfile(os.path.join(root, "Resources/bootstrap.prod.json")):
        check_no_test_keys(root, "Resources/bootstrap.prod.json", "Release", errs)
    if blk is None:
        errs.append("%s: project.yml da %s bloki yo'q" % (tag, cfg)); return
    if yaml_block(yml, ["configs"]) is None or yaml_block(yml, ["configs"]).get(cfg) != "release":
        errs.append("%s: project.yml `configs: %s` 'release' turida bo'lishi shart (debug emas)" % (tag, cfg))
    eff = dict(base); eff.update(blk)
    # hardened runtime + imzo
    if eff.get("ENABLE_HARDENED_RUNTIME") != "YES":
        errs.append("%s: ENABLE_HARDENED_RUNTIME = YES shart" % tag)
    flags = eff.get("OTHER_CODE_SIGN_FLAGS", "")
    if "--options runtime" not in flags or "--timestamp" not in flags:
        errs.append("%s: OTHER_CODE_SIGN_FLAGS '--timestamp --options runtime' bo'lishi shart" % tag)
    if eff.get("CODE_SIGN_STYLE") != "Manual":
        errs.append("%s: CODE_SIGN_STYLE = Manual shart" % tag)
    if eff.get("CODE_SIGN_IDENTITY") != "Developer ID Application":
        errs.append("%s: CODE_SIGN_IDENTITY = 'Developer ID Application' shart (Apple Development/ad-hoc emas)" % tag)
    if eff.get("CODE_SIGN_INJECT_BASE_ENTITLEMENTS") != "NO":
        errs.append("%s: CODE_SIGN_INJECT_BASE_ENTITLEMENTS = NO shart (get-task-allow qo'shilmasin)" % tag)
    if eff.get("ENABLE_APP_SANDBOX") != "NO":
        errs.append("%s: ENABLE_APP_SANDBOX = NO (IOKit/loopback; sandbox'da App Attest isSupported=false)" % tag)
    if not eff.get("PROVISIONING_PROFILE_SPECIFIER"):
        errs.append("%s: PROVISIONING_PROFILE_SPECIFIER yo'q (App Attest entitlement profil bilan keladi)" % tag)
    if eff.get("ARCHS") != "arm64" and top.get("ARCHS") != "arm64":
        errs.append("%s: ARCHS = arm64 shart" % tag)
    if eff.get("SWIFT_OPTIMIZATION_LEVEL") in (None, "-Onone"):
        errs.append("%s: SWIFT_OPTIMIZATION_LEVEL optimallashtirilgan bo'lishi shart" % tag)
    conds = eff.get("SWIFT_ACTIVE_COMPILATION_CONDITIONS", "")
    if cfg == "Release":
        if "OB_DEV" in conds or "DEBUG" in conds:
            errs.append("Release: SWIFT_ACTIVE_COMPILATION_CONDITIONS da OB_DEV/DEBUG bo'lmasligi shart (dev kodi prod'ga tushmasin)")
        if eff.get("INFOPLIST_FILE") != "Resources/Info.plist":
            errs.append("Release: INFOPLIST_FILE = Resources/Info.plist (ATS istisnosiz) shart")
        if eff.get("CODE_SIGN_ENTITLEMENTS") != "Resources/ObOvoz.entitlements":
            errs.append("Release: CODE_SIGN_ENTITLEMENTS = Resources/ObOvoz.entitlements (production App Attest) shart")
        if eff.get("OB_BOOTSTRAP_FILE") != "bootstrap.prod.json":
            errs.append("Release: OB_BOOTSTRAP_FILE = bootstrap.prod.json shart")
        if eff.get("COPY_PHASE_STRIP") != "YES" and (yaml_block(yml, ["settings", "configs", "Release"]) or {}).get("COPY_PHASE_STRIP") != "YES":
            errs.append("Release: COPY_PHASE_STRIP = YES shart")
        check_entitlements(root, "Resources/ObOvoz.entitlements", "production", tag, errs)
    else:
        if "OB_DEV" not in conds:
            errs.append("Dev: SWIFT_ACTIVE_COMPILATION_CONDITIONS da OB_DEV bo'lishi shart")
        if "DEBUG" in conds:
            errs.append("Dev: DEBUG bo'lmasligi shart (Developer ID imzo talabi o'chib qolmasin)")
        if eff.get("CODE_SIGN_ENTITLEMENTS") != "Resources/ObOvoz-Dev.entitlements":
            errs.append("Dev: CODE_SIGN_ENTITLEMENTS = Resources/ObOvoz-Dev.entitlements shart")
        check_entitlements(root, "Resources/ObOvoz-Dev.entitlements", "development", tag, errs)


MAS_ENT = {"com.apple.security.app-sandbox": True, "com.apple.security.network.client": True,
           APPATTEST: "production", "keychain-access-groups": ["TEAMID.uz.openbudget.desktop"]}


DEMO_BASE = "https://demo.openbudget.uz"


def dev_kids(root, rel):
    """bootstrap faylidagi `-dev` kalit ID'lari (srv_keys/rel_keys). Fayl yo'q/yaroqsiz = []; chaqiruvchi mavjudlikni alohida tekshiradi."""
    try:
        d = json.loads(read(root, rel))
    except (OSError, ValueError):
        return []
    kids = [k for sec in ("srv_keys", "rel_keys") for k in (d.get(sec) or {}) if str(k).endswith("-dev")]
    # CRYPTO-v2 3.5.7: `update.roots` da MKdev-* (dev ROOT) prod/Store final build'da rad
    kids += [r.get("kid") for r in ((d.get("update") or {}).get("roots") or []) if isinstance(r, dict) and str(r.get("kid", "")).startswith("MKdev-")]
    return sorted(str(k) for k in kids)


def demo_only_bootstrap(root, rel):
    """Demo istisnosi: base_url AYNAN DEMO_BASE, local_origins faqat [DEMO_BASE], alt_bases yo'q. Boshqasi = False (qat'iy)."""
    try:
        d = json.loads(read(root, rel))
    except (OSError, ValueError):
        return False
    return d.get("base_url") == DEMO_BASE and d.get("local_origins") == [DEMO_BASE] and not d.get("alt_bases")


def _key32(v):
    """satr -> 32 bayt (hex 64 yoki base64/base64url 43-44) yoki None"""
    import base64, binascii
    if not isinstance(v, str):
        return None
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return bytes.fromhex(v)
    if re.fullmatch(r"[A-Za-z0-9_\-+/]{43}={0,1}", v):
        try:
            b = base64.b64decode(v.replace("-", "+").replace("_", "/") + "=" * (-len(v) % 4))
            return b if len(b) == 32 else None
        except (binascii.Error, ValueError):
            return None
    return None


def vector_keys(root):
    """CRYPTO-v2 3.5.7: spec/test-vectors dagi barcha 32 baytli qiymatlar (ochiq kalit ham, seed ham: qat'iyroq). None = papka yo'q."""
    d = os.path.join(root, "spec", "test-vectors")
    if not os.path.isdir(d):
        return None
    out = set()
    def walk(x):
        if isinstance(x, dict):
            for v in x.values(): walk(v)
        elif isinstance(x, list):
            for v in x: walk(v)
        else:
            b = _key32(x)
            if b is not None: out.add(b)
    for f in sorted(os.listdir(d)):
        if f.endswith(".json"):
            try:
                walk(json.loads(read(root, "spec/test-vectors/" + f)))
            except (OSError, ValueError):
                pass
    return out


def check_store_key_sources(root, errs):
    """A renamed key must not turn a demo installation into a production build."""
    def collect(doc):
        keys = [v for role in ("srv_keys", "rel_keys") for v in doc[role].values()]
        keys.extend(item["pub"] for item in doc.get("update", {}).get("roots", []))
        return {_key32(value) for value in keys} - {None}

    try:
        prod = json.loads(read(root, "Resources/bootstrap.prod.json"))
        if prod.get("profile") != "prod":
            errs.append("AppStore --final: bootstrap profile=prod bo‘lishi kerak")
        demo = json.loads(read(root, "Resources/bootstrap.prod-demo.json"))
        known = collect(demo)
        if not known:
            errs.append("AppStore --final: demo kalitlarini solishtirib bo‘lmadi")
        if collect(prod) & known:
            errs.append("AppStore --final: demo kaliti qayta ishlatilgan (kid o‘zgarsa ham rad)")
    except (OSError, ValueError, KeyError, AttributeError, TypeError):
        errs.append("AppStore --final: bootstrap kalit manbalarini tekshirib bo‘lmadi")


def test_key_pins(root, rel):
    """bootstrap faylidagi srv_keys/rel_keys (kalit BAYTLARI bo'yicha, kid nomidan qat'i nazar) test-vectors kalitlariga teng bo'lsa: kid ro'yxati.
    None = tekshirib bo'lmadi (spec/test-vectors yo'q): chaqiruvchi fail-closed."""
    vk = vector_keys(root)
    if vk is None:
        return None
    try:
        d = json.loads(read(root, rel))
    except (OSError, ValueError):
        return []
    hit = [k for sec in ("srv_keys", "rel_keys") for k, v in (d.get(sec) or {}).items() if _key32(v) in vk]
    hit += [str(r.get("kid")) for r in ((d.get("update") or {}).get("roots") or []) if isinstance(r, dict) and _key32(r.get("pub")) in vk]
    return sorted(hit)


def check_no_test_keys(root, rel, tag, errs):
    """CRYPTO-v2 3.5.7 (SHART): prod build test-vectors kalitini pinlasa to'xtaydi."""
    hit = test_key_pins(root, rel)
    if hit is None:
        errs.append("%s: spec/test-vectors yo'q: test kalit pinlari tekshirib bo'lmadi (CRYPTO-v2 3.5.7, fail-closed)" % tag)
    elif hit:
        errs.append("%s: %s da test-vectors kalit baytlari pinlangan (CRYPTO-v2 3.5.7): %s" % (tag, rel, ", ".join(hit)))


def check_appstore(root, errs, final=False):
    yml = read(root, "project.yml")
    base = yaml_block(yml, ["targets", "ObOvoz", "settings", "base"]) or {}
    blk = yaml_block(yml, ["targets", "ObOvoz", "settings", "configs", "AppStore"])
    if blk is None:
        errs.append("AppStore: project.yml da AppStore bloki yo'q"); return
    if (yaml_block(yml, ["configs"]) or {}).get("AppStore") != "release":
        errs.append("AppStore: project.yml `configs: AppStore` 'release' turida bo'lishi shart")
    eff = dict(base); eff.update(blk)
    want = {"CODE_SIGN_IDENTITY": "Apple Distribution", "CODE_SIGN_ENTITLEMENTS": "Resources/ObOvoz-AppStore.entitlements",
            "INFOPLIST_FILE": "Resources/Info.plist", "OB_BOOTSTRAP_FILE": "bootstrap.prod-demo.json", "ENABLE_APP_SANDBOX": "YES",
            "PRODUCT_BUNDLE_IDENTIFIER": "uz.openbudget.desktop", "MACOSX_DEPLOYMENT_TARGET": "27.0", "ARCHS": "arm64",
            "CODE_SIGN_STYLE": "Manual", "CODE_SIGN_INJECT_BASE_ENTITLEMENTS": "NO", "ENABLE_HARDENED_RUNTIME": "YES"}
    for k, v in want.items():
        if final and k == "OB_BOOTSTRAP_FILE":
            continue  # --final: build-appstore.sh xcodebuild'ga OB_BOOTSTRAP_FILE=bootstrap.prod.json beradi (quyida alohida tekshiriladi)
        if eff.get(k) != v:
            errs.append("AppStore: %s = %s shart" % (k, v))
    if final:
        # Store'ga YUBORISH uchun: demo emas, prod bootstrap; hech bir `-dev` kalit ID (dk-srv-1-dev / dk-rel-1-dev) bo'lmasin
        if not os.path.isfile(os.path.join(root, "Resources/bootstrap.prod.json")):
            errs.append("AppStore --final: Resources/bootstrap.prod.json yo'q (prod kalit marosimidan keyin; demo bilan Store'ga yuborilmaydi)")
        elif dev_kids(root, "Resources/bootstrap.prod.json"):
            errs.append("AppStore --final: bootstrap.prod.json da -dev kalit ID'lari: %s" % ", ".join(dev_kids(root, "Resources/bootstrap.prod.json")))
        else:
            check_no_test_keys(root, "Resources/bootstrap.prod.json", "AppStore --final", errs)
            check_store_key_sources(root, errs)
    conds = eff.get("SWIFT_ACTIVE_COMPILATION_CONDITIONS", "").split()
    if conds != ["OB_MAS"]:
        errs.append("AppStore: SWIFT_ACTIVE_COMPILATION_CONDITIONS aynan OB_MAS (OB_DEV/DEBUG yo'q)")
    if not eff.get("PROVISIONING_PROFILE_SPECIFIER"):
        errs.append("AppStore: PROVISIONING_PROFILE_SPECIFIER yo'q")
    if eff.get("SWIFT_OPTIMIZATION_LEVEL") in (None, "-Onone"):
        errs.append("AppStore: SWIFT_OPTIMIZATION_LEVEL optimallashtirilgan bo'lishi shart")
    sch = yaml_block(yml, ["schemes", "ObOvoz-AppStore", "archive"]) or {}
    if sch.get("config") != "AppStore":
        errs.append("AppStore: scheme ObOvoz-AppStore archive config = AppStore shart (Organizer Release'ni tanlamasin)")
    if (yaml_block(yml, ["schemes", "ObOvoz", "archive"]) or {}).get("config") != "Release":
        errs.append("AppStore: asosiy ObOvoz scheme archive = Release qolishi shart (Developer ID yo'li)")
    d = ents(root, "Resources/ObOvoz-AppStore.entitlements")
    if d != MAS_ENT:
        errs.append("AppStore: ObOvoz-AppStore.entitlements aynan minimal to'plam bo'lishi shart (sandbox, network.client, production App Attest, keychain)")
    # demo bosqichi (TestFlight/demo): Store bootstrap = repodagi prod-demo (prod qoidasi: https + pin), backend va brauzer Origin faqat demo domen
    if not final:
        try:
            pd = json.loads(read(root, "Resources/bootstrap.prod-demo.json"))
        except ValueError:
            pd = {}
        if pd.get("base_url") != DEMO_BASE or pd.get("local_origins") != [DEMO_BASE] or pd.get("alt_bases"):
            errs.append("AppStore: bootstrap.prod-demo.json: base_url va local_origins faqat %s, alt_bases yo'q" % DEMO_BASE)
    ch = read(root, "Sources/ObCore/AppStoreChannel.swift")
    for needle in ('bundleID = "uz.openbudget.desktop"', 'appID = "6842790469"', 'identityContractConfirmed = true',
                   'updateURL = "macappstore://apps.apple.com/app/id6842790469"', 'updatesURL = "macappstore://showUpdatesPage"'):
        if needle not in ch:
            errs.append("AppStore: AppStoreChannel.swift da '%s' yo'q (APPLE.md §4.7 kontrakti / qat'iy identifikator)" % needle)
    mm = read(root, "Sources/ObOvozApp/main.swift")
    if not re.search(r"#if OB_MAS\s*\nlet obMasBuild = true", mm):
        errs.append("AppStore: main.swift: obMasBuild faqat #if OB_MAS da true")
    gate = mm.find("AppStoreChannel.gate(")
    if gate < 0 or gate > mm.find("self.bootEngine(") or gate > mm.find("Preflight.gateWithRetry"):
        errs.append("AppStore: main.swift: AppStoreChannel.gate dvigatel/App Attest'dan OLDIN bo'lishi shart")
    un = mm.find('CommandLine.arguments.contains("--uninstall")')
    if un < 0 or mm.rfind("#if !OB_MAS", 0, un) < 0 or mm.find("#endif", un) < 0 or mm.rfind("#endif", 0, un) > mm.rfind("#if !OB_MAS", 0, un):
        errs.append("AppStore: main.swift: --uninstall bloki #if !OB_MAS ichida bo'lishi shart (Store'da Keychain wipe/revoke yo'q)")
    if "storeChannel: obMasBuild" not in mm or "if !obMasBuild { startStaleWatch" not in mm:
        errs.append("AppStore: main.swift: Store kanalida updatePage = Store, tashqi pkg kuzatuvi yo'q")
    b = read(root, "scripts/build-appstore.sh")
    flat = b.replace("\n", " ")
    for name, rx in [("scheme ObOvoz-AppStore", r"-scheme ObOvoz-AppStore -configuration AppStore"), ("destination export", r"<string>export</string>"),
                     ("imzo/entitlement tekshiruvi (verify_signed_app app-store)", r"verify_signed_app\.py \"\$APP\" --identity app-store --env production"),
                     ("check-release AppStore", r"check-release\.py AppStore")]:
        if not re.search(rx, flat):
            errs.append("build-appstore.sh: '%s' yo'q" % name)
    code = "\n".join(l for l in b.splitlines() if not l.lstrip().startswith("#") and not l.lstrip().startswith("echo"))
    if re.search(r"altool|notarytool|--upload|<string>upload</string>|iTMSTransporter|xcrun\s+transporter", code):
        errs.append("build-appstore.sh: App Store'ga yuklash/topshirish buyrug'i bo'lmasligi shart")


def check_common(root, errs):
    """Hamma konfiguratsiya (1.1.10): login item rozilik bilan, AppIcon, privacy manifest."""
    mm = read(root, "Sources/ObOvozApp/main.swift")
    sm = read(root, "Sources/ObMac/StatusMenu.swift")
    if "ensureEnabled" in mm + sm or "LoginItem.applyOnLaunch()" not in mm:
        errs.append("login item: ishga tushishda faqat LoginItem.applyOnLaunch (o'zi yoqish YO'Q)")
    allsrc = "".join(read(root, os.path.join(d, f)) for d in ("Sources/ObMac", "Sources/ObOvozApp", "Sources/ObCore")
                     for f in sorted(os.listdir(os.path.join(root, d))) if f.endswith(".swift"))
    if allsrc.count("SMAppService.mainApp.register()") != 1 or "try? SMAppService" in allsrc:
        errs.append("login item: register faqat LoginItem.toggle ichida bitta joyda, xato jim yutilmaydi (try? yo'q)")
    yml = read(root, "project.yml")
    if "ASSETCATALOG_COMPILER_APPICON_NAME: AppIcon" not in yml or "Resources/Assets.xcassets" not in yml:
        errs.append("ikonka: project.yml AppIcon va Resources/Assets.xcassets shart")
    try:
        c = __import__("json").loads(read(root, "Resources/Assets.xcassets/AppIcon.appiconset/Contents.json"))
        have = {(i["size"], i["scale"]) for i in c.get("images", []) if i.get("filename")}
        need = {("%dx%d" % (p, p), "%dx" % s) for p in (16, 32, 128, 256, 512) for s in (1, 2)}
        if not need <= have:
            errs.append("ikonka: AppIcon.appiconset to'liq emas (16..512 @1x/@2x)")
    except Exception:
        errs.append("ikonka: AppIcon.appiconset/Contents.json o'qilmadi")
    try:
        pm = plistlib.loads(read(root, "Resources/PrivacyInfo.xcprivacy").encode("utf-8"))
        if pm.get("NSPrivacyTracking") is not False or pm.get("NSPrivacyTrackingDomains") != []:
            errs.append("privacy: NSPrivacyTracking = false va TrackingDomains bo'sh shart")
        if not pm.get("NSPrivacyAccessedAPITypes") or not pm.get("NSPrivacyCollectedDataTypes"):
            errs.append("privacy: AccessedAPITypes va CollectedDataTypes to'ldirilgan bo'lishi shart")
        if "PrivacyInfo.xcprivacy" not in yml:
            errs.append("privacy: project.yml PrivacyInfo.xcprivacy resurs sifatida")
    except Exception:
        errs.append("privacy: Resources/PrivacyInfo.xcprivacy o'qilmadi")


def check_plist_and_sources(root, errs):
    try:
        info = plistlib.loads(read(root, "Resources/Info.plist").encode("utf-8"))
    except Exception:
        errs.append("Release: Resources/Info.plist o'qilmadi"); return
    if "NSAppTransportSecurity" in info:
        errs.append("Release: Info.plist da NSAppTransportSecurity BO'LMASLIGI shart (http/ws faqat Dev: Info-Dev.plist)")
    if info.get("LSUIElement") is not True:
        errs.append("Release: Info.plist LSUIElement = true shart (faqat menyu satri)")
    schemes = [s for t in info.get("CFBundleURLTypes", []) for s in t.get("CFBundleURLSchemes", [])]
    if "obvote" not in schemes:
        errs.append("Release: Info.plist da obvote sxemasi yo'q")
    if info.get("LSRequiresNativeExecution") is not True:
        errs.append("Release: LSRequiresNativeExecution = true shart (Rosetta yo'q)")
    # manba qoidalari (M5): prodda http yo'q
    bc = read(root, "Sources/ObMac/BuildConfig.swift")
    for needle in ("prod: !dev, allowHTTP: dev, allowHTTPOrigins: dev",):
        if needle not in bc:
            errs.append("manba: BuildConfig.swift da '%s' yo'q (prod'da http base/Origin taqiqi)" % needle)
    mn = read(root, "Sources/ObMac/MacNetwork.swift")
    if mn.count("base.isHTTP && !policy.allowHTTP") < 2:
        errs.append("manba: MacNetwork.swift: http base HTTP VA WebSocket yo'lida policy.allowHTTP bilan rad etilishi shart")
    mm = read(root, "Sources/ObOvozApp/main.swift")
    if not re.search(r"#if OB_DEV\s*\nlet obDevBuild = true\s*\n#else\s*\nlet obDevBuild = false", mm):
        errs.append("manba: main.swift: obDevBuild faqat #if OB_DEV da true bo'lishi shart")
    if "BuildPolicy(allowHTTP: bc.dev)" not in mm:
        errs.append("manba: main.swift: BuildPolicy(allowHTTP: bc.dev) shart")
    ex = read(root, "Resources/bootstrap.prod.json.example")
    if "http://" in ex.replace("https://", ""):
        errs.append("Release: bootstrap.prod.json.example da http:// bo'lmasligi shart")


def check_build_script(root, errs):
    b = read(root, "scripts/build-mac.sh")
    need = [
        ("notarizatsiya majburiy", r'OB_NOTARY_PROFILE shart'),
        ("Release'da OB_ALLOW_UNNOTARIZED ishlamaydi", r'"\$OB_CONFIG" = "Release".{0,200}OB_ALLOW_UNNOTARIZED|OB_ALLOW_UNNOTARIZED.{0,200}"\$OB_CONFIG" = "Release"'),
        ("production App Attest kutiladi", r"EXPECT_ENV=production"),
        ("development faqat Dev", r"EXPECT_ENV=development"),
        ("hardened runtime tekshiruvi", r"flags=\.\*runtime"),
        ("Developer ID imzo tekshiruvi", r"Authority=Developer ID Application"),
        ("Team ID tekshiruvi", r"TeamIdentifier="),
        ("notarytool", r"notarytool submit"),
        ("stapler", r"stapler staple"),
        ("check-release chaqiruvi", r"check-release\.py"),
        ("check-bootstrap chaqiruvi", r"check-bootstrap\.py"),
        ("ATS tekshiruvi (Release)", r"NSAppTransportSecurity"),
    ]
    flat = b.replace("\n", " ")
    for name, rx in need:
        if not re.search(rx, flat):
            errs.append("build-mac.sh: '%s' yo'q" % name)


def check_build_number(root, errs):
    """CFBundleVersion = $(CURRENT_PROJECT_VERSION), musbat butun son, RELEASED-BUILDS.txt dagi har tarqatilgan builddan katta (MAC-JAVOBLAR-2 §4)."""
    m = re.search(r'^\s*CURRENT_PROJECT_VERSION:\s*"?([^"\s]*)"?\s*$', read(root, "project.yml"), re.M)
    cur = m.group(1) if m else ""
    if not re.fullmatch(r"[1-9][0-9]{0,8}", cur):
        errs.append("build: CURRENT_PROJECT_VERSION musbat butun son emas")
        return
    for pl in ("Resources/Info.plist", "Resources/Info-Dev.plist"):
        v = plistlib.loads(read(root, pl).encode()).get("CFBundleVersion")
        if v != "$(CURRENT_PROJECT_VERSION)":
            errs.append("build: %s CFBundleVersion = $(CURRENT_PROJECT_VERSION) emas" % pl)
    p = os.path.join(root, "RELEASED-BUILDS.txt")
    if not os.path.exists(p):
        errs.append("build: RELEASED-BUILDS.txt yo'q")
        return
    prev = 0
    with open(p, encoding="utf-8") as f:
        lines = f.read().splitlines()
    for line in lines:
        t = line.strip()
        if not t or t.startswith("#"):
            continue
        b = t.split()[0]
        if not re.fullmatch(r"[1-9][0-9]{0,8}", b) or int(b) <= prev:
            errs.append("build: RELEASED-BUILDS.txt monoton emas yoki yaroqsiz qator")
            return
        prev = int(b)
    if int(cur) <= prev:
        errs.append("build: CURRENT_PROJECT_VERSION oxirgi tarqatilgan builddan katta emas (monoton oshirilsin)")


def run(root, which="all", final=False):
    errs = []
    check_build_number(root, errs)
    cfgs = ["Release", "Dev", "AppStore"] if which == "all" else [which]
    for c in cfgs:
        if c == "AppStore":
            check_appstore(root, errs, final)
        else:
            check_config(root, c, errs)
    if "Release" in cfgs:
        check_plist_and_sources(root, errs)
    check_common(root, errs)
    check_build_script(root, errs)
    return errs


def main(argv):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    args = argv[1:]
    if args[:1] == ["--root"] and len(args) >= 2:
        root = args[1]; args = args[2:]
    final = "--final" in args
    args = [a for a in args if a != "--final"]
    which = args[0] if args else "all"
    if which not in ("Release", "Dev", "AppStore", "all") or len(args) > 1 or (final and which != "AppStore"):
        print("foydalanish: check-release.py [--root <dir>] [Release|Dev|AppStore|all] | AppStore --final", file=sys.stderr); return 2
    errs = run(root, which, final)
    for e in errs:
        print("XATO: " + e, file=sys.stderr)
    if not errs:
        print("check-release: OK (%s)" % which)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
