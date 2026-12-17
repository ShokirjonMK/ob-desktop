#!/usr/bin/env python3
"""Imzolangan yig'ma (build-dev-signed.sh, build-mac.sh) konfiguratsiya xatolarini ANIQ SABAB bilan tushuntiradi.

  python3 -I scripts/build_diag.py toolchain            # yig'ishdan oldin: Xcode tanlangan, macOS SDK >= 26, xcodegen
  python3 -I scripts/build_diag.py explain <xcodebuild.log>   # xcodebuild xatosidan keyin: ma'lum sabablar va yechim

Chiqish: toolchain 0 = joyida, 1 = xato. explain doim 0 (faqat izoh chop etadi; asosiy skript xato kodi bilan to'xtaydi).
Maxfiy qiymat chop etilmaydi: jurnal satri qaytarilmaydi, faqat sabab nomi va yechim.
"""
import os
import re
import shutil
import subprocess
import sys

MIN_SDK = 26  # 2026-12-07: ilova macOS 15 da ham ishlaydi (egasi qarori), Xcode 26.x SDK yetarli

# (regex, sabab, yechim) — birinchi mosi emas, HAMMA moslari ko'rsatiladi (bir nechta sabab bo'lishi mumkin)
RULES = [
    (r"(?s)^(?=.*(?:Could not resolve package dependencies|Invalid manifest|Package\.swift: error:))(?=.*sandbox-exec: sandbox_apply: Operation not permitted)",
     "SwiftPM loyiha paketini shu sessiyada ocha olmadi",
     "Mac App Store uchun OB_STORE_NATIVE=1 bilan scripts/release-all.sh mas ni ishga tushiring."),
    (r"A timestamp was expected but was not found|timestamp service is not available",
     "Apple imzo uchun vaqt tamg‘asini qaytarmadi",
     "Mac Terminalida tarmoq va tizim vaqtini tekshiring. --timestamp talabini saqlang."),
    (r"No Accounts", "Xcode'da Apple hisobi yo'q",
     "Xcode > Settings > Accounts > '+' > Apple ID (Team V845339WXU). Parolni egasi kiritadi"),
    (r"No Account for Team", "Xcode hisobida Team V845339WXU yo'q",
     "Xcode > Settings > Accounts: shu jamoa a'zosi bo'lgan Apple ID bilan kiring"),
    (r"doesn.t support the App Attest capability|App Attest capability|DeviceCheck App Attest",
     "Xcode tanlangan profil bilan App Attest ruxsatini tasdiqlamadi",
     "Profil, .entitlements, Xcode yaratgan .xcent va yakuniy imzoni solishtiring. App ID holatini portalda alohida tekshiring."),
    (r"No profiles for '?uz\.openbudget\.desktop'? were found|No matching provisioning profiles found",
     "uz.openbudget.desktop uchun provisioning profile topilmadi",
     "portalda App ID uz.openbudget.desktop borligini tekshiring; dev: -allowProvisioningUpdates (skript beradi); Release: OB_PROFILE nomi aniq"),
    (r"An App ID with Identifier '?uz\.openbudget\.desktop'? is not available|bundle identifier .* is not available",
     "uz.openbudget.desktop boshqa jamoada band",
     "App ID Team V845339WXU da bo'lishi kerak (egasi tekshiradi)"),
    (r"has no devices|device .* (is )?not (registered|included)|doesn.t include the currently selected device|doesn.t include this Mac",
     "shu Mac jamoa qurilmalarida yoki profilda yo'q",
     "Xcode avtomatik imzolash qurilmani qo'shadi (-allowProvisioningUpdates); bo'lmasa portal > Devices ga Provisioning UDID qo'shing"),
    (r"No signing certificate|No certificate for team|signing certificate .* not found|no identity found",
     "imzo sertifikati keychain'da yo'q",
     "dev: Xcode > Settings > Accounts > Manage Certificates > '+' Apple Development; Release: Developer ID Application/Installer"),
    (r"requires a development team|Signing for \"ObOvoz\" requires a development team",
     "DEVELOPMENT_TEAM berilmagan", "skriptlar V845339WXU beradi; project.yml/OB_TEAM_ID ni tekshiring"),
    (r"errSecInternalComponent|User interaction is not allowed",
     "keychain qulflangan (masalan SSH sessiyasi)",
     "Mac'ning o'zida (grafik sessiyada) ishga tushiring yoki 'security unlock-keychain' (parolni egasi kiritadi)"),
    (r"(certificate|provisioning profile).*(has expired|is expired)",
     "sertifikat yoki profil muddati o'tgan", "portalda yangilang; Xcode > Settings > Accounts > Download Manual Profiles"),
    (r"Unable to log in|session has expired|authentication.*(failed|required)|Your session has expired",
     "Apple ID sessiyasi eskirgan", "Xcode > Settings > Accounts: hisobga qayta kiring (egasi)"),
    (r"SDK \"macosx\d+(\.\d+)?\" cannot be located|unable to find sdk", "macOS SDK topilmadi",
     "Xcode 27+ o'rnating va tanlang: sudo xcode-select -s /Applications/Xcode.app"),
]


def explain(log):
    """[(sabab, yechim)] — jurnalda topilgan ma'lum sabablar (takrorsiz, tartib saqlanadi)."""
    out = []
    for rx, why, fix in RULES:
        if re.search(rx, log, re.I) and (why, fix) not in out:
            out.append((why, fix))
    return out


def sdk_major(version):
    m = re.match(r"(\d+)", version or "")
    return int(m.group(1)) if m else None


def toolchain_errors(developer_dir, sdk_version, have_xcodegen):
    errs = []
    if not developer_dir or "CommandLineTools" in developer_dir:
        errs.append(("Xcode tanlanmagan (faqat Command Line Tools)", "sudo xcode-select -s /Applications/Xcode.app"))
    major = sdk_major(sdk_version)
    if major is None:
        errs.append(("macOS SDK versiyasi o'qilmadi", "Xcode 27+ o'rnating, bir marta oching: xcodebuild -runFirstLaunch"))
    elif major < MIN_SDK:
        errs.append((f"macOS SDK {sdk_version} (< {MIN_SDK}): Dev yig'ma macOS 26 SDK talab qiladi",
                     "Xcode 27+ o'rnating va tanlang (MAC27-SOZLASH.md §1)"))
    if not have_xcodegen:
        errs.append(("xcodegen yo'q", "brew install xcodegen (yoki rasmiy manbadan, MAC-SINOV-HISOBOTI 7-sinov)"))
    return errs


def main(argv):
    if len(argv) >= 2 and argv[1] == "toolchain":
        dev = subprocess.run(["xcode-select", "-p"], capture_output=True, text=True).stdout.strip()
        sdk = subprocess.run(["xcrun", "--sdk", "macosx", "--show-sdk-version"], capture_output=True, text=True).stdout.strip()
        errs = toolchain_errors(dev, sdk, shutil.which("xcodegen") is not None)
        for why, fix in errs:
            print(f"XATO: {why}\n  yechim: {fix}", file=sys.stderr)
        if not errs:
            print(f"toolchain OK: {dev}, macOS SDK {sdk}")
        return 1 if errs else 0
    if len(argv) == 3 and argv[1] == "explain":
        try:
            with open(argv[2], encoding="utf-8", errors="replace") as f:
                log = f.read()
        except OSError:
            log = ""
        found = explain(log)
        if found:
            print("yig'ma to'xtadi, aniqlangan sabab(lar):", file=sys.stderr)
            for why, fix in found:
                print(f"  - {why}\n    yechim: {fix}", file=sys.stderr)
        else:
            print(f"yig'ma to'xtadi: sabab avtomatik aniqlanmadi, to'liq jurnal: {os.path.abspath(argv[2])} (\"error:\" satrlari)", file=sys.stderr)
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
