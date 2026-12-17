"""Generate an optional Mac App Store XcodeGen spec for the local Swift modules.

Use only for hosts that cannot resolve local SwiftPM manifests. Keep application
settings, signing, resources, entitlements and the bootstrap phase unchanged.
"""
from pathlib import Path
import sys


def generate(text, manifest):
    begin = text.index("\npackages:")
    end = text.index("\nsettings:", begin)
    package = text[begin:end]
    if [line.split("#", 1)[0].strip() for line in package.splitlines() if line.strip()] != [
            "packages:", "ObOvozPkg:", "path: ."]:
        raise ValueError("Unexpected package layout")
    spec = text[:begin] + text[end:]
    entry = "\ntargets:\n  ObOvoz:"
    if spec.count(entry) != 1:
        raise ValueError("Unexpected target layout")
    modules = []
    for name, version in (("ObCore", "6"), ("ObMac", "5")):
        old = "      - package: ObOvozPkg\n        product: " + name + "\n"
        if spec.count(old) != 1:
            raise ValueError("Unexpected dependency " + name)
        target = manifest.split('.target(name: "' + name + '",', 1)
        if len(target) != 2:
            raise ValueError("Missing module " + name)
        definition = target[1].split("swiftSettings:", 1)
        if (len(definition) != 2 or 'path: "Sources/' + name + '"' not in definition[0]
                or not definition[1].lstrip().startswith("[.swiftLanguageMode(.v" + version + ")]")):
            raise ValueError("Check SwiftPM settings for " + name)
        spec = spec.replace(old, "      - target: " + name + "\n")
        deps = "\n    dependencies:\n      - target: ObCore" if name == "ObMac" else ""
        modules.append(f'''  {name}:
    type: library.static
    platform: macOS
    sources: [Sources/{name}]{deps}
    settings:
      base: {{SWIFT_VERSION: "{version}.0", SKIP_INSTALL: YES, DEFINES_MODULE: YES, CODE_SIGNING_ALLOWED: NO, MACOSX_DEPLOYMENT_TARGET: "27.0"}}''')
    if "ObOvozPkg" in spec:
        raise ValueError("Unconverted Swift package reference")
    return spec.replace(entry, "\ntargets:\n" + "\n".join(modules) + "\n  ObOvoz:")


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    sys.stdout.write(generate((root / "project.yml").read_text(), (root / "Package.swift").read_text()))
