import hashlib
import io
import plistlib
import shutil
import stat
import sys
import urllib.request
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

XRAY_VERSION = "26.11.9"
XRAY_SHA256 = "233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26"
XRAY_ASSET = "Xray-macos-arm64-v8a.zip"


def fetch_xray(cache):
    if not cache.is_file():
        url = f"https://github.com/XTLS/Xray-core/releases/download/v{XRAY_VERSION}/{XRAY_ASSET}"
        with urllib.request.urlopen(url, timeout=90) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != XRAY_SHA256:
            raise ValueError("Unexpected SHA-256 for the downloaded Xray archive")
        cache.write_bytes(data)
    data = cache.read_bytes()
    if hashlib.sha256(data).hexdigest() != XRAY_SHA256:
        raise ValueError(f"Unexpected SHA-256 for {cache}")
    return ZipFile(io.BytesIO(data))


def write_file(archive, name, data, executable=False):
    mode = 0o755 if executable else 0o644
    entry = ZipInfo(name)
    entry.create_system = 3
    entry.external_attr = (stat.S_IFREG | mode) << 16
    archive.writestr(entry, data, compress_type=ZIP_DEFLATED)


def require_arm64(data, name):
    if data[:8] != bytes.fromhex("cffaedfe0c000001"):
        raise ValueError(f"{name} must be a Mach-O arm64 executable")


def package(output, binary, cache, windows, proxy, licenses):
    plist = plistlib.dumps({
        "CFBundleDevelopmentRegion": "ru",
        "CFBundleDisplayName": "AWG + VLESS",
        "CFBundleExecutable": "AWG-VLESS",
        "CFBundleIdentifier": "local.awg-vless.desktop",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "AWG-VLESS",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "0.1.0",
        "CFBundleVersion": "1",
        "LSMinimumSystemVersion": "13.0",
        "LSUIElement": True,
    })
    base = "AWG-VLESS.app/Contents"
    launcher = binary.read_bytes()
    require_arm64(launcher, binary)
    with fetch_xray(cache) as xray, ZipFile(output / "AWG-VLESS-macOS-arm64.zip", "w") as archive:
        for name in ("geosite.dat", "geoip.dat"):
            (proxy / name).write_bytes(xray.read(name))
        core = xray.read("xray")
        require_arm64(core, "Xray")
        write_file(archive, f"{base}/Info.plist", plist)
        write_file(archive, f"{base}/MacOS/AWG-VLESS", launcher, executable=True)
        write_file(archive, f"{base}/MacOS/xray", core, executable=True)
        for name in ("AmneziaWG.txt", "Xray.txt"):
            write_file(archive, f"{base}/Resources/licenses/{name}", (licenses / name).read_bytes())
    shutil.make_archive(str(output / "AWG-VLESS-Windows-x64"), "zip", windows)
    shutil.make_archive(str(output / "Xray-Proxy-Windows-x64"), "zip", proxy)


if __name__ == "__main__":
    package(*(Path(arg) for arg in sys.argv[1:]))
