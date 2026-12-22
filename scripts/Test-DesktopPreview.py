"""Check real offscreen WPF/WebView2 captures, with no VPN session or user profile."""
if not __debug__:
    raise SystemExit("CarbonVPN checks require Python assertions. Remove -O and PYTHONOPTIMIZE.")

import argparse
import hashlib
from io import BytesIO

from PIL import Image, ImageStat
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "src/CarbonVPN.App/bin/x64/Release/net10.0-windows/CarbonVPN.exe"
ARTIFACTS = ROOT / "artifacts"


def validate_screen(png, seen, label):
    try:
        with Image.open(BytesIO(png), formats=["PNG"]) as source:
            width, height = source.size
            if width < 640 or height < 360 or width * height > 40_000_000:
                raise ValueError(f"{label} unexpected capture size {source.size}")
            source.verify()
        with Image.open(BytesIO(png), formats=["PNG"]) as source:
            pixels = source.convert("RGBA")
            if pixels.getchannel("A").getextrema()[0] < 255:
                if pixels.getchannel("A").getbbox() is None:
                    raise ValueError(f"{label} transparent capture")
                pixels = Image.alpha_composite(Image.new("RGBA", pixels.size, "black"), pixels)
            rgb = pixels.convert("RGB")
            if max(ImageStat.Stat(rgb).stddev) < 5:
                raise ValueError(f"{label} blank capture")
            digest = hashlib.sha256(rgb.tobytes()).digest()
    except (OSError, SyntaxError) as error:
        raise ValueError(f"{label} corrupted PNG") from error
    if digest in seen:
        raise ValueError(f"{label} duplicates {seen[digest]}")
    seen[digest] = label


def check_rejections():
    def encode(pixels, compression=6):
        buffer = BytesIO()
        pixels.save(buffer, format="PNG", compress_level=compression)
        return buffer.getvalue()

    seen = {}
    fixture = Image.new("RGB", (800, 600), "white")
    blank = encode(fixture)
    fixture.paste("black", (0, 0, 400, 600))
    png = encode(fixture)
    validate_screen(png, seen, "positive")
    for data, reason in [(b"?" * 1026, "corrupted"), (png[:-100], "corrupted"), (blank, "blank"),
                         (encode(fixture, 0), "duplicates"), (encode(Image.new("RGB", (8, 8))), "size")]:
        try:
            validate_screen(data, seen, "negative")
        except ValueError as error:
            if reason not in str(error):
                raise
        else:
            raise AssertionError(f"Accepted {reason} PNG")


def capture(mode, views, seen, app_path=APP):
    target = ARTIFACTS / "desktop-preview" / mode
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="CarbonVPN-Desktop-", ignore_cleanup_errors=True) as temp:
        data = Path(temp)
        args = [str(app_path), "--self-test", "--report", str(data / "report.json")]
        if mode == "fresh":
            args.append("--preview")
        else:
            (data / "config.json").write_text(json.dumps({"simpleMode": mode == "simple"}), encoding="utf-8")
        started = time.time_ns()
        process = subprocess.run(args, cwd=data, env={**os.environ, "CARBONVPN_DATA_DIR": temp},
                                 creationflags=subprocess.CREATE_NO_WINDOW, timeout=150)
        result = json.loads((data / "report.json").read_bytes())
        assert not process.returncode and result["ok"], result["error"]
        assert result["isSelfTestMode"] and result["ipcGetStateVerified"] and result["uiReadyReceived"]
        assert not result["coreRunning"] and result["serverCount"] == 0
        if mode != "fresh":
            assert json.loads((data / "config.json").read_bytes())["simpleMode"] == (mode == "simple")
        for view in views:
            name = "ui-preview" + ("" if view == "welcome" else "-" + view) + ".png"
            image = ARTIFACTS / name
            assert image.stat().st_mtime_ns >= started, (mode, view, "stale capture")
            png = image.read_bytes()
            validate_screen(png, seen, f"{mode}/{view}")
            (target / (view + ".png")).write_bytes(png)
        print(mode, *views, "OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--validate-shot", type=Path)
    parser.add_argument("--app", type=Path, default=APP, help="Path to CarbonVPN.exe under test")
    args = parser.parse_args()
    if args.validate_shot:
        validate_screen(args.validate_shot.read_bytes(), {}, args.validate_shot.name)
        raise SystemExit(0)
    app_path = args.app.resolve()
    if not app_path.is_file():
        raise SystemExit(f"CarbonVPN executable not found: {app_path}")
    check_rejections()
    captures = {}
    capture("fresh", ["welcome", "dashboard", "settings"], captures, app_path)
    capture("simple", ["dashboard", "settings"], captures, app_path)
    capture("advanced", ["dashboard", "tunnels", "dispatcher", "game", "vps", "settings"], captures, app_path)
