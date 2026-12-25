"""Prints the license of every library compiled into Homestead. Their licenses require this in a published image."""
import json, pathlib, subprocess

NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE", "COPYRIGHT")
metadata = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--format-version", "1"]))
print(pathlib.Path("LICENSE").read_text())
for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
    if not package["source"]:
        continue
    print("=" * 80, f"{package['name']} {package['version']} ({package['license']})", package["repository"] or "", sep="\n")
    for file in sorted(pathlib.Path(package["manifest_path"]).parent.iterdir()):
        if file.is_file() and file.name.upper().startswith(NAMES):
            print(f"\n--- {file.name}\n{file.read_text(errors='replace').strip()}")
