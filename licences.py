# collects the licences of everything built into pipsure
import json
import pathlib
import subprocess
import sys

command = ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", sys.argv[1]]
packages = [p for p in json.loads(subprocess.check_output(command))["packages"] if p["source"]]
out = []
for p in packages:
    folder = pathlib.Path(p["manifest_path"]).parent
    files = [f for f in sorted(folder.iterdir()) if f.is_file() and f.name.lower().startswith(("licen", "copying", "notice", "unlicense"))]
    out.append(f"=== {p['name']} {p['version']} ({p['license']})\n")
    out += [f.read_text("utf-8", "replace") + "\n" for f in files]
    if not files:
        print("no licence file:", p["name"], p["license"])
pathlib.Path("THIRD-PARTY.txt").write_text("\n".join(out), "utf-8")
print(len(packages), "packages")
