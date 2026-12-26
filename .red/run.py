"""Applies each mutation of mutations.json alone and runs its command. A mutation is RED when a test fails, or when the output has the text that the mutation names in "says". Exits 1 if one survives or does not compile, or if a command fails without a mutation."""
import json, pathlib, re, subprocess, sys

def run(command):
    r = subprocess.run(command, shell=True, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

ms = json.loads(pathlib.Path(sys.argv[1]).read_text())
bad = []
for command in sorted({m["command"] for m in ms}):
    code, out = run(command)
    print("BASE", "GREEN" if code == 0 else "RED", command, flush=True)
    if code:
        bad.append(command); print(out[-6000:], flush=True)
for m in ms:
    path = pathlib.Path(m["file"]); src = path.read_text()
    assert src.count(m["old"]) == 1, (m["name"], src.count(m["old"]))
    path.write_text(src.replace(m["old"], m["new"]))
    code, out = run(m["command"])
    path.write_text(src)
    failed = sorted(set(re.findall(r"^test (\S+)(?: - should panic)? \.\.\. FAILED$", out, re.M)))
    if m.get("says") and code and m["says"] in out:
        failed.append("output: " + m["says"])
    print("RED" if failed else ("NO-COMPILE" if "could not compile" in out else "SURVIVED"), m["name"], "|", ", ".join(failed), flush=True)
    if not failed:
        bad.append(m["name"]); print(out[-3000:], flush=True)
sys.exit(1 if bad else 0)
