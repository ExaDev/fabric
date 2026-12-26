"""Apply each mutant of a suite to the checked-out tree and require the named test to fail."""
import json, os, re, subprocess, sys

tree, suite = sys.argv[1], sys.argv[2]
mutants = json.load(open(os.path.join(os.path.dirname(__file__), suite + ".json")))
only = sys.argv[3:]

def run(command):
    done = subprocess.run(["bash", "-c", command], cwd=tree, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return done.returncode, done.stdout

baselines, summary, bad = set(), [], 0
for m in mutants:
    if m["command"] not in baselines:
        code, out = run(m["command"])
        ran = re.findall(r"^test (\S+) .*?ok$", out, re.M)
        print(f"BASELINE exit={code} passed={len(ran)}: {m['command']}")
        if code != 0 or not ran:
            print(out[-6000:]); sys.exit(1)
        baselines.add(m["command"])
    path = os.path.join(tree, m["file"])
    before = open(path).read()
    if before.count(m["old"]) != 1:
        summary.append(f"BAD-EDIT  {m['name']} ({before.count(m['old'])} matches)"); bad += 1; continue
    open(path, "w").write(before.replace(m["old"], m["new"]))
    code, out = run(m["command"])
    open(path, "w").write(before)
    failed = sorted(set(re.findall(r"^test (\S+) .*FAILED$", out, re.M)) | set(re.findall(r"^    (\S+::\S+)$", out, re.M)))
    if failed:
        summary.append(f"KILLED    {m['name']}  by {', '.join(failed)}")
    else:
        bad += 1
        summary.append(f"SURVIVED  {m['name']} (exit {code})"); print(f"--- {m['name']}\n{out[-3500:]}")
print("\n".join(["SUMMARY " + suite] + summary)); sys.exit(1 if bad else 0)
