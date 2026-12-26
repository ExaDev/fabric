"""Break one behaviour at a time and check that the test for it fails."""
import os, pathlib, re, subprocess, sys

MUTATIONS = []

def m(name, file, old, new, args, root=False):
    MUTATIONS.append((name, file, old, new, args, root))

exec(pathlib.Path(sys.argv[1]).read_text())
check_only = len(sys.argv) > 2

def run(args, root):
    env = dict(os.environ)
    if root:
        env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"] = "sudo"
    p = subprocess.run(["timeout", "900", "cargo", "test", "--locked", *args.split()], env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.returncode, p.stdout

for name, file, old, _, _, _ in MUTATIONS:
    assert pathlib.Path(file).read_text().count(old) == 1, (name, pathlib.Path(file).read_text().count(old))
if check_only:
    print(len(MUTATIONS), "apply")
    sys.exit()

bad = 0
for args, root in dict.fromkeys((x[4], x[5]) for x in MUTATIONS):
    code, out = run(args, root)
    passed = sum(int(n) for n in re.findall(r"test result: ok\. (\d+) passed", out))
    print(f"RESULT unchanged: exit {code}, {passed} passed: {args}", flush=True)
    if code or not passed:
        bad += 1
        print(out[-3000:])
for name, file, old, new, args, root in MUTATIONS:
    path = pathlib.Path(file)
    text = path.read_text()
    path.write_text(text.replace(old, new))
    try:
        code, out = run(args, root)
    finally:
        path.write_text(text)
    if "could not compile" in out:
        verdict = "NOT COMPILED"
        print(out[-2500:])
    elif code == 124:
        verdict = "KILLED (hung)"
    elif code:
        why = re.findall(r"panicked at [^\n]*\n[^\n]*", out)
        verdict = "KILLED " + " | ".join(w.replace("\n", " ")[:220] for w in why[:2])
    else:
        verdict = "SURVIVED"
    bad += not verdict.startswith("KILLED")
    print(f"RESULT {name}: {verdict}", flush=True)
sys.exit(bool(bad))
