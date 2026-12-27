#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""The single inventory of the collection: script, CVE, and framework counts,
and COVERAGE.json, the machine-readable index of every script.

  python3 packaging/inventory.py            # print the counts
  python3 packaging/inventory.py --check    # exit 1 if README.md or COVERAGE.json disagree with the tree
  python3 packaging/inventory.py --write    # rewrite the README.md statistics line and COVERAGE.json

Counts:
  scripts     every .sh and .ps1 outside packaging/, automation/, ci/, and tests/
  CVEs        every CVE named in a tool README, outside the generated Red Hat blocks
              (the same set the documentation site's CVE index lists)
  no-CVE      rows of the README.md tables that name no CVE (threats and readiness checks)
  frameworks  agentic attack frameworks in the table of threats/agentic-attacks/README.md

COVERAGE.json lists each script with its folder, language, version, date, the
commands its usage text names (and which of them change the system), the CVEs
its header names, and its README section. It records no test status: each
README section says what its tool was tested against.
"""
import json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_TOP = ("packaging", "automation", "ci", ".git")
CHANGE = {"mitigate", "rollback", "fix", "update", "update-ha", "rotate", "guard", "unguard", "migrate-ppa", "block", "unblock", "harden", "unharden", "mw-harden", "mw-unharden", "clean", "cleanup", "restore", "apply", "quarantine", "enforce", "complain", "remove", "csp"}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
STATS_RE = re.compile(r"^\*\*\d+ scripts addressing .*\*\*$", re.M)

def rel(p): return os.path.relpath(p, ROOT).replace(os.sep, "/")
def read(p): return open(p, encoding="utf-8", errors="replace").read()
def no_rhsa(s): return re.sub(r"<!-- rhsa:begin.*?<!-- rhsa:end -->", "", s, flags=re.S)

def scripts():
    out = []
    for d, dirs, files in os.walk(ROOT):
        r = rel(d)
        if r.split("/")[0] in SKIP_TOP or "/tests" in "/" + r or "/examples" in "/" + r:
            dirs[:] = []; continue
        dirs.sort()
        for f in sorted(files):
            if f.endswith((".sh", ".ps1")) and r != ".": out.append(os.path.join(d, f))
    return out

def readmes():
    out = []
    for d, dirs, files in os.walk(ROOT):
        r = rel(d)
        if r.split("/")[0] in SKIP_TOP: dirs[:] = []; continue
        if r != "." and "README.md" in files and "/examples" not in "/" + r: out.append(os.path.join(d, "README.md"))
    return sorted(out)

def header(p):
    lines = []
    for l in read(p).splitlines()[:140]:
        if l.startswith("#") or l.startswith("<#") or l.startswith(".") or lines and not l.strip(): lines.append(l)
        elif lines and not l.startswith("#"): break
    return "\n".join(lines)

def dispatched(p):
    """The commands the script's own dispatcher accepts: the arms of case "$CMD" in bash, the
    ValidateSet or switch of the command parameter in PowerShell."""
    s = read(p); out = []
    if p.endswith(".ps1"):
        m = re.search(r"ValidateSet\(([^)]*)\)\]\s*\[string\]\s*\$(?:Command|Mode|Action)", s, re.I)
        if m: out = re.findall(r"'([A-Za-z][\w-]*)'", m.group(1))
        else:
            m = re.search(r"switch\s*\(\$(?:Command|Mode|Action)\)\s*\{(.*?)\n\}", s, re.S | re.I)
            if m: out = re.findall(r"^\s*'([A-Za-z][\w-]*)'\s*\{", m.group(1), re.M)
    else:
        for m in re.finditer(r'case "\$\{?(?:CMD|COMMAND|cmd)(?::-[^}]*)?\}?" in\s*\n(.*?)\n\s*esac', s, re.S):
            for lab in re.findall(r"^\s+([a-z][a-z0-9|-]*)\)", m.group(1), re.M):
                for c in lab.split("|"):
                    if c not in out: out.append(c)
        m = re.search(r"Unknown command: \$\{?CMD\}? \(([a-z0-9|-]+)\)", s)   # commands handled before the case, such as export
        if m:
            for c in m.group(1).split("|"):
                if c not in out: out.append(c)
    return [c.lower() for c in out if c.lower() not in ("version", "help", "h", "v")]

def commands(p, h):
    d = dispatched(p)
    if d: return d
    name = os.path.basename(p); cmds = []
    pat1 = re.compile(r"#\s+(?:\./|\.\\|pwsh .*?)?%s\s+(-?[a-z][a-z0-9-]*)" % re.escape(name))
    pat2 = re.compile(r"#   ([a-z][a-z0-9-]*)(?: \(default\))?(?:\s{2,}|\s*$)")
    for l in h.splitlines():
        for m in (pat1.search(l), pat2.match(l)):
            c = m.group(1) if m else None
            if c and not c.startswith("-") and c not in ("version", "help", "usage", "sudo", "bash") and c not in cmds: cmds.append(c)
    return cmds

def field(p, names):
    s = read(p)
    for n in names:
        m = re.search(n, s, re.M)
        if m: return m.group(1)
    return None

def section_of(p, rd):
    """The README anchor whose section names the script with **Script:** or in its commands."""
    s = read(rd); name = os.path.basename(p)
    best = None
    for m in re.finditer(r'<a name="([^"]+)"></a>', s):
        nxt = s.find('<a name="', m.end()); body = s[m.end(): nxt if nxt > 0 else len(s)]
        if re.search(r"\*\*Scripts?:\*\*[^\n]*%s" % re.escape(name), body): return m.group(1)
        if best is None and name in body: best = m.group(1)
    return best

def build():
    sc = scripts()
    cves = set()
    for rd in readmes(): cves |= set(CVE_RE.findall(no_rhsa(read(rd))))
    top = read(os.path.join(ROOT, "README.md"))
    rows = re.findall(r"^\| (\[.*?) \| (.*?) \| (.*?) \| (.*?) \|$", top, re.M)
    nocve = [r for r in rows if not CVE_RE.search(r[2])]
    ag = read(os.path.join(ROOT, "threats/agentic-attacks/README.md"))
    t0 = ag.find("| Framework | Overview"); t1 = ag.find("\n\n", t0)
    fw = []
    for l in ag[t0:t1].splitlines()[2:]:
        fw += [x.strip() for x in l.split("|")[1].split(",") if x.strip()]
    items = []
    for p in sc:
        h = header(p); folder = rel(os.path.dirname(p)); rd = os.path.join(os.path.dirname(p), "README.md")
        cs = commands(p, h)
        items.append({
            "script": rel(p), "folder": folder,
            "language": "PowerShell" if p.endswith(".ps1") else "bash",
            "version": field(p, [r'^SCRIPT_VERSION="([^"]+)"', r"^\$ScriptVersion = '([^']+)'"]),
            "date": field(p, [r'^SCRIPT_DATE="([^"]+)"', r"^\$ScriptDate = '([^']+)'"]),
            "commands": cs, "changes_system": [c for c in cs if c in CHANGE],
            "cves": sorted(set(CVE_RE.findall(h)), key=lambda c: (int(c.split("-")[1]), int(c.split("-")[2]))),
            "readme": rel(rd) + ("#" + section_of(p, rd) if os.path.exists(rd) and section_of(p, rd) else "") if os.path.exists(rd) else None,
        })
    stats = {"scripts": len(sc), "bash": sum(1 for i in items if i["language"] == "bash"),
             "powershell": sum(1 for i in items if i["language"] == "PowerShell"), "cves": len(cves),
             "tools": len(rows), "no_cve": len(nocve), "agentic_frameworks": len(fw)}
    return stats, items, sorted(cves, key=lambda c: (int(c.split("-")[1]), int(c.split("-")[2]))), fw

def stats_line(st):
    return ("**%d scripts addressing %d CVEs, plus %d checks for threats and readiness work that have no CVE, "
            "including indicators for %d agentic AI attack frameworks.**" % (st["scripts"], st["cves"], st["no_cve"], st["agentic_frameworks"]))

def coverage(st, items, cves, fw):
    return json.dumps({"schema": 1, "stats": st, "agentic_frameworks": fw, "cves": cves, "scripts": items}, indent=1, ensure_ascii=False) + "\n"

def main():
    st, items, cves, fw = build()
    readme = os.path.join(ROOT, "README.md"); cov = os.path.join(ROOT, "COVERAGE.json")
    line = stats_line(st); cj = coverage(st, items, cves, fw)
    arg = sys.argv[1] if len(sys.argv) > 1 else ""
    if arg == "--write":
        s = read(readme)
        if not STATS_RE.search(s): sys.exit("README.md has no statistics line to replace")
        open(readme, "w", encoding="utf-8").write(STATS_RE.sub(line, s, count=1))
        open(cov, "w", encoding="utf-8").write(cj)
        print("wrote README.md statistics and COVERAGE.json:", line)
    elif arg == "--check":
        bad = []
        if line not in read(readme): bad.append("README.md statistics line differs from the tree; run --write")
        if not os.path.exists(cov) or read(cov) != cj: bad.append("COVERAGE.json differs from the tree; run --write")
        for b in bad: print(b)
        if bad: sys.exit(1)
        print("inventory: README.md and COVERAGE.json match the tree:", json.dumps(st))
    else:
        print(json.dumps(st)); print(line)

if __name__ == "__main__":
    main()
