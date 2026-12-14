#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
# PrivacySafe Security Patches: the example records and reports in automation/examples/.
# Donate: https://privacysafe.foundation/donate
#
#   packaging/report-examples.py --write     render every set of example reports from its records
#   packaging/report-examples.py --check     exit 1 if a rendered example differs from what psf-report gives now
#   packaging/report-examples.py --import [--set post-quantum|agentic] --old-host NAME [--path OLD=NEW]... HOST=FILE[,FILE]... [HOST=FILE...]
#                                            make a set's records from real runs (--output jsonl), then --write
#
# Three sets. automation/examples/: four runs of four tools on two hosts, in example-records.jsonl. system/post-quantum/
# examples/: pq-readiness on one host, a run to a file: the first check, apply ssh, the check after the changes, and
# guidance; they make three reports (readiness, mitigation, guidance). threats/agentic-attacks/examples/:
# agentic-attack-check on one test host with planted indicators, a run to a file: check and hunt, then check and hunt
# again after the fixes; they make two reports (findings, follow-up).
#
# --import keeps every record a tool wrote and replaces only what identifies the machine it ran on: the host name
# (in the host field, the run id and the banner line), the paths given with --path, and the times, which move to
# the set's start (Nov. 25, 2026 at 06:00 UTC for the automation set) with each run's own spacing kept. It stops
# if the old host name or an old path is still in the result. The reports are rendered with SOURCE_DATE_EPOCH set to a minute after the last record,
# so the same records always give the same files, byte for byte.
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EX = os.path.join(ROOT, "automation", "examples")
RECORDS = os.path.join(EX, "example-records.jsonl")
REPORT = os.path.join(ROOT, "automation", "psf-report.py")
START = datetime.datetime(2026, 11, 25, 6, 0, 0, tzinfo=datetime.timezone.utc)
FORMATS = [("summary", "summary.txt"), ("text", "report.txt"), ("md", "report.md"), ("html", "report.html"), ("pdf", "report.pdf")]
PQ = os.path.join(ROOT, "system", "post-quantum", "examples")
AG = os.path.join(ROOT, "threats", "agentic-attacks", "examples")
SETS = {
    "automation": {"dir": EX, "start": START, "status": True, "files": ["example-records.jsonl"],
                   "reports": [("example", "Example security check report", ["example-records.jsonl"])]},
    "post-quantum": {"dir": PQ, "start": datetime.datetime(2026, 12, 6, 6, 0, 0, tzinfo=datetime.timezone.utc), "status": False,
                     "files": ["check-before.jsonl", "apply-ssh.jsonl", "check-after.jsonl", "guidance.jsonl"],
                     "reports": [("readiness", "Post-quantum readiness report", ["check-before.jsonl"]),
                                 ("mitigation", "Post-quantum mitigation report", ["check-before.jsonl", "apply-ssh.jsonl", "check-after.jsonl"]),
                                 ("guidance", "Post-quantum guidance", ["guidance.jsonl"])]},
    "agentic": {"dir": AG, "start": datetime.datetime(2026, 12, 8, 7, 0, 0, tzinfo=datetime.timezone.utc), "status": False,
                "files": ["check-before.jsonl", "hunt-before.jsonl", "check-after.jsonl", "hunt-after.jsonl"],
                "reports": [("findings", "Agentic attack findings report", ["check-before.jsonl", "hunt-before.jsonl"]),
                            ("follow-up", "Agentic attack follow-up report",
                             ["check-before.jsonl", "hunt-before.jsonl", "check-after.jsonl", "hunt-after.jsonl"])]},
}


def outputs(cfg):
    """Every file a set renders, by name."""
    names = ["%s-%s" % (prefix, n) for prefix, _, _ in cfg["reports"] for _, n in FORMATS]
    return names + (["example-status.txt"] if cfg["status"] else [])


def ts_parse(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)


def ts_fmt(d):
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def import_runs(old_host, paths, groups, cfg):
    out, clock, pid, per_file = [], cfg["start"], 4701, []
    for host, files in groups:
        for f in files:
            recs = [json.loads(l) for l in open(f, encoding="utf-8") if l.strip()]
            if not recs or recs[0].get("type") != "start" or recs[-1].get("type") != "verdict":
                raise SystemExit("%s is not one whole run written with --output jsonl" % f)
            t0, t_end = ts_parse(recs[0]["ts"]), ts_parse(recs[-1]["ts"])   # read before the times are rewritten
            run = "%s-%s-%s-%d" % (host, recs[0]["tool"], clock.strftime("%Y%m%dT%H%M%SZ"), pid)
            for r in recs:
                new = clock + (ts_parse(r["ts"]) - t0)
                r["host"], r["run"], r["ts"] = host, run, ts_fmt(new)
                for k in ("msg", "path"):
                    if k in r:
                        v = re.sub(r" on %s at \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ" % re.escape(old_host),
                                   " on %s at %s" % (host, ts_fmt(new)), r[k])
                        for a, b in paths:
                            v = v.replace(a, b)
                        r[k] = v
                out.append(r)
            per_file.append((f, recs))
            clock = clock + (t_end - t0) + datetime.timedelta(seconds=2)
            pid += 1
    text = "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in out)
    leftovers = [w for w in [old_host] + [a for a, _ in paths] if re.search(r"(?<![\w.-])%s(?![\w-])" % re.escape(w), text)]
    if leftovers:
        raise SystemExit("still in the records after the import: %s" % ", ".join(leftovers))
    os.makedirs(cfg["dir"], exist_ok=True)
    if len(cfg["files"]) == 1:
        targets = [(os.path.join(cfg["dir"], cfg["files"][0]), out)]
    else:
        # a run to a file, in the set's order
        if len(per_file) != len(cfg["files"]):
            raise SystemExit("this set needs %d runs, in this order: %s" % (len(cfg["files"]), ", ".join(cfg["files"])))
        targets = [(os.path.join(cfg["dir"], name), recs) for name, (_, recs) in zip(cfg["files"], per_file)]
    for path, recs in targets:
        with open(path, "w", encoding="utf-8") as f:
            f.write("".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in recs))
        print("wrote %s: %d records" % (os.path.relpath(path, ROOT), len(recs)))


def render(cfg, folder):
    src = cfg["dir"]
    last = max(ts_parse(json.loads(l)["ts"]) for n in cfg["files"] for l in open(os.path.join(src, n), encoding="utf-8") if l.strip())
    env = dict(os.environ, SOURCE_DATE_EPOCH=str(int(last.timestamp()) + 60))
    env["PATH"] = "/usr/bin:/bin"         # psf-status names psf-report by its path in the tree, wherever it is installed
    env["PYTHONIOENCODING"] = "utf-8"     # the same dots whatever the locale of the machine that renders it
    if cfg["status"]:
        with open(os.path.join(folder, "example-status.txt"), "w", encoding="utf-8") as f:
            subprocess.run([sys.executable, os.path.join(ROOT, "automation", "psf-status.py"), "--color", "never",
                            "--now", ts_fmt(last + datetime.timedelta(seconds=60)), os.path.relpath(RECORDS, ROOT)],
                           stdout=f, env=env, cwd=ROOT)
    for prefix, title, files in cfg["reports"]:
        for fmt, name in FORMATS:
            args = [sys.executable, REPORT, "--format", fmt, "--title", title, "--out",
                    os.path.join(folder, "%s-%s" % (prefix, name))] + [os.path.relpath(os.path.join(src, n), ROOT) for n in files]
            subprocess.run(args, check=True, env=env, cwd=ROOT)


def main(argv):
    if len(argv) >= 2 and argv[1] == "--import":
        old_host, paths, groups, i, which = None, [], [], 2, "automation"
        while i < len(argv):
            a = argv[i]
            if a == "--set":
                which = argv[i + 1]; i += 2
                if which not in SETS:
                    print("--set: one of %s" % ", ".join(SETS), file=sys.stderr)
                    return 2
            elif a == "--old-host":
                old_host = argv[i + 1]; i += 2
            elif a == "--path":
                o, n = argv[i + 1].split("=", 1); paths.append((o, n)); i += 2
            else:
                h, files = a.split("=", 1); groups.append((h, files.split(","))); i += 1
        if not old_host or not groups:
            print("--import needs --old-host and at least one HOST=FILE", file=sys.stderr)
            return 2
        cfg = SETS[which]
        import_runs(old_host, paths, groups, cfg)
        render(cfg, cfg["dir"])
        print("rendered %d example reports" % len(outputs(cfg)))
        return 0
    if len(argv) != 2 or argv[1] not in ("--write", "--check"):
        print("usage: report-examples.py --write | --check | --import ...", file=sys.stderr)
        return 2
    if argv[1] == "--write":
        n = 0
        for cfg in SETS.values():
            render(cfg, cfg["dir"])
            n += len(outputs(cfg))
        print("rendered %d example reports" % n)
        return 0
    stale, n = [], 0
    for cfg in SETS.values():
        with tempfile.TemporaryDirectory() as t:
            render(cfg, t)
            for name in outputs(cfg):
                p = os.path.join(cfg["dir"], name)
                n += 1
                if not os.path.exists(p) or open(os.path.join(t, name), "rb").read() != open(p, "rb").read():
                    stale.append(os.path.relpath(p, ROOT))
    for p in stale:
        print("out of date: " + p)
    if stale:
        print("run packaging/report-examples.py --write")
        return 1
    print("the %d example reports match what psf-report and psf-status give now" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

# Assisted-by: Claude Opus 5.5
