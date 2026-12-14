#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
# PrivacySafe Security Patches: house style and grammar checks for the documentation and the text the tools print.
# Donate: https://privacysafe.foundation/donate
# Assisted-by: Claude Opus 5.5
#
#   packaging/check-style.py            report what it finds; exit 1 if anything
#   packaging/check-style.py FILE...    check only these files
#
# Checks: en and em dashes (we use none); words repeated by mistake ("the the"); British spellings where we write
# US English; FLOSS, never open source; public protocols, not open or transparent ones; compound modifiers we
# hyphenate (well-known, well-documented, long-term, real-world,
# state-of-the-art, end-to-end and others); bare "Linux distributions" (we say GNU/Linux); the threat's name
# always in quotation marks ("harvest now, decrypt later"); AP dates (Sept. 16, 2026, Dec. 2; March to July in
# full; no day-first dates) and U.S. The serial comma (A, B, and C) is house style too, but is not checked here,
# because a pattern cannot tell a list from a clause. Quotations from other
# sources are exempt: a line can opt out of one rule with "style: allow RULE" in a comment, or a quoted span (in
# straight double quotes) is skipped for the compound and spelling rules. The author's protected wording, listed in
# packaging/protected-text.txt, is exempt from every rule and must appear in its file byte for byte: a changed or
# missing entry is reported as a [protected] finding.
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

WELL = r"(?:documented|known|defined|tested|maintained|established|understood|studied|suited|engineered|funded|resourced|written|designed|supported|chosen|formed|structured|integrated|vetted)"
COMPOUNDS = [
    # always hyphenated, before a noun and after a verb ("a well-documented flaw", "the flaw is well-documented")
    (r"\b(?:well|ill|better|best) " + WELL + r"\b", "hyphenate: well-known, well-documented"),
    (r"\blong term\b", "long-term"),
    (r"\bshort term\b", "short-term"),
    (r"\b(?:long|short) lived\b", "long-lived, short-lived"),
    (r"\breal world\b", "real-world"),
    (r"(?i)\bopen[- ]source\b(?! Software)(?<!Magento Open Source)", "say FLOSS"),
    (r"(?i)\b(?:open|transparent) (?:protocols?|standards?)\b|\btransparently chosen\b|\bopenly vetted\b", "say public protocols, publicly vetted"),
    (r"\bstate of the art\b", "state-of-the-art"),
    (r"\bend to end\b", "end-to-end"),
    (r"\bup to date\b", "up-to-date"),
    (r"\bhigh (?:security|value|impact|risk) (?=[a-z])", "high-security, high-value ... before a noun"),
    (r"\bpost quantum\b", "post-quantum"),
    (r"\buse after free\b", "use-after-free"),
    (r"(?i)(?<![A-Za-z/])Linux[- ]based\b", "GNU/Linux-based, never Linux-based"),
    (r"\bdenial of service (?=(?:flaws?|attacks?|bugs?|vulnerabilit\w+|issues?|risks?|conditions?)\b)", "denial-of-service before a noun"),
    (r"\b(?:is|are) read only and\b", "read-only"),
    (r"\butiliz", "use"),
    (r"\bquantum (?:safe|resistant) (?=[a-z])", "quantum-safe, quantum-resistant before a noun"),
    (r"\bup to date (?=[a-z]+)", "up-to-date before a noun"),
]
BRITISH = r"\b(?:colour|behaviour|favour|honour|neighbour|labour|licence|towards|whilst|amongst|grey|centre|defence|catalogue|programme|analyse|analysed|labelled|modelling|travelled|cancelled|organis(?:e|ed|es|ing|ation)|recognis(?:e|ed|es|ing)|prioritis(?:e|ed|es|ing)|minimis(?:e|ed|es|ing)|optimis(?:e|ed|es|ing)|authoris(?:e|ed|es|ing|ation)|standardis(?:e|ed|es|ing|ation)|utilis(?:e|ed|es|ing)|realis(?:e|ed|es|ing)|serialis(?:e|ed|es|ing|ation)|initialis(?:e|ed|es|ing|ation))\b"
REPEAT = re.compile(r"(?<![-\w])([a-z]{2,}) \1\b")
REPEAT_OK = {"that", "had", "do", "no", "ha"}
QUOTED = re.compile(r'"[^"\n]*"')
URL = re.compile(r"(?:https?://|www\.)\S+|\]\([^)]*\)")
CODE = re.compile(r"`[^`\n]*`")
LINUX = re.compile(r"(?<!GNU/)(?<!Amazon )(?<!Rocky )(?<!Oracle )(?<!Alpine )(?<!Enterprise )(?<!musl )\bLinux (?:distributions?|distros?|systems?|hosts?|servers?|machines?|users?|desktops?|logins?|boxes|installs?|installations?|operating systems?)\b")


MON = r"(?:January|February|March|April|May|June|July|August|September|October|November|December)"
AP_RULES = re.compile(r"\b\d{1,2} " + MON + r"\b|\b\d{1,2} (?:Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sept?|Oct|Nov|Dec)\b(?![\w:])"
                      r"|(?<!\d{4}, )\b(?:January|February|August|September|October|November|December) \d{1,2}\b(?![:.]\d)"
                      r"|\bSep\. |(?<![\w./$-])US(?![\w/$-])")
# APA reference entries keep the publisher's dates and titles
PROTECTED_LIST = os.path.join(ROOT, "packaging", "protected-text.txt")


def protected():
    # {path: [exact text, ...]} from packaging/protected-text.txt (path, a tab, the text; # starts a comment)
    out = {}
    try:
        lines = open(PROTECTED_LIST, encoding="utf-8").read().split("\n")
    except OSError:
        return out
    for line in lines:
        if line and not line.startswith("#") and "\t" in line:
            path, text = line.split("\t", 1)
            out.setdefault(path, []).append(text)
    return out


PROTECTED = protected()

APA = re.compile(r"^\s*(?:- |\d+\. <a name=\"cite-).*\((?:\d{4}[a-z]?|n\.d\.)[,)]")


def files():
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "*.md", "*.sh", "*.ps1", "*.py"], capture_output=True, text=True).stdout.split()
    # the checker itself is skipped: its rules and comments name the very words it rejects
    return [f for f in out if "/examples/" not in f and not f.startswith("packaging/rhsa/data/") and f != "packaging/check-style.py"]


def check(path):
    found = []
    try:
        text = open(os.path.join(ROOT, path), encoding="utf-8").read()
    except (OSError, UnicodeDecodeError):
        return found
    prose = path.endswith(".md")
    in_fence = False
    keep = PROTECTED.get(path, [])
    for n, line in enumerate(text.split("\n"), 1):
        # protected wording is the author's own: no rule applies inside it
        for t in keep:
            line = line.replace(t, " " * len(t))
        if prose and line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        allow = set(w for m in re.findall(r"style: allow ([a-z][a-z ]*)", line) for w in m.split())
        if "dash" not in allow and re.search("[–—]", line):
            found.append((n, "dash", "en or em dash"))
        plain = URL.sub(" ", CODE.sub(" ", line))
        if not prose:
            # in scripts, check only the text between quotes and in comments
            parts = re.findall(r"#\s(.*)$", line) if path.endswith(".py") else re.findall(r'"([^"\n]*)"', line) + re.findall(r"#\s(.*)$", line)
            plain = URL.sub(" ", " ".join(CODE.sub(" ", p) for p in parts))
        unquoted = QUOTED.sub(" ", plain) if prose else plain
        if prose and "repeat" not in allow:
            for m in REPEAT.finditer(plain):
                if m.group(1).lower() not in REPEAT_OK and not re.search(r"[$%{]" , plain[max(0, m.start() - 1):m.start()]):
                    found.append((n, "repeat", m.group(0)))
        if "compound" not in allow:
            for pat, hint in COMPOUNDS:
                for m in re.finditer(pat, unquoted):
                    found.append((n, "compound", "%s (%s)" % (m.group(0).strip(), hint)))
        if "quote" not in allow:
            # the threat's name is always in quotation marks: "harvest now, decrypt later"
            for m in re.finditer(r"(?i)\bharvest now, decrypt later\b", line):
                if line[max(0, m.start() - 1):m.start()] not in ('"', '\u201c'):
                    found.append((n, "quote", '"harvest now, decrypt later" in quotation marks'))
        if "spelling" not in allow:
            for m in re.finditer(BRITISH, unquoted, re.I):
                found.append((n, "spelling", m.group(0) + " (US English)"))
        if "ap" not in allow and not APA.match(line):
            # AP dates ("Sept. 16, 2026", "Dec. 2"; March to July in full) and U.S.
            for m in AP_RULES.finditer(unquoted):
                found.append((n, "ap", m.group(0) + " (AP style: Sept. 16, 2026; U.S.)"))
        if "gnu" not in allow:
            for m in LINUX.finditer(unquoted):
                found.append((n, "gnu", m.group(0) + " (GNU/Linux distributions)"))
    return found


def main(argv):
    targets = argv[1:] or files()
    total = 0
    for path, texts in sorted(PROTECTED.items()):
        if argv[1:] and path not in [os.path.relpath(t, ROOT) if os.path.isabs(t) else t for t in targets]:
            continue
        try:
            text = open(os.path.join(ROOT, path), encoding="utf-8").read()
        except OSError:
            text = ""
        for t in texts:
            if t not in text:
                print("%s: [protected] changed or missing: %s" % (path, t[:70]))
                total += 1
    for path in targets:
        for n, rule, what in check(os.path.relpath(path, ROOT) if os.path.isabs(path) else path):
            print("%s:%d: [%s] %s" % (path, n, rule, what))
            total += 1
    if total:
        print("%d style finding(s)" % total)
        return 1
    print("no style findings in %d files" % len(targets))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
