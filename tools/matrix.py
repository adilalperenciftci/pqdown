#!/usr/bin/env python3
"""Render the recorded fixture results from a full checkout."""

import argparse
import csv
import datetime
import json
import pathlib
import re
import shlex
import subprocess
import sys
from collections import defaultdict
from functools import cache
from html import escape

ROOT = pathlib.Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
URL = "https://github.com/adilalperenciftci/pqdown/blob"


@cache
def revision(path):
    return subprocess.check_output(
        ["git", "log", "-1", "--format=%H", "--", path.relative_to(ROOT).as_posix()],
        cwd=ROOT, encoding="utf-8",
    ).strip()


def recorded(path):
    history = subprocess.check_output(
        ["git", "blame", "--line-porcelain", "HEAD", "--", path.relative_to(ROOT).as_posix()],
        cwd=ROOT, encoding="utf-8",
    )
    for line in history.splitlines():
        if line.startswith("committer-time "):
            yield datetime.datetime.fromtimestamp(int(line.split()[1]), datetime.timezone.utc).date().isoformat()


def source(path):
    dates = list(recorded(path))
    with path.open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f, delimiter="\t")
        for row in reader:
            if None in row or None in row.values() or reader.line_num > len(dates):
                raise ValueError(f"{path}:{reader.line_num}: inconsistent row")
            yield row, dates[reader.line_num - 1], reader.line_num
        if reader.line_num != len(dates) or reader.line_num < 2:
            raise ValueError(f"{path}: expected committed data rows")


def server_versions():
    notes = (ROOT / "farm/tls-servers/README.md").read_text(encoding="utf-8")
    patterns = {
        "node": r"Node\.js [\d.]+",
        "jsse": r"OpenJDK [\d.]+",
        "bouncycastle": r"Bouncy Castle JSSE [\d.]+",
        "dotnet": r"\.NET [\d.]+",
        "erlang": r"Erlang/OTP \d+",
    }
    return {name: re.search(pattern, notes)[0] for name, pattern in patterns.items()}


def ssh_result(row):
    observed = row["observed"]
    if row["match"] == "no":
        return "mismatch", observed
    if row["match"] != "yes":
        raise ValueError("missing SSH expectation")
    if observed == "not-supported":
        return observed, ""
    if observed == "L" or (observed == "1" and not row["case"].startswith("baseline")):
        return "observation", row["observation"]
    return "match", f'expected {row["expected"]}, observed {observed}'


def archived_tls():
    path = ROOT / "docs/matrix.md"
    versions = {}
    cases = []
    lines = path.read_text(encoding="utf-8").splitlines()
    for line, (text, date) in enumerate(zip(lines, recorded(path), strict=True), 1):
        if not text.startswith("|") or text.startswith("| ---"):
            continue
        name, *fields = [field.strip().replace("`", "") for field in text.strip("|").split("|")]
        if name == "Stack":
            continue
        if name == "fixture":
            cases = fields[:-2]
            continue
        if not cases:
            versions[name.split()[0].lower()] = fields[0]
            continue
        version = versions[name.split("-")[0]]
        for case, status in zip(cases, fields[:-2], strict=True):
            if status != "-":
                yield "Archived TLS fixtures", name, version, case, status, "", date, path, line


def cells():
    path = RESULTS / "tls-client-matrix.tsv"
    for r, date, line in source(path):
        yield "TLS clients", r["client"], r["version"], r["case"], r["status"], r["reason"], date, path, line

    path = RESULTS / "live-clients/summary.tsv"
    for r, _, line in source(path):
        yield "TLS clients", r["fixture"], r["version"], r["case"], r["status"], r["detail"], r["tested_at"], path, line

    path = RESULTS / "client-matrix/summary.tsv"
    for r, date, line in source(path):
        status, detail = ssh_result(r)
        yield "SSH clients", r["fixture"], r["version"], r["case"], status, detail, date, path, line

    path = RESULTS / "client-rekey/summary.tsv"
    for r, date, line in source(path):
        yield "SSH clients", r["fixture"], r["version"], "R8-rekey", r["status"], r["reason"], date, path, line

    versions = server_versions()
    path = RESULTS / "tls-server-extra/summary.tsv"
    for r, _, line in source(path):
        name = r["fixture"]
        data = json.loads((path.parent / f"{name}.json").read_text(encoding="utf-8"))
        for result in data["results"]:
            case = result["id"]
            if r[case] != result["status"]:
                raise ValueError(f"{name}: inconsistent {case} status")
            yield "TLS servers", name, versions[name], case, r[case], "", data["time"][:10], path, line

    path = RESULTS / "live-go/summary.tsv"
    for r, _, line in source(path):
        yield "TLS servers", r["fixture"], r["version"], r["case"], r["status"], r["reproduce"], r["tested_at"], path, line

    path = RESULTS / "live-openssl/summary.tsv"
    for r, _, line in source(path):
        yield "TLS servers", r["fixture"], r["version"], r["case"], r["status"], r["reproduce"], r["tested_at"], path, line

    for folder in ("server-extra", "dropbear-comparison"):
        path = RESULTS / folder / "summary.tsv"
        for r, date, line in source(path):
            for case in ("C1", "C2", "C3"):
                status = r[case] if "fixture" in r else r[case + " observed"]
                yield "SSH servers", r.get("fixture", "Dropbear"), r["version"], case, status, "", date, path, line

    path = RESULTS / "live-ssh/summary.tsv"
    for r, _, line in source(path):
        note = f"{r['detail']}; {r['reproduce']}" if r["detail"] else r["reproduce"]
        yield "SSH servers", r["fixture"], r["version"], r["case"], r["status"], note, r["tested_at"], path, line

    yield from archived_tls()


def build_id(section, name, version):
    return re.sub("[^a-z0-9]+", "-", f"{section}-{name}-{version}".lower()).strip("-")


def render(records, selected=None):
    groups = defaultdict(lambda: defaultdict(dict))
    builds_by_id = {}
    for section, name, version, case, status, note, date, path, line in records:
        key = build_id(section, name, version)
        if selected and selected != key:
            continue
        build = (section, name, version)
        if builds_by_id.setdefault(key, build) != build:
            raise ValueError(f"ambiguous build ID {key}")
        cases = groups[section][name, version]
        if case in cases or not all((name, version, case, status, date)):
            raise ValueError(f"{path}:{line}: invalid or duplicate cell for {name} {version} {case}")
        cases[case] = status, note, date, path, line
    if not groups:
        raise ValueError(f"unknown build {selected}" if selected else "empty matrix")
    total = sum(len(cases) for builds in groups.values() for cases in builds.values())
    rows = [f"<header><small>pqdown / {total} recorded cells</small><h1>Compatibility matrix</h1></header>", "<nav>"]
    for section, builds in groups.items():
        anchor = section.lower().replace(" ", "-")
        rows.append(f'<a href="#{anchor}">{section} ({len(builds)})</a>')
    rows.append("</nav><p>This page shows recorded TLS and SSH checks for each tested build. "
                "A row gives the case, result and date; match means an SSH client met the fixture expectation, "
                "while inconclusive means the trace could not decide. no-pq-share means the client did not send "
                "the required hybrid share; stricter-than-required means it rejected a protocol-permitted case. "
                "Rows marked weekly are rerun from current containers; other rows are fixed, and dates without "
                "retained test timestamps are source commit dates.</p>")
    rows.append('<code>python tools/matrix.py &gt; index.html</code>')
    for section, builds in groups.items():
        anchor = section.lower().replace(" ", "-")
        dates = [date for cases in builds.values() for _, _, date, _, _ in cases.values()]
        interval = min(dates) if min(dates) == max(dates) else f"{min(dates)} to {max(dates)}"
        kind = ("Measured" if section == "TLS servers" else
                "Measured and source dates" if section in ("TLS clients", "SSH servers") else "Source commits")
        rows.append(f'<h2 id="{anchor}">{section}<small>{kind}: {interval} UTC</small></h2>')
        if section == "Archived TLS fixtures":
            rows.append("<p>pqdown 0.1.0. A failure can reflect a local policy. Only recorded cases are shown.</p>")
        for (name, version), cases in sorted(builds.items()):
            key = build_id(section, name, version)
            count = "1 case" if len(cases) == 1 else f"{len(cases)} cases"
            opened = " open" if selected else ""
            weekly = any(path.relative_to(ROOT).as_posix().startswith("results/live-")
                         for _, _, _, path, _ in cases.values())
            refresh = " · weekly" if weekly else ""
            rows.append(f'<details id="{key}"{opened}><summary>{escape(name)} <span>{escape(version)}</span> · {count}{refresh}</summary>')
            command = shlex.join(["python", "tools/matrix.py", "--build", key])
            rows.append(f'<p class="command"><a href="#{key}">Link</a> · Render saved rows<br><code>{escape(command)} &gt; build.html</code></p>')
            rows.append('<table><thead><tr><th>Case</th><th>Result</th><th>Recorded</th></tr></thead><tbody>')
            for case, (status, note, date, path, line) in cases.items():
                href = f"{URL}/{revision(path)}/{path.relative_to(ROOT).as_posix()}#L{line}"
                detail = f"<small>{escape(note)}</small>" if note else ""
                rows.append(f'<tr><th scope="row">{escape(case)}</th><td><b class="{escape(status)}">{escape(status)}</b>{detail}</td>'
                            f'<td><a href="{escape(href)}">{escape(date)}</a></td></tr>')
            rows.append("</tbody></table></details>")
    return "\n".join(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", help="render a single build by its page ID")
    args = parser.parse_args()
    template = pathlib.Path(__file__).with_suffix(".html").read_text(encoding="utf-8")
    try:
        body = render(cells(), args.build)
    except ValueError as err:
        parser.error(str(err))
    sys.stdout.buffer.write(template.replace("<!-- matrix -->", body).encode("utf-8"))
