#!/usr/bin/env python3
"""Check the nemesiis detector against Windows images and trees whose status is known.

usage: python3 parity/nemesiis.py path/to/earlylight [case ...]

With case names, only those run and only their rows of the results file
change. Windows image layers are gigabytes: set EARLYLIGHT_LAYER_CACHE to a
directory the scans keep layers in (by digest, checked as they are read),
and this script reads the same directory.

Cases are in parity/nemesiis/cases.json:
  image  an official mcr.microsoft.com/dotnet/framework image by digest,
         scanned from the registry (or the layer cache);
  fs     a mounted-drive tree built from real files of an official image
         (System.Web.dll in both GACs, kernel32.dll, applicationHost.config,
         Aspnet.config, the root web.config), with the case's web.config,
         Aspnet.config or damaged files on top, scanned as a filesystem;
  repo   scan repo --offline on parity/nemesiis/repo;
  fix    fix --dry-run on a copy of a tree (offline, or against the registry,
         where each target image is read to be verified).
Expected rows come from detectors/nemesiis/FACTS.md (the fixed System.Web.dll
builds per line and Windows build, the dated tags), not from earlier runs.
Writes parity/NEMESIIS-RESULTS.md.
"""
import gzip
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = os.path.join(HERE, "nemesiis")
RESULTS = os.path.join(HERE, "NEMESIIS-RESULTS.md")
ACCEPT = ", ".join([
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
])

# The files the fs fixtures take from an image, as the layers name them.
TAKE = [
    "Files/Windows/Microsoft.NET/assembly/GAC_64/System.Web/v4.0_4.0.0.0__b03f5f7f11d50a3a/System.Web.dll",
    "Files/Windows/Microsoft.NET/assembly/GAC_32/System.Web/v4.0_4.0.0.0__b03f5f7f11d50a3a/System.Web.dll",
    "Files/Windows/System32/kernel32.dll",
    "Files/Windows/System32/inetsrv/config/applicationHost.config",
    "Files/Windows/Microsoft.NET/Framework64/v4.0.30319/Aspnet.config",
    "Files/Windows/Microsoft.NET/Framework64/v4.0.30319/Config/web.config",
]


def run(tool, args):
    return subprocess.run([tool] + args, capture_output=True, text=True)


def scan(tool, args):
    out = run(tool, args[:2] + ["--detector", "nemesiis", "--format", "json", "--show-cleared"] + args[2:])
    try:
        return json.loads(out.stdout), out
    except ValueError:
        return None, out


def http(url, accept=None):
    req = urllib.request.Request(url, headers={"Accept": accept} if accept else {})
    return urllib.request.urlopen(req, timeout=120)


def layers(ref):
    """The layer digests of a single-platform image by digest, bottom first."""
    name, digest = ref.split("@")
    host, repo = name.split("/", 1)
    with http("https://%s/v2/%s/manifests/%s" % (host, repo, digest), ACCEPT) as r:
        m = json.load(r)
    return host, repo, [l["digest"] for l in m["layers"]]


def blob(host, repo, digest):
    cache = os.environ.get("EARLYLIGHT_LAYER_CACHE")
    hexd = digest.split(":", 1)[1]
    if cache:
        p = os.path.join(cache, hexd + ".tar.gz")
        if os.path.exists(p):
            return open(p, "rb")
    return http("https://%s/v2/%s/blobs/%s" % (host, repo, digest))


def take(ref):
    """Reads TAKE from an image's layers, the topmost copy of each."""
    host, repo, ls = layers(ref)
    want = {p.lower(): p for p in TAKE}
    got = {}
    for d in reversed(ls):
        if len(got) == len(want):
            break
        with blob(host, repo, d) as f:
            with tarfile.open(fileobj=gzip.GzipFile(fileobj=f), mode="r|") as tf:
                for m in tf:
                    k = m.name.replace("\\", "/").lower()
                    if k in want and k not in got and m.isfile():
                        got[k] = tf.extractfile(m).read()
    return {want[k][len("Files/"):]: b for k, b in got.items()}


def runtime_rows(t):
    rows = []
    for f in t.get("findings") or []:
        if f["kind"] not in ("aspnet-runtime", "image"):
            continue
        fa = f.get("facts", {})
        build = fa.get("windows_build", "")
        if build.startswith("unknown"):
            build = "unknown"
        rows.append([fa.get("runtime", ""), f["verdict"], fa.get("status", ""), fa.get("exposure", ""), fa.get("line", ""), build])
    return sorted(rows)


def image_case(tool, c):
    rep, out = scan(tool, ["scan", "image", c["ref"]])
    if not rep:
        return [], "no report: " + out.stderr[-300:], ""
    t = rep["targets"][0]
    note = "%s %s" % (t.get("platform", ""), t.get("digest", ""))
    if t.get("error"):
        return [], "error: " + t["error"], note
    return runtime_rows(t), "", note


def fs_case(tool, c, cache):
    if c["from"] not in cache:
        cache[c["from"]] = take(c["from"])
    files = dict(cache[c["from"]])
    for p, v in c.get("files", {}).items():
        if v is None:
            files.pop(p, None)
        elif isinstance(v, dict) and "truncate" in v:
            files[p] = files[p][: v["truncate"]]
        else:
            files[p] = v.encode()
    tmp = tempfile.mkdtemp(prefix="nemesiis-fs-")
    try:
        drive = os.path.join(tmp, "c")
        for p, b in files.items():
            full = os.path.join(drive, *p.split("/"))
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as f:
                f.write(b)
        rep, out = scan(tool, ["scan", "fs", drive])
        if not rep:
            return [], "no report: " + out.stderr[-300:], ""
        t = rep["targets"][0]
        return runtime_rows(t), t.get("error", "") or "", ""
    finally:
        shutil.rmtree(tmp)


def repo_case(tool, c):
    rep, out = scan(tool, ["scan", "repo", "--offline", os.path.join(CASES, c["dir"])])
    if not rep:
        return [], "no report: " + out.stderr[-300:], ""
    t = rep["targets"][0]
    rows = []
    for f in t.get("findings") or []:
        fa = f.get("facts", {})
        rows.append(["%s:%d" % (f["path"], f.get("line", 0)), f["kind"], f["verdict"], fa.get("legacy_path_handling", "")])
    return sorted(rows), t.get("error", "") or "", ""


def fix_case(tool, c):
    tmp = tempfile.mkdtemp(prefix="nemesiis-fix-")
    try:
        dst = os.path.join(tmp, "tree")
        shutil.copytree(os.path.join(CASES, c["dir"]), dst)
        out = run(tool, ["fix", "--detector", "nemesiis"] + c["args"] + [dst])
        rows = []
        for line in out.stdout.splitlines():
            if line.startswith(" "):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            if parts[0] == "would" or parts[0] == "not":
                verb, where = " ".join(parts[:2]), parts[2] if len(parts) > 2 else ""
            else:
                verb, where = parts[0], parts[1]
            rows.append([verb, where])
        rows.append(["exit", str(out.returncode)])
        return sorted(rows), "", ""
    finally:
        shutil.rmtree(tmp)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    tool, only = os.path.abspath(sys.argv[1]), set(sys.argv[2:])
    with open(os.path.join(CASES, "cases.json")) as f:
        cases = json.load(f)
    old = {}
    if only and os.path.exists(RESULTS):
        for line in open(RESULTS):
            if line.startswith("| ") and not line.startswith("| Case"):
                old[line.split("|")[1].strip()] = line
    cache, lines, failed = {}, [], 0
    for c in cases:
        if only and c["name"] not in only:
            if c["name"] in old:
                lines.append(old[c["name"]])
            continue
        kind = c["type"]
        if kind == "image":
            rows, err, note = image_case(tool, c)
        elif kind == "fs":
            rows, err, note = fs_case(tool, c, cache)
        elif kind == "repo":
            rows, err, note = repo_case(tool, c)
        else:
            rows, err, note = fix_case(tool, c)
        want = sorted(c["expect"])
        ok = not err and rows == want
        failed += not ok
        what = c["what"] + ("<br>`%s`" % c["ref"] if "ref" in c else "") + ("<br>from `%s`" % c["from"] if "from" in c else "") + ("<br>" + note if note.strip() else "")
        got = "<br>".join(" ".join(r) for r in rows) or "(none)"
        if not ok:
            got += "<br>**expected:** " + "<br>".join(" ".join(r) for r in want) + ("<br>**error:** " + err if err else "")
        lines.append("| %s | %s | %s | %s |\n" % (c["name"], what, "pass" if ok else "FAIL", got.replace("|", "\\|")))
        print("%-28s %s" % (c["name"], "pass" if ok else "FAIL"), flush=True)
    with open(RESULTS, "w") as f:
        f.write("# NemesIIS (nemesiis) fixture results\n\n")
        f.write("Generated by `parity/nemesiis.py`. Each row's expected findings come from [FACTS.md](../detectors/nemesiis/FACTS.md). "
                "Image and fs rows are runtime, verdict, status, exposure, .NET line, Windows build; repo rows are file:line, kind, verdict, "
                "legacy path handling; fix rows are what fix printed for each place, and its exit status.\n\n")
        f.write("| Case | What | Result | Findings |\n| --- | --- | --- | --- |\n")
        f.writelines(lines)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
