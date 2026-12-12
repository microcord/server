#!/usr/bin/env python3
"""Checks which documented Discord routes a running dcb answers.

Usage:
    python3 route_coverage.py <userdoccers checkout>/pages [api base] [--write COVERAGE.md]
        [--official <discord-api-docs checkout>/developers]

With --official it also reads the <Route> tags of Discord's own API docs
(github.com/discord/discord-api-docs) and reports them as a second table.

It lists every <RouteHeader> in the Userdoccers pages, sends each route once without a
token, and counts a route as implemented unless dcb answers 405 or its own
"unknown route" 404 (code 0). An implemented route still answers 401 here, since no
token is sent; that is the expected result. Deprecated routes are left out of the totals.
"""
import collections, glob, json, os, re, sys, time, urllib.error, urllib.request

def doc_routes(pages):
    out = []
    for f in sorted(glob.glob(pages + "/**/*.mdx", recursive=True)):
        txt = open(f, encoding="utf-8").read()
        for m in re.finditer(r'<RouteHeader\s+method="(\w+)"\s+url="([^"]+)"([^>]*)>\s*\n\s*([^\n<]+)', txt):
            out.append((m.group(1), m.group(2), m.group(4).strip(), os.path.relpath(f, pages), "deprecated" in m.group(3)))
    return out

def official_routes(root):
    """<Route method="GET">/path/[\\{x.id\\}](link)</Route> tags, named by the heading above."""
    out = []
    for f in sorted(glob.glob(root + "/**/*.mdx", recursive=True)):
        if f.endswith("change-log.mdx"):
            continue
        heading = ""
        lines = open(f, encoding="utf-8").read().split("\n")
        for i, line in enumerate(lines):
            h = re.match(r"#{2,4}\s+(.+)", line)
            if h:
                heading = h.group(1).strip()
            m = re.search(r'<Route method="(\w+)">(.+?)</Route>', line)
            if m:
                path = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", m.group(2)).replace("\\", "")
                # A warning box right under the route that calls it deprecated or disabled.
                after = "\n".join(lines[i + 1:i + 5]).lower()
                boxed = "<danger>" in after and ("deprecated" in after or "disabled" in after)
                dep = "deprecated" in heading.lower() or boxed
                out.append((m.group(1), path, heading.replace(" (deprecated)", ""), os.path.relpath(f, root), dep))
    return out

def fill(path):
    def rep(m):
        n = m.group(1)
        if n == "webhook_service": return "slack"
        if "emoji" in n: return "%F0%9F%91%8D"
        if "token" in n: return "tok"
        if "code" in n: return "abc"
        if "stream_key" in n: return "call:1:1"
        if any(k in n for k in ("type", "service", "indicator", "platform", "context")): return "x"
        return "1"
    return re.sub(r"\{([^}]+)\}", rep, path.split("?")[0])

def probe(base, routes):
    res = []
    for i, (method, path, name, f, dep) in enumerate(routes):
        data = b"{}" if method in ("POST", "PUT", "PATCH") else None
        # A different forwarded address per request keeps the probe out of IP rate limits.
        headers = {"Content-Type": "application/json", "X-Forwarded-For": "10.%d.%d.%d" % (i // 65536 % 256, i // 256 % 256, i % 256)}
        req = urllib.request.Request(base + fill(path), method=method, data=data, headers=headers)
        for _ in range(5):
            try:
                r = urllib.request.urlopen(req, timeout=5)
                code, body = r.status, r.read()
            except urllib.error.HTTPError as e:
                code, body = e.code, e.read()
            if code != 429:
                break
            time.sleep(1)
        try:
            j = json.loads(body or b"null")
        except ValueError:
            j = None
        missing = code == 405 or (code == 404 and isinstance(j, dict) and j.get("code") == 0)
        res.append({"method": method, "path": path, "name": name, "area": f.split("/")[-1][:-4], "deprecated": dep, "status": code, "have": not missing})
    return res

def table(res, what="documented routes"):
    t = collections.defaultdict(lambda: [0, 0])
    for r in res:
        if not r["deprecated"]:
            t[r["area"]][1] += 1
            t[r["area"]][0] += r["have"]
    rows = sorted(t.items(), key=lambda x: (-x[1][1], x[0]))
    have = sum(v[0] for v in t.values())
    total = sum(v[1] for v in t.values())
    lines = [f"**{have} of {total}** {what} answer (deprecated routes not counted).", "", "| Area | Routes |", "| --- | --- |"]
    lines += [f"| {a} | {h}/{n} |" for a, (h, n) in rows]
    return "\n".join(lines)

def main():
    argv = sys.argv[1:]
    out = None
    if "--write" in argv:
        i = argv.index("--write")
        out = argv[i + 1]
        del argv[i:i + 2]
    official = None
    if "--official" in argv:
        i = argv.index("--official")
        official = argv[i + 1]
        del argv[i:i + 2]
    args = argv
    if not args:
        sys.exit(__doc__)
    pages = args[0]
    base = args[1] if len(args) > 1 else "http://127.0.0.1:8080/api/v9"
    res = probe(base, doc_routes(pages))
    print(table(res))
    off = probe(base, official_routes(official)) if official else None
    if off is not None:
        print(table(off, "routes in Discord's own docs"))
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write("# Route coverage\n\nGenerated by `scripts/compat/route_coverage.py` against the Userdoccers route list")
            fh.write(" and Discord's own API docs.\n\n" if off is not None else ".\n\n")
            fh.write("## Userdoccers\n\n" + table(res) + "\n")
            missing_list(fh, res)
            if off is not None:
                fh.write("\n## Discord's API docs\n\n" + table(off, "routes in Discord's own docs") + "\n")
                missing_list(fh, off)
                only_official(fh, res, off)
                fh.write("\nWhere the two disagree on shapes, and which one this server follows: docs/api-docs-differences.md\n")

def shape(path):
    return re.sub(r"\{[^}]*\}", "{}", path.split("?")[0]).rstrip("/")

def only_official(fh, res, off):
    """Routes Discord documents that Userdoccers doesn't list."""
    known = {(r["method"], shape(r["path"])) for r in res}
    extra = sorted({(r["method"], r["path"], r["name"]) for r in off if (r["method"], shape(r["path"])) not in known}, key=lambda r: r[1])
    fh.write(f"\n### Only in Discord's docs ({len(extra)})\n\n")
    for m, p, n in extra:
        fh.write(f"- `{m} {p}` {n}\n")

def missing_list(fh, res):
    missing = [r for r in res if not r["have"] and not r["deprecated"]]
    fh.write("\n### Not answered yet\n\n" + ("None.\n" if not missing else ""))
    area = None
    for r in sorted(missing, key=lambda r: (r["area"], r["path"])):
        if r["area"] != area:
            area = r["area"]
            fh.write(f"\n#### {area}\n\n")
        fh.write(f"- `{r['method']} {r['path']}` {r['name']}\n")

if __name__ == "__main__":
    main()
