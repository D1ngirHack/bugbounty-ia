"""Generate app/data/resources.json from the two upstream community repos.

Usage (clone the repos first):
    git clone https://github.com/vavkamil/awesome-bugbounty-tools.git /tmp/awesome
    git clone https://github.com/elementalsouls/Claude-BugHunter.git   /tmp/bughunter
    python backend/scripts/build_resources.py /tmp/awesome /tmp/bughunter \\
           backend/app/data/resources.json

The output is the embedded, read-only catalog served at GET /api/resources and
rendered by the frontend "Recursos" page. Credits live inside the payload.
"""
import json, re, os, sys

AWESOME = sys.argv[1]
BUGH = sys.argv[2]
OUT = sys.argv[3]

# ---------- Parse awesome-bugbounty-tools README ----------
readme = open(os.path.join(AWESOME, "README.md"), encoding="utf-8").read()
SKIP = {"Contents", "Contribute", "License", "Awesome Bug Bounty Tools"}
tool_cats = []
cur_cat = None
cur_sub = None
line_re = re.compile(r'^\-\s*\[([^\]]+)\]\(([^)]+)\)\s*[-–—]?\s*(.*)$')
for raw in readme.splitlines():
    line = raw.rstrip()
    if line.startswith("## ") and not line.startswith("###"):
        name = line[3:].strip()
        # strip markdown badges/links
        name = re.sub(r'\s*\[!\[.*', '', name).strip()
        if name in SKIP:
            cur_cat = None; cur_sub = None; continue
        cur_cat = {"category": name, "groups": []}
        tool_cats.append(cur_cat); cur_sub = None
    elif line.startswith("### "):
        if cur_cat is None: continue
        cur_sub = {"group": line[4:].strip(), "tools": []}
        cur_cat["groups"].append(cur_sub)
    else:
        m = line_re.match(line.strip())
        if m and cur_cat is not None:
            if cur_sub is None:
                cur_sub = {"group": cur_cat["category"], "tools": []}
                cur_cat["groups"].append(cur_sub)
            name, url, desc = m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
            desc = re.sub(r'\s+', ' ', desc)
            cur_sub["tools"].append({"name": name, "url": url, "desc": desc})

tool_cats = [c for c in tool_cats if any(g["tools"] for g in c["groups"])]
tool_count = sum(len(g["tools"]) for c in tool_cats for g in c["groups"])

# ---------- Parse Claude-BugHunter skills + commands ----------
def frontmatter(path):
    txt = open(path, encoding="utf-8", errors="replace").read()
    fm = {}
    m = re.match(r'^---\s*\n(.*?)\n---', txt, re.S)
    if m:
        for ln in m.group(1).splitlines():
            km = re.match(r'^([a-zA-Z_]+):\s*(.*)$', ln)
            if km:
                v = km.group(2).strip().strip('"').strip("'")
                fm[km.group(1)] = v
    return fm

skills = []
sk_dir = os.path.join(BUGH, "skills")
for name in sorted(os.listdir(sk_dir)):
    p = os.path.join(sk_dir, name, "SKILL.md")
    if os.path.isfile(p):
        fm = frontmatter(p)
        skills.append({
            "name": fm.get("name", name),
            "desc": re.sub(r'\s+', ' ', fm.get("description", "")),
            "reports": fm.get("report_count", ""),
        })

commands = []
cmd_dir = os.path.join(BUGH, "commands")
for fn in sorted(os.listdir(cmd_dir)):
    if fn.endswith(".md"):
        fm = frontmatter(os.path.join(cmd_dir, fn))
        commands.append({
            "name": "/" + fm.get("name", fn[:-3]),
            "desc": re.sub(r'\s+', ' ', fm.get("description", "")),
        })

data = {
    "arsenal": {
        "title": "Arsenal de herramientas (awesome-bugbounty-tools)",
        "repo": "https://github.com/vavkamil/awesome-bugbounty-tools",
        "author": "vavkamil y colaboradores",
        "license": "CC0-1.0",
        "tool_count": tool_count,
        "categories": tool_cats,
    },
    "bughunter": {
        "title": "Claude BugHunter — skills para Claude Code",
        "repo": "https://github.com/elementalsouls/Claude-BugHunter",
        "author": "Sachin Sharma (elementalsouls)",
        "license": "MIT",
        "skill_count": len(skills),
        "command_count": len(commands),
        "skills": skills,
        "commands": commands,
    },
}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
json.dump(data, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(f"tools={tool_count} categories={len(tool_cats)} skills={len(skills)} commands={len(commands)}")
