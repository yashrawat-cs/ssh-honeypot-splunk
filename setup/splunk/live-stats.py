#!/usr/bin/env python3
"""Counts honeypot attacks per day and updates the README on GitHub. Only totals leave this server."""
import collections, datetime as dt, glob, json, os, re, shutil, subprocess, sys

LOGS = os.environ.get("LOGS", "/opt/honeypot-logs")
CONF = os.environ.get("CONF", "/opt/splunk/etc/system/local/transforms.conf")
REPO = os.environ.get("REPO", "/opt/live-stats/repo")
START, END = "<!-- live start -->", "<!-- live end -->"

def git(*a):
    return subprocess.run(["git", "-C", REPO, *a], check=True, stdout=subprocess.PIPE, text=True).stdout

# Reuse the list of my own IPs that Splunk already ignores
mine = {ip.replace("\\", "") for ip in re.findall(r"\d+\\?\.\d+\\?\.\d+\\?\.\d+", open(CONF).read())}
if not mine:
    sys.exit("No IPs to ignore found, stopping so my own tests do not get counted")

today = dt.datetime.now(dt.timezone.utc).date().isoformat()
logins, cmds, ips, pwds = collections.Counter(), collections.Counter(), collections.defaultdict(set), collections.Counter()
for path in glob.glob(LOGS + "/cowrie.json*"):
    for line in open(path, errors="replace"):
        try:
            e = json.loads(line)
            day, ip, kind = e["timestamp"][:10], e["src_ip"], e["eventid"]
        except (ValueError, KeyError, TypeError):
            continue
        if ip in mine or day >= today:   # full days only
            continue
        ips[day].add(ip)
        if kind.startswith("cowrie.login."):
            logins[day] += 1
            pwds[str(e.get("password", ""))] += 1
        elif kind == "cowrie.command.input":
            cmds[day] += 1
if not ips:
    sys.exit("No full days of logs yet")

first, last = dt.date.fromisoformat(min(ips)), dt.date.fromisoformat(max(ips))
days = [(first + dt.timedelta(n)).isoformat() for n in range((last - first).days + 1)]
nice = lambda d: dt.date.fromisoformat(d).strftime("%b ") + str(int(d[8:]))

# Bar chart
W, H, step = 860, 260, 800 / len(days)
top, every, bars = max(logins.values(), default=1), -(-len(days) // 16), ""
for i, d in enumerate(days):
    h, x, w = logins[d] / top * 160, 30 + i * step, min(step * .7, 70)
    mid = x + step / 2
    bars += f'<rect x="{mid - w/2:.1f}" y="{215-h:.1f}" width="{w:.1f}" height="{h:.1f}" rx="2" fill="#2f6feb"/>'
    if i % every == 0:
        bars += f'<text x="{mid:.1f}" y="{209-h:.1f}">{logins[d]:,}</text><text x="{mid:.1f}" y="235">{nice(d)}</text>'
svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" font-family="sans-serif" font-size="12" '
       f'text-anchor="middle" fill="#24292f"><rect width="{W}" height="{H}" rx="8" fill="#ffffff"/>'
       f'<text x="430" y="26" font-size="15" font-weight="bold">Login attempts per day (UTC)</text>{bars}</svg>\n')

# Attackers choose the passwords, so only show plain simple ones
safe = [p for p, _ in pwds.most_common(200) if re.fullmatch(r"[A-Za-z0-9@!._-]{1,20}", p)][:5]
y = days[-1]
section = f"""{START}
## Live numbers

The honeypot is still running. This part updates itself once a day, and the [live page](https://yashrawat-cs.github.io/ssh-honeypot-splunk/) updates every 15 minutes.

| | {nice(y)} | Since {nice(days[0])} |
|---|---|---|
| Login attempts | {logins[y]:,} | {sum(logins.values()):,} |
| Attacker IPs | {len(ips[y]):,} | {len(set().union(*ips.values())):,} |
| Commands typed | {cmds[y]:,} | {sum(cmds.values()):,} |

![Login attempts per day](live-stats.svg)

Most tried passwords so far are {", ".join(f"`{p}`" for p in safe)}.

{END}"""

if "--show" in sys.argv:
    print(section); sys.exit()

git("fetch", "-q", "origin", "main")
git("reset", "-q", "--hard", "origin/main")
readme = open(REPO + "/README.md", encoding="utf-8").read()
if START in readme and END in readme:
    a, b = readme.index(START), readme.index(END) + len(END)
    readme = readme[:a] + section + readme[b:]
elif "## What I found" in readme:
    readme = readme.replace("## What I found", section + "\n\n## What I found", 1)
else:
    sys.exit("Could not find where to put the numbers in README.md")
open(REPO + "/README.md", "w", encoding="utf-8").write(readme)
open(REPO + "/live-stats.svg", "w").write(svg)
os.makedirs(REPO + "/setup/splunk", exist_ok=True)
shutil.copyfile(os.path.abspath(__file__), REPO + "/setup/splunk/live-stats.py")
git("add", "README.md", "live-stats.svg", "setup/splunk/live-stats.py")
if not git("status", "--porcelain"):
    print("Nothing new"); sys.exit()
git("-c", "user.name=honeypot-bot", "-c", "user.email=honeypot-bot@localhost",
    "commit", "-qm", f"Daily numbers for {nice(y)}")
git("push", "-q", "origin", "HEAD:main")
print("GitHub updated with numbers up to", nice(y))
