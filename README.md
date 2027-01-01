# SSH Honeypot with Splunk

I put a fake Linux server on the internet, let attackers break into it, and used Splunk to figure out who they were and what they wanted. In about 50 hours it caught a live botnet.

![Dashboard](screenshots/dashboard.png)

*My Splunk dashboard after the first 50 hours. Newer numbers are below.*

<!-- live start -->
## Live numbers

The honeypot is still running. This part updates itself once a day, and the [live page](https://yashrawat-cs.github.io/ssh-honeypot-splunk/) updates every 15 minutes.

| | Dec 31 | Since Dec 23 |
|---|---|---|
| Login attempts | 3,316 | 24,632 |
| Attacker IPs | 432 | 1,254 |
| Commands typed | 329 | 20,071 |

![Login attempts per day](live-stats.svg)

Most tried passwords so far are `123456`, `123`, `1234`, `12345678`, `password`.

<!-- live end -->

## What I found

These numbers cover the first 50 hours, from Dec 23 to Dec 25, 2026 (UTC).

| | |
|---|---|
| Login attempts | 4,016 |
| Unique attacker IPs | 196 |
| Commands typed by attackers | 12,233 |
| Countries the IPs were located in | 40 |

- **Real malware.** One attacker uploaded the Panchan botnet, a worm that mines crypto and spreads over SSH. It then tried to start it with a list of 51 other IPs, most likely other infected machines. Three of my own detections flagged it. The full write up is in [incident-report.md](incident-report.md).
- **Attackers testing for honeypots.** Around 11 IPs ran the exact same odd shell scripts. My best guess is one group checking if the server was real.
- **A careful one using Tor.** Two Tor IPs logged in with the same password, uploaded the same tiny test files, ran them and deleted them, all in about 8 seconds. You can see it in [this screenshot](screenshots/tor-timeline.png).
- **Weak passwords are still the way in.** The top password was `123456` and the top username was `root`.

## How it works

```mermaid
flowchart LR
    A[Attackers] -->|port 22| B[Cowrie honeypot<br>Azure VM 1]
    B -->|read only log pull<br>every 5 min| C[Splunk<br>Azure VM 2]
    C --> D[Dashboard]
    C --> E[5 detections<br>mapped to MITRE ATT&CK]
```

Cowrie pretends to be a normal Linux server. Attackers think they got in, but they are stuck in a fake shell while it records everything they type.

## Keeping it safe

Running a server you want people to hack is risky, so this part mattered most.

- The real admin login runs on a different port, needs an SSH key, and only accepts my own IP and the Splunk server.
- The honeypot user cannot start any outbound connection, so nobody can use it to attack someone else.
- Splunk pulls the logs from the honeypot, not the other way around. If the honeypot ever got taken over, it has no path into Splunk.
- The key Splunk uses can only read the log folder. It is locked to one read only command, so it cannot open a shell or write files.
- The two servers sit on separate networks, and Splunk is not open to the internet at all.

## Detections

| # | Detection | MITRE ATT&CK |
|---|---|---|
| 1 | [Brute force](detections/01-brute-force.md) | T1110 |
| 2 | [Login after failures](detections/02-login-after-failures.md) | T1110, T1078 |
| 3 | [System discovery](detections/03-system-discovery.md) | T1082 |
| 4 | [Script made executable](detections/04-script-execution.md) | T1059.004 |
| 5 | [File transfer](detections/05-file-transfer.md) | T1105 |

![Detections](screenshots/detections.png)

## Problems I ran into

- **The honeypot was too easy.** At first Cowrie let in almost every password, so there were 3,215 successful logins and only 12 failed ones. That made a brute force detection useless. I changed it so attackers need a few tries first. The switch happened on Dec 24 at 05:25 UTC, and you can see it in the dashboard where the bars go from red to blue. Login numbers from before and after that point should not be compared directly.
- **False positives.** My file transfer detection was full of hits that looked like downloads. I hashed the file and it was just a small test script the bots write themselves, so I filtered out that one hash.

## Limits

- IP location only shows where the last machine is, not where the attacker is.
- Cowrie cannot really run uploaded programs, so I can see what was dropped but not what it does live.
- 50 hours on one server is a small sample.

## What is in here

| Folder | What it has |
|---|---|
| `setup/` | Config for the honeypot and Splunk, with my IPs taken out |
| `dashboards/` | The two Splunk dashboards, ready to paste in |
| `detections/` | Each search, what it catches and where it falls short |
| `screenshots/` | Proof it all ran |

## Tools

Cowrie, Splunk Enterprise, Azure, Ubuntu, iptables, rsync, systemd
