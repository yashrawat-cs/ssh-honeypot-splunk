# Incident Report. Panchan botnet upload

| | |
|---|---|
| Date | Dec 24, 2026 |
| Target | SSH honeypot `web-prod-02` |
| Attacker IP | `180.93.16[.]52` |
| Malware | Panchan, a peer to peer botnet and crypto miner |
| Severity | High on a real server. No impact here since it was a honeypot |
| Caught by | Detection 2 (login after failures), Detection 4 (script made executable) and Detection 5 (file transfer) |

## Summary

An automated bot guessed its way into the honeypot in about 10 seconds, then uploaded a file named `sshd` and tried to run it. The hash matches Panchan, a known worm that infects Linux servers over SSH, mines crypto and spreads to other machines. The honeypot cannot run uploaded programs, so nothing was infected.

## Timeline

All times are UTC.

| Time | What happened |
|---|---|
| 16:53:31 | First connection. The client calls itself `SSH-2.0-Go` |
| 16:53:32 | Tries `root` / `ubuntu`, fails |
| 16:53:34 | Tries `root` / `debian`, fails |
| 16:53:37 | Tries `root` / `centos`, fails |
| 16:53:39 | Tries `root` / `linux`, fails |
| 16:53:41 | Tries `root` / `nginx`, gets in |
| 16:57:08 | Uploads a file named `sshd` |
| 16:57:08 | Less than a second later, makes it runnable and tries to start it in the background with a list of 51 IPs |
| 16:57:09 | Disconnects |

![Timeline](screenshots/malware-timeline.png)

The honeypot is set to let attackers in after a few random tries, so `nginx` was not a real password on the server. It just happened to be the guess that got through.

## The launch command

```bash
chmod +x ./.3625591861982334075/sshd;nohup ./.3625591861982334075/sshd <51 IP addresses> &
```

- The folder name starts with a dot, so a normal `ls` would not show it.
- `nohup` and `&` keep it running after the attacker disconnects.
- The attacker's own IP is one of the 51. My read is that these are other infected machines the new victim should connect to, which is how a peer to peer botnet grows.

I left the IPs out because they are most likely hacked servers that belong to innocent people.

## How I know it is Panchan

- The SHA-256 is an exact match with public research on Panchan samples.
- The filename fits. Panchan is known to copy itself around under the name `sshd`.
- The client string `SSH-2.0-Go` fits too, since Panchan is written in Go. Lots of other tools use that string, so on its own it proves nothing.
- Starting it with a list of IPs fits a peer to peer botnet, where each machine needs to know about others.

I matched the hash and read other people's analysis. I did not run or reverse the file myself.

## What it would do on a real server

This comes from public research, not from my own logs.

- Copies itself to `/bin/systemd-worker` and sets up a service so it survives a reboot
- Runs a crypto miner in memory so there is less to find on disk
- Steals SSH keys and guesses passwords to jump to other servers
- Talks to other infected machines on TCP port 1919

## MITRE ATT&CK

| Technique | What I saw |
|---|---|
| T1110.001 Password Guessing | 4 failed logins, then a success |
| T1078 Valid Accounts | Logged in as `root` |
| T1105 Ingress Tool Transfer | Uploaded the malware over SSH |
| T1059.004 Unix Shell | Used shell commands to make it runnable and start it |
| T1564.001 Hidden Files and Directories | Put it in a folder starting with a dot |
| T1036.005 Match Legitimate Name | Named the file `sshd` to look like the real SSH server |

## Indicators

| Type | Value |
|---|---|
| SHA-256 | `94f2e4d8d4436874785cd14e6e6d403507b8750852f7f2040352069a75da4c00` |
| Attacker IP | `180.93.16[.]52` |
| Filename | `sshd` |
| Folder | `.3625591861982334075` (looks random, so it probably changes each time) |

From public research, worth hunting for too

| Type | Value |
|---|---|
| File | `/bin/systemd-worker` |
| File | `/tmp/.jpecggmkwmcssjj` |
| Port | TCP 1919 |

The attacker IP is probably another infected server and not the person behind it, since Panchan spreads from victim to victim.

## A related event

The day before, `123.117.152[.]61` logged in as `root` / `ubuntu` and also uploaded a file named `sshd`. The hash is different (`f6df6524e0652c9a9d3449bd4be4aca123d9d0abf287bb79e883ef7d0c329223`) and I found nothing public on it. The behavior looks similar, but I cannot say it is the same malware.

## What I would do on a real server

1. Take the server off the network
2. Save the disk and memory before touching anything
3. Search every other server for the hash, the files and port 1919
4. Replace every SSH key that was ever on that server
5. Rebuild the server from a clean image

## How to stop it

- Turn off SSH password logins and use keys only
- Do not allow `root` to log in over SSH
- Limit who can reach SSH with a firewall or VPN
- Alert when a login succeeds right after several failures

## Sources

- [Akamai, the original Panchan research](https://www.akamai.com/blog/security/new-p2p-botnet-panchan)
- [KlavanSec, mapping the live botnet](https://klavansec.substack.com/p/we-mapped-a-live-p2p-botnet-from)
- [Analysis of the same file](https://medium.com/@iam3yc/malware-analyze-series-go-based-linux-malware-d15978e8a77e)
- [SANS ISC, Panchan's Mining Island](https://isc.sans.edu/diary/33426)
