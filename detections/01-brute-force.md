# Brute force

**MITRE ATT&CK** T1110 Brute Force

## What it catches

5 or more failed logins from one IP inside 10 minutes.

## The search

```spl
index=honeypot eventid=cowrie.login.failed
| bin _time span=10m
| stats count as Failed dc(password) as Passwords dc(username) as Usernames by _time src_ip
| where Failed>=5
| sort -Failed
| rename src_ip as IP
```

## What it found

`80.94.92[.]234` failed 11 logins in 10 minutes with 11 different passwords.

## Where it falls short

A slow attacker who tries once an hour gets past this. A real user who forgot their password could also trip it, so 5 might be too low on a busy server.
