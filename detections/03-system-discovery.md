# System discovery

**MITRE ATT&CK** T1082 System Information Discovery

## What it catches

Commands that check what kind of machine it is, like `uname`, `lscpu` or reading `/proc/cpuinfo`.

## The search

```spl
index=honeypot eventid=cowrie.command.input
| regex input="(?i)\b(uname|lscpu|nproc|hostnamectl)\b|/proc/(cpuinfo|meminfo|version)"
| eval Example=substr(input,1,120)
| stats count as Commands dc(session) as Sessions first(Example) as Example by src_ip
| sort -Commands
| rename src_ip as IP
```

## What it found

`77.239.124[.]146` and `77.239.124[.]157` ran the same `uname` command in 1,284 sessions each, so they are most likely the same attacker.

## Where it falls short

Admins run these commands all the time. On a real server this needs to be combined with something else, like a login from a new IP.
