# Script made executable

**MITRE ATT&CK** T1059.004 Unix Shell

## What it catches

Someone using `chmod` to make a file runnable, which usually happens right before running it.

## The search

```spl
index=honeypot eventid=cowrie.command.input
| regex input="(?i)chmod\s+(\+x|[0-7]{3,4})"
| eval Example=substr(input,1,120)
| stats count as Commands dc(session) as Sessions first(Example) as Example by src_ip
| sort -Commands
| rename src_ip as IP
```

## What it found

Several IPs wrote the same small script, ran it and deleted it in one line. It only prints text, so it looks like a check to see if the server is real.

It also caught the Panchan botnet making its malware runnable right after uploading it.

## Where it falls short

Normal software installs use `chmod` too. It also misses files that arrive already marked as runnable.
