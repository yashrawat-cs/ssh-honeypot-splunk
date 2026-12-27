# Login after failures

**MITRE ATT&CK** T1110 Brute Force, T1078 Valid Accounts

## What it catches

An IP that fails at least twice and then gets in. This is the one I would want to be woken up for.

## The search

```spl
index=honeypot eventid=cowrie.login*
| sort 0 _time
| streamstats current=f count(eval(eventid="cowrie.login.failed")) as PriorFails by src_ip
| where eventid="cowrie.login.success" AND PriorFails>=2
| stats earliest(_time) as FirstBreakIn first(PriorFails) as FailsBefore first(username) as Username first(password) as Password by src_ip
| convert ctime(FirstBreakIn)
| sort -FailsBefore
| rename src_ip as IP
```

## What it found

`180.93.16[.]52` got in after 4 failures and uploaded the Panchan botnet about 3 minutes later.

## Where it falls short

The honeypot lets people in after a few random tries, so this fires more here than it would on a real server. It also misses anyone who gets the password right the first time.
