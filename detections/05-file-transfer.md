# File transfer

**MITRE ATT&CK** T1105 Ingress Tool Transfer

## What it catches

Files uploaded to the server, or commands like `wget` and `curl` that pull files in.

## The search

```spl
index=honeypot (eventid=cowrie.command.input OR eventid=cowrie.session.file_download OR eventid=cowrie.session.file_upload) NOT shasum="af77b643964afd794460d28ab8a11b0ec8790cd5463abfde126613a4f3bccd32"
| where eventid!="cowrie.command.input" OR match(input,"(?i)\b(wget|curl|tftp|ftpget|scp|sftp)\b")
| eval Detail=substr(coalesce(input,url,filename,outfile,shasum),1,120)
| stats count as Events values(eventid) as Types first(Detail) as Example by src_ip
| sort -Events
| rename src_ip as IP
```

## What it found

The Panchan botnet, plus tiny test files uploaded from two Tor IPs.

## Where it falls short

The first version was full of false positives. Cowrie logs a file as a download even when the attacker just writes it with `printf`. I hashed that file, matched it to the test script from detection 4, and filtered out that one hash. If the bots change the script by even one character, it will show up again.
