# Setup

Swap these placeholders for your own values.

| Placeholder | What it is |
|---|---|
| `MY_IP` | Your own IP, so your tests do not count as attacks |
| `HONEYPOT_IP` | Public IP of the honeypot |
| `SPLUNK_PUBLIC_KEY` | Public half of the key Splunk uses to pull logs |

## Honeypot server

1. Move the real SSH to port 22222 with key login only, and test it before closing your session
2. Install Cowrie as its own user, then run `cowrie init`
3. Apply the settings in `honeypot/cowrie-changes.cfg`
4. Install `honeypot/cowrie.service` so it starts by itself
5. Run `honeypot/firewall.sh` once
6. Add a `logpull` user in the `cowrie` group with `honeypot/authorized_keys`

## Splunk server

1. Install Splunk and copy the `.conf` files from `splunk/` into `/opt/splunk/etc/system/local/`
2. Install `splunk/honeypot-pull.service` and `splunk/honeypot-pull.timer`
3. Open Splunk through an SSH tunnel, never straight from the internet

## Cloud firewall rules

| Server | Port | Who can reach it |
|---|---|---|
| Honeypot | 22 | Everyone, this is the bait |
| Honeypot | 22222 | My IP and the Splunk server |
| Splunk | 22 | My IP |
