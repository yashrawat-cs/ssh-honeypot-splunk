#!/bin/bash
# Run once on the honeypot. Needs the iptables-persistent package.

# Send anyone knocking on port 22 to Cowrie
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222

# Stop Cowrie from starting any outbound connection
sudo iptables -A OUTPUT -m owner --uid-owner cowrie -m conntrack --ctstate NEW -j REJECT

# Keep the rules after a reboot
sudo netfilter-persistent save
