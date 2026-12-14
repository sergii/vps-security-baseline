#!/bin/sh
set -eu
# Scoped deterministic snapshot; exclude logs, PIDs, counters and keys.
sha256sum /etc/ssh/sshd_config /etc/apt/apt.conf.d/99-lab-periodic
stat -c '%a %u %g %n' /etc/ssh/sshd_config
if test -f /etc/sudoers.d/lab-audit; then sha256sum /etc/sudoers.d/lab-audit; fi
dpkg-query -W -f='${Package} ${Version}\n' | sort
ss -H -ltn | awk '{print $1,$4}' | sort
sha256sum /etc/postgresql/*/main/postgresql.conf /etc/redis/redis.conf
/usr/sbin/nft -j list ruleset
/usr/local/sbin/lab-read postgres
/usr/local/sbin/lab-read redis
