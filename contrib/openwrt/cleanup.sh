#!/bin/sh
# Keep two days of hourly files. Cron: 7 * * * * /usr/bin/pqsniff-cleanup.sh
find /tmp/pqsniff -name 'tls-*.jsonl' -mmin +2880 -exec rm -f {} \;
