#!/bin/sh
set -eu

mkdir -p /var/lib/arpwatch
touch /var/lib/arpwatch/arp.dat

exec "$@"
