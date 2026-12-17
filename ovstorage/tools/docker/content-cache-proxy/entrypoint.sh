#!/bin/sh
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

set -o errexit
set -o xtrace

umask 077

mkdir -p /etc/nginx/ssl

openssl req -x509 -nodes -days 9999 -newkey rsa:2048 \
    -keyout /etc/nginx/ssl/localhost-tls.key \
    -out /etc/nginx/ssl/localhost-tls.crt \
    -subj "/CN=localhost" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=digitalSignature,keyEncipherment"

# Extract nameserver lines from current /etc/resolv.conf
RESOLVERS=$(awk '/^nameserver/ {print $2}' /etc/resolv.conf | xargs)

# Fallback if none found
[ -z "${RESOLVERS}" ] && RESOLVERS="127.0.0.11"

echo "resolver ${RESOLVERS} ipv6=off valid=300s;" | tee /etc/nginx/conf.d/resolver.conf

# nginx's error log quotes a failed request's request line, upstream URL, and
# Referer, and a signed URL carries its credential in the query. The server
# writes its error log to this FIFO; the filter drops every query string and
# passes the rest (TLS and upstream diagnostics) to stderr. A query runs to
# the next space: a request target cannot contain one, but it can contain a
# comma or a quote, so stopping at either could leave a credential behind. A
# quoted URL loses its closing quote with it. Holding the FIFO open read-write
# on fd 3 keeps the filter from seeing EOF, so a log reopen can never block
# nginx on a FIFO with no reader.
ERROR_FIFO=/tmp/nginx-error.fifo
rm -f "${ERROR_FIFO}"
mkfifo -m 600 "${ERROR_FIFO}"
awk '{ gsub(/\?[^ ]*/, "?<redacted>"); print; fflush() }' < "${ERROR_FIFO}" >&2 &
exec 3<>"${ERROR_FIFO}"

exec nginx -g 'daemon off;'
