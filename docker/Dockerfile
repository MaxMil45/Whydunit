# Pinned, because a newer npm or strace could quietly change what is observed.
FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202
# Compilers are here because some packages build native code when installed.
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      strace nftables openssl ca-certificates python3 make g++ git \
    && rm -rf /var/lib/apt/lists/*
# npm 12 blocks install scripts by default, which would hide the behaviour under test.
RUN test "$(npm --version | cut -d. -f1)" = 11
# An authority trusted only inside this image, so the fake internet can read HTTPS.
RUN mkdir -p /opt/whydunit/ca/private && cd /opt/whydunit/ca \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=Whydunit fake internet" \
         -keyout private/ca.key -out ca.pem 2>/dev/null \
    && openssl genrsa -out leaf.key 2048 2>/dev/null \
    && chmod 700 private \
    && cp ca.pem /usr/local/share/ca-certificates/whydunit.crt && update-ca-certificates >/dev/null
ENV npm_config_update_notifier=false npm_config_audit=false npm_config_fund=false \
    NODE_EXTRA_CA_CERTS=/opt/whydunit/ca/ca.pem npm_config_nodedir=/usr/local
COPY sink.js entry.js switch.js fetch.js download.js prepare.js named.js no-git-prepare.js run.js load.js clock.c /opt/whydunit/
RUN cd /opt/whydunit && gcc -shared -fPIC -O2 -Wall -Werror -o clock.so clock.c
# The evidence in /out belongs to root, so the code under test cannot read or change it.
RUN mkdir -p /input /work /files /out && chown node:node /work /files && chmod 700 /out
WORKDIR /work
