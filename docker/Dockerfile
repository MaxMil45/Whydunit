FROM node:24-bookworm-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends strace \
    && rm -rf /var/lib/apt/lists/*
# npm 12 blocks install scripts by default, which would hide the behaviour under test.
RUN test "$(npm --version | cut -d. -f1)" = 11
ENV npm_config_update_notifier=false npm_config_audit=false npm_config_fund=false
COPY sink.js entry.js /opt/whydunit/
RUN mkdir -p /input /work /out && chown node:node /work /out
WORKDIR /work
