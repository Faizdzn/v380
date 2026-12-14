# syntax=docker/dockerfile:1

FROM node:22-bookworm-slim

# ffmpeg is spawned by fluent-ffmpeg for the /video/:file route (HEVC -> H.264
# FLV transcode). The /raw/:file route streams the decrypted HEVC directly and
# does not need it, but we install it so both routes work out of the box.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install deps first so this layer is cached unless package.json changes.
# Dev deps are required at RUNTIME here: the app is executed through ts-node,
# there is no compile-to-JS build step, so NODE_ENV must stay unset for install.
COPY package.json ./
RUN npm install --no-audit --no-fund

# Application sources.
COPY tsconfig.json ./
COPY src ./src

# config.json (camera id / cloudIp / streamIp / credentials) is mounted at
# runtime (see docker-compose.yml), never baked into the image.
ENV NODE_ENV=production \
    TS_NODE_TRANSPILE_ONLY=true

# HTTP server port — must match serverPort in config.json.
EXPOSE 4000

# Drop root. The mounted config.json is read-only and world-readable, and the
# app writes nothing to disk, so the unprivileged "node" user is sufficient.
USER node

# Liveness: the Express server is up and answering on 4000 (any non-5xx is OK;
# the stream routes 404 until a client requests them, which still proves it is up).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "require('http').get('http://127.0.0.1:4000/',r=>process.exit(r.statusCode<500?0:1)).on('error',()=>process.exit(1))"

CMD ["npx", "ts-node", "src/app.ts"]
