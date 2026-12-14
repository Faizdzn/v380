FROM node:20-bookworm-slim

# ffmpeg binary used by fluent-ffmpeg in src/stream.ts
RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package.json ./
# dev dependencies are needed too: the app runs through ts-node
RUN npm install --no-audit --no-fund

COPY tsconfig.json ./
COPY src ./src

# config.json (camera id/ip/username/password) is mounted at runtime, not baked in
ENV TS_NODE_TRANSPILE_ONLY=true
EXPOSE 4000

CMD ["npx", "ts-node", "src/app.ts"]
