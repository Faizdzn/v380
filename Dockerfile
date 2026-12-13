# ---- build stage: compile v380 with its Makefile ----
FROM debian:bookworm-slim AS build

RUN apt-get update \
 && apt-get install -y --no-install-recommends g++ make \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY v380/ ./
# the Makefile is checked in with CRLF line endings; normalise before building
RUN sed -i 's/\r$//' Makefile \
 && rm -f *.o v380 \
 && make

# ---- runtime stage: binary + ffmpeg to forward the h264 stream ----
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY --from=build /src/v380 /usr/local/bin/v380
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
# strip Windows line endings in case the repo was checked out with CRLF
RUN sed -i 's/\r$//' /usr/local/bin/docker-entrypoint.sh \
 && chmod +x /usr/local/bin/docker-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
