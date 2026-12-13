#!/bin/sh
# If arguments are given, run v380 with them as-is, e.g.:
#   docker compose run --rm v380 --discover
if [ "$#" -gt 0 ]; then
  exec v380 "$@"
fi

# Otherwise build the command from environment variables and push the
# raw h264 stream to an RTSP server (mediamtx in docker-compose.yml).
set -e

: "${V380_PASSWORD:?V380_PASSWORD must be set}"

ARGS="-u ${V380_USER:-admin} -p ${V380_PASSWORD} -port ${V380_PORT:-8800} -retry ${V380_RETRY:-5} --enable-ptz=0"
[ -n "$V380_ADDR" ] && ARGS="$ARGS -addr $V380_ADDR"
[ -n "$V380_ID" ]   && ARGS="$ARGS -id $V380_ID"
[ -n "$V380_MAC" ]  && ARGS="$ARGS -mac $V380_MAC"

RTSP_URL="${RTSP_URL:-rtsp://mediamtx:8554/v380}"

echo "Streaming camera to $RTSP_URL" >&2
# shellcheck disable=SC2086
v380 $ARGS | ffmpeg -hide_banner -loglevel warning \
  -fflags +genpts -f h264 -i - \
  -c copy -f rtsp -rtsp_transport tcp "$RTSP_URL"
