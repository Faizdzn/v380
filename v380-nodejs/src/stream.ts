// import beamcoder = require('beamcoder');
import ffmpeg from 'fluent-ffmpeg';
import express from 'express';
import * as crypto from 'crypto';
import * as stream from 'stream';

interface IStreamInfo {
	id: number;
	stream: stream.PassThrough;
	hasIframe: boolean;
	_coll: IStreamInfo[];
}

let curId = 0;
let width = 0;
let height = 0;
let fps = 0;
let serverPort = 0;
let mediaKey: Buffer | null = null;
let mediaHeaderSize = 16; // bytes before the encrypted payload in a reassembled frame
const app = express();

// Workaround, need to rewrite to start stream when first client connected
const TOTAL_PFRAME: number = 20;
let pFrame: Buffer[] = [];
let iFrame: Buffer | null = null;

// Media key = LE32(authTicket) || LE64(0x618123462c14795c) || LE32(0x82800df0)
// (device version > 30). Derived from the login auth ticket only.
export function deriveMediaKey(authTicket: number): Buffer {
	// Constant 0x618123462c14795c stored little-endian = low word then high word.
	const k = Buffer.alloc(16);
	k.writeUInt32LE(authTicket >>> 0, 0);
	k.writeUInt32LE(0x2c14795c, 4);
	k.writeUInt32LE(0x61812346, 8);
	k.writeUInt32LE(0x82800df0, 12);
	return k;
}

export function setMediaKey(key: Buffer | null) {
	mediaKey = key;
}

// Version-20 "selective" layout: in every 80-byte group, the first four 16-byte
// blocks (64 bytes) are AES-128-ECB encrypted; the trailing 16 bytes are plaintext.
// Decrypts in place and returns the same buffer. If there is no key, returns as-is.
function decryptSelective(payload: Buffer): Buffer {
	if (!mediaKey) {
		return payload;
	}
	const d = crypto.createDecipheriv('aes-128-ecb', mediaKey, null);
	d.setAutoPadding(false);
	for (let off = 0; off + 64 <= payload.length; off += 80) {
		for (let i = 0; i < 4; i++) {
			const q = off + i * 16;
			d.update(payload.subarray(q, q + 16)).copy(payload, q);
		}
	}
	return payload;
}

export function init(listenPort: number, packet: any, key?: Buffer) {
	width = packet.width;
	height = packet.height;
	fps = packet.maybeFps || 20;
	serverPort = listenPort;
	if (key) {
		mediaKey = key;
	}
	console.log(`${width}x${height} @ ${fps} fps${mediaKey ? ' (encrypted)' : ''}`);

	app.listen(listenPort);
	console.log(`Server started at port ${serverPort} — open http://localhost:${serverPort}/video/stream.flv`);
}

const vidStreams: IStreamInfo[] = [];
const audStreams: IStreamInfo[] = [];
function createStream(collections: IStreamInfo[]) {
	const id = ++curId;
	const strm = new stream.PassThrough();
	(strm as any)._id = id;

	const info: IStreamInfo = {
		hasIframe: false,
		id,
		stream: strm,
		_coll: collections,
	};

	collections.push(info);
	return info;
}

function removeStream(strm: IStreamInfo) {
	const i = strm._coll.findIndex((v: any) => v._id === strm.id);
	if (i >= 0) {
		strm._coll.splice(i, 1);
	}
}

let videoPacketQueue: Buffer[] = [];
let audioPacketQueue: Buffer[] = [];

// Called once per reassembled fragment. The caller parses the 12-byte fragment
// header (0x7f, type, totalFrame, curFrame, len) and passes the fragment payload.
// Fragments are reassembled per media frame (curFrame 0..totalFrame-1); the whole
// frame is then stripped of its 16-byte media header and decrypted.
export function handleFrame(type: number, totalFrame: number, curFrame: number, payload: Buffer) {
	switch (type) {
		case 0x28: // I-frame (keyframe)
		case 0x29: // P-frame
			if (curFrame === 0) {
				videoPacketQueue = [];
			}
			videoPacketQueue.push(payload);
			if (curFrame === totalFrame - 1) {
				const whole = Buffer.concat(videoPacketQueue);
				videoPacketQueue = [];
				const body = decryptSelective(Buffer.from(whole.subarray(mediaHeaderSize)));
				if (type === 0x28) {
					iFrame = body;
					pFrame = [];
					for (const s of vidStreams) {
						s.stream.write(body);
						s.hasIframe = true;
					}
				} else {
					if (pFrame.length <= TOTAL_PFRAME) {
						pFrame.push(body);
					}
					for (const s of vidStreams) {
						if (s.hasIframe) {
							s.stream.write(body);
						}
					}
				}
			}
			break;

		case 0x16: // Audio
			if (curFrame === 0) {
				audioPacketQueue = [];
			}
			audioPacketQueue.push(payload);
			if (curFrame === totalFrame - 1) {
				const whole = Buffer.concat(audioPacketQueue);
				audioPacketQueue = [];
				// Audio payload also sits behind the 16-byte media header.
				const body = decryptSelective(Buffer.from(whole.subarray(mediaHeaderSize)));
				for (const s of audStreams) {
					s.stream.write(body);
				}
			}
			break;

		default:
			// 0x6f/keepalive and unknown types are ignored.
			break;
	}
}

app.get('/video/:filename', (req, res) => {
	const newStream = createStream(vidStreams);
	if (iFrame) {
		newStream.stream.write(iFrame);
		for (const frame of pFrame) {
			newStream.stream.write(frame);
		}
		newStream.hasIframe = true;
	}

	res.contentType('flv');
	const f = ffmpeg()
		.input(newStream.stream)
		// Decrypted elementary stream is HEVC/H.265 on this firmware.
		.inputFormat('hevc')
		.withInputOption(['-probesize 1000000', '-fflags +genpts', '-flags low_delay'])
		.withInputFPS(fps)
		// Transcode to H.264 so browsers / common players can show it inside FLV.
		.format('flv')
		.videoCodec('libx264')
		.outputOptions(['-preset ultrafast', '-tune zerolatency', '-pix_fmt yuv420p'])
		.fps(fps)
		.noAudio();

	f
		.on('start', (cmd) => console.log('[ffmpeg] ' + cmd))
		.on('end', () => {
			removeStream(newStream);
			console.log(`Stream ${newStream.id} stopped`);
		})
		.on('error', (err) => {
			console.log('[ffmpeg] ' + err.message);
			removeStream(newStream);
		})
		.pipe(res, { end: true });

	console.log(`Stream ${newStream.id} started`);
});

// Raw decrypted HEVC elementary stream (play with: ffplay -f hevc http://localhost:PORT/raw/stream.h265)
app.get('/raw/:filename', (req, res) => {
	const newStream = createStream(vidStreams);
	if (iFrame) {
		newStream.stream.write(iFrame);
		newStream.hasIframe = true;
	}
	res.setHeader('Content-Type', 'video/H265');
	newStream.stream.pipe(res);
	req.on('close', () => removeStream(newStream));
});
