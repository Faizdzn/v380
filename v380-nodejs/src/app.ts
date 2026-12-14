import { argv } from 'process';
import * as crypto from 'crypto';
import * as discovery from './discovery';
import * as t from 'typebase';
import * as net from 'net';
import * as fs from 'fs';
import { promisify } from 'util';
import { handleStream, init } from './stream';

const readFileAsync = promisify(fs.readFile);
const statAsync = promisify(fs.stat);

const loginStruct = t.Struct.define([
	['command', t.i32],
	['unknown1', t.ui32], // 120 = LoginFromServerEX, 1002 = LoginFromMRServerEX, 1022 = our
	['unknown2', t.ui8], // 1, 2=our
	['unknown3', t.ui32],
	['deviceId', t.ui32], // 10 = LoginFromServerEX, 11 = LoginFromMRServerEX, 1=our
	['hostDateTime', t.List.define(t.ui8, 32)], // optional - maybe related to unk1/2, on v380 pc this is a domain name
	['username', t.List.define(t.ui8, 32)],
	// randomkey(16) + doubly-AES-encrypted cipher region(32). The device zero-pads
	// the cipher region to 32 bytes, so the field is 48 bytes on the wire — not 32.
	// Confirmed against a Wireshark capture of the V380 desktop app (see generatePassword).
	['password', t.List.define(t.ui8, 48)],
]);

// Cloud / relay login (command 1167). Used when connecting through MacroVideo's
// nvdvr.net relay instead of directly to the camera on the LAN. Mapped and verified
// byte-for-byte against a Wireshark capture of the V380 desktop app logging in
// remotely (see wireshark2.txt). The relay needs the routing domain and the numeric
// device id, which the plain loginStruct above does not carry.
const cloudLoginStruct = t.Struct.define([
	['command', t.i32],                     // 0   = 1167
	['unknown1', t.ui32],                   // 4   = 1022
	['unknown2', t.ui8],                    // 8   = 0x1f (desktop app uses 31, not 2)
	['unknown3', t.ui32],                   // 9   = 1
	['deviceId', t.ui32],                   // 13  numeric device id
	['domain', t.List.define(t.ui8, 32)],   // 17  "<id>.nvdvr.net"
	['pad1', t.List.define(t.ui8, 18)],     // 49  zeros
	['camPort', t.ui16],                    // 67  camera port (8800)
	['pad2', t.ui16],                       // 69  zeros
	['username', t.List.define(t.ui8, 32)], // 71  camera account (e.g. "admin")
	['password', t.List.define(t.ui8, 48)], // 103 randomkey(16) + cipher(32)
]);

const streamLoginLanStruct = t.Struct.define([
	['command', t.i32],
	['deviceId', t.ui32],   // 4:  +292
	['unknown1', t.ui32],   // 8:  +284    = HSPI_V_StartPreview a4
	['maybeFps', t.ui16],   // 12: hardcoded to 20
	['authTicket', t.ui32], // 14: +304
	['unknown3', t.ui32],   // 18: unused
	['unknown4', t.ui32],   // 22: *(+344) == !0 + 4096 (v14 + 4096) "0x1001" audio related?
	['resolution', t.ui32], // 26: +288    = 0 = LowRes, 1 = HiRes
	['unknown6', t.ui32],   // 30: unused
]);

// Validated BYTE-FOR-BYTE against a Wireshark capture of the official desktop
// app's relay stream-login (command 301) to <id>.nvdvr.net:8800. See
// scratchpad/verify_301.js. Total packet is 256 bytes.
const streamLoginCloudStruct = t.Struct.define([
	['command', t.i32],     // 0:  301
	['unknown1', t.ui32],   // 4:  1022
	['domain', t.List.define(t.ui8, 50)], // 8..57: "<id>.nvdvr.net\0..."
	['camPort', t.ui16],    // 58: 8800
	['pad1', t.ui16],       // 60: 0
	['deviceId', t.ui32],   // 62: numeric device id
	['authTicket', t.ui32], // 66: from login response
	['session', t.ui32],    // 70: from login response
	['zero74', t.ui32],     // 74: 0
	['flag78', t.ui32],     // 78: observed constant 0x115 (277)
	['zero82', t.ui32],     // 82: 0
	['tail', t.List.define(t.ui8, 170)], // 86..255: [0,1,1,1, 0...] pads to 256
]);

const streamStartStruct = t.Struct.define([
	['command', t.i32],
	['unknown1', t.ui32],
]);

const loginRespStruct = t.Struct.define([
	['command', t.i32],
	['loginResult', t.i32],
	['resultValue', t.i32],
	['version', t.ui8],
	['authTicket', t.ui32],
	['session', t.ui32],
	['deviceType', t.ui8],
	['camType', t.ui8],
	['vendorId', t.ui16],
	['isDomainExists', t.ui16],
	['domain', t.List.define(t.ui8, 32)],
	['recDevId', t.i32],
	['nChannels', t.ui8],
	['nAudioPri', t.ui8],
	['nVideoPri', t.ui8],
	['nSpeaker', t.ui8],
	['nPtzPri', t.ui8],
	['nReversePri', t.ui8],
	['nPtzXPri', t.ui8],
	['nPtzXCount', t.ui8],
	['settings', t.List.define(t.ui8, 32)],
	['panoX', t.ui16],
	['panoY', t.ui16],
	['panoRad', t.ui16], // 107
	['unknown1', t.ui32],
	['canUpdateDevice', t.ui32], // 112 (canUpdateDevice = [112] == 2)
]);

const streamLogin301RespStruct = t.Struct.define([
	['command', t.i32],
	['v21', t.i32],
	['maybeFps', t.ui16],
	['width', t.ui32],
	['height', t.ui32],
]);

interface IConfigFile {
	id: string;
	ip?: string;
	port?: number;
	username: string;
	password: string;
	serverPort: number;
	cloud?: boolean; // true = log in through the nvdvr.net relay (remote); false/omitted = direct LAN login
	streamIp?: string; // relay media server for the stream socket; defaults to ip. In cloud mode the video relay is a DIFFERENT host than the login server.
}

// Scan a buffer for plausible media-server addresses, both as ASCII "a.b.c.d"
// runs and as raw 4-byte sequences that look like routable public IPs. Used to
// locate where the login response hands over the cloud relay address.
function scanForIps(data: Buffer): void {
	const ascii: string[] = [];
	const re = /(\d{1,3}\.){3}\d{1,3}/g;
	const str = data.toString('latin1');
	let m: RegExpExecArray | null;
	while ((m = re.exec(str)) !== null) ascii.push(`${m[0]}@${m.index}`);

	const raw: string[] = [];
	for (let i = 0; i + 4 <= data.length; i++) {
		const a = data[i], b = data[i + 1], c = data[i + 2], d = data[i + 3];
		// skip private / zero / loopback ranges; keep things that look public
		if (a === 0 || a === 10 || a === 127 || a >= 224) continue;
		if (a === 192 && b === 168) continue;
		if (a === 172 && b >= 16 && b <= 31) continue;
		if (a === 169 && b === 254) continue;
		if (d === 0 || d === 255) continue;
		raw.push(`${a}.${b}.${c}.${d}@${i}`);
	}
	console.log('[auth] IP scan  ascii=%j  raw(public-ish)=%j', ascii, raw.slice(0, 20));
}

if (0) {
	console.log(loginStruct, loginRespStruct, streamLoginCloudStruct, streamLoginLanStruct, streamLogin301RespStruct);
}

/**
 * Build the V380 login password field.
 *
 * Layout on the wire (48 bytes): [ 16-byte random key (clear text) | 32-byte cipher region ]
 *
 * The cipher region is produced by two AES-128-ECB layers (no IV, zero-padding, no PKCS#7):
 *   1. Zero-pad the password to a whole number of 16-byte blocks.
 *   2. Encrypt those block(s) with the fixed static key "macrovideo+*#!^@".
 *   3. Zero-fill the result up to 32 bytes  <-- the device expects a fixed 32-byte region.
 *   4. Encrypt the whole 32-byte region with the per-login random key.
 *   5. Prepend the random key (sent in clear so the device can peel off the outer layer).
 *
 * Verified byte-for-byte against a Wireshark capture of the official V380 desktop app
 * (user "admin" / pass "123"). The static key is public and matches prsyahmi/v380,
 * Coloxus76/V380Decoder and other reverse-engineering projects.
 */
function generatePassword(password: string): Buffer {
	const BLOCK_LEN = 16;
	const RANDOM_KEY_LEN = 16;
	const CIPHER_REGION_LEN = 32; // device zero-pads the cipher region to 32 bytes

	const generateRandomPrintable = (length: number) => {
		// Any printable bytes work (the device uses them verbatim as the outer AES key);
		// NUL is excluded so the field stays a clean C string on the device side.
		const set = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz1234567890!@#$%^&*()_+-=';
		let s = '';
		for (let i = 0; i < length; i++) {
			s += set[Math.floor(Math.random() * set.length)];
		}
		return s;
	};

	const randomKey = generateRandomPrintable(RANDOM_KEY_LEN);
	const staticKey = 'macrovideo+*#!^@';

	// Step 1: zero-pad the password to a block boundary (pad is 1..16, never 0 — matches device).
	const pwBuf = Buffer.from(password, 'latin1');
	const padLen = BLOCK_LEN - (pwBuf.length % BLOCK_LEN);
	const paddedPw = Buffer.concat([pwBuf, Buffer.alloc(padLen, 0)]);

	// Step 2: inner layer with the static key.
	const cipher1 = crypto.createCipheriv('aes-128-ecb', Buffer.from(staticKey, 'latin1'), null);
	cipher1.setAutoPadding(false);
	const enc1 = Buffer.concat([cipher1.update(paddedPw), cipher1.final()]);

	// Step 3: zero-fill the cipher region to 32 bytes (grows for passwords longer than 16 chars).
	const regionLen = Math.max(CIPHER_REGION_LEN, enc1.length);
	const region = Buffer.concat([enc1, Buffer.alloc(regionLen - enc1.length, 0)]);

	// Step 4: outer layer with the random key.
	const cipher2 = crypto.createCipheriv('aes-128-ecb', Buffer.from(randomKey, 'latin1'), null);
	cipher2.setAutoPadding(false);
	const enc2 = Buffer.concat([cipher2.update(region), cipher2.final()]);

	// Step 5: random key (clear) + encrypted region.
	return Buffer.concat([Buffer.from(randomKey, 'latin1'), enc2]);
}

async function entry() {
	if (argv.indexOf('discover') >= 0) {
		console.log('Discovering...');
		const res = discovery.discover();
		console.log(res);
		return;
	}

	try {
		await statAsync('./config.json');
	} catch (err) {
		console.error('Please create config.json file, see config.example.json');
		return;
	}

	try {
		const confRaw = await readFileAsync('./config.json');
		const conf: IConfigFile = JSON.parse(confRaw.toString());

		if (!conf.ip) {
			const discRes = await discovery.discover();
			console.log(discRes);
			// TODO: assign IP address after discovery
		}

		const host = conf.ip;
		const port = conf.port || 8800;
		const socketAuth = net.connect({
			host,
			port,
		});

		socketAuth.on('connect', () => {
			const buff = Buffer.alloc(256);
			const loginReq = new t.Pointer(buff, 0);

			if (conf.cloud) {
				// Relay login via <id>.nvdvr.net. Verified against the desktop app capture.
				cloudLoginStruct.pack(loginReq, {
					command: 1167,
					unknown1: 1022,
					unknown2: 0x1f,
					unknown3: 1,
					deviceId: parseInt(conf.id, 10),
					domain: Buffer.from(`${conf.id}.nvdvr.net`, 'latin1'),
					pad1: [],
					camPort: port,
					pad2: 0,
					username: Buffer.from(conf.username, 'latin1'),
					password: generatePassword(conf.password),
				});
			} else {
				loginStruct.pack(loginReq, {
					command: 1167,
					deviceId: Buffer.from(conf.id),
					unknown1: 1022,
					unknown2: 2,
					unknown3: 1,
					hostDateTime: [],
					username: Buffer.from(conf.username),
					password: generatePassword(conf.password),
				});
			}
			socketAuth.write(buff);
		});

		socketAuth.on('data', (data) => {
			const loginResp = loginRespStruct.unpack(new t.Pointer(data));

			console.log('[auth] resp command=%d loginResult=%d authTicket=%d session=%d',
				loginResp.command, loginResp.loginResult, loginResp.authTicket, loginResp.session);
			// Full raw response — may carry the media-server address for the cloud stream path.
			console.log('[auth] raw (%d bytes): %s', data.length, data.toString('hex'));
			// Hunt for the relay media-server IP inside the login response.
			scanForIps(data);

			if (loginResp.command === 1168) {
				if (loginResp.loginResult === 1001) {
					console.log('Camera logged in');
				} else if (loginResp.loginResult === 1011) {
					throw new Error('Invalid username');
				} else if (loginResp.loginResult === 1012) {
					throw new Error('Invalid password');
				} else if (loginResp.loginResult === 1018) {
					throw new Error('Invalid device id');
				}
			}

			socketAuth.destroy();

			// Without a ticket the stream login can only come back as a rejection
			// (this is where the "unsupported 101" came from). Stop with a clear reason
			// instead of firing off a doomed stream request.
			if (!loginResp.authTicket) {
				console.error(`[auth] Login did not return an auth ticket (loginResult=${loginResp.loginResult}).`);
				if (conf.cloud) {
					console.error('  Cloud login: check that "username" is the camera account (e.g. "admin"), not the device id,');
					console.error('  and that "id" is the numeric device id used in <id>.nvdvr.net.');
				}
				return;
			}

			startStreaming(conf, loginResp);
		});
	} catch (err) {
		console.error(err);
	}
}

entry().catch((err) => {
	console.error(err);
})

function startStreaming(conf: IConfigFile, resp: any) {
	let stage = 0;
	const buff = Buffer.alloc(256);
	const streamHost = conf.streamIp || conf.ip;
	console.log('[stream] connecting to %s:%d', streamHost, conf.port || 8800);
	const socketStream = net.connect({
		host: streamHost,
		port: conf.port || 8800,
	});

	socketStream.setTimeout(5000);
	socketStream.setNoDelay(true); // Disable nagle algorithm

	socketStream.on('connect', () => {
		const streamReq = new t.Pointer(buff, 0);

		if (conf.cloud) {
			// Relay stream-login (command 301), validated byte-for-byte against a
			// capture of the official app talking to <id>.nvdvr.net:8800.
			const tail = new Array(170).fill(0);
			tail[1] = 1; tail[2] = 1; tail[3] = 1; // observed [0,1,1,1,0...]
			streamLoginCloudStruct.pack(streamReq, {
				command: 301,
				unknown1: 1022,
				domain: Buffer.from(`${conf.id}.nvdvr.net`, 'latin1'),
				camPort: conf.port || 8800,
				pad1: 0,
				deviceId: parseInt(conf.id, 10),
				authTicket: resp.authTicket,
				session: resp.session,
				zero74: 0,
				flag78: 0x115,
				zero82: 0,
				tail,
			});
		} else {
			streamLoginLanStruct.pack(streamReq, {
				command: 301,
				deviceId: Buffer.from(conf.id),
				unknown1: 0,
				maybeFps: 20, // hardcoded in HSPC_PreviewDLL.dll, maybe fps?
				authTicket: resp.authTicket,
				unknown4: 4096 + 1, // not sure (maybe audio buffer)
				resolution: 1,
			});
		}
		socketStream.write(buff);
	});

	socketStream.on('readable', () => {
		if (stage === 0) {
			let data = null;

			data = socketStream.read(socketStream.readableLength);
			if (data === null) {
				return;
			}

			const streamLoginResp = streamLogin301RespStruct.unpack(new t.Pointer(data))
			console.log('[stream] resp command=%d v21=%d width=%d height=%d fps=%d (raw: %s)',
				streamLoginResp.command, streamLoginResp.v21, streamLoginResp.width,
				streamLoginResp.height, streamLoginResp.maybeFps, (data as any).slice(0, 16).toString('hex'));

			if (streamLoginResp.command !== 401) {
				console.error(`[stream] Login response: expected 401, got ${streamLoginResp.command}. Stopping.`);
				socketStream.destroy();
				return;
			}

			if (streamLoginResp.v21 === -11 || streamLoginResp.v21 === -12) {
				console.error(`[stream] Login response: unsupported ${streamLoginResp.v21}, continuing`);
			} else if (streamLoginResp.v21 !== 402 && streamLoginResp.v21 !== 1001) {
				console.error(`[stream] Unsupported stream-login status v21=${streamLoginResp.v21}.`);
				if (conf.cloud) {
					console.error('  Over the nvdvr.net relay the LAN stream-login (command 301) is the wrong path.');
					console.error('  The cloud stream-login is not implemented yet — a capture of the desktop app\'s');
					console.error('  packets right after login (the stream setup) is needed to build it.');
				}
				socketStream.destroy();
				return;
			}

			const streamStartReq = new t.Pointer(buff, 0);
			const streamStartData = {
				command: 303,
				unknown1: streamLoginResp.v21 >>> 0, // field is ui32; send negative codes as raw bytes like the C++ version
			}

			streamStartStruct.pack(streamStartReq, streamStartData);
			socketStream.write(buff);

			stage++;
			init(conf.serverPort, streamLoginResp);
			readStreamPacket(socketStream);
		} else if (stage === 1) {
			// readStreamPacket(socketStream);
		}
	});

	socketStream.on('end', (hadErr) => {
		console.log('Stream socket closed', hadErr);
	})

	socketStream.on('error', (err) => {
		console.error(err);
	});
}

async function readStreamPacket(socketStream: net.Socket) {
	const data = socketStream.read(12);
	if (data !== null) {
		if (data[0] === 0x7f) {
			await handleStream(data, socketStream);
		} else if (data[0] === 0x1f) {
			console.error('Unparsed 0x1f data');
		} else if (data[0] === 0x6f) {
			// Should sleep(20 ms)
		} else {
			console.error('Unknown data: ' + data[0]);
		}
	}

	setTimeout(() => {
		readStreamPacket(socketStream);
	}, 0);
}
