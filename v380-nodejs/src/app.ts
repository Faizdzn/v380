import { argv } from 'process';
import * as crypto from 'crypto';
import * as discovery from './discovery';
import * as t from 'typebase';
import * as net from 'net';
import * as fs from 'fs';
import { promisify } from 'util';
import { handleFrame, init, deriveMediaKey } from './stream';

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
	cloudIp?: string; // login server reached through the nvdvr.net relay (cloud login)
	port?: number;
	username: string;
	password: string;
	serverPort: number;
	streamIp?: string; // media server for the stream socket; defaults to cloudIp. The video relay is a DIFFERENT host than the login server.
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

		if (!conf.cloudIp) {
			const discRes = await discovery.discover();
			console.log(discRes);
			// TODO: assign IP address after discovery
		}

		if (!conf.cloudIp) {
			console.error('No login server configured (set "cloudIp" in config.json).');
			return;
		}
		const host = conf.cloudIp;
		const port = conf.port || 8800;

		// Cloud login can transiently return loginResult=1002 (busy/redirect) with no
		// auth ticket; retry a few times before giving up. Hard credential errors
		// (1011/1012/1018) throw immediately and are not retried.
		let loginResp: any = null;
		const MAX_TRIES = 5;
		for (let attempt = 1; attempt <= MAX_TRIES; attempt++) {
			loginResp = await doLogin(conf, host, port);
			if (loginResp && loginResp.authTicket) {
				break;
			}
			if (attempt < MAX_TRIES) {
				const code = loginResp ? loginResp.loginResult : 'no-response';
				console.log(`[auth] no ticket (loginResult=${code}); retrying ${attempt}/${MAX_TRIES - 1}...`);
				await new Promise((r) => setTimeout(r, 800));
			}
		}

		if (!loginResp || !loginResp.authTicket) {
			console.error('[auth] Login did not return an auth ticket after retries.');
			console.error('  Check that "id" is the numeric device id and the password is correct,');
			console.error('  or try again — the cloud login server is sometimes momentarily busy (1002).');
			return;
		}

		console.log('Camera logged in');
		startStreaming(conf, loginResp);
	} catch (err) {
		console.error(err);
	}
}

// One login attempt. Resolves with the parsed response (which may or may not carry
// an auth ticket), or null on timeout/socket error. Rejects on hard credential errors.
function doLogin(conf: IConfigFile, host: string, port: number): Promise<any> {
	return new Promise((resolve, reject) => {
		const socketAuth = net.connect({ host, port });
		socketAuth.setTimeout(6000);

		socketAuth.on('connect', () => {
			const buff = Buffer.alloc(256);
			const loginReq = new t.Pointer(buff, 0);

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
			socketAuth.write(buff);
		});

		socketAuth.once('data', (data) => {
			const loginResp = loginRespStruct.unpack(new t.Pointer(data));
			console.log('[auth] resp command=%d loginResult=%d authTicket=%d session=%d',
				loginResp.command, loginResp.loginResult, loginResp.authTicket, loginResp.session);
			socketAuth.destroy();

			if (loginResp.command === 1168) {
				if (loginResp.loginResult === 1011) { return reject(new Error('Invalid username')); }
				if (loginResp.loginResult === 1012) { return reject(new Error('Invalid password')); }
				if (loginResp.loginResult === 1018) { return reject(new Error('Invalid device id')); }
			}
			resolve(loginResp);
		});

		socketAuth.on('timeout', () => { socketAuth.destroy(); resolve(null); });
		socketAuth.on('error', (err) => { console.error('[auth]', err.message); resolve(null); });
	});
}

entry().catch((err) => {
	console.error(err);
})

function startStreaming(conf: IConfigFile, resp: any) {
	let stage = 0;
	const buff = Buffer.alloc(256);
	const streamHost = conf.streamIp || conf.cloudIp;
	console.log('[stream] connecting to %s:%d', streamHost, conf.port || 8800);
	const socketStream = net.connect({
		host: streamHost,
		port: conf.port || 8800,
	});

	socketStream.setTimeout(5000);
	socketStream.setNoDelay(true); // Disable nagle algorithm

	socketStream.on('connect', () => {
		const streamReq = new t.Pointer(buff, 0);

		// Stream-login (command 301) sent straight to the CAMERA on port 8800.
		// Proven working against the real camera: the LAN stream-login struct with a
		// NUMERIC device id plus the auth ticket obtained from the (cloud) login step.
		// The camera replies 401 with v21=1001 = success. The relay/cloud-301 struct is
		// not used — it is rejected by the camera (v21=1018) and the pure-relay path
		// (v21=100) was never reachable without the camera being signalled.
		streamLoginLanStruct.pack(streamReq, {
			command: 301,
			deviceId: parseInt(conf.id, 10),
			unknown1: 0,
			maybeFps: 20, // hardcoded in HSPC_PreviewDLL.dll, maybe fps?
			authTicket: resp.authTicket,
			unknown3: 0,
			unknown4: 4096 + 1, // 0x1001, audio related
			resolution: 1, // 0 = low res, 1 = high res
			unknown6: 0,
		});
		socketStream.write(buff);
	});

	// The 401 stream-login response is a fixed 32-byte record, after which the
	// camera streams fragments back-to-back. Parse with a manual accumulator so a
	// TCP segment boundary never splits a fragment and stream bytes glued to the
	// handshake are not lost.
	const RESP_LEN = 32;
	let acc = Buffer.alloc(0);

	socketStream.on('data', (chunk: Buffer) => {
		acc = Buffer.concat([acc, chunk]);

		if (stage === 0) {
			if (acc.length < RESP_LEN) {
				return;
			}
			const head = acc.subarray(0, RESP_LEN);
			const streamLoginResp = streamLogin301RespStruct.unpack(new t.Pointer(head));
			console.log('[stream] resp command=%d v21=%d width=%d height=%d fps=%d (raw: %s)',
				streamLoginResp.command, streamLoginResp.v21, streamLoginResp.width,
				streamLoginResp.height, streamLoginResp.maybeFps, head.slice(0, 16).toString('hex'));

			if (streamLoginResp.command !== 401) {
				console.error(`[stream] Login response: expected 401, got ${streamLoginResp.command}. Stopping.`);
				socketStream.destroy();
				return;
			}
			if (streamLoginResp.v21 !== 402 && streamLoginResp.v21 !== 1001) {
				console.error(`[stream] stream-login rejected: v21=${streamLoginResp.v21}.`);
				if (streamLoginResp.v21 === 1018) {
					console.error('  v21=1018 (invalid device id): send the NUMERIC device id and a fresh auth ticket.');
				} else if (streamLoginResp.v21 === 100) {
					console.error('  v21=100: stream host is a relay with no device session — point streamIp at the camera.');
				}
				socketStream.destroy();
				return;
			}

			// Start the stream (command 303) and bring up the media key + HTTP server.
			const startBuf = Buffer.alloc(256);
			streamStartStruct.pack(new t.Pointer(startBuf, 0), {
				command: 303,
				unknown1: streamLoginResp.v21 >>> 0,
			});
			socketStream.write(startBuf);

			const key = resp.authTicket ? deriveMediaKey(resp.authTicket) : null;
			init(conf.serverPort, streamLoginResp, key || undefined);
			console.log('[stream] media key:', key ? key.toString('hex') : '(none)');

			acc = acc.subarray(RESP_LEN);
			stage = 1;
		}

		// Parse 0x7f fragments: [0]=0x7f [1]=type [3..4]=totalFrame [5..6]=curFrame [7..8]=len, payload after 12-byte header.
		while (acc.length >= 12) {
			if (acc[0] !== 0x7f) {
				const idx = acc.indexOf(0x7f);
				if (idx < 0) { acc = Buffer.alloc(0); break; }
				acc = acc.subarray(idx);
				continue;
			}
			const type = acc[1];
			const totalFrame = acc.readUInt16LE(3);
			const curFrame = acc.readUInt16LE(5);
			const len = acc.readUInt16LE(7);
			if (acc.length < 12 + len) {
				break; // wait for the rest of this fragment
			}
			const payload = acc.subarray(12, 12 + len);
			handleFrame(type, totalFrame, curFrame, Buffer.from(payload));
			acc = acc.subarray(12 + len);
		}
	});

	socketStream.on('end', () => {
		console.log('Stream socket closed');
	});

	socketStream.on('error', (err) => {
		console.error('[stream]', err.message);
	});
}
