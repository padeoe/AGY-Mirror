// Browser-side LS Link Hybrid Post-Quantum E2EE multiplexed transport client (Phase 1).
// Exports createE2eeClientTransport for both browser bundling and Node.js integration tests,
// and attaches window.__CLOUD_AGY_E2EE__ when executed in a browser environment.

import {
    DEFAULT_CONN_WINDOW_BYTES,
    DEFAULT_STREAM_WINDOW_BYTES,
    DEFAULT_WEBRTC_ICE_SERVERS,
    DEVICE_CAPABILITIES,
    E2EE_ERROR_CODES,
    FRAME_FLAGS,
    FRAME_TYPES,
    MAX_CHUNK_BYTES,
    STREAM_PRIORITY,
    chunkPayload,
    concatByteArray,
    concatBytes,
    createAeadChannel,
    createBrowserHandshake,
    createMuxFlowController,
    createStreamReassembler,
    createTransportBindProof,
    decodeMuxFrame,
    decodeRtcAckPayload,
    decodeWindowUpdatePayload,
    deriveRtcTransportKeys,
    encodeMuxFrame,
    encodeRtcAckPayload,
    encodeWindowUpdatePayload,
    isReplayableMuxFrame,
    randomBytes,
    readAeadFrameSeq,
    sanitizeIceServers,
    toBase64Url,
    verifyTransportBindProof,
} from '../shared/e2ee-mux-protocol.mjs';

const RTC_BUFFER_HIGH_WATER = 256 * 1024;
const RTC_BUFFER_LOW_WATER = 64 * 1024;
const RTC_ACK_INTERVAL_FRAMES = 16;
const RTC_ACK_DELAY_MS = 80;
const RTC_MAX_UNACKED_BYTES = 4 * 1024 * 1024;
const RTC_RECOVERY_TIMEOUT_MS = 5_000;
const RTC_SWITCH_BARRIER_TIMEOUT_MS = 8_000;
const RTC_PRESWITCH_MAX_FRAMES = 2048;
const RTC_CLOSED_SESSION_CACHE_MS = 20_000;
const RTC_CLOSED_SESSION_MAX_ENTRIES = 16;
const PROBE_STORAGE_PREFIX = 'cloud-agy:e2ee:probe:';
const PROBE_CHANNEL_NAME = 'cloud-agy-e2ee-probe';
const DEFAULT_PROBE_MAX_AGE_MS = 5 * 60 * 1000;

function nowMs() {
    return typeof performance !== 'undefined' && typeof performance.now === 'function'
        ? performance.now()
        : Date.now();
}

export function classifyRtcRoute(candidate) {
    if (!candidate || typeof candidate !== 'object') return '';
    const local = String(candidate.localType || '').toLowerCase();
    const remote = String(candidate.remoteType || '').toLowerCase();
    if (local === 'relay' || remote === 'relay') return 'relay';
    if (local === 'host' && remote === 'host') return 'lan';
    if (local || remote) return 'nat';
    return '';
}

function safeLocalStorage() {
    if (typeof window === 'undefined') return null;
    try {
        return window.localStorage || null;
    } catch {
        return null;
    }
}

export function formatLatencyMs(value) {
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return '—';
    return `${value < 10 ? value.toFixed(1) : Math.round(value)} ms`;
}

export function readCachedProbe(deviceId, { storage = safeLocalStorage(), maxAgeMs = DEFAULT_PROBE_MAX_AGE_MS } = {}) {
    if (!deviceId || !storage) return null;
    try {
        const raw = storage.getItem(PROBE_STORAGE_PREFIX + deviceId);
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed.measuredAt !== 'number') return null;
        if (maxAgeMs > 0 && Date.now() - parsed.measuredAt > maxAgeMs) return null;
        return parsed;
    } catch {
        return null;
    }
}

function writeCachedProbe(result, storage) {
    if (!result?.deviceId) return;
    if (storage) {
        try {
            storage.setItem(PROBE_STORAGE_PREFIX + result.deviceId, JSON.stringify(result));
        } catch {}
    }
    if (typeof BroadcastChannel === 'function') {
        try {
            const ch = new BroadcastChannel(PROBE_CHANNEL_NAME);
            ch.postMessage({ type: 'probe', result });
            ch.close();
        } catch {}
    }
}

const SAFE_ARTIFACT_INLINE_TYPES = new Set([
    'image/png',
    'image/jpeg',
    'image/webp',
    'image/gif',
    'image/avif',
    'application/pdf',
    'audio/mpeg',
    'audio/wav',
    'audio/ogg',
    'audio/mp4',
    'video/mp4',
    'video/webm',
    'text/plain',
    'application/json',
]);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

export function sanitizeClientArtifactHeaders(rawHeaders = {}) {
    const headers = new Headers();
    headers.set('cache-control', 'no-store');
    headers.set('x-content-type-options', 'nosniff');
    headers.set('content-security-policy', "default-src 'none'; sandbox");
    for (const key of ['content-length', 'etag', 'last-modified', 'accept-ranges', 'content-range']) {
        if (rawHeaders[key] !== undefined) headers.set(key, String(rawHeaders[key]));
    }
    const rawType = typeof rawHeaders['content-type'] === 'string' ? rawHeaders['content-type'] : '';
    const baseType = rawType.split(';', 1)[0].trim().toLowerCase();
    if (SAFE_ARTIFACT_INLINE_TYPES.has(baseType)) {
        headers.set(
            'content-type',
            baseType === 'text/plain' || baseType === 'application/json'
                ? baseType + '; charset=utf-8'
                : baseType,
        );
    } else {
        headers.set('content-type', 'application/octet-stream');
        headers.set('content-disposition', 'attachment');
    }
    return headers;
}

function normalizeRequestHeaders(rawHeaders) {
    const out = {};
    if (!rawHeaders) return out;
    if (typeof Headers !== 'undefined' && rawHeaders instanceof Headers) {
        rawHeaders.forEach((value, key) => { out[key.toLowerCase()] = value; });
        return out;
    }
    if (Array.isArray(rawHeaders)) {
        for (const [k, v] of rawHeaders) {
            if (typeof k === 'string' && typeof v === 'string') out[k.toLowerCase()] = v;
        }
        return out;
    }
    if (typeof rawHeaders === 'object') {
        for (const [k, v] of Object.entries(rawHeaders)) {
            if (typeof v === 'string') out[k.toLowerCase()] = v;
        }
    }
    return out;
}

async function readBodyBytes(body) {
    if (body === undefined || body === null) return new Uint8Array(0);
    if (typeof body === 'string') return textEncoder.encode(body);
    if (body instanceof Uint8Array) return body;
    if (body instanceof ArrayBuffer) return new Uint8Array(body);
    if (ArrayBuffer.isView(body)) return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
    if (typeof Blob !== 'undefined' && body instanceof Blob) {
        return new Uint8Array(await body.arrayBuffer());
    }
    if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
        return textEncoder.encode(body.toString());
    }
    return textEncoder.encode(String(body));
}

function makeMessageEvent(data) {
    if (typeof MessageEvent === 'function') {
        return new MessageEvent('message', { data });
    }
    return Object.assign(new Event('message'), { data });
}

function makeCloseEvent(code, reason, wasClean) {
    if (typeof CloseEvent === 'function') {
        return new CloseEvent('close', { code, reason, wasClean });
    }
    return Object.assign(new Event('close'), { code, reason, wasClean });
}

export function createE2eeClientTransport({
    wsUrl,
    deviceId,
    WebSocketImpl = globalThis.WebSocket,
    RTCPeerConnectionImpl = typeof globalThis.RTCPeerConnection === 'function' ? globalThis.RTCPeerConnection : null,
    webrtcEnabled = false,
    iceServers = DEFAULT_WEBRTC_ICE_SERVERS,
    rtcProbeTimeoutMs = 10_000,
    rtcInitialProbeDelayMs = 0,
    deferRtcProbeUntilReady = false,
    rtcReadyFallbackMs = 2_500,
    rtcInitialBackoffMs = 15_000,
    rtcMaxBackoffMs = 60_000,
    rtcPingIntervalMs = 20_000,
    rtcPingTimeoutMs = 6_000,
    rtcInitialPingDelayMs = 1_500,
    rtcFastPingTimeoutMs = 2_500,
    wssPingIntervalMs = 25_000,
    wssPingTimeoutMs = 6_000,
    wsOpenTimeoutMs = 3_500,
    networkProbeDebounceMs = 400,
    networkChangeProbeTimeoutMs = 2_500,
    rtcNetworkReprobeDelayMs = 600,
    listenNetworkEvents = true,
    connectTimeoutMs = 15_000,
    autoRtcProbe = true,
    autoMeasure = true,
    persistTofuPin = true,
    storage = null,
    initialPinDigest = null,
    passphrase = null,
    onStateChange = () => {},
    onIdentityMismatch = () => {},
} = {}) {
    if (!wsUrl || !deviceId) throw new TypeError('wsUrl and deviceId are required');
    if (typeof WebSocketImpl !== 'function') throw new TypeError('WebSocket constructor is required');

    const pinStorageKey = `cloud-agy:e2ee:pin:${deviceId}`;
    let closedByUser = false;
    let state = 'idle'; // idle | connecting | active | mismatch | closed
    let ws = null;
    let sessionInfo = null;
    let aeadWss = null;
    let wssSendChain = Promise.resolve();
    let flow = null;
    let reassembler = null;
    let pingTimer = null;
    let wssHealthProbePromise = null;
    let nextStreamId = 1;
    let connectPromise = null;
    let connectStartedAt = 0;
    let activeMeta = null;

    // Phase 2 WebRTC P2P state (layered underneath E2EE-Mux)
    let negotiatedWebrtc = false;
    let activeTransport = 'wss'; // 'wss' | 'webrtc'
    let switchingToRtc = false;
    let rtc = null;
    let pendingRtcRecovery = null;
    let workspaceReady = !deferRtcProbeUntilReady;
    const recentClosedRtcSessions = new Map(); // rtcSessionId -> { dispatchedRecvCount, closedAt }
    let rtcRetryTimer = null;
    let rtcBackoffMs = rtcInitialBackoffMs;
    let lastRtcProbe = null;
    let lastLatency = null;
    let measuringLatency = false;
    let measurePromise = null;
    let measureInFlightForce = false;
    let flushScheduled = false;
    let initialMeasureDone = false;
    let lifecycleCleanup = null;
    let networkEventTimer = null;
    let pendingNetworkSource = null;
    let recentNetworkChangeAt = 0;
    let lastHiddenAt = 0;
    const readNetworkSig = () => {
        try {
            const conn = typeof navigator !== 'undefined'
                ? (navigator.connection || navigator.mozConnection || navigator.webkitConnection)
                : null;
            if (!conn) return '';
            return `${conn.type || ''}|${conn.effectiveType || ''}`;
        } catch {
            return '';
        }
    };
    let lastNetworkSig = readNetworkSig();
    const rtcWaiters = new Set();
    const pendingPings = new Map(); // base64url(token) -> { resolve, reject, timer, channel }

    const wsStreams = new Map(); // streamId -> virtualWs controller
    const httpStreams = new Map(); // streamId -> { path, resolve, reject, status, headers, chunks }
    const pendingStreamCredits = new Map(); // streamId -> bytes
    let pendingConnCredit = 0;
    const WINDOW_UPDATE_BATCH_BYTES = 64 * 1024;

    function readPinnedDigest() {
        if (initialPinDigest) return initialPinDigest;
        if (!storage) return null;
        try {
            return storage.getItem(pinStorageKey) || null;
        } catch {
            return null;
        }
    }

    function writePinnedDigest(digest) {
        if (!storage || !digest) return;
        try {
            storage.setItem(pinStorageKey, digest);
        } catch {}
    }

    function clearPinnedDigest() {
        initialPinDigest = null;
        if (!storage) return;
        try {
            storage.removeItem(pinStorageKey);
        } catch {}
    }

    function buildStateSnapshot(extra = {}) {
        return {
            ...(activeMeta || {}),
            activeTransport,
            webrtcEnabled: Boolean(webrtcEnabled && negotiatedWebrtc && RTCPeerConnectionImpl),
            rtcCandidate: activeTransport === 'webrtc' ? (rtc?.candidateInfo || null) : null,
            rtcRoute: activeTransport === 'webrtc' ? classifyRtcRoute(rtc?.candidateInfo) : '',
            lastRtcProbe,
            latency: lastLatency,
            measuringLatency,
            ...extra,
        };
    }

    function notifyRtcWaiters(outcome) {
        if (rtcWaiters.size === 0) return;
        for (const resolveWaiter of [...rtcWaiters]) {
            rtcWaiters.delete(resolveWaiter);
            try { resolveWaiter(outcome); } catch {}
        }
    }

    function rejectPendingPings(channel, reason) {
        for (const [key, entry] of [...pendingPings]) {
            if (!channel || entry.channel === channel) {
                pendingPings.delete(key);
                clearTimeout(entry.timer);
                entry.reject(new Error(reason || 'Ping cancelled'));
            }
        }
    }

    function sendCorrelatedPing(channel, timeoutMs = 4000) {
        if (state !== 'active') return Promise.reject(new Error('E2EE transport not active'));
        if (channel === 'wss' && (!aeadWss || !ws || ws.readyState !== 1)) {
            return Promise.reject(new Error('E2EE WSS not open'));
        }
        const curRtc = rtc;
        if (channel === 'rtc' && (activeTransport !== 'webrtc' || !curRtc || curRtc.closed || !curRtc.aeadRtc || curRtc.dc?.readyState !== 'open')) {
            return Promise.reject(new Error('WebRTC DataChannel not open'));
        }
        const token = randomBytes(8);
        const key = toBase64Url(token);
        const started = nowMs();
        return new Promise((resolvePing, rejectPing) => {
            const timer = setTimeout(() => {
                if (pendingPings.delete(key)) {
                    rejectPing(new Error(`${channel} ping timeout`));
                }
            }, timeoutMs);
            if (typeof timer.unref === 'function') timer.unref();
            pendingPings.set(key, {
                channel,
                started,
                timer,
                resolve: rtt => resolvePing(rtt),
                reject: rejectPing,
            });
            const frame = {
                type: FRAME_TYPES.PING,
                flags: 0,
                priority: STREAM_PRIORITY.CONTROL,
                streamId: 0,
                payload: token,
            };
            if (channel === 'wss') {
                sendControlOnWss(frame);
            } else {
                const muxBytes = encodeMuxFrame(frame);
                curRtc.sendChain = curRtc.sendChain
                    .then(() => {
                        if (state !== 'active' || rtc !== curRtc || curRtc.closed || curRtc.dc?.readyState !== 'open') return null;
                        return curRtc.aeadRtc.encryptFrame(muxBytes);
                    })
                    .then(wire => {
                        if (wire && state === 'active' && rtc === curRtc && !curRtc.closed && curRtc.dc?.readyState === 'open') {
                            curRtc.dc.send(wire);
                        }
                    })
                    .catch(err => {
                        if (pendingPings.delete(key)) {
                            clearTimeout(timer);
                            rejectPing(err);
                        }
                    });
            }
        });
    }

    async function waitForRtcSettlement(timeoutMs) {
        if (activeTransport === 'webrtc') return 'connected';
        if (state !== 'active' || closedByUser) return 'closed';
        return new Promise(resolveWait => {
            let done = false;
            const finish = outcome => {
                if (done) return;
                done = true;
                clearTimeout(timer);
                rtcWaiters.delete(finish);
                resolveWait(outcome);
            };
            const timer = setTimeout(() => finish('timeout'), Math.max(200, timeoutMs));
            if (typeof timer.unref === 'function') timer.unref();
            rtcWaiters.add(finish);
        });
    }

    async function measureLatency({
        forceReprobe = false,
        probeTimeoutMs = rtcProbeTimeoutMs,
        relayPings = 3,
        directPings = 5,
    } = {}) {
        if (measurePromise) {
            if (!forceReprobe || measureInFlightForce) return measurePromise;
            const prev = await measurePromise.catch(() => null);
            if (prev?.directCapable || closedByUser) return prev;
        }
        measureInFlightForce = Boolean(forceReprobe);
        const runPromise = (async () => {
            try {
                await ensureConnected();
                measuringLatency = true;
                emitState('active');

                const relaySamples = [];
                for (let i = 0; i < relayPings; i++) {
                    if (state !== 'active' || closedByUser) break;
                    try {
                        relaySamples.push(await sendCorrelatedPing('wss', 4000));
                    } catch {
                        break;
                    }
                }
                const relayMs = relaySamples.length ? Math.min(...relaySamples) : null;

                if (webrtcEnabled && negotiatedWebrtc && RTCPeerConnectionImpl && state === 'active' && !closedByUser) {
                    if (activeTransport !== 'webrtc') {
                        if (forceReprobe && !rtc) {
                            clearRtcRetryTimer();
                            rtcBackoffMs = rtcInitialBackoffMs;
                            void startRtcProbe();
                        }
                        if (rtc) {
                            await waitForRtcSettlement(probeTimeoutMs);
                        }
                    }
                }

                const directSamples = [];
                if (activeTransport === 'webrtc' && state === 'active' && !closedByUser) {
                    for (let i = 0; i < directPings; i++) {
                        if (activeTransport !== 'webrtc' || state !== 'active' || closedByUser) break;
                        try {
                            directSamples.push(await sendCorrelatedPing('rtc', 3000));
                        } catch {
                            if (activeTransport === 'webrtc' && rtc && !rtc.closed && state === 'active' && !closedByUser) {
                                sendRtcPing(rtc, Math.min(rtcPingTimeoutMs, rtcFastPingTimeoutMs));
                            }
                            break;
                        }
                    }
                }
                const directMs = directSamples.length ? Math.min(...directSamples) : null;
                const route = activeTransport === 'webrtc' ? classifyRtcRoute(rtc?.candidateInfo) : '';
                const result = {
                    deviceId,
                    directCapable: Boolean(activeTransport === 'webrtc' && directMs !== null),
                    directMs,
                    relayMs,
                    route,
                    candidate: activeTransport === 'webrtc' ? (rtc?.candidateInfo || null) : null,
                    measuredAt: Date.now(),
                };
                if (state === 'active' && !closedByUser && (relayMs !== null || directMs !== null)) {
                    lastLatency = result;
                    writeCachedProbe(result, storage);
                }
                return result;
            } finally {
                measuringLatency = false;
                if (measurePromise === runPromise) {
                    measurePromise = null;
                    measureInFlightForce = false;
                }
                if (state === 'active') emitState('active');
            }
        })();
        measurePromise = runPromise;
        return runPromise;
    }

    function emitState(nextState, detail = {}) {
        state = nextState;
        const payload = nextState === 'active'
            ? { state: nextState, ...buildStateSnapshot(detail) }
            : { state: nextState, activeTransport: 'wss', lastRtcProbe, ...detail };
        try { onStateChange(payload); } catch {}
    }

    function sendControlOnWss(frame) {
        if (state !== 'active' || !aeadWss || !ws || ws.readyState !== 1) return;
        const activeAead = aeadWss;
        const activeWs = ws;
        const muxBytes = encodeMuxFrame(frame);
        wssSendChain = wssSendChain
            .then(() => {
                if (state !== 'active' || aeadWss !== activeAead || ws !== activeWs || activeWs.readyState !== 1) return null;
                return activeAead.encryptFrame(muxBytes);
            })
            .then(wire => {
                if (wire && state === 'active' && ws === activeWs && activeWs.readyState === 1) {
                    activeWs.send(wire);
                }
            })
            .catch(() => {
                if (ws === activeWs) teardownTransport('E2EE WSS encrypt error');
            });
    }

    function clearRtcRetryTimer() {
        if (rtcRetryTimer) {
            clearTimeout(rtcRetryTimer);
            rtcRetryTimer = null;
        }
    }

    function scheduleRtcProbe(delayMs) {
        clearRtcRetryTimer();
        if (closedByUser || state !== 'active' || !webrtcEnabled || !negotiatedWebrtc || !RTCPeerConnectionImpl) return;
        if (rtc || pendingRtcRecovery) return;
        rtcRetryTimer = setTimeout(() => {
            rtcRetryTimer = null;
            void startRtcProbe();
        }, Math.max(0, delayMs));
        if (typeof rtcRetryTimer.unref === 'function') rtcRetryTimer.unref();
    }

    function clearPendingRtcRecovery() {
        if (!pendingRtcRecovery) return;
        if (pendingRtcRecovery.timer) clearTimeout(pendingRtcRecovery.timer);
        pendingRtcRecovery = null;
    }

    function recordClosedRtcSession(rtcSessionId, dispatchedRecvCount) {
        if (!rtcSessionId) return;
        const now = Date.now();
        for (const [id, entry] of recentClosedRtcSessions) {
            if (now - entry.closedAt > RTC_CLOSED_SESSION_CACHE_MS) {
                recentClosedRtcSessions.delete(id);
            }
        }
        if (recentClosedRtcSessions.size >= RTC_CLOSED_SESSION_MAX_ENTRIES) {
            const oldestKey = recentClosedRtcSessions.keys().next().value;
            if (oldestKey !== undefined) recentClosedRtcSessions.delete(oldestKey);
        }
        recentClosedRtcSessions.set(rtcSessionId, { dispatchedRecvCount, closedAt: now });
    }

    function lookupClosedRtcSession(rtcSessionId) {
        if (!rtcSessionId) return null;
        const entry = recentClosedRtcSessions.get(rtcSessionId);
        if (!entry) return null;
        if (Date.now() - entry.closedAt > RTC_CLOSED_SESSION_CACHE_MS) {
            recentClosedRtcSessions.delete(rtcSessionId);
            return null;
        }
        return entry;
    }

    function resetStreamsAfterUnrecoverableRtcLoss(reasonMessage) {
        reassembler?.clear();
        pendingStreamCredits.clear();
        pendingConnCredit = 0;
        for (const id of [...httpStreams.keys()]) flow?.closeStream(id);
        for (const id of [...wsStreams.keys()]) flow?.closeStream(id);
        failAllPendingStreams(reasonMessage || 'WebRTC fallback stream reset');
    }

    function applyRtcAck(curRtc, ackCount) {
        if (!curRtc || curRtc.closed || typeof ackCount !== 'bigint') return;
        if (ackCount > curRtc.ackedSentSeq) {
            curRtc.ackedSentSeq = ackCount;
        }
        let dropCount = 0;
        while (dropCount < curRtc.sentFrames.length && curRtc.sentFrames[dropCount].seq < curRtc.ackedSentSeq) {
            curRtc.sentBytes = Math.max(0, curRtc.sentBytes - curRtc.sentFrames[dropCount].bytes);
            dropCount += 1;
        }
        if (dropCount > 0) {
            curRtc.sentFrames.splice(0, dropCount);
            if (state === 'active' && activeTransport === 'webrtc' && rtc === curRtc && flow?.pendingCount() > 0) {
                scheduleFlushContinuation();
            }
        }
    }

    function sendRtcAckNow(curRtc) {
        if (!curRtc || rtc !== curRtc || curRtc.closed) return;
        if (curRtc.ackTimer) {
            clearTimeout(curRtc.ackTimer);
            curRtc.ackTimer = null;
        }
        if (state !== 'active' || !curRtc.peerReplayV1 || !curRtc.aeadRtc || curRtc.dc?.readyState !== 'open') return;
        if (curRtc.dispatchedRecvCount <= curRtc.lastAckedRecvCount) return;
        const targetCount = curRtc.dispatchedRecvCount;
        curRtc.lastAckedRecvCount = targetCount;
        const muxBytes = encodeMuxFrame({
            type: FRAME_TYPES.RTC_ACK,
            flags: 0,
            priority: STREAM_PRIORITY.CONTROL,
            streamId: 0,
            payload: encodeRtcAckPayload(targetCount),
        });
        curRtc.sendChain = curRtc.sendChain
            .then(() => {
                if (state !== 'active' || rtc !== curRtc || curRtc.closed || curRtc.dc?.readyState !== 'open') return null;
                return curRtc.aeadRtc.encryptFrame(muxBytes);
            })
            .then(wire => {
                if (wire && state === 'active' && rtc === curRtc && !curRtc.closed && curRtc.dc?.readyState === 'open') {
                    curRtc.dc.send(wire);
                }
            })
            .catch(() => {
                if (rtc === curRtc && !curRtc.closed) {
                    fallbackToWss('rtc_ack_send_failed');
                }
            });
    }

    function maybeScheduleRtcAck(curRtc) {
        if (!curRtc || rtc !== curRtc || curRtc.closed || !curRtc.peerReplayV1) return;
        if (curRtc.dispatchedRecvCount <= curRtc.lastAckedRecvCount) return;
        if (curRtc.dispatchedRecvCount - curRtc.lastAckedRecvCount >= BigInt(RTC_ACK_INTERVAL_FRAMES)) {
            sendRtcAckNow(curRtc);
            return;
        }
        if (!curRtc.ackTimer) {
            curRtc.ackTimer = setTimeout(() => {
                curRtc.ackTimer = null;
                sendRtcAckNow(curRtc);
            }, RTC_ACK_DELAY_MS);
            if (typeof curRtc.ackTimer.unref === 'function') curRtc.ackTimer.unref();
        }
    }

    function completePendingRtcRecovery(meta) {
        const rec = pendingRtcRecovery;
        if (!rec) return false;
        if (meta?.rtcSessionId && meta.rtcSessionId !== rec.rtcSessionId) return false;
        clearPendingRtcRecovery();
        const rawPeerRecv = meta?.peerRecvCount;
        const peerRecv = typeof rawPeerRecv === 'number' && Number.isSafeInteger(rawPeerRecv) && rawPeerRecv >= 0
            ? BigInt(rawPeerRecv)
            : null;
        if (peerRecv === null || peerRecv < rec.minTrackedSeq) {
            resetStreamsAfterUnrecoverableRtcLoss('WebRTC fallback stream reset');
            flushFlow();
            return true;
        }
        const toReplay = rec.sentFrames
            .filter(entry => entry.replayable && entry.seq >= peerRecv)
            .map(entry => entry.frame);
        const combined = [...toReplay, ...rec.inFlightFrames];
        if (combined.length > 0 && flow) {
            flow.requeueFront(combined);
        }
        flushFlow();
        return true;
    }

    function sendRtcPing(curRtc, timeoutMs = rtcPingTimeoutMs) {
        if (!curRtc || rtc !== curRtc || curRtc.closed || activeTransport !== 'webrtc' || curRtc.dc?.readyState !== 'open') {
            return;
        }
        const effectiveTimeout = Math.max(50, Number(timeoutMs) || rtcPingTimeoutMs);
        const nextDeadline = Date.now() + effectiveTimeout;
        if (curRtc.pongTimer) {
            // Keep an existing equally fast or faster probe; tighten if a slower periodic ping is in flight.
            if (curRtc.pongDeadline && curRtc.pongDeadline <= nextDeadline) return;
            clearTimeout(curRtc.pongTimer);
            curRtc.pongTimer = null;
            curRtc.pongDeadline = 0;
        }
        const pingPayload = randomBytes(8);
        curRtc.pongDeadline = nextDeadline;
        curRtc.pongTimer = setTimeout(() => {
            if (rtc === curRtc && !curRtc.closed) {
                curRtc.pongTimer = null;
                curRtc.pongDeadline = 0;
                fallbackToWss('rtc_ping_timeout', { status: 'fallback' });
            }
        }, effectiveTimeout);
        if (typeof curRtc.pongTimer.unref === 'function') curRtc.pongTimer.unref();
        enqueueFrame({
            type: FRAME_TYPES.PING,
            flags: 0,
            priority: STREAM_PRIORITY.CONTROL,
            streamId: 0,
            payload: pingPayload,
        });
    }

    function fallbackToWss(
        reason,
        {
            notifyPeer = true,
            scheduleRetry = true,
            status = null,
            silent = false,
            peerRecvCount = null,
            peerAck = false,
        } = {},
    ) {
        const cur = rtc;
        rtc = null;
        const wasConnected = activeTransport === 'webrtc';
        const wasBound = Boolean(cur?.bound);
        switchingToRtc = false;
        activeTransport = 'wss';
        rejectPendingPings('rtc', reason || 'rtc_fallback');
        notifyRtcWaiters(status || (wasConnected ? 'fallback' : 'failed'));

        let unsentInFlight = [];
        let unackedSent = [];
        let droppedPreSwitch = 0;
        let dispatchedRecvCount = 0n;
        let ackedSentSeq = 0n;
        let peerReplayV1 = false;

        if (cur) {
            cur.closed = true;
            peerReplayV1 = Boolean(cur.peerReplayV1);
            dispatchedRecvCount = cur.dispatchedRecvCount || 0n;
            ackedSentSeq = cur.ackedSentSeq || 0n;
            if (cur.probeTimer) { clearTimeout(cur.probeTimer); cur.probeTimer = null; }
            if (cur.initialPingTimer) { clearTimeout(cur.initialPingTimer); cur.initialPingTimer = null; }
            if (cur.pingTimer) { clearInterval(cur.pingTimer); cur.pingTimer = null; }
            if (cur.pongTimer) { clearTimeout(cur.pongTimer); cur.pongTimer = null; }
            cur.pongDeadline = 0;
            if (cur.ackTimer) { clearTimeout(cur.ackTimer); cur.ackTimer = null; }
            if ((wasConnected || wasBound) && cur.rtcSessionId) {
                recordClosedRtcSession(cur.rtcSessionId, dispatchedRecvCount);
            }
            if (cur.preSwitchQueue) {
                droppedPreSwitch = cur.preSwitchQueue.length;
                cur.preSwitchQueue.length = 0;
            }
            if (cur.inFlightFrames && cur.inFlightFrames.length > 0) {
                unsentInFlight = cur.inFlightFrames.splice(0);
                cur.inFlightBytes = 0;
            }
            if (cur.sentFrames && cur.sentFrames.length > 0) {
                unackedSent = cur.sentFrames.splice(0);
                cur.sentBytes = 0;
            }
            try { cur.dc?.close(); } catch {}
            try { cur.pc?.close(); } catch {}
            lastRtcProbe = {
                status: status || (wasConnected ? 'fallback' : 'failed'),
                candidateType: '',
                transportType: '',
                elapsedMs: Math.max(0, Date.now() - cur.startedAt),
                reason: String(reason || 'rtc_fallback'),
                at: Date.now(),
            };
        }

        if (!silent && state === 'active') {
            const hasValidPeerRecv = typeof peerRecvCount === 'number'
                && Number.isSafeInteger(peerRecvCount)
                && peerRecvCount >= 0;
            const hasReplayableSent = unackedSent.some(entry => entry.replayable);

            if (cur && peerReplayV1 && (wasConnected || wasBound)) {
                if (hasValidPeerRecv) {
                    if (!peerAck && ws?.readyState === 1) {
                        sendControlOnWss({
                            type: FRAME_TYPES.SWITCH_TO_WSS,
                            flags: 0,
                            priority: STREAM_PRIORITY.CONTROL,
                            streamId: 0,
                            payload: textEncoder.encode(JSON.stringify({
                                rtcSessionId: cur.rtcSessionId,
                                reason: 'ack',
                                peerRecvCount: Number(dispatchedRecvCount),
                                replayV1: true,
                                ack: true,
                            })),
                        });
                    }
                    const peerRecvBig = BigInt(peerRecvCount);
                    if (peerRecvBig < ackedSentSeq) {
                        resetStreamsAfterUnrecoverableRtcLoss('WebRTC fallback stream reset');
                    } else {
                        const toReplay = unackedSent
                            .filter(entry => entry.replayable && entry.seq >= peerRecvBig)
                            .map(entry => entry.frame);
                        const combined = [...toReplay, ...unsentInFlight];
                        if (combined.length > 0 && flow) {
                            flow.requeueFront(combined);
                        }
                    }
                } else {
                    if (notifyPeer && ws?.readyState === 1) {
                        sendControlOnWss({
                            type: FRAME_TYPES.SWITCH_TO_WSS,
                            flags: 0,
                            priority: STREAM_PRIORITY.CONTROL,
                            streamId: 0,
                            payload: textEncoder.encode(JSON.stringify({
                                rtcSessionId: cur.rtcSessionId,
                                reason: String(reason || 'fallback').slice(0, 80),
                                peerRecvCount: Number(dispatchedRecvCount),
                                replayV1: true,
                                ack: false,
                            })),
                        });
                    }
                    if (hasReplayableSent && notifyPeer && ws?.readyState === 1) {
                        clearPendingRtcRecovery();
                        const recSessionId = cur.rtcSessionId;
                        const timer = setTimeout(() => {
                            if (pendingRtcRecovery?.rtcSessionId === recSessionId) {
                                clearPendingRtcRecovery();
                                resetStreamsAfterUnrecoverableRtcLoss('WebRTC fallback recovery timeout');
                                flushFlow();
                            }
                        }, RTC_RECOVERY_TIMEOUT_MS);
                        if (typeof timer.unref === 'function') timer.unref();
                        pendingRtcRecovery = {
                            rtcSessionId: recSessionId,
                            sentFrames: unackedSent,
                            inFlightFrames: unsentInFlight,
                            minTrackedSeq: ackedSentSeq,
                            timer,
                        };
                    } else if (unsentInFlight.length > 0 && flow) {
                        flow.requeueFront(unsentInFlight);
                    }
                }
            } else {
                if (cur && notifyPeer && ws?.readyState === 1) {
                    sendControlOnWss({
                        type: FRAME_TYPES.SWITCH_TO_WSS,
                        flags: 0,
                        priority: STREAM_PRIORITY.CONTROL,
                        streamId: 0,
                        payload: textEncoder.encode(JSON.stringify({
                            rtcSessionId: cur.rtcSessionId,
                            reason: String(reason || 'fallback').slice(0, 80),
                        })),
                    });
                }
                const hasPartialReassembly = Boolean((wasConnected || wasBound) && reassembler && reassembler.activeStreams() > 0);
                const cleanManualFallback = reason === 'manual_fallback' || reason === 'simulated_udp_drop';
                const maybeCorrupted = droppedPreSwitch > 0
                    || hasPartialReassembly
                    || (wasConnected && !cleanManualFallback && hasReplayableSent);
                if (maybeCorrupted) {
                    resetStreamsAfterUnrecoverableRtcLoss('WebRTC fallback stream reset');
                } else if (unsentInFlight.length > 0 && flow) {
                    flow.requeueFront(unsentInFlight);
                }
            }

            emitState('active');
            flushFlow();
            if (autoMeasure && !initialMeasureDone) {
                initialMeasureDone = true;
                void measureLatency({ forceReprobe: false }).catch(() => {});
            }
            if (scheduleRetry && !closedByUser && webrtcEnabled && negotiatedWebrtc && RTCPeerConnectionImpl) {
                const afterNetChange = recentNetworkChangeAt > 0 && (Date.now() - recentNetworkChangeAt) < 15_000;
                let wait;
                if (afterNetChange) {
                    recentNetworkChangeAt = 0;
                    rtcBackoffMs = rtcInitialBackoffMs;
                    wait = rtcNetworkReprobeDelayMs;
                } else {
                    wait = rtcBackoffMs;
                    rtcBackoffMs = Math.min(rtcMaxBackoffMs, Math.round(rtcBackoffMs * 2));
                }
                scheduleRtcProbe(wait);
            }
        }
    }

    async function startRtcProbe() {
        if (closedByUser || state !== 'active' || !sessionInfo || !webrtcEnabled || !negotiatedWebrtc || !RTCPeerConnectionImpl) {
            return;
        }
        if (rtc || pendingRtcRecovery) return;

        const rtcSessionId = toBase64Url(randomBytes(12));
        const rtcNonce = randomBytes(32);
        const cleanIceServers = sanitizeIceServers(iceServers, { fallback: DEFAULT_WEBRTC_ICE_SERVERS });
        const startedAt = Date.now();

        let pc;
        let dc;
        try {
            pc = new RTCPeerConnectionImpl({ iceServers: cleanIceServers });
            dc = pc.createDataChannel('e2ee-mux-v1', { ordered: true });
            dc.binaryType = 'arraybuffer';
            if (typeof dc.bufferedAmountLowThreshold === 'number') {
                dc.bufferedAmountLowThreshold = RTC_BUFFER_LOW_WATER;
            }
        } catch (err) {
            try { pc?.close(); } catch {}
            lastRtcProbe = {
                status: 'failed',
                candidateType: '',
                transportType: '',
                elapsedMs: Date.now() - startedAt,
                reason: String(err?.message || 'rtc_init_failed').slice(0, 80),
                at: Date.now(),
            };
            notifyRtcWaiters('failed');
            if (state === 'active') {
                emitState('active');
                if (autoMeasure && !initialMeasureDone) {
                    initialMeasureDone = true;
                    void measureLatency({ forceReprobe: false }).catch(() => {});
                }
            }
            return;
        }

        const curRtc = {
            rtcSessionId,
            rtcNonce,
            pc,
            dc,
            aeadRtc: null,
            bound: false,
            switched: false,
            closed: false,
            peerReplayV1: false,
            remoteDescSet: false,
            pendingCandidates: [],
            preSwitchQueue: [],
            inFlightFrames: [],
            inFlightBytes: 0,
            sentFrames: [],
            sentBytes: 0,
            ackedSentSeq: 0n,
            dispatchedRecvCount: 0n,
            lastAckedRecvCount: 0n,
            candidateInfo: null,
            startedAt,
            probeTimer: null,
            initialPingTimer: null,
            pingTimer: null,
            pongTimer: null,
            pongDeadline: 0,
            ackTimer: null,
            sendChain: Promise.resolve(),
            recvChain: Promise.resolve(),
        };
        rtc = curRtc;
        lastRtcProbe = {
            status: 'probing',
            candidateType: '',
            transportType: '',
            elapsedMs: 0,
            reason: '',
            at: startedAt,
        };
        emitState('active');

        curRtc.probeTimer = setTimeout(() => {
            if (rtc === curRtc && !curRtc.closed && activeTransport !== 'webrtc') {
                fallbackToWss('probe_timeout', { status: 'timeout' });
            }
        }, rtcProbeTimeoutMs);
        if (typeof curRtc.probeTimer.unref === 'function') curRtc.probeTimer.unref();

        pc.onicecandidate = evt => {
            if (closedByUser || state !== 'active' || rtc !== curRtc || curRtc.closed) return;
            const cand = evt?.candidate?.candidate;
            if (!cand) return;
            sendControlOnWss({
                type: FRAME_TYPES.RTC_SIGNAL,
                flags: 0,
                priority: STREAM_PRIORITY.CONTROL,
                streamId: 0,
                payload: textEncoder.encode(JSON.stringify({
                    rtcSessionId,
                    kind: 'ice',
                    candidate: cand,
                    mid: evt.candidate.sdpMid || '0',
                })),
            });
        };

        const handlePcStateChange = () => {
            if (rtc !== curRtc || curRtc.closed) return;
            const connState = pc.connectionState || '';
            const iceState = pc.iceConnectionState || '';
            if (connState === 'failed' || connState === 'closed') {
                fallbackToWss(`pc_${connState}`);
            } else if (iceState === 'failed' || iceState === 'closed') {
                fallbackToWss(`ice_${iceState}`);
            } else if (activeTransport === 'webrtc' && (connState === 'disconnected' || iceState === 'disconnected')) {
                sendRtcPing(curRtc, Math.min(rtcPingTimeoutMs, rtcFastPingTimeoutMs));
            }
        };
        pc.onconnectionstatechange = handlePcStateChange;
        pc.oniceconnectionstatechange = handlePcStateChange;

        dc.onbufferedamountlow = () => {
            if (state === 'active' && activeTransport === 'webrtc' && rtc === curRtc) {
                flushFlow();
            }
        };

        dc.onclose = () => {
            if (rtc === curRtc && !curRtc.closed) {
                fallbackToWss('dc_closed');
            }
        };

        dc.onerror = () => {
            if (rtc === curRtc && !curRtc.closed) {
                fallbackToWss('dc_error');
            }
        };

        dc.onopen = async () => {
            if (closedByUser || state !== 'active' || rtc !== curRtc || curRtc.closed) return;
            try {
                const proof = await createTransportBindProof(sessionInfo.transportBindKey, rtcSessionId, rtcNonce);
                const rtcKeys = await deriveRtcTransportKeys({
                    transportBindKey: sessionInfo.transportBindKey,
                    rtcSessionId,
                    rtcNonce,
                });
                if (closedByUser || state !== 'active' || rtc !== curRtc || curRtc.closed) return;
                curRtc.aeadRtc = createAeadChannel({
                    sendKey: rtcKeys.browserToDeviceKey,
                    recvKey: rtcKeys.deviceToBrowserKey,
                });
                dc.send(JSON.stringify({
                    type: 'bind_transport',
                    rtcSessionId,
                    nonce: toBase64Url(rtcNonce),
                    proof,
                    replayV1: true,
                }));
            } catch {
                if (rtc === curRtc && !curRtc.closed) {
                    fallbackToWss('bind_send_failed');
                }
            }
        };

        dc.onmessage = event => {
            const rawData = event.data;
            curRtc.recvChain = curRtc.recvChain.then(async () => {
                if (closedByUser || state !== 'active' || rtc !== curRtc || curRtc.closed) return;
                if (!curRtc.bound) {
                    if (typeof rawData !== 'string') {
                        fallbackToWss('invalid_bind_ack_type');
                        return;
                    }
                    let ack;
                    try { ack = JSON.parse(rawData); } catch {
                        fallbackToWss('malformed_bind_ack');
                        return;
                    }
                    if (!ack?.ok || ack.type !== 'bind_transport_ack' || ack.rtcSessionId !== rtcSessionId || typeof ack.proof !== 'string') {
                        fallbackToWss('bind_ack_rejected');
                        return;
                    }
                    const valid = await verifyTransportBindProof(
                        sessionInfo.transportBindKey,
                        `${rtcSessionId}:ack`,
                        rtcNonce,
                        ack.proof,
                    );
                    if (closedByUser || state !== 'active' || rtc !== curRtc || curRtc.closed) return;
                    if (!valid) {
                        fallbackToWss('bind_ack_auth_failed');
                        return;
                    }
                    curRtc.bound = true;
                    curRtc.peerReplayV1 = ack.replayV1 === true;
                    curRtc.candidateInfo = ack.candidate || null;
                    // Refresh probe timeout for the SWITCH_TO_RTC barrier so a slow ICE handshake
                    // cannot expire right after Device switches egress and fills preSwitchQueue.
                    if (curRtc.probeTimer) {
                        clearTimeout(curRtc.probeTimer);
                    }
                    curRtc.probeTimer = setTimeout(() => {
                        if (rtc === curRtc && !curRtc.closed && activeTransport !== 'webrtc') {
                            fallbackToWss('switch_barrier_timeout', { status: 'timeout' });
                        }
                    }, Math.max(RTC_SWITCH_BARRIER_TIMEOUT_MS, rtcProbeTimeoutMs));
                    if (typeof curRtc.probeTimer.unref === 'function') curRtc.probeTimer.unref();
                    // Pause new egress while ordered SWITCH_TO_RTC barrier completes on WSS
                    switchingToRtc = true;
                    sendControlOnWss({
                        type: FRAME_TYPES.SWITCH_TO_RTC,
                        flags: 0,
                        priority: STREAM_PRIORITY.CONTROL,
                        streamId: 0,
                        payload: textEncoder.encode(JSON.stringify({ rtcSessionId })),
                    });
                    return;
                }

                let bytes;
                if (rawData instanceof ArrayBuffer) {
                    bytes = new Uint8Array(rawData);
                } else if (rawData instanceof Uint8Array) {
                    bytes = rawData;
                } else if (typeof Blob !== 'undefined' && rawData instanceof Blob) {
                    bytes = new Uint8Array(await rawData.arrayBuffer());
                } else if (ArrayBuffer.isView(rawData)) {
                    bytes = new Uint8Array(rawData.buffer, rawData.byteOffset, rawData.byteLength);
                } else {
                    fallbackToWss('expected_binary_rtc_frame');
                    return;
                }
                const decrypted = await curRtc.aeadRtc.decryptFrame(bytes);
                if (closedByUser || state !== 'active' || rtc !== curRtc || curRtc.closed) return;
                const muxFrame = decodeMuxFrame(decrypted.plaintext);
                // Hold early post-bind RTC frames until SWITCH_TO_RTC_ACK arrives on WSS so
                // direct UDP frames can never overtake in-flight WSS frames.
                if (!curRtc.switched) {
                    if (curRtc.preSwitchQueue.length >= RTC_PRESWITCH_MAX_FRAMES) {
                        fallbackToWss('rtc_preswitch_overflow');
                        return;
                    }
                    curRtc.preSwitchQueue.push({ seq: decrypted.seq, frame: muxFrame });
                    return;
                }
                curRtc.dispatchedRecvCount = decrypted.seq + 1n;
                if (muxFrame.type === FRAME_TYPES.RTC_ACK) {
                    applyRtcAck(curRtc, decodeRtcAckPayload(muxFrame.payload));
                    return;
                }
                handleMuxFrame(muxFrame, 'rtc');
                if (rtc === curRtc && !curRtc.closed) {
                    maybeScheduleRtcAck(curRtc);
                }
            }).catch(() => {
                if (rtc === curRtc && !curRtc.closed) {
                    fallbackToWss('rtc_recv_error');
                }
            });
        };

        try {
            const offer = await pc.createOffer();
            await pc.setLocalDescription(offer);
            if (closedByUser || state !== 'active' || rtc !== curRtc || curRtc.closed) return;
            sendControlOnWss({
                type: FRAME_TYPES.RTC_SIGNAL,
                flags: 0,
                priority: STREAM_PRIORITY.CONTROL,
                streamId: 0,
                payload: textEncoder.encode(JSON.stringify({
                    rtcSessionId,
                    kind: 'offer',
                    sdp: offer.sdp,
                    iceServers: cleanIceServers,
                })),
            });
        } catch (err) {
            if (rtc === curRtc && !curRtc.closed) {
                fallbackToWss(err?.message || 'offer_failed');
            }
        }
    }

    async function handleRtcSignalFromDevice(payloadBytes) {
        let msg;
        try { msg = JSON.parse(textDecoder.decode(payloadBytes)); } catch { return; }
        const curRtc = rtc;
        if (!curRtc || curRtc.closed || msg?.rtcSessionId !== curRtc.rtcSessionId) return;

        if (msg.kind === 'error') {
            fallbackToWss(msg.reason || 'device_rtc_error');
            return;
        }
        if (msg.kind === 'answer' && typeof msg.sdp === 'string') {
            try {
                await curRtc.pc.setRemoteDescription({ type: 'answer', sdp: msg.sdp });
                curRtc.remoteDescSet = true;
                for (const item of curRtc.pendingCandidates.splice(0)) {
                    if (rtc !== curRtc || curRtc.closed) break;
                    try {
                        await curRtc.pc.addIceCandidate({ candidate: item.candidate, sdpMid: item.mid || '0' });
                    } catch {}
                }
            } catch {
                if (rtc === curRtc && !curRtc.closed) {
                    fallbackToWss('set_remote_answer_failed');
                }
            }
            return;
        }
        if (msg.kind === 'ice' && typeof msg.candidate === 'string' && msg.candidate.trim()) {
            const item = { candidate: msg.candidate.trim(), mid: typeof msg.mid === 'string' ? msg.mid : '0' };
            if (!curRtc.remoteDescSet) {
                if (curRtc.pendingCandidates.length < 64) curRtc.pendingCandidates.push(item);
                return;
            }
            try {
                await curRtc.pc.addIceCandidate({ candidate: item.candidate, sdpMid: item.mid });
            } catch {}
        }
    }

    function failAllPendingStreams(reasonMessage) {
        const err = new Error(reasonMessage || 'E2EE transport disconnected');
        for (const [id, entry] of [...httpStreams]) {
            httpStreams.delete(id);
            entry.reject(err);
        }
        for (const [id, vws] of [...wsStreams]) {
            wsStreams.delete(id);
            vws._handleTransportClose(1006, reasonMessage || 'E2EE transport closed');
        }
    }

    function scheduleFlushContinuation() {
        if (flushScheduled || closedByUser) return;
        flushScheduled = true;
        queueMicrotask(() => {
            flushScheduled = false;
            flushFlow();
        });
    }

    function flushFlow() {
        if (state !== 'active' || !aeadWss || !flow || switchingToRtc || pendingRtcRecovery) return;

        if (activeTransport === 'webrtc') {
            const curRtc = rtc;
            if (!curRtc || curRtc.closed || !curRtc.bound || !curRtc.aeadRtc || curRtc.dc?.readyState !== 'open') {
                fallbackToWss('dc_not_open');
                return;
            }
            const buffered = (curRtc.dc.bufferedAmount || 0) + curRtc.inFlightBytes;
            if (buffered >= RTC_BUFFER_HIGH_WATER) {
                return;
            }
            if (curRtc.peerReplayV1 && curRtc.sentBytes + curRtc.inFlightBytes >= RTC_MAX_UNACKED_BYTES) {
                sendRtcPing(curRtc);
                return;
            }
            const budgetBytes = Math.max(MAX_CHUNK_BYTES, RTC_BUFFER_HIGH_WATER - buffered);
            const batchLimit = Math.max(1, Math.min(32, Math.ceil(budgetBytes / MAX_CHUNK_BYTES)));
            const frames = flow.drain(batchLimit);
            for (const frame of frames) {
                const muxBytes = encodeMuxFrame(frame);
                const replayable = isReplayableMuxFrame(frame);
                curRtc.inFlightFrames.push(frame);
                curRtc.inFlightBytes += muxBytes.byteLength;
                curRtc.sendChain = curRtc.sendChain
                    .then(() => {
                        if (state !== 'active' || rtc !== curRtc || curRtc.closed || curRtc.dc?.readyState !== 'open') return null;
                        return curRtc.aeadRtc.encryptFrame(muxBytes);
                    })
                    .then(wire => {
                        if (!wire || state !== 'active' || rtc !== curRtc || curRtc.closed) return;
                        const seq = readAeadFrameSeq(wire);
                        try {
                            curRtc.dc.send(wire);
                        } catch {
                            fallbackToWss('dc_send_failed');
                            return;
                        }
                        const idx = curRtc.inFlightFrames.indexOf(frame);
                        if (idx >= 0) curRtc.inFlightFrames.splice(idx, 1);
                        curRtc.inFlightBytes = Math.max(0, curRtc.inFlightBytes - muxBytes.byteLength);
                        if (replayable && (curRtc.peerReplayV1 || curRtc.sentFrames.length < 256)) {
                            curRtc.sentFrames.push({ seq, frame, bytes: muxBytes.byteLength, replayable: true });
                            curRtc.sentBytes += muxBytes.byteLength;
                        }
                        if (
                            flow?.pendingCount() > 0
                            && (curRtc.dc.bufferedAmount || 0) + curRtc.inFlightBytes < RTC_BUFFER_HIGH_WATER
                            && (!curRtc.peerReplayV1 || curRtc.sentBytes + curRtc.inFlightBytes < RTC_MAX_UNACKED_BYTES)
                        ) {
                            scheduleFlushContinuation();
                        }
                    })
                    .catch(() => {
                        if (rtc === curRtc && !curRtc.closed) {
                            fallbackToWss('rtc_encrypt_error');
                        }
                    });
            }
            if (
                frames.length === batchLimit
                && flow.pendingCount() > 0
                && (curRtc.dc.bufferedAmount || 0) + curRtc.inFlightBytes < RTC_BUFFER_HIGH_WATER
                && (!curRtc.peerReplayV1 || curRtc.sentBytes + curRtc.inFlightBytes < RTC_MAX_UNACKED_BYTES)
            ) {
                scheduleFlushContinuation();
            }
            return;
        }

        if (!ws || ws.readyState !== 1) return;
        const activeAead = aeadWss;
        const activeWs = ws;
        const frames = flow.drain(64);
        for (const frame of frames) {
            const muxBytes = encodeMuxFrame(frame);
            wssSendChain = wssSendChain
                .then(() => {
                    if (state !== 'active' || aeadWss !== activeAead || ws !== activeWs || activeWs.readyState !== 1) return null;
                    return activeAead.encryptFrame(muxBytes);
                })
                .then(wire => {
                    if (wire && state === 'active' && ws === activeWs && activeWs.readyState === 1) {
                        activeWs.send(wire);
                    }
                })
                .catch(() => {
                    if (ws === activeWs) teardownTransport('E2EE encrypt error');
                });
        }
        if (frames.length === 64 && flow.pendingCount() > 0) {
            scheduleFlushContinuation();
        }
    }

    function enqueueFrame(frame) {
        if (state !== 'active' || !flow) return;
        flow.enqueue(frame);
        flushFlow();
    }

    function sendWindowCredit(streamId, bytes, forceFlush = false) {
        if (bytes <= 0 || state !== 'active' || !flow) return;
        let didEnqueue = false;
        if (streamId !== 0) {
            const nextStream = (pendingStreamCredits.get(streamId) || 0) + bytes;
            if (forceFlush || nextStream >= WINDOW_UPDATE_BATCH_BYTES) {
                pendingStreamCredits.delete(streamId);
                flow.enqueue({
                    type: FRAME_TYPES.WINDOW_UPDATE,
                    flags: 0,
                    priority: STREAM_PRIORITY.CONTROL,
                    streamId,
                    payload: encodeWindowUpdatePayload(nextStream),
                });
                didEnqueue = true;
            } else {
                pendingStreamCredits.set(streamId, nextStream);
            }
        }
        pendingConnCredit += bytes;
        if (forceFlush || pendingConnCredit >= WINDOW_UPDATE_BATCH_BYTES) {
            const connInc = pendingConnCredit;
            pendingConnCredit = 0;
            flow.enqueue({
                type: FRAME_TYPES.WINDOW_UPDATE,
                flags: 0,
                priority: STREAM_PRIORITY.CONTROL,
                streamId: 0,
                payload: encodeWindowUpdatePayload(connInc),
            });
            didEnqueue = true;
        }
        if (didEnqueue) flushFlow();
    }

    function verifyWssLiveness(timeoutMs = wssPingTimeoutMs, reason = 'wss_ping_timeout') {
        if (closedByUser || state !== 'active' || !ws || ws.readyState !== 1) {
            return Promise.resolve(false);
        }
        if (wssHealthProbePromise) return wssHealthProbePromise;
        const targetWs = ws;
        const run = sendCorrelatedPing('wss', Math.max(50, timeoutMs))
            .then(() => ws === targetWs && state === 'active' && !closedByUser)
            .catch(() => {
                if (ws === targetWs && state === 'active' && !closedByUser) {
                    teardownTransport(reason);
                }
                return false;
            })
            .finally(() => {
                if (wssHealthProbePromise === run) wssHealthProbePromise = null;
            });
        wssHealthProbePromise = run;
        return run;
    }

    function executeNetworkOrVisibilityRecovery(source) {
        if (closedByUser || state === 'mismatch' || state === 'closed') return;
        const isNetSwitch = source === 'online' || source === 'connection-change';
        const isResume = source === 'visibility' || source === 'pageshow';
        if (state === 'idle') {
            void ensureConnected().catch(() => {});
            return;
        }
        if (state === 'connecting') {
            const staleFromBackground = isResume && connectStartedAt > 0 && lastHiddenAt >= connectStartedAt;
            if (isNetSwitch || staleFromBackground) {
                teardownTransport(`network_${source}_redial`);
                void ensureConnected().catch(() => {});
            }
            return;
        }
        if (state !== 'active') return;

        if (activeTransport === 'webrtc' && rtc) {
            const fastRtcTimeout = Math.min(rtcPingTimeoutMs, networkChangeProbeTimeoutMs);
            if (isResume) {
                recentNetworkChangeAt = Date.now();
            }
            sendRtcPing(rtc, fastRtcTimeout);
            // Probe the underlying E2EE-WSS socket on both network switches AND foreground resume
            // (mobile PWA suspension frequently leaves both WebRTC UDP and WSS TCP half-open at once).
            void verifyWssLiveness(networkChangeProbeTimeoutMs, `network_${source}_wss_dead`).then(alive => {
                if (!alive && !closedByUser && state === 'idle') {
                    void ensureConnected().catch(() => {});
                }
            });
            return;
        }

        void verifyWssLiveness(networkChangeProbeTimeoutMs, `network_${source}_wss_dead`).then(alive => {
            if (closedByUser) return;
            if (!alive) {
                if (state === 'idle') void ensureConnected().catch(() => {});
                return;
            }
            if (
                state === 'active'
                && activeTransport === 'wss'
                && webrtcEnabled
                && negotiatedWebrtc
                && RTCPeerConnectionImpl
                && !rtc
                && !pendingRtcRecovery
            ) {
                rtcBackoffMs = rtcInitialBackoffMs;
                scheduleRtcProbe(rtcNetworkReprobeDelayMs);
            }
        });
    }

    function notifyNetworkChange(source = 'online') {
        if (closedByUser || state === 'mismatch' || state === 'closed') return;
        if (source === 'connection-change') {
            const nextSig = readNetworkSig();
            if (nextSig && lastNetworkSig && nextSig === lastNetworkSig && state === 'active') {
                return;
            }
            lastNetworkSig = nextSig;
        }
        const isNetSwitch = source === 'online' || source === 'connection-change';
        if (isNetSwitch) {
            recentNetworkChangeAt = Date.now();
        }
        // Prioritize network switches over simple visibility wake-ups when coalescing bursts.
        if (!pendingNetworkSource || isNetSwitch) {
            pendingNetworkSource = source;
        }
        if (networkEventTimer) clearTimeout(networkEventTimer);
        // If already idle on wake-up, begin reconnecting immediately instead of waiting for debounce.
        const delay = state === 'idle' ? 0 : Math.max(0, networkProbeDebounceMs);
        if (delay === 0) {
            const chosen = pendingNetworkSource;
            pendingNetworkSource = null;
            executeNetworkOrVisibilityRecovery(chosen);
            return;
        }
        networkEventTimer = setTimeout(() => {
            networkEventTimer = null;
            const chosen = pendingNetworkSource || source;
            pendingNetworkSource = null;
            executeNetworkOrVisibilityRecovery(chosen);
        }, delay);
        if (typeof networkEventTimer.unref === 'function') networkEventTimer.unref();
    }

    if (listenNetworkEvents && typeof window !== 'undefined') {
        const onPageHide = evt => {
            if (!evt?.persisted) {
                teardownTransport('pagehide');
            }
        };
        const onPageShow = evt => {
            if (evt?.persisted) notifyNetworkChange('pageshow');
        };
        const onOnline = () => notifyNetworkChange('online');
        const onVis = () => {
            if (typeof document === 'undefined') return;
            if (document.visibilityState === 'hidden') {
                lastHiddenAt = Date.now();
            } else if (document.visibilityState === 'visible') {
                notifyNetworkChange('visibility');
            }
        };
        const onConnChange = () => notifyNetworkChange('connection-change');
        const netConn = typeof navigator !== 'undefined'
            ? (navigator.connection || navigator.mozConnection || navigator.webkitConnection)
            : null;
        window.addEventListener('pagehide', onPageHide);
        window.addEventListener('pageshow', onPageShow);
        window.addEventListener('online', onOnline);
        if (typeof document !== 'undefined') {
            document.addEventListener('visibilitychange', onVis);
        }
        if (netConn && typeof netConn.addEventListener === 'function') {
            netConn.addEventListener('change', onConnChange);
        }
        lifecycleCleanup = () => {
            window.removeEventListener('pagehide', onPageHide);
            window.removeEventListener('pageshow', onPageShow);
            window.removeEventListener('online', onOnline);
            if (typeof document !== 'undefined') {
                document.removeEventListener('visibilitychange', onVis);
            }
            if (netConn && typeof netConn.removeEventListener === 'function') {
                netConn.removeEventListener('change', onConnChange);
            }
        };
    }

    function teardownTransport(reason, preserveState = false) {
        clearRtcRetryTimer();
        clearPendingRtcRecovery();
        recentClosedRtcSessions.clear();
        if (pingTimer) {
            clearInterval(pingTimer);
            pingTimer = null;
        }
        wssHealthProbePromise = null;
        fallbackToWss('wss_teardown', { notifyPeer: false, scheduleRetry: false, silent: true });
        rejectPendingPings(null, reason || 'E2EE transport closed');
        notifyRtcWaiters('closed');
        initialMeasureDone = false;
        const prevWs = ws;
        ws = null;
        sessionInfo = null;
        aeadWss = null;
        negotiatedWebrtc = false;
        flow = null;
        pendingStreamCredits.clear();
        pendingConnCredit = 0;
        reassembler?.clear();
        reassembler = null;
        connectPromise = null;
        connectStartedAt = 0;
        if (prevWs && (prevWs.readyState === 0 || prevWs.readyState === 1)) {
            try { prevWs.close(1000, String(reason || '').slice(0, 100)); } catch {}
        }
        failAllPendingStreams(reason);
        if (!preserveState) {
            emitState(closedByUser ? 'closed' : 'idle', { reason });
        }
    }

    function handleMuxFrame(frame, source = 'wss') {
        const { type, flags, streamId, payload } = frame;
        const hasFin = Boolean(flags & FRAME_FLAGS.FIN);
        const isBinary = Boolean(flags & FRAME_FLAGS.BINARY);

        if (type === FRAME_TYPES.PING) {
            const pong = {
                type: FRAME_TYPES.PONG,
                flags: 0,
                priority: STREAM_PRIORITY.CONTROL,
                streamId: 0,
                payload,
            };
            if (source === 'wss') sendControlOnWss(pong);
            else enqueueFrame(pong);
            return;
        }
        if (type === FRAME_TYPES.PONG) {
            if (payload && payload.byteLength === 8) {
                const tokenKey = toBase64Url(payload);
                const waiter = pendingPings.get(tokenKey);
                if (waiter && waiter.channel === source) {
                    pendingPings.delete(tokenKey);
                    clearTimeout(waiter.timer);
                    waiter.resolve(Math.max(0.1, nowMs() - waiter.started));
                }
            }
            if (source === 'rtc' && rtc && rtc.pongTimer) {
                clearTimeout(rtc.pongTimer);
                rtc.pongTimer = null;
                rtc.pongDeadline = 0;
            }
            return;
        }

        if (type === FRAME_TYPES.RTC_SIGNAL) {
            if (source === 'wss') {
                void handleRtcSignalFromDevice(payload);
            }
            return;
        }

        if (type === FRAME_TYPES.SWITCH_TO_RTC_ACK) {
            if (source !== 'wss') return;
            let ack = {};
            try { ack = JSON.parse(textDecoder.decode(payload)); } catch {}
            const curRtc = rtc;
            if (!curRtc || curRtc.closed || ack.rtcSessionId !== curRtc.rtcSessionId) return;
            if (ack.ok && curRtc.bound && curRtc.dc?.readyState === 'open') {
                if (curRtc.probeTimer) {
                    clearTimeout(curRtc.probeTimer);
                    curRtc.probeTimer = null;
                }
                rtcBackoffMs = rtcInitialBackoffMs;
                curRtc.switched = true;
                switchingToRtc = false;
                activeTransport = 'webrtc';
                if (ack.candidate) curRtc.candidateInfo = ack.candidate;
                const queuedRtcFrames = curRtc.preSwitchQueue ? curRtc.preSwitchQueue.splice(0) : [];
                for (const item of queuedRtcFrames) {
                    if (rtc !== curRtc || curRtc.closed || state !== 'active') break;
                    curRtc.dispatchedRecvCount = item.seq + 1n;
                    if (item.frame.type === FRAME_TYPES.RTC_ACK) {
                        applyRtcAck(curRtc, decodeRtcAckPayload(item.frame.payload));
                    } else {
                        handleMuxFrame(item.frame, 'rtc');
                    }
                }
                if (rtc !== curRtc || curRtc.closed || state !== 'active') return;
                if (queuedRtcFrames.length > 0) {
                    maybeScheduleRtcAck(curRtc);
                }
                lastRtcProbe = {
                    status: 'connected',
                    candidateType: curRtc.candidateInfo?.remoteType || curRtc.candidateInfo?.localType || 'direct',
                    transportType: curRtc.candidateInfo?.transportType || 'UDP',
                    elapsedMs: Math.max(0, Date.now() - curRtc.startedAt),
                    reason: '',
                    at: Date.now(),
                };
                if (rtcInitialPingDelayMs > 0) {
                    curRtc.initialPingTimer = setTimeout(() => {
                        curRtc.initialPingTimer = null;
                        sendRtcPing(curRtc, Math.min(rtcPingTimeoutMs, rtcFastPingTimeoutMs));
                    }, rtcInitialPingDelayMs);
                    if (typeof curRtc.initialPingTimer.unref === 'function') curRtc.initialPingTimer.unref();
                }
                curRtc.pingTimer = setInterval(() => sendRtcPing(curRtc), rtcPingIntervalMs);
                if (typeof curRtc.pingTimer.unref === 'function') curRtc.pingTimer.unref();
                notifyRtcWaiters('connected');
                emitState('active');
                flushFlow();
                if (autoMeasure && !initialMeasureDone) {
                    initialMeasureDone = true;
                    void measureLatency({ forceReprobe: false }).catch(() => {});
                }
            } else {
                fallbackToWss(ack.reason || 'switch_rejected');
            }
            return;
        }

        if (type === FRAME_TYPES.SWITCH_TO_WSS) {
            let meta = {};
            try { meta = JSON.parse(textDecoder.decode(payload)); } catch {}
            if (completePendingRtcRecovery(meta)) {
                return;
            }
            if (!meta?.rtcSessionId || rtc?.rtcSessionId === meta.rtcSessionId) {
                fallbackToWss(meta.reason || 'peer_switch_to_wss', {
                    notifyPeer: false,
                    peerRecvCount: typeof meta?.peerRecvCount === 'number' ? meta.peerRecvCount : null,
                    peerAck: Boolean(meta?.ack),
                });
            } else if (!meta?.ack && meta?.replayV1 === true && ws?.readyState === 1) {
                const closedEntry = lookupClosedRtcSession(meta.rtcSessionId);
                if (closedEntry) {
                    sendControlOnWss({
                        type: FRAME_TYPES.SWITCH_TO_WSS,
                        flags: 0,
                        priority: STREAM_PRIORITY.CONTROL,
                        streamId: 0,
                        payload: textEncoder.encode(JSON.stringify({
                            rtcSessionId: meta.rtcSessionId,
                            reason: 'ack',
                            peerRecvCount: Number(closedEntry.dispatchedRecvCount),
                            replayV1: true,
                            ack: true,
                        })),
                    });
                }
            }
            return;
        }

        if (type === FRAME_TYPES.WINDOW_UPDATE) {
            const inc = decodeWindowUpdatePayload(payload);
            flow.applyWindowUpdate(streamId, inc);
            flushFlow();
            return;
        }

        if (type === FRAME_TYPES.WS_OPEN_ACK) {
            const vws = wsStreams.get(streamId);
            if (!vws) return;
            let ack = {};
            try { ack = JSON.parse(textDecoder.decode(payload)); } catch {}
            if (ack.ok) {
                vws._handleOpen(ack.protocol || '');
            } else {
                wsStreams.delete(streamId);
                vws._handleError(ack.error || 'WebSocket open rejected');
                vws._handleTransportClose(1006, ack.error || 'WebSocket open rejected');
            }
            return;
        }

        if (type === FRAME_TYPES.WS_DATA) {
            if (payload.byteLength > 0) sendWindowCredit(streamId, payload.byteLength, hasFin);
            const vws = wsStreams.get(streamId);
            if (!vws) return;
            const completed = reassembler.push({ streamId, payload, fin: hasFin, isBinary });
            if (completed) vws._handleMessage(completed);
            return;
        }

        if (type === FRAME_TYPES.WS_CLOSE) {
            const vws = wsStreams.get(streamId);
            wsStreams.delete(streamId);
            pendingStreamCredits.delete(streamId);
            flow?.closeStream(streamId);
            reassembler.clear(streamId);
            if (!vws) return;
            let meta = {};
            try { meta = JSON.parse(textDecoder.decode(payload)); } catch {}
            vws._handleTransportClose(meta.code || 1000, meta.reason || '', true);
            return;
        }

        if (type === FRAME_TYPES.HTTP_RES_HEAD) {
            const entry = httpStreams.get(streamId);
            if (!entry) return;
            let meta;
            try { meta = JSON.parse(textDecoder.decode(payload)); } catch {
                httpStreams.delete(streamId);
                entry.reject(new Error('Invalid E2EE HTTP response header'));
                return;
            }
            entry.status = meta.status || 502;
            entry.rawHeaders = meta.headers || {};
            if (hasFin) {
                httpStreams.delete(streamId);
                finishHttpResponse(entry);
            }
            return;
        }

        if (type === FRAME_TYPES.HTTP_RES_BODY) {
            if (payload.byteLength > 0) sendWindowCredit(streamId, payload.byteLength, hasFin);
            const entry = httpStreams.get(streamId);
            if (!entry) return;
            if (payload.byteLength > 0) entry.chunks.push(payload.slice());
            if (hasFin) {
                httpStreams.delete(streamId);
                pendingStreamCredits.delete(streamId);
                finishHttpResponse(entry);
            }
            return;
        }

        if (type === FRAME_TYPES.STREAM_RESET) {
            flow.closeStream(streamId);
            pendingStreamCredits.delete(streamId);
            reassembler.clear(streamId);
            let meta = {};
            try { meta = JSON.parse(textDecoder.decode(payload)); } catch {}
            const httpEntry = httpStreams.get(streamId);
            if (httpEntry) {
                httpStreams.delete(streamId);
                httpEntry.reject(new Error(meta.message || 'E2EE stream reset'));
            }
            const vws = wsStreams.get(streamId);
            if (vws) {
                wsStreams.delete(streamId);
                vws._handleError(meta.message || 'E2EE stream reset');
                vws._handleTransportClose(1006, meta.message || 'Stream reset');
            }
        }
    }

    function finishHttpResponse(entry) {
        const bodyBytes = entry.chunks.length > 0 ? concatByteArray(entry.chunks) : new Uint8Array(0);
        const isArtifact = entry.path.startsWith('/static/artifacts/');
        let headers;
        if (isArtifact) {
            headers = sanitizeClientArtifactHeaders(entry.rawHeaders);
        } else {
            headers = new Headers();
            for (const [k, v] of Object.entries(entry.rawHeaders || {})) {
                if (k.toLowerCase() === 'set-cookie') continue;
                try { headers.set(k, String(v)); } catch {}
            }
        }
        const rawStatus = Number(entry.status);
        const status = Number.isInteger(rawStatus) && rawStatus >= 200 && rawStatus <= 599 ? rawStatus : 502;
        // Standard Response rejects null-body statuses (204/205/304) with non-empty body
        const nullBodyStatus = status === 204 || status === 205 || status === 304;
        const responseBody = nullBodyStatus ? null : bodyBytes;
        entry.resolve(new Response(responseBody, { status, headers }));
    }

    function ensureConnected() {
        if (closedByUser) return Promise.reject(new Error('E2EE transport closed'));
        if (state === 'active' && ws && ws.readyState === 1) return Promise.resolve(activeMeta);
        if (state === 'mismatch') {
            const err = new Error('Device identity public key mismatch');
            err.code = E2EE_ERROR_CODES.IDENTITY_MISMATCH;
            return Promise.reject(err);
        }
        if (connectPromise) return connectPromise;

        connectStartedAt = Date.now();
        connectPromise = new Promise((resolveConnect, rejectConnect) => {
            emitState('connecting', { phase: 'ws_opening' });
            const socket = new WebSocketImpl(wsUrl);
            socket.binaryType = 'arraybuffer';
            ws = socket;

            let handshake = null;
            let phase = 'opening';
            let settled = false;
            let recvChain = Promise.resolve();
            const connectTimer = connectTimeoutMs > 0
                ? setTimeout(() => {
                    if (socket === ws && !settled) {
                        teardownTransport('E2EE connect timeout');
                        settleReject(new Error('E2EE connect timeout'));
                    }
                }, connectTimeoutMs)
                : null;
            if (connectTimer && typeof connectTimer.unref === 'function') connectTimer.unref();

            const settleReject = err => {
                if (!settled) {
                    settled = true;
                    if (connectTimer) clearTimeout(connectTimer);
                    rejectConnect(err);
                }
            };
            const settleResolve = value => {
                if (!settled) {
                    settled = true;
                    if (connectTimer) clearTimeout(connectTimer);
                    resolveConnect(value);
                }
            };

            const onOpen = async () => {
                if (socket !== ws || closedByUser) {
                    try { socket.close(1000); } catch {}
                    return;
                }
                try {
                    emitState('connecting', { phase: 'pq_handshake' });
                    const pinned = readPinnedDigest();
                    const clientCapabilities = [
                        DEVICE_CAPABILITIES.E2EE_V1,
                        ...(webrtcEnabled && RTCPeerConnectionImpl ? [DEVICE_CAPABILITIES.WEBRTC_V1] : []),
                    ];
                    handshake = await createBrowserHandshake({
                        deviceId,
                        capabilities: clientCapabilities,
                        pinnedPubKey: pinned,
                        passphrase,
                    });
                    if (socket !== ws || closedByUser || socket.readyState !== 1) return;
                    phase = 'await_server_hello';
                    socket.send(JSON.stringify(handshake.clientHello));
                } catch (err) {
                    if (socket === ws) teardownTransport('Handshake init failed');
                    settleReject(err);
                }
            };

            const onMessage = event => {
                const rawData = event.data;
                recvChain = recvChain.then(async () => {
                    if (socket !== ws || closedByUser) return;
                    if (phase === 'await_server_hello') {
                        const text = typeof rawData === 'string'
                            ? rawData
                            : textDecoder.decode(rawData instanceof ArrayBuffer ? new Uint8Array(rawData) : rawData);
                        let serverHello;
                        try { serverHello = JSON.parse(text); } catch {
                            throw new Error('Malformed ServerHello');
                        }
                        let done;
                        try {
                            emitState('connecting', { phase: 'pq_verifying' });
                            done = await handshake.processServerHello(serverHello);
                        } catch (err) {
                            if (socket !== ws || closedByUser) return;
                            if (err?.code === E2EE_ERROR_CODES.IDENTITY_MISMATCH) {
                                emitState('mismatch', {
                                    expectedDigest: readPinnedDigest(),
                                    receivedDigest: err.receivedPublicKeyDigestBase64Url || '',
                                });
                                teardownTransport('Identity mismatch', true);
                                try {
                                    onIdentityMismatch({
                                        deviceId,
                                        expectedDigest: readPinnedDigest(),
                                        receivedDigest: err.receivedPublicKeyDigestBase64Url || '',
                                        resetPinAndRetry: () => {
                                            clearPinnedDigest();
                                            state = 'idle';
                                            return ensureConnected();
                                        },
                                    });
                                } catch {}
                            } else {
                                teardownTransport(err?.code || 'Handshake failed');
                            }
                            settleReject(err);
                            return;
                        }
                        if (socket !== ws || closedByUser || socket.readyState !== 1) return;

                        if ((done.pinStatus === 'tofu' && persistTofuPin) || (initialPinDigest && done.pinStatus === 'match')) {
                            writePinnedDigest(done.peerIdentityDigestBase64Url);
                        }
                        socket.send(JSON.stringify(done.clientFinished));

                        sessionInfo = done.session;
                        aeadWss = createAeadChannel(done.session);
                        negotiatedWebrtc = Array.isArray(done.negotiatedCapabilities)
                            && done.negotiatedCapabilities.includes(DEVICE_CAPABILITIES.WEBRTC_V1);
                        activeTransport = 'wss';
                        switchingToRtc = false;
                        rtcBackoffMs = rtcInitialBackoffMs;
                        flow = createMuxFlowController({
                            initialConnWindow: DEFAULT_CONN_WINDOW_BYTES,
                            initialStreamWindow: DEFAULT_STREAM_WINDOW_BYTES,
                        });
                        reassembler = createStreamReassembler();
                        wssSendChain = Promise.resolve();
                        phase = 'active';
                        activeMeta = {
                            suiteId: done.suiteId,
                            fingerprint: done.fingerprint,
                            pinStatus: done.pinStatus,
                            peerIdentityDigestBase64Url: done.peerIdentityDigestBase64Url,
                            negotiatedCapabilities: done.negotiatedCapabilities || [],
                        };
                        emitState('active', { ...activeMeta, phase: 'active' });
                        if (wssPingIntervalMs > 0) {
                            pingTimer = setInterval(() => {
                                if (state === 'active' && activeTransport === 'wss') {
                                    void verifyWssLiveness(wssPingTimeoutMs, 'wss_ping_timeout');
                                }
                            }, wssPingIntervalMs);
                            if (typeof pingTimer.unref === 'function') pingTimer.unref();
                        }

                        settleResolve(activeMeta);
                        // Start WebRTC upgrade either immediately (default for direct API/tests)
                        // or after workspace first render (with a short fallback timer) so ICE/DTLS
                        // and SWITCH_TO_RTC never contend with initial bootstrap & Language Server RPCs.
                        if (autoRtcProbe && webrtcEnabled && negotiatedWebrtc && RTCPeerConnectionImpl) {
                            scheduleRtcProbe(workspaceReady ? rtcInitialProbeDelayMs : rtcReadyFallbackMs);
                        } else if (autoMeasure && !initialMeasureDone) {
                            initialMeasureDone = true;
                            void measureLatency({ forceReprobe: false }).catch(() => {});
                        }
                        return;
                    }

                    if (phase === 'active') {
                        let bytes;
                        if (rawData instanceof ArrayBuffer) {
                            bytes = new Uint8Array(rawData);
                        } else if (rawData instanceof Uint8Array) {
                            bytes = rawData;
                        } else if (typeof Blob !== 'undefined' && rawData instanceof Blob) {
                            bytes = new Uint8Array(await rawData.arrayBuffer());
                        } else if (ArrayBuffer.isView(rawData)) {
                            bytes = new Uint8Array(rawData.buffer, rawData.byteOffset, rawData.byteLength);
                        } else {
                            throw new Error('Expected binary AEAD frame');
                        }
                        if (socket !== ws || closedByUser) return;
                        const decrypted = await aeadWss.decryptFrame(bytes);
                        if (socket !== ws || closedByUser) return;
                        const muxFrame = decodeMuxFrame(decrypted.plaintext);
                        handleMuxFrame(muxFrame, 'wss');
                    }
                }).catch(err => {
                    if (socket === ws) teardownTransport(err?.code || 'E2EE decrypt error');
                    settleReject(err);
                });
            };

            const onClose = () => {
                if (socket !== ws) return;
                const keepMismatch = state === 'mismatch';
                teardownTransport('E2EE WebSocket closed', keepMismatch);
                settleReject(new Error('E2EE WebSocket closed'));
            };

            const onError = () => {
                if (socket !== ws) return;
                const keepMismatch = state === 'mismatch';
                teardownTransport('E2EE WebSocket error', keepMismatch);
                settleReject(new Error('E2EE WebSocket error'));
            };

            socket.addEventListener('open', onOpen);
            socket.addEventListener('message', onMessage);
            socket.addEventListener('close', onClose);
            socket.addEventListener('error', onError);
        });

        return connectPromise;
    }

    async function e2eeFetch(path, init = {}) {
        const signal = init?.signal || null;
        if (signal?.aborted) {
            throw signal.reason || Object.assign(new Error('The operation was aborted.'), { name: 'AbortError' });
        }
        await ensureConnected();
        const streamId = nextStreamId;
        nextStreamId += 2;
        const method = String(init?.method || 'GET').toUpperCase();
        const headers = normalizeRequestHeaders(init?.headers);
        const bodyBytes = await readBodyBytes(init?.body);
        if (signal?.aborted) {
            throw signal.reason || Object.assign(new Error('The operation was aborted.'), { name: 'AbortError' });
        }
        if (state !== 'active' || !flow) {
            throw new Error('E2EE transport disconnected');
        }
        const isBulk = bodyBytes.byteLength > MAX_CHUNK_BYTES;

        return new Promise((resolve, reject) => {
            let onAbort = null;
            const cleanupAbort = () => {
                if (signal && onAbort) {
                    signal.removeEventListener('abort', onAbort);
                    onAbort = null;
                }
            };
            const finishResolve = response => {
                cleanupAbort();
                resolve(response);
            };
            const finishReject = err => {
                cleanupAbort();
                reject(err);
            };
            if (signal) {
                onAbort = () => {
                    if (!httpStreams.delete(streamId)) return;
                    flow?.closeStream(streamId);
                    if (state === 'active') {
                        enqueueFrame({
                            type: FRAME_TYPES.STREAM_RESET,
                            flags: FRAME_FLAGS.FIN,
                            priority: STREAM_PRIORITY.CONTROL,
                            streamId,
                            payload: textEncoder.encode(JSON.stringify({ code: 'aborted', message: 'Fetch aborted' })),
                        });
                    }
                    finishReject(signal.reason || Object.assign(new Error('The operation was aborted.'), { name: 'AbortError' }));
                };
                signal.addEventListener('abort', onAbort, { once: true });
            }
            httpStreams.set(streamId, {
                path,
                resolve: finishResolve,
                reject: finishReject,
                status: 502,
                rawHeaders: {},
                chunks: [],
            });
            try {
                enqueueFrame({
                    type: FRAME_TYPES.HTTP_REQ_HEAD,
                    flags: bodyBytes.byteLength === 0 ? FRAME_FLAGS.FIN : 0,
                    priority: STREAM_PRIORITY.INTERACTIVE,
                    streamId,
                    payload: textEncoder.encode(JSON.stringify({ method, path, headers })),
                });
                if (bodyBytes.byteLength > 0) {
                    const parts = chunkPayload(bodyBytes, MAX_CHUNK_BYTES);
                    for (const part of parts) {
                        enqueueFrame({
                            type: FRAME_TYPES.HTTP_REQ_BODY,
                            flags: part.fin ? FRAME_FLAGS.FIN : 0,
                            priority: isBulk ? STREAM_PRIORITY.BULK : STREAM_PRIORITY.INTERACTIVE,
                            streamId,
                            payload: part.chunk,
                        });
                    }
                }
            } catch (err) {
                httpStreams.delete(streamId);
                flow?.closeStream(streamId);
                finishReject(err);
            }
        });
    }

    function createVirtualWebSocket(path, protocols, displayUrl) {
        const streamId = nextStreamId;
        nextStreamId += 2;

        class E2eeVirtualWebSocket extends EventTarget {
            static CONNECTING = 0;
            static OPEN = 1;
            static CLOSING = 2;
            static CLOSED = 3;

            constructor() {
                super();
                this.CONNECTING = 0;
                this.OPEN = 1;
                this.CLOSING = 2;
                this.CLOSED = 3;
                this.readyState = 0;
                this.url = displayUrl || path;
                this.protocol = '';
                this.extensions = '';
                this.bufferedAmount = 0;
                this.binaryType = 'blob';
                this.onopen = null;
                this.onmessage = null;
                this.onerror = null;
                this.onclose = null;
                this._sendChain = Promise.resolve();
                this._openTimer = null;
            }

            _clearOpenTimer() {
                if (this._openTimer) {
                    clearTimeout(this._openTimer);
                    this._openTimer = null;
                }
            }

            _emit(type, evt) {
                const handler = this['on' + type];
                if (typeof handler === 'function') {
                    try { handler.call(this, evt); } catch {}
                }
                this.dispatchEvent(evt);
            }

            _handleOpen(selectedProtocol) {
                this._clearOpenTimer();
                if (this.readyState !== 0) return;
                this.readyState = 1;
                this.protocol = selectedProtocol || '';
                this._emit('open', new Event('open'));
            }

            _handleMessage({ binary, data }) {
                if (this.readyState !== 1) return;
                let payload = data;
                if (binary) {
                    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
                    if (this.binaryType === 'arraybuffer') {
                        payload = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
                    } else if (typeof Blob === 'function') {
                        payload = new Blob([bytes]);
                    } else {
                        payload = bytes;
                    }
                }
                this._emit('message', makeMessageEvent(payload));
            }

            _handleError(msg) {
                this._emit('error', Object.assign(new Event('error'), { message: msg }));
            }

            _handleTransportClose(code = 1006, reason = '', wasClean = false) {
                this._clearOpenTimer();
                if (this.readyState === 3) return;
                this.readyState = 3;
                this._emit('close', makeCloseEvent(code, reason, wasClean));
            }

            _enqueueBytes(bytes, isString) {
                if (this.readyState !== 1 || !flow) return;
                const parts = chunkPayload(bytes, MAX_CHUNK_BYTES);
                for (const part of parts) {
                    flow.enqueue({
                        type: FRAME_TYPES.WS_DATA,
                        flags: (isString ? 0 : FRAME_FLAGS.BINARY) | (part.fin ? FRAME_FLAGS.FIN : 0),
                        priority: STREAM_PRIORITY.INTERACTIVE,
                        streamId,
                        payload: part.chunk,
                    });
                }
                flushFlow();
            }

            send(data) {
                if (this.readyState !== 1) {
                    throw new Error('Virtual WebSocket is not open');
                }
                if (typeof Blob !== 'undefined' && data instanceof Blob) {
                    this._sendChain = this._sendChain
                        .then(() => data.arrayBuffer())
                        .then(buf => this._enqueueBytes(new Uint8Array(buf), false))
                        .catch(() => {});
                    return;
                }
                const isString = typeof data === 'string';
                const bytes = isString
                    ? textEncoder.encode(data)
                    : data instanceof Uint8Array
                        ? data
                        : data instanceof ArrayBuffer
                            ? new Uint8Array(data)
                            : ArrayBuffer.isView(data)
                                ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
                                : textEncoder.encode(String(data));
                this._sendChain = this._sendChain.then(() => this._enqueueBytes(bytes, isString));
            }

            close(code = 1000, reason = '') {
                this._clearOpenTimer();
                if (this.readyState === 2 || this.readyState === 3) return;
                const prevReadyState = this.readyState;
                this.readyState = 2;
                wsStreams.delete(streamId);
                reassembler?.clear(streamId);
                flow?.closeStream(streamId);
                if (state === 'active') {
                    enqueueFrame({
                        type: FRAME_TYPES.WS_CLOSE,
                        flags: FRAME_FLAGS.FIN,
                        priority: STREAM_PRIORITY.CONTROL,
                        streamId,
                        payload: textEncoder.encode(JSON.stringify({ code, reason: String(reason || '').slice(0, 120) })),
                    });
                    // If the caller closed a still-connecting or active virtual WS (e.g. MTb dial
                    // timeout or 7s liveness probe timeout), verify the outer transport immediately
                    // so a silently half-open WSS or dead WebRTC channel cannot deadlock redials.
                    if (!closedByUser && reason !== 'Workspace updating') {
                        const fastRtcTimeout = Math.min(rtcPingTimeoutMs, networkChangeProbeTimeoutMs);
                        if (activeTransport === 'webrtc' && rtc && !rtc.closed) {
                            sendRtcPing(rtc, fastRtcTimeout);
                            void verifyWssLiveness(
                                networkChangeProbeTimeoutMs,
                                prevReadyState === 0 ? 'vws_dial_timeout_wss_dead' : 'vws_close_wss_dead',
                            );
                        } else if (activeTransport === 'wss') {
                            void verifyWssLiveness(
                                networkChangeProbeTimeoutMs,
                                prevReadyState === 0 ? 'vws_dial_timeout_wss_dead' : 'vws_close_wss_dead',
                            );
                        }
                    }
                }
                queueMicrotask(() => this._handleTransportClose(code, reason, true));
            }
        }

        const vws = new E2eeVirtualWebSocket();
        wsStreams.set(streamId, vws);

        const protocolList = typeof protocols === 'string'
            ? [protocols]
            : Array.isArray(protocols)
                ? protocols.filter(p => typeof p === 'string')
                : [];

        ensureConnected()
            .then(() => {
                if (vws.readyState !== 0 || !wsStreams.has(streamId)) return;
                if (wsOpenTimeoutMs > 0) {
                    vws._openTimer = setTimeout(() => {
                        vws._openTimer = null;
                        if (vws.readyState !== 0 || !wsStreams.has(streamId) || closedByUser || state !== 'active') return;
                        const fastRtcTimeout = Math.min(rtcPingTimeoutMs, networkChangeProbeTimeoutMs);
                        if (activeTransport === 'webrtc' && rtc && !rtc.closed) {
                            sendRtcPing(rtc, fastRtcTimeout);
                            void verifyWssLiveness(networkChangeProbeTimeoutMs, 'ws_open_wss_dead');
                        } else if (activeTransport === 'wss') {
                            void verifyWssLiveness(networkChangeProbeTimeoutMs, 'ws_open_wss_dead');
                        }
                    }, wsOpenTimeoutMs);
                    if (typeof vws._openTimer.unref === 'function') vws._openTimer.unref();
                }
                enqueueFrame({
                    type: FRAME_TYPES.WS_OPEN,
                    flags: 0,
                    priority: STREAM_PRIORITY.CONTROL,
                    streamId,
                    payload: textEncoder.encode(JSON.stringify({ path, protocols: protocolList })),
                });
            })
            .catch(err => {
                wsStreams.delete(streamId);
                vws._handleError(err?.message || 'E2EE connection failed');
                vws._handleTransportClose(1006, err?.message || 'E2EE connection failed', false);
            });

        return vws;
    }

    function suspend() {
        teardownTransport('Client suspended');
    }

    function resume() {
        if (closedByUser) return;
        if (state === 'idle') {
            void ensureConnected().catch(() => {});
        }
    }

    function forceReconnect(reason = 'manual_reconnect') {
        if (closedByUser || state === 'mismatch') return Promise.resolve(null);
        teardownTransport(reason);
        return ensureConnected();
    }

    function close() {
        closedByUser = true;
        if (networkEventTimer) {
            clearTimeout(networkEventTimer);
            networkEventTimer = null;
        }
        if (lifecycleCleanup) {
            lifecycleCleanup();
            lifecycleCleanup = null;
        }
        teardownTransport('Client closed');
    }

    function notifyWorkspaceReady() {
        if (workspaceReady) return;
        workspaceReady = true;
        if (
            !closedByUser
            && state === 'active'
            && activeTransport === 'wss'
            && autoRtcProbe
            && webrtcEnabled
            && negotiatedWebrtc
            && RTCPeerConnectionImpl
            && !rtc
            && !pendingRtcRecovery
        ) {
            scheduleRtcProbe(Math.max(150, rtcInitialProbeDelayMs));
        }
    }

    return {
        ensureConnected,
        fetch: e2eeFetch,
        createVirtualWebSocket,
        verifyWssLiveness,
        forceReconnect,
        notifyNetworkChange,
        notifyWorkspaceReady,
        suspend,
        resume,
        close,
        clearPinnedDigest,
        measureLatency,
        forceFallbackToWss: (reason = 'manual_fallback') => fallbackToWss(reason, { scheduleRetry: false }),
        triggerRtcProbe: () => {
            rtcBackoffMs = rtcInitialBackoffMs;
            scheduleRtcProbe(0);
        },
        getState: () => ({ state, ...buildStateSnapshot() }),
    };
}

/**
 * Probes an online LS Link device for both WSS relay RTT and WebRTC P2P direct RTT.
 * Reuses the active workspace E2EE transport when probing the current workspace device,
 * otherwise runs a short-lived ephemeral probe over /workspace/<deviceId>/_e2ee.
 */
export async function probeDeviceNetwork({
    deviceId,
    webrtcEnabled = true,
    iceServers = DEFAULT_WEBRTC_ICE_SERVERS,
    wsOrigin = typeof window !== 'undefined' ? window.location.origin : '',
    storage = safeLocalStorage(),
    WebSocketImpl = (typeof window !== 'undefined' && window.__CLOUD_AGY_NATIVE_WEBSOCKET__) || globalThis.WebSocket,
    RTCPeerConnectionImpl = typeof globalThis.RTCPeerConnection === 'function' ? globalThis.RTCPeerConnection : null,
    probeTimeoutMs = 8_000,
    force = true,
} = {}) {
    if (!deviceId) throw new TypeError('deviceId is required');
    if (
        typeof window !== 'undefined'
        && window.__CLOUD_AGY_WORKSPACE__?.slug === deviceId
        && window.__cloudAgyE2eeClient?.measureLatency
    ) {
        return window.__cloudAgyE2eeClient.measureLatency({ forceReprobe: force, probeTimeoutMs });
    }
    if (!wsOrigin) throw new TypeError('wsOrigin is required');
    const parsedOrigin = new URL(wsOrigin);
    const wsProto = parsedOrigin.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${wsProto}//${parsedOrigin.host}/workspace/${deviceId}/_e2ee`;
    const ephemeral = createE2eeClientTransport({
        wsUrl,
        deviceId,
        WebSocketImpl,
        RTCPeerConnectionImpl,
        webrtcEnabled: Boolean(webrtcEnabled),
        iceServers,
        rtcProbeTimeoutMs: probeTimeoutMs,
        connectTimeoutMs: probeTimeoutMs,
        autoRtcProbe: false,
        autoMeasure: false,
        persistTofuPin: false,
        listenNetworkEvents: false,
        storage,
    });
    try {
        await ephemeral.ensureConnected();
        return await ephemeral.measureLatency({ forceReprobe: Boolean(webrtcEnabled), probeTimeoutMs });
    } finally {
        ephemeral.close();
    }
}

if (typeof window !== 'undefined') {
    window.__CLOUD_AGY_E2EE__ = {
        createClientTransport: createE2eeClientTransport,
        sanitizeClientArtifactHeaders,
        probeDeviceNetwork,
        readCachedProbe,
        classifyRtcRoute,
        formatLatencyMs,
    };
}
