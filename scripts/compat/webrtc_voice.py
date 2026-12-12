"""WebRTC voice probe: a browser-style client (aiortc) and a native client
(discord.py) in one voice channel, hearing each other through the server.

The aiortc side does what Discord's web client does: it makes a local offer,
sends the stripped SDP fragment and its codecs in Select Protocol with
protocol "webrtc", builds its remote answer from the server's `sdp`, then runs
ICE, DTLS and SRTP against the voice UDP port.

Start dcb with DAVE off for this one (DCB__VOICE__DAVE=false): aiortc has no
encoded-frame transforms, so it joins with DAVE protocol version 0.
Needs: pip install discord.py PyNaCl aiortc
"""
import asyncio, json, re, struct, time, urllib.request
import aiohttp, discord, nacl.secret, yarl
import discord.gateway
from discord.http import Route
from aiortc import RTCPeerConnection, RTCSessionDescription
from aiortc.mediastreams import AudioStreamTrack
from aiortc.rtcrtpreceiver import RTCRtpReceiver

API = "http://127.0.0.1:8080/api/v10"
Route.BASE = API
discord.gateway.DiscordWebSocket.DEFAULT_GATEWAY = yarl.URL("ws://127.0.0.1:8081/")

_ws_connect = discord.http.HTTPClient.ws_connect
async def ws_connect(self, url, **kw):
    return await _ws_connect(self, url.replace("wss://", "ws://"), **kw)
discord.http.HTTPClient.ws_connect = ws_connect

def call(method, path, token=None, body=None):
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"content-type": "application/json", **({"authorization": token} if token else {})})
    with urllib.request.urlopen(req) as r:
        t = r.read()
        return json.loads(t) if t else None

def reg(name):
    u = f"{name}{int(time.time()*1000)%10**9}"
    return call("POST", "/auth/register", body={"username": u, "password": "correct horse battery", "email": f"{u}@example.com", "date_of_birth": "1999-01-01", "consent": True})["token"]

a_tok, b_tok = reg("native"), reg("browser")
g = call("POST", "/guilds", a_tok, {"name": "webrtc guild"})
inv = call("POST", f"/channels/{g['system_channel_id']}/invites", a_tok, {})
call("POST", f"/invites/{inv['code']}", b_tok, {})
vch = call("POST", f"/guilds/{g['id']}/channels", a_tok, {"name": "Lounge", "type": 2})["id"]

results = {}
browser_heard = []

# Record what reaches the aiortc receiver after SRTP decryption.
_handle = RTCRtpReceiver._handle_rtp_packet
async def handle(self, packet, arrival_time_ms):
    browser_heard.append((packet.ssrc, packet.payload_type, bytes(packet.payload)))
    return await _handle(self, packet, arrival_time_ms)
RTCRtpReceiver._handle_rtp_packet = handle

class Grab(discord.VoiceProtocol):
    """Joins the channel through the main gateway and keeps the voice server details."""
    def __init__(self, client, channel):
        super().__init__(client, channel)
        self.server = asyncio.get_event_loop().create_future()
        self.session_id = None
    async def on_voice_state_update(self, data):
        self.session_id = data["session_id"]
    async def on_voice_server_update(self, data):
        if not self.server.done():
            self.server.set_result(data)
    async def connect(self, *, timeout, reconnect, self_deaf=False, self_mute=False):
        await self.channel.guild.change_voice_state(channel=self.channel)
    async def disconnect(self, *, force=False):
        await self.channel.guild.change_voice_state(channel=None)
        self.cleanup()

def fragment(sdp, codecs):
    vp8 = next((c for c in codecs if c["name"] == "VP8"), None)
    keep, seen = [], set()
    for line in sdp.splitlines():
        ok = re.match(r"^a=(extmap-allow-mixed|ice-|fingerprint|extmap:)", line, re.I) or re.match(r"^a=rtpmap:\d+\s+(opus|VP8)/", line, re.I)
        rtx = re.match(r"^a=rtpmap:(\d+)\s+rtx/", line, re.I)
        if ok or (rtx and vp8 and int(rtx[1]) == vp8.get("rtx_payload_type")):
            if line not in seen:
                seen.add(line); keep.append(line)
    return "\n".join(keep)

def answer(server_sdp, offer_sdp, remote_ssrc, uid):
    lines = server_sdp.splitlines()
    pick = lambda p: next(l for l in lines if l.startswith(p))
    pt = re.search(r"a=rtpmap:(\d+) opus/48000/2", offer_sdp)[1]
    mid = re.search(r"a=mid:(\S+)", offer_sdp)[1]
    port = re.search(r"^m=audio (\d+)", server_sdp, re.M)[1]
    return "\r\n".join([
        "v=0", "o=- 1420070400000 0 IN IP4 127.0.0.1", "s=-", "t=0 0",
        f"a=group:BUNDLE {mid}", "a=msid-semantic: WMS *", "a=ice-lite",
        f"m=audio {port} UDP/TLS/RTP/SAVPF {pt}", pick("c="),
        f"a=rtpmap:{pt} opus/48000/2", f"a=fmtp:{pt} minptime=10;useinbandfec=1;usedtx=1",
        "a=rtcp-mux", "a=setup:passive", f"a=mid:{mid}", "a=sendrecv",
        pick("a=ice-ufrag:"), pick("a=ice-pwd:"), pick("a=fingerprint:"), pick("a=candidate:"), "a=end-of-candidates",
        f"a=msid:{uid}-{remote_ssrc} a{uid}-{remote_ssrc}", f"a=ssrc:{remote_ssrc} cname:{uid}-{remote_ssrc}", "",
    ])

def rtp_open(key, pkt):
    cc = pkt[0] & 0x0F
    h = 12 + 4 * cc + (4 if pkt[0] & 0x10 else 0)
    nonce = pkt[-4:] + bytes(20)
    return struct.unpack(">I", pkt[8:12])[0], nacl.secret.Aead(bytes(key)).decrypt(pkt[h:-4], pkt[:h], nonce)

async def main():
    ca, cb = discord.Client(intents=discord.Intents.default()), discord.Client(intents=discord.Intents.default())
    ta, tb = asyncio.create_task(ca.start(a_tok)), asyncio.create_task(cb.start(b_tok))
    while not (ca.is_ready() and cb.is_ready()):
        await asyncio.sleep(0.1)
    va = await ca.get_channel(int(vch)).connect(timeout=10, self_deaf=False)
    native_heard = []
    va._connection.add_socket_listener(lambda data: len(data) > 12 and data[1] & 0x7f == 120 and native_heard.append(rtp_open(va.secret_key, data)))

    grab = await cb.get_channel(int(vch)).connect(cls=Grab)
    srv = await asyncio.wait_for(grab.server, 5)
    me = str(cb.user.id)

    # The browser's peer connection: one audio transceiver that sends and receives.
    pc = RTCPeerConnection()
    pc.addTransceiver(AudioStreamTrack(), direction="sendrecv")
    await pc.setLocalDescription(await pc.createOffer())
    offer = pc.localDescription.sdp
    own_ssrc = int(re.search(r"a=ssrc:(\d+) cname:", offer)[1])
    opus_pt = int(re.search(r"a=rtpmap:(\d+) opus/48000/2", offer)[1])
    codecs = [{"name": "opus", "type": "audio", "priority": 1000, "payload_type": opus_pt, "rtx_payload_type": None}]

    async with aiohttp.ClientSession() as http:
        ws = await http.ws_connect(f"ws://{srv['endpoint']}/?v=8")
        hello = await ws.receive_json()
        await ws.send_json({"op": 0, "d": {"server_id": str(g["id"]), "user_id": me, "session_id": grab.session_id, "token": srv["token"], "video": False, "max_dave_protocol_version": 0}})
        async def recv(op):
            while True:
                m = await asyncio.wait_for(ws.receive_json(), 5)
                if m["op"] == op:
                    return m["d"]
        ready = await recv(2)
        await ws.send_json({"op": 1, "d": {"protocol": "webrtc", "data": fragment(offer, codecs), "sdp": fragment(offer, codecs), "codecs": codecs, "rtc_connection_id": "probe"}})
        desc = await recv(4)
        results["session_description"] = {k: (v if k != "sdp" else v.count("\n")) for k, v in desc.items()}
        for need in ["a=fingerprint:", "a=ice-ufrag:", "a=ice-pwd:", "a=candidate:", "c=IN"]:
            assert need in desc["sdp"], need
        await pc.setRemoteDescription(RTCSessionDescription(answer(desc["sdp"], offer, va.ssrc, ca.user.id), "answer"))
        await ws.send_json({"op": 5, "d": {"speaking": 1, "delay": 0, "ssrc": own_ssrc}})
        for _ in range(100):
            if pc.connectionState in ("connected", "failed"):
                break
            await asyncio.sleep(0.1)
        results["browser_connection"] = pc.connectionState

        # Native -> browser: opus silence frames, recognisable by their SSRC.
        for _ in range(20):
            va.send_audio_packet(b"\xf8\xff\xfe", encode=False)
            await asyncio.sleep(0.02)
        await asyncio.sleep(1)
        from_native = [h for h in browser_heard if h[0] == va.ssrc]
        results["browser_heard_native"] = {"packets": len(from_native), "payload_type": from_native[0][1] if from_native else None, "payload": from_native[0][2].hex() if from_native else None}
        # Browser -> native: aiortc keeps sending encoded audio from its track.
        results["native_heard_browser"] = {"packets": sum(1 for s, _ in native_heard if s == ready["ssrc"]), "assigned_ssrc": ready["ssrc"], "browser_own_ssrc": own_ssrc}
        await pc.close()
        await ws.close()
    await va.disconnect()
    await ca.close(); await cb.close()

asyncio.run(asyncio.wait_for(main(), 40))
print(json.dumps(results, indent=1))
ok = results.get("browser_connection") == "connected" and results["browser_heard_native"]["packets"] > 0 and results["native_heard_browser"]["packets"] > 0
print("OK" if ok else "FAILED")
