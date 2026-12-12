"""DAVE probe: discord.py clients (with the davey library) join one voice channel,
build an MLS group through dcb, and check that audio is end-to-end encrypted:
the listener decrypts it with its own DAVE session, and the bytes on the wire
are not the plain frame.

Steps: A and B join; C joins (the group grows); B leaves (the group shrinks);
D joins without DAVE (everyone falls back to transport encryption); D leaves
(the room goes back to DAVE); C leaves, so A starts over alone; B joins again.

Needs: pip install "discord.py[voice]" (brings PyNaCl and davey).
"""
import asyncio, json, struct, sys, time, urllib.request
import discord, davey, nacl.secret, yarl
import discord.gateway, discord.voice_state
from discord.http import Route

API = "http://127.0.0.1:8080/api/v10"
Route.BASE = API
discord.gateway.DiscordWebSocket.DEFAULT_GATEWAY = yarl.URL("ws://127.0.0.1:8081/")
_ws_connect = discord.http.HTTPClient.ws_connect
async def ws_connect(self, url, **kw):
    return await _ws_connect(self, url.replace("wss://", "ws://"), **kw)
discord.http.HTTPClient.ws_connect = ws_connect

# A client without DAVE: it reports version 0.
NO_DAVE = set()
_maxv = discord.voice_state.VoiceConnectionState.max_dave_protocol_version
discord.voice_state.VoiceConnectionState.max_dave_protocol_version = property(lambda s: 0 if s.user.id in NO_DAVE else _maxv.fget(s))

# discord.py 2.7 tracks DAVE transitions itself but never tells its davey session,
# so the session never switches to the new keys. Official clients (libdave) do;
# these two patches do the same, so the probe tests the server and not that gap.
_ready = discord.gateway.DiscordVoiceWebSocket.send_transition_ready
async def send_transition_ready(self, transition_id):
    st = self._connection
    if st.dave_session is not None:
        st.dave_session.prepare_transition(transition_id, st.dave_pending_transitions.get(transition_id, st.dave_protocol_version))
    await _ready(self, transition_id)
discord.gateway.DiscordVoiceWebSocket.send_transition_ready = send_transition_ready
_execute = discord.voice_state.VoiceConnectionState._execute_transition
async def _execute_transition(self, transition_id):
    version = self.dave_pending_transitions.get(transition_id)
    if self.dave_session is not None and version is not None:
        if transition_id == 0:
            self.dave_session.prepare_transition(0, version)
        else:
            self.dave_session.execute_transition(transition_id)
    await _execute(self, transition_id)
discord.voice_state.VoiceConnectionState._execute_transition = _execute_transition

def call(method, path, token=None, body=None):
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"content-type": "application/json", **({"authorization": token} if token else {})})
    with urllib.request.urlopen(req) as r:
        t = r.read()
        return json.loads(t) if t else None

def reg(name):
    u = f"{name}{int(time.time()*1000)%10**9}"
    return call("POST", "/auth/register", body={"username": u, "password": "correct horse battery", "email": f"{u}@example.com", "date_of_birth": "1999-01-01", "consent": True})["token"]

toks = {n: reg(n) for n in "abcd"}
g = call("POST", "/guilds", toks["a"], {"name": "dave guild"})
inv = call("POST", f"/channels/{g['system_channel_id']}/invites", toks["a"], {})
for n in "bcd":
    call("POST", f"/invites/{inv['code']}", toks[n], {})
vch = int(call("POST", f"/guilds/{g['id']}/channels", toks["a"], {"name": "Lounge", "type": 2})["id"])

def rtp_open(key, pkt):
    cc = pkt[0] & 0x0F
    h = 12 + 4 * cc + (4 if pkt[0] & 0x10 else 0)
    nonce = pkt[-4:] + bytes(20)
    body = nacl.secret.Aead(bytes(key)).decrypt(pkt[h:-4], pkt[:h], nonce)
    if pkt[0] & 0x10:  # the header extension's body is at the start of the encrypted part
        ext_len = struct.unpack(">H", pkt[14:16])[0]
        body = body[4 * ext_len:]
    return struct.unpack(">I", pkt[8:12])[0], body

results = []
def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + (f": {detail}" if detail else ""), flush=True)

async def main():
    clients = {n: discord.Client(intents=discord.Intents.default()) for n in "abcd"}
    for n, c in clients.items():
        asyncio.create_task(c.start(toks[n]))
    while not all(c.is_ready() for c in clients.values()):
        await asyncio.sleep(0.1)
    vc = {}

    async def join(n):
        vc[n] = await clients[n].get_channel(vch).connect(timeout=10, self_deaf=False)

    async def settle(names, want_e2ee, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            states = [vc[n]._connection for n in names]
            if all((s.dave_protocol_version > 0 and s.can_encrypt) == want_e2ee for s in states):
                await asyncio.sleep(0.3)
                return True
            await asyncio.sleep(0.1)
        return False

    async def hear(src, dst):
        """src sends a frame; dst gets it, returns (on-wire payload, decrypted)."""
        got = asyncio.get_running_loop().create_future()
        frame = b"\xfc\xff\xfe-opus-" + src.encode()
        def on_packet(data):
            if len(data) > 12 and data[1] == 0x78 and not got.done():
                ssrc, body = rtp_open(vc[dst].secret_key, data)
                if ssrc == vc[src].ssrc:
                    got.get_loop().call_soon_threadsafe(lambda: got.done() or got.set_result(body))
        vc[dst]._connection.add_socket_listener(on_packet)
        try:
            for _ in range(10):
                vc[src].send_audio_packet(frame, encode=False)
                await asyncio.sleep(0.02)
                if got.done():
                    break
            body = await asyncio.wait_for(got, 3)
        except asyncio.TimeoutError:
            return None, None, frame
        finally:
            vc[dst]._connection.remove_socket_listener(on_packet)
        dave = vc[dst]._connection.dave_session
        plain = None
        if dave is not None and dave.ready:
            try:
                plain = dave.decrypt(clients[src].user.id, davey.MediaType.audio, body)
            except Exception as e:
                plain = f"decrypt failed: {e}"
        return body, plain, frame

    async def e2ee(src, dst, label):
        body, plain, frame = await hear(src, dst)
        check(f"{label}: {src} -> {dst} is end-to-end encrypted", body is not None and frame not in body and plain == frame,
              "nothing arrived" if body is None else f"wire={body[:12].hex()} plain={plain!r}")

    await join("a"); await join("b")
    ok = await settle("ab", True)
    check("A and B agree on DAVE", ok, "" if ok else str([(vc[n]._connection.dave_protocol_version, vc[n]._connection.dave_session.status, vc[n]._connection.dave_session.ready, vc[n]._connection.dave_session.epoch) for n in "ab"]))
    await e2ee("a", "b", "two members")
    await e2ee("b", "a", "two members")

    await join("c")
    check("C is welcomed into the group", await settle("abc", True), f"epochs={[vc[n]._connection.dave_session.epoch for n in 'abc']}")
    await e2ee("a", "c", "three members")
    await e2ee("c", "b", "three members")

    await vc["b"].disconnect(); del vc["b"]
    await asyncio.sleep(1.5)
    check("A and C keep a group after B leaves", await settle("ac", True), f"epochs={[vc[n]._connection.dave_session.epoch for n in 'ac']}")
    await e2ee("a", "c", "after a leave")

    NO_DAVE.add(clients["d"].user.id)
    await join("d")
    check("D without DAVE turns encryption off for everyone", await settle("acd", False))
    body, _, frame = await hear("a", "d")
    check("A -> D arrives as a plain frame", body == frame, repr(body))

    await vc["d"].disconnect(); del vc["d"]
    check("after D leaves, A and C go back to DAVE", await settle("ac", True, 15))
    await e2ee("c", "a", "back to DAVE")

    await vc["c"].disconnect(); del vc["c"]
    await asyncio.sleep(1)
    await join("b")
    check("A alone starts over, then forms a new group with B", await settle("ab", True))
    await e2ee("b", "a", "after a reset")

    for v in vc.values():
        await v.disconnect()
    for c in clients.values():
        await c.close()

asyncio.run(asyncio.wait_for(main(), 120))
bad = [r for r in results if not r[1]]
print(f"{len(results) - len(bad)} of {len(results)} checks passed")
sys.exit(1 if bad else 0)
