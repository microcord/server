"""discord.py voice probe: two clients join a voice channel, one sends audio,
the other receives it through the server's relay and decrypts it with its own key.

discord.py connects to wss://<endpoint>; this local server speaks plain ws, so
the voice URL is rewritten below. Needs PyNaCl in the environment.
"""
import asyncio, json, struct, time, urllib.request
import discord, nacl.secret, yarl
import discord.gateway
from discord.http import Route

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

a_tok, b_tok = reg("talker"), reg("listener")
g = call("POST", "/guilds", a_tok, {"name": "voice guild"})
inv = call("POST", f"/channels/{g['system_channel_id']}/invites", a_tok, {})
call("POST", f"/invites/{inv['code']}", b_tok, {})
vch = call("POST", f"/guilds/{g['id']}/channels", a_tok, {"name": "Lounge", "type": 2})["id"]

results = {}
heard = asyncio.Event()

def rtp_open(key, pkt):
    cc = pkt[0] & 0x0F
    h = 12 + 4 * cc + (4 if pkt[0] & 0x10 else 0)
    nonce = pkt[-4:] + bytes(20)
    return struct.unpack(">I", pkt[8:12])[0], nacl.secret.Aead(bytes(key)).decrypt(pkt[h:-4], pkt[:h], nonce)

async def main():
    ca, cb = discord.Client(intents=discord.Intents.default()), discord.Client(intents=discord.Intents.default())
    ta, tb = asyncio.create_task(ca.start(a_tok)), asyncio.create_task(cb.start(b_tok))
    await asyncio.sleep(0.2)
    while not (ca.is_ready() and cb.is_ready()):
        await asyncio.sleep(0.1)
    va = await ca.get_channel(int(vch)).connect(timeout=10, self_deaf=False)
    vb = await cb.get_channel(int(vch)).connect(timeout=10, self_deaf=False)
    results["connected"] = (va.is_connected(), vb.is_connected(), va.mode)

    def on_packet(data):
        if len(data) > 12 and data[1] == 0x78:
            ssrc, payload = rtp_open(vb.secret_key, data)
            results["heard"] = (ssrc == va.ssrc, payload)
            ca.loop.call_soon_threadsafe(heard.set)
    vb._connection.add_socket_listener(on_packet)
    await asyncio.sleep(0.5)
    results["members_in_channel"] = sorted(m.name[:6] for m in ca.get_channel(int(vch)).members)
    for _ in range(5):
        va.send_audio_packet(b"\xfc\xff\xfe-opus", encode=False)
        await asyncio.sleep(0.02)
    try:
        await asyncio.wait_for(heard.wait(), 5)
    except asyncio.TimeoutError:
        results["heard"] = None
    results["heard"] = results.get("heard") and (results["heard"][0], results["heard"][1].decode(errors="replace"))
    await va.disconnect(); await vb.disconnect()
    await asyncio.sleep(0.3)
    results["after_leave"] = [m.name[:6] for m in ca.get_channel(int(vch)).members]
    await ca.close(); await cb.close()

asyncio.run(asyncio.wait_for(main(), 30))
print(json.dumps(results, indent=1))
