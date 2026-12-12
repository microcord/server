import asyncio, json, sys, urllib.request, time
import discord
from discord.http import Route

API = "http://127.0.0.1:8080/api/v10"
Route.BASE = API
import yarl, discord.gateway
discord.gateway.DiscordWebSocket.DEFAULT_GATEWAY = yarl.URL("ws://127.0.0.1:8081/")

def call(method, path, token=None, body=None):
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"content-type": "application/json", **({"authorization": token} if token else {})})
    with urllib.request.urlopen(req) as r:
        t = r.read()
        return json.loads(t) if t else None

def reg(name):
    u = f"{name}{int(time.time()*1000)%10**9}"
    return call("POST", "/auth/register", body={"username": u, "password": "correct horse battery", "email": f"{u}@example.com", "date_of_birth": "1999-01-01", "consent": True})["token"]

bot_tok, human_tok = reg("pybot"), reg("human")
g = call("POST", "/guilds", human_tok, {"name": "dpy guild"})
ch = g["system_channel_id"]
inv = call("POST", f"/channels/{ch}/invites", human_tok, {})
call("POST", f"/invites/{inv['code']}", bot_tok, {})

intents = discord.Intents.default(); intents.message_content = True; intents.members = True
client = discord.Client(intents=intents)
results = {}

@client.event
async def on_ready():
    results["ready_user"] = str(client.user)
    results["guilds"] = [(x.name, len(x.text_channels), x.member_count) for x in client.guilds]
    chan = client.get_channel(int(ch))
    m = await chan.send("hello from discord.py")
    results["sent"] = m.content
    import io
    f = await chan.send("with a file", file=discord.File(io.BytesIO(b"file body"), filename="note.txt"))
    results["file"] = (f.attachments[0].filename, f.attachments[0].size, (await f.attachments[0].read()).decode())
    await m.add_reaction("\N{THUMBS UP SIGN}")
    results["reaction_ok"] = True
    call("POST", f"/channels/{ch}/messages", human_tok, {"content": "hi bot"})

@client.event
async def on_message(m):
    if m.content == "hi bot":
        results["received"] = (m.author.name.startswith("human"), m.guild.name if m.guild else None)
        await m.add_reaction("\N{THUMBS UP SIGN}") if False else None
        e = discord.Embed(title="t")
        await m.reply("got it")
        results["replied"] = True
        await client.close()

async def main():
    try:
        await asyncio.wait_for(client.start(bot_tok), 20)
    except asyncio.TimeoutError:
        results["timeout"] = True
    print(json.dumps(results, indent=1))

import logging; logging.basicConfig(level=logging.WARNING)
asyncio.run(main())
