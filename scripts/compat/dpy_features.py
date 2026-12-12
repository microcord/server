import asyncio, json, urllib.request, time, datetime, traceback
import discord
from discord.http import Route
API = "http://127.0.0.1:8080/api/v10"
Route.BASE = API
import yarl, discord.gateway
discord.gateway.DiscordWebSocket.DEFAULT_GATEWAY = yarl.URL("ws://127.0.0.1:8081/")
from discord.webhook import async_ as wh
wh.Route.BASE = API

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
gid, ch = g["id"], g["system_channel_id"]
inv = call("POST", f"/channels/{ch}/invites", human_tok, {})
call("POST", f"/invites/{inv['code']}", bot_tok, {})
forum = call("POST", f"/guilds/{gid}/channels", human_tok, {"name": "help", "type": 15, "available_tags": [{"name": "bug"}]})
hook = call("POST", f"/channels/{ch}/webhooks", human_tok, {"name": "Hooky"})

intents = discord.Intents.default(); intents.message_content = True; intents.members = True
client = discord.Client(intents=intents)
results = {"events": []}

def step(name):
    def deco(f):
        async def run():
            try:
                results[name] = await f()
            except Exception as e:
                results[name] = f"ERROR {type(e).__name__}: {e}"
        return run
    return deco

@client.event
async def on_thread_create(t):
    results["events"].append(f"thread_create {t.type}")

@client.event
async def on_scheduled_event_create(e):
    results["events"].append("scheduled_event_create")

@client.event
async def on_ready():
    guild = client.get_guild(int(gid))
    chan = guild.get_channel(int(ch))

    @step("thread_from_message")
    async def _():
        m = await chan.send("start a thread here")
        t = await m.create_thread(name="dpy thread")
        tm = await t.send("inside the thread")
        return [str(t.type), t.parent_id == chan.id, tm.channel.id == t.id]
    await _()

    @step("private_thread")
    async def _():
        t = await chan.create_thread(name="secret", type=discord.ChannelType.private_thread)
        await t.edit(archived=True)
        arch = [x.name async for x in chan.archived_threads(private=True, joined=True)]
        return [str(t.type), arch]
    await _()

    @step("active_threads")
    async def _():
        return sorted(t.name for t in await guild.active_threads())
    await _()

    @step("forum_post")
    async def _():
        f = guild.get_channel(int(forum["id"]))
        tag = f.available_tags[0]
        tw = await f.create_thread(name="It crashes", content="details here", applied_tags=[tag])
        return [str(f.type), tw.thread.name, tw.message.content, [t.name for t in tw.thread.applied_tags]]
    await _()

    @step("scheduled_event")
    async def _():
        start = discord.utils.utcnow() + datetime.timedelta(hours=1)
        e = await guild.create_scheduled_event(name="Game night", start_time=start, end_time=start + datetime.timedelta(hours=1),
                                               entity_type=discord.EntityType.external, location="The park", privacy_level=discord.PrivacyLevel.guild_only)
        fetched = await guild.fetch_scheduled_events()
        e2 = await e.edit(status=discord.EventStatus.active)
        return [e.name, e.location, len(fetched), str(e2.status) if e2 else None]
    await _()

    @step("webhook")
    async def _():
        import aiohttp
        async with aiohttp.ClientSession() as s:
            w = discord.Webhook.partial(int(hook["id"]), hook["token"], session=s)
            m = await w.send("via discord.py webhook", username="Custom", wait=True)
            return [m.author.name, m.content, m.webhook_id == int(hook["id"])]
    await _()

    await asyncio.sleep(1)
    await client.close()

async def main():
    try:
        await asyncio.wait_for(client.start(bot_tok), 40)
    except asyncio.TimeoutError:
        results["timeout"] = True
    print(json.dumps(results, indent=1))

asyncio.run(main())
