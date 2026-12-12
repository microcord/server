# Client compatibility probes

These run the real discord.py library (2.x) against a local dcb server.

1. Start dcb with the api on port 8080 and the gateway on 8081.
2. `pip install discord.py` in a virtual environment.
3. Run `python dpy_basic.py` (login, READY, send, receive, reply) and `python dpy_features.py` (threads, private threads, forum posts, scheduled events, webhooks).

Each prints a JSON summary. A value that starts with `ERROR` is a compatibility gap.
