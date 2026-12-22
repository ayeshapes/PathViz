# Deploying PathViz (Vercel frontend, Railway backend)

## How the pieces talk

    Browser -> Vercel (vercel/public, static) -- rewrite /api/*, /healthz --> Railway (gunicorn + Flask)
                                                                               -> Scapy engine, else OS traceroute

The browser only ever calls its own origin, so **no CORS configuration is needed**. A trace is
started with `POST /api/trace?async=1` and followed over Server-Sent Events.

The traceroute runs **from the Railway server**, not from the visitor's computer.

## Root causes

| Problem | Status |
|---|---|
| A trace in which nothing replied was returned as HTTP 200 and saved as a route of timeouts | Fixed: HTTP 503 with the reason, nothing saved |
| With raw sockets available, a silent Scapy trace never tried the OS traceroute | Fixed |
| A failed `traceroute` command (e.g. unknown name) became an empty route with HTTP 200 | Fixed |
| OS traceroute could pick IPv6, which the IPv4-only parser would show as timeouts (latent) | Fixed: `-4` |
| The page could not read a proxy's non-JSON error page | Fixed |
| Gunicorn bound to port 5000, `VOLUME` in the Dockerfile, placeholder URL in `vercel.json`, probes needing a next-hop MAC | Already fixed on GitHub `main`; still present in the older zip |
| Replies not reaching the Railway container | **Likely, not confirmed.** A code change cannot fix this. See the test below |

## Deploy in this order

1. Apply the changes, run `pytest`, commit and push.
2. **Railway**
   - Source: this repository, root directory `/` (builds the `Dockerfile`).
   - Variables: `PORT=5000`.
   - Settings > Networking: the public domain's target port must equal `PORT` (5000).
   - Settings > Healthcheck path: `/healthz`.
   - Attach a volume mounted at `/data`, or history is lost on every redeploy.
   - Keep exactly one replica: jobs and monitors live in memory.
3. Open `https://<railway-domain>/healthz` (expect `{"ok":true}`) and `/api/engine`.
4. Run the network test below.
5. **Vercel**
   - Root Directory: `vercel`. Framework preset: Other. No build command, default output directory.
   - `vercel/vercel.json` holds the Railway domain in two places. Change both if the domain changes.
     Static rewrites cannot read environment variables.
   - Redeploy.

## Environment variables

| Service | Variable | Required | Value |
|---|---|---|---|
| Railway | `PORT` | Recommended | `5000` (Railway injects one if unset) |
| Railway | `PATHVIZ_ENGINE` | No | `auto` (default), `scapy`, `fallback` |
| Railway | `PATHVIZ_TRACE_MODE` | No | `icmp` (default), `udp`, `tcp`; affects Scapy only |
| Railway | `PATHVIZ_WEB_MAX_HOPS` | No | default `30` |
| Vercel | none | | |

`PATHVIZ_HOST`, `PATHVIZ_DB_PATH` and `PATHVIZ_OPEN_BROWSER` are already set by the Dockerfile.

## Network test on Railway (settles whether Railway can trace)

Open a shell in the running service (`railway ssh` with the Railway CLI) and run:

    traceroute -4 -n -m 12 1.1.1.1              # UDP
    traceroute -4 -n -I -m 12 1.1.1.1           # ICMP
    traceroute -4 -n -T -p 443 -m 12 1.1.1.1    # TCP
    python -m engine.tracer 1.1.1.1 -m 12 -M icmp
    python -m engine.tracer 1.1.1.1 -m 12 -M tcp -p 443

| Result | Meaning | Action |
|---|---|---|
| Several hops show addresses | Tracing works | If only one method works, set `PATHVIZ_TRACE_MODE` to it |
| Only the destination replies | Replies from routers are dropped | The path cannot be measured from Railway |
| All `*` for every method | All replies are dropped | The path cannot be measured from Railway |

## If Railway cannot trace

Run the backend where replies arrive, and keep Vercel as the frontend.

- **Your own computer**: `python run.py` (on Windows, install Npcap and run as Administrator for the
  Scapy engine). For public access add a free tunnel with a stable HTTPS address, such as Tailscale
  Funnel, and put that address in `vercel.json`. Traces then start from your network, and the site is
  only up while the computer is.
- **A Linux VM** (for example Oracle Cloud's Always Free tier; check its current terms):
  `docker compose up -d`, with an HTTPS reverse proxy in front.
- A public measurement network such as Globalping would be a different architecture (traces start
  from its probes). It is not implemented here.

None of these has been tested for this project.

## Remaining limitations

- Railway's Free plan has a monthly usage credit and sleeps idle services, which stops monitors and
  delays the first request. Unverified trial accounts have restricted outbound network access.
  See https://docs.railway.com/pricing/free-plan
- Vercel waits 120 s for a proxied response to start; live traces send keep-alives, so they are fine.
- The API has no authentication or general rate limit. Anyone with the URL can start traces and
  monitors from your server, and read the stored history.
- `pathviz.db` is committed to the repository although `.gitignore` lists it. To stop publishing your
  history: `git rm --cached pathviz.db`. It stays in old commits.
- Running `pytest` modifies that tracked `pathviz.db`; this was already so before these changes.

## Production checklist

- [ ] Railway deploy log shows `Listening at: http://0.0.0.0:5000`
- [ ] `<railway>/healthz` returns `{"ok":true}`
- [ ] `<railway>/api/engine` shows `"os_traceroute": true`
- [ ] `<vercel>/healthz` returns the same as Railway's (the rewrite works)
- [ ] A trace from the Vercel site shows either addresses or a clear explanation
- [ ] A nonsense name (`nope.invalid`) says it cannot be resolved
- [ ] Railway's access log shows the requests made from the Vercel site
- [ ] After a redeploy, earlier runs are still listed (volume works)
