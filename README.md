# byke bridge

byke bridge lets byke's agents reach services inside your network (an internal API, a database, an MCP server, a mail
server) without opening anything to the internet. You run this small program inside your network. It connects **out**
to byke, and carries only the connections you allow, to the services you name.

## Run it

On byke's Bridges page, make a bridge, add its targets (each a name, host, port and protocol), then **Add a relay**. The
page shows a one-time token, valid for an hour, and the command to run, for example:

```sh
docker run -d --name byke-bridge --restart unless-stopped \
  -v byke-bridge:/var/lib/byke-bridge \
  -e BYKE_BRIDGE_TOKEN=bbe_… \
  -e BYKE_BRIDGE_ALLOW=erp.internal:8080,10.0.4.0/24:5432 \
  ghcr.io/byke-project/bridge:latest
```

The token is used once. After that, the relay keeps its own key and certificate in the volume and needs no token.

Run two or more relays for the same bridge, on different machines, so that one can be restarted while the other carries
the calls. Each needs its own token.

## What it may reach

`BYKE_BRIDGE_ALLOW` (or `--allow`) is the relay's own list. It refuses everything else, whatever byke asks:

| Entry | Allows |
|---|---|
| `erp.internal:8080` | that name and port |
| `*.corp.example:443` | any name under `corp.example`, port 443 |
| `10.0.4.0/24:5432` | any address in that network, port 5432 (a name is allowed when it resolves into it) |
| `192.168.1.9:*` | any port on that address |

byke checks its own list too, the targets registered on the Bridges page. A call needs both to agree.

## What it does, and what it sees

- **Out only.** It connects to `wss://bridge.byke.dev` on port 443. Nothing listens in your network. If your network
  goes out through a proxy, set `HTTPS_PROXY` and it uses it.
- **Who it is.** The first time, it makes an Ed25519 key, proves it holds the key, and spends the one-time token. byke
  signs a certificate for that key, valid for 7 days and renewed while the relay is connected. At every connection
  after that, it proves its key again by signing byke's challenge. This also works through a firewall that inspects
  TLS.
- **What it carries.** Bytes. A call to an `https://` service stays encrypted from byke to that service, so the relay
  sees only where it goes and how much. A call to an `http://` service passes through it as it is.
- **Kafka (since v0.2.0).** Kafka's clients can't go through a tunnel, so for a Kafka call the relay is the client: byke
  hands it the messages to send (or the read to make) with the cluster's sign-in, and the relay answers what it sent or
  read. Every broker it dials, the bootstrap ones and every one the cluster names, must be in its list. Allow each
  broker's `host:port` (or a `*.suffix:port` / network rule that covers them). It speaks TLS to the brokers when the
  connector names the cluster's certificate authority (`server.tls.ca`), and plain Kafka otherwise.
- **HTTP with your credentials (since v0.3.0).** The relay can hold a credential and make HTTP requests with it
  itself: see [Keep credentials in your network](#keep-credentials-in-your-network).
- **Its log.** Every connection, allowed or refused, is written to its log as one JSON line: the call's id, the
  target, the address, the bytes each way, how long it took and how it ended. Set `BYKE_BRIDGE_LOG_FILE` to keep a copy
  in a file. byke keeps the same record on its side, on the bridge's page.
- **Turning it off.** Revoke the relay on the Bridges page: byke ends its session within seconds, and it exits (code 3)
  until it is enrolled again with a new token. Or simply stop the container.

## Keep credentials in your network

The relay can hold a credential, such as an LLM provider's API key or an internal API's token, and add it to requests
itself. The credential stays in your network: byke never receives it.

A request in byke names the credential in a header value as `{{bridge.NAME}}`, for example
`Authorization: Bearer {{bridge.LLM_KEY}}`. byke sends the request to the relay. The relay checks it, fills in the
credential, makes the request from your network (as the HTTP client, so TLS runs from the relay to the service), and
sends the answer back.

```sh
docker run -d --name byke-bridge --restart unless-stopped \
  -v byke-bridge:/var/lib/byke-bridge \
  -v /etc/byke-bridge/llm-key:/run/secrets/llm-key:ro \
  -v /etc/byke-bridge/erp-ca.pem:/run/secrets/erp-ca.pem:ro \
  -e BYKE_BRIDGE_SECRETS=LLM_KEY,ERP_TOKEN \
  -e BYKE_BRIDGE_SECRET_LLM_KEY_FILE=/run/secrets/llm-key \
  -e BYKE_BRIDGE_SECRET_LLM_KEY_HOSTS=api.openai.com:443 \
  -e BYKE_BRIDGE_SECRET_LLM_KEY_PATHS="POST /v1/chat/completions,GET /v1/models" \
  -e BYKE_BRIDGE_SECRET_LLM_KEY_MODELS=gpt-5-mini,gpt-5 \
  -e BYKE_BRIDGE_SECRET_LLM_KEY_TOKENS_PER_DAY=5000000 \
  -e BYKE_BRIDGE_SECRET_ERP_TOKEN="Bearer …" \
  -e BYKE_BRIDGE_SECRET_ERP_TOKEN_HOSTS=erp.internal:443,http://erp-legacy.internal:8080 \
  -e BYKE_BRIDGE_SECRET_ERP_TOKEN_CA_FILE=/run/secrets/erp-ca.pem \
  -e BYKE_BRIDGE_SECRET_ERP_TOKEN_RPM=60 \
  ghcr.io/byke-project/bridge:latest
```

Here byke's requests would say `Authorization: Bearer {{bridge.LLM_KEY}}` and `Authorization: {{bridge.ERP_TOKEN}}`.
Names are letters, digits and `_`. Prefer `_FILE` (a Docker or Kubernetes secret) to putting a value on the command
line; one trailing newline in the file is ignored. At start, the relay prints each credential's name, hosts, headers
and limits, never its value. It also tells byke the names, hosts and headers, so they show on the Bridges page.

**Where a credential may go.** The relay refuses a request, and sends nothing, when:

- the request's host and port aren't among the credential's `_HOSTS` (required), or its scheme isn't the one they
  name. A bare `host:port` means https only; write `http://host:port` to allow plain http. Those hosts need no
  `BYKE_BRIDGE_ALLOW` line for requests that carry the credential;
- the credential is in a header that `_HEADERS` doesn't name (case-insensitive; when not set: `Authorization`,
  `X-API-Key`, `api-key`). It is never filled into the URL, and one written in the body is sent as written, not
  filled in;
- `_PATHS` is set and the request's method and path aren't listed (`METHOD /path`; a path ending in `*` matches every
  path that starts with it). A path with `.` or `..` segments, an escaped slash or a `;` is refused too;
- the URL isn't for the target byke sent the request to (the one registered on the Bridges page).

A request carrying a credential trusts only the credential's own certificate authority (`_CA_FILE`) or, without
one, the system's. It never trusts one byke sends. To a credential's host, with or without the credential, the relay
drops `Range`, `If-Range`, `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL` and
`X-Rewrite-URL`, so a request can't ask for part of an answer, or for another method or path than the one checked.
byke's plain tunnels can't reach a credential's host at all, by its name or by its address. Only the requests the
relay makes itself can.

**Limits**, each per credential. They are per relay: two relays for the same bridge allow twice as much, so give each
relay its share.

- `_RPM`: requests a minute, 120 when not set. A minute's worth may go at once, then they refill at that rate.
- `_MODELS`: when set, a request's body must be strict JSON (no byte order mark, `NaN` or `Infinity`) that names one
  `model` from the list. A body without a model, or with the key twice in any mix of cases, is refused.
- `_TOKENS_PER_DAY`: when set, the relay counts tokens for each UTC day and keeps the count in its state volume, so a
  restart doesn't reset it. Before sending, it sets aside the most the request may use: the `max_tokens`,
  `max_completion_tokens` or `max_output_tokens` it declares (8192 when it declares none), plus a quarter of its body's
  bytes. It refuses the request if the day's tokens, the requests still on their way and this one would go over the
  cap. When the answer comes, the relay charges the usage it reports (`prompt_tokens` and `completion_tokens`, or
  `input_tokens` and `output_tokens`, streamed answers included). A request that fails after it was sent (a timeout,
  an answer it couldn't read) is charged what was set aside. A streamed request (`"stream": true`) must ask for its
  usage with `stream_options.include_usage`.

A refusal says why in plain words, for example `ERP_TOKEN is sent only to erp.internal:443`.

**The answer.** The relay never follows a redirect: the redirect itself is the answer. Before any answer goes back,
every copy of every credential the relay holds is replaced with `[bridge.NAME]` in its headers and body: the value,
the token after its scheme (`Bearer …`), and their JSON- and URL-escaped forms. This way an endpoint that echoes its
request, or returns what an earlier request stored, can't hand a credential back. To read the answer as written, the
relay asks a credential's host for gzip itself and decodes it. An answer from such a host in an encoding the relay
can't read isn't passed on. Request bodies may be up to 32 MiB, answers up to 64 MiB, and the timeout up to
5 minutes.

**Its log** has one JSON line per request: the call's id, the method, host and path (without the query), the
credentials' names, the status, the bytes, the duration and whether it was refused and why. For credentials with
`_MODELS` or `_TOKENS_PER_DAY`, it also has the model and the tokens. It never logs header values or bodies.

**What it doesn't protect.**

- byke still sees each request and its answer (an LLM prompt and its reply, an API's data). Only the credential stays
  with you.
- While the relay is connected, byke can use a credential within its hosts, paths and limits, but never read it. Keep
  the bindings narrow. To withdraw a credential, remove it and restart the relay, or stop the relay.

## Settings

| Variable | Flag | Default |
|---|---|---|
| `BYKE_BRIDGE_TOKEN` | `--token` | the one-time token (first start only) |
| `BYKE_BRIDGE_ALLOW` | `--allow` | empty: it refuses everything |
| `BYKE_BRIDGE_SERVER` | `--server` | `wss://bridge.byke.dev/v1/relay` |
| `BYKE_BRIDGE_STATE` | `--state` | `/var/lib/byke-bridge` |
| `BYKE_BRIDGE_LOG_FILE` | `--log-file` | none |
| `BYKE_BRIDGE_SECRETS` | | the credentials it holds, comma separated: none |
| `BYKE_BRIDGE_SECRET_<NAME>` or `BYKE_BRIDGE_SECRET_<NAME>_FILE` | | a credential's value, or a file holding it |
| `BYKE_BRIDGE_SECRET_<NAME>_HOSTS` | | required: the only places it is sent to, comma separated: `host:port` (https only) or `http://host:port` |
| `BYKE_BRIDGE_SECRET_<NAME>_HEADERS` | | `Authorization,X-API-Key,api-key`: the only headers it is filled into |
| `BYKE_BRIDGE_SECRET_<NAME>_CA_FILE` | | the system's authorities: the authority (PEM) its hosts' certificates chain to |
| `BYKE_BRIDGE_SECRET_<NAME>_PATHS` | | any path: `METHOD /path`, comma separated |
| `BYKE_BRIDGE_SECRET_<NAME>_RPM` | | 120 requests a minute |
| `BYKE_BRIDGE_SECRET_<NAME>_MODELS` | | any model |
| `BYKE_BRIDGE_SECRET_<NAME>_TOKENS_PER_DAY` | | no cap |
| `HTTPS_PROXY`, `NO_PROXY` | | your outbound proxy, if any |

## Build it yourself

```sh
go build ./cmd/byke-bridge        # or: docker build -t byke-bridge .
go test -race ./...
```

`protocol/` is the whole wire protocol between the relay and byke's gateway.

The image is built for linux/amd64 and linux/arm64. Released under the MIT license (LICENSE).
