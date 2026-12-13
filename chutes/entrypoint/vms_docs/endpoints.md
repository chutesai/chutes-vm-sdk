# Endpoints.

An endpoint serves your container’s HTTP API to callers through Chutes. Callers call it on this site with a key, and their client can check the machine and encrypt to it first. Nothing is published on the machine’s address.

## How a call reaches your container

You declare an app port and its routes. Callers send requests with an endpoint key to the endpoint’s id on this site, and Chutes relays each one to your server on `127.0.0.1` at the app port.

The endpoint id is fixed for the life of the deployment. The endpoint’s page in [Instances](https://vms.chutes.ai/instances/) shows it.

## Owner and Isolated

Endpoint modes:

|  | Owner | Isolated |
| --- | --- | --- |
| For | Your own API | Callers’ data: Chutes gives you no access to it; your code still handles it |
| Keys | You create them and give them to callers | Each caller you list creates its own |
| Callers | Anyone holding one of your keys | 1 to 8 Chutes accounts, fixed when you deploy |
| Encryption to the machine | Optional | Required |
| Your access | As you chose: SSH, ports, volume, outbound access | None while it runs; see below |
| Storage | As you chose | Temporary only, erased when it stops |

In isolated mode you choose the callers, and every caller can see the list on the endpoint’s page. Every listed caller can call this endpoint; each is trusted as much as the owner’s code.

The mode, port, routes and callers can’t be changed after you deploy. To change them, deploy a new endpoint.

## What isolated mode takes away

In isolated mode, for you as the owner:

- No SSH or tunnel to the container, no application ports, no root and no outbound internet access: put everything it needs in the image.
- Nothing persists: the container has only temporary storage, erased when it stops.
- No logs at any stage, for anyone, Chutes staff included.
- No output files, results or error text from it: only its exit code and whether it finished or failed are kept.
- You can’t create keys for it or call it: only the callers you list can.

You keep its evidence, its usage counts (rounded, completed hours only), Stop and Delete.

> The machine itself enforces these restrictions from the moment the job is placed, and states them in its signed runtime statement, which a caller’s client checks. Who may call is Chutes’ decision alone: the machine can’t tell callers apart.

## Deploy an endpoint

1. In [Deploy](https://vms.chutes.ai/deploy/), choose Container and one of your images. Its server must listen on one TCP port and answer POST requests with JSON.
2. Where and Size as for any container.
3. Options: under Endpoint, choose Serve it as an endpoint, then Owner or Isolated, the app port (8003 to 65535, except 8443 to 8445), the routes and whether each streams, and for Isolated the Chutes user IDs of the callers. Isolated mode fixes the other options: locked down, no volume (only temporary storage, erased when it stops), no outbound access and no application ports.
4. Review and Deploy as for any container.

A route is an exact path such as `/v1/compress`: up to 16 per endpoint, in lower case, each part starting with a letter. A caller can find its Chutes user ID on this site’s refusal page, or in Chutes.

## Call an endpoint

1. Install the program client and pair it with this site: see [CLI](https://vms.chutes.ai/docs/cli.md).
2. Save the endpoint’s trust file.
3. Create a key: in owner mode the owner creates keys, and in isolated mode each caller creates its own. On the endpoint’s page in [Instances](https://vms.chutes.ai/instances/) the key is shown once: save it to a file only you can read (mode 0600). Or create it with the client, which writes it to a new file.
4. Call a route with the key file.

Save the trust file:

```
chutes endpoint trust save ENDPOINT_ID
```

Create a key:

```
chutes endpoint keys create ENDPOINT_ID --name my-key --out ~/.chutes/endpoints/ENDPOINT_ID.key
```

Call a route:

```
chutes endpoint call ENDPOINT_ID /v1/example --data '{"text": "hello"}' --key-file ~/.chutes/endpoints/ENDPOINT_ID.key
```

Call a streaming route:

```
chutes endpoint call ENDPOINT_ID /v1/example --data '{"stream": true, "text": "hello"}' --stream --key-file ~/.chutes/endpoints/ENDPOINT_ID.key
```

The client checks the machine first (see [What’s verified](https://vms.chutes.ai/docs/verified.md#endpoints)), then encrypts the request to a key made inside your container’s runtime. In owner mode, `--plain` calls without encryption, and Chutes’ relay sees the request and the answer.

The client also reads the key from `CHUTES_ENDPOINT_KEY`. Other clients send it in the `X-Chutes-Endpoint-Key` header. Calls without encryption reach owner-mode endpoints only.

## Requests and responses

- POST with a JSON body of up to 8 MiB to a declared exact path. Other methods, other paths, raw bodies and WebSocket are refused. An answer may be up to 16 MiB.
- A call that isn’t streamed has 10 minutes in all; a stream can last up to 30 minutes and carry up to 1 GiB. A call that takes longer is answered 504.
- A route marked Streams answers with server-sent events; any other answers JSON. Your server’s response headers are not passed on.
- With encryption, a streaming request’s JSON body must carry `"stream": true`. The runtime also adds `stream_options` with `include_usage` and `continuous_usage_stats` set to true to the body your server receives.
- With encryption, no part of an answer’s content leaves the machine in plaintext: a `usage` key and a stream’s usage stay inside the encryption. Chutes sees an answer’s status, size and timing.

## What Chutes sees

With encryption, Chutes sees who called (the key and its account), when, how much and for how long, the path and the status; not the content of the request or the answer. Without encryption, Chutes’ relay sees everything in the call.

Each encrypted request is single-use and bound to its endpoint, machine and route. The machine refuses any other, and one made more than 2 minutes before or 1 minute after its own clock. A machine at its limit of recent requests answers busy: try again shortly. The answer’s status and every part of a stream are inside the encryption, so the client refuses an answer that was changed or cut short: a stream is complete only when the client ends without an error. A retry never runs your server twice.

If a call is refused, delayed or dropped on its way, the client reports a failure. Encryption protects callers’ requests and answers, not the endpoint itself: who may send it requests is Chutes’ decision.

## Keys

- An endpoint key starts with `cek_` and works for one endpoint. Its secret is shown once, when you create it; Chutes keeps only its hash.
- Each account can hold 5 live keys per endpoint. Revoke a key on the endpoint’s page; calls with it are refused at once.
- A key stops working when its account is no longer a caller, when the endpoint is disabled, and when its account’s access to this site ends.

## Usage, limits and Disable

- Each call is metered per key and hour: requests, errors, the bytes of the request and of the answer, and time. A caller sees its own keys’ usage. The owner of an owner-mode endpoint sees every key’s.
- The owner of an isolated endpoint sees its usage rounded, for completed hours only: calls and bytes, without errors, time or per-key lines.
- Traffic costs $0.12 per GiB, requests and answers together, charged to the owner’s Chutes balance with the container the endpoint runs on.
- Limits: 10 live endpoints per account, 500 GiB of traffic a month per owner (UTC month, requests and answers together), 600 calls a minute per key and 1,200 per endpoint, and 8 calls at a time per key and 32 per endpoint. Beyond them calls are refused with 429.
- Each endpoint gets 50 GiB of the owner’s month. In isolated mode each caller gets an equal share of its endpoint’s calls a minute and monthly traffic (25 GiB each for two callers).
- A 429 can also mean the site’s relay is busy: try again after the time its Retry-After header gives.
- The client’s checks of an endpoint’s machines are limited to 30 a minute per endpoint.
- A live endpoint is one whose job hasn’t ended, or one created in the last hour whose job hasn’t started yet. A stopped endpoint doesn’t count.
- Disable on the endpoint’s page refuses every call until you enable it again. An endpoint Chutes staff disabled stays disabled until staff enable it.
- Stop the container on its page in [Instances](https://vms.chutes.ai/instances/): calls then fail. Once it has stopped, Delete removes the endpoint and its keys. Its metered usage is kept.

See [Limits and billing](https://vms.chutes.ai/docs/limits.md).
