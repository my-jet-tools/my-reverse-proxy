# Signing in with Google: MCP servers and web applications

The proxy tells itself who comes to the services behind it, and tells the services
with `X-Forwarded-User`. A person signs in with Google in the browser; from then on
their browser and their MCP clients - Claude Code, Codex, Grok Build, claude.ai,
whichever it is - are let in for as long as the settings say. Google only says who the
person is; who is let in is said by the lists of the proxy. The services do no
authentication.

A client is given the address of the MCP server alone, with no client id and no secret.
In `.mcp.json` of Claude Code:

```json
{"mcpServers": {"jetdev": {"type": "http", "url": "https://mcp.example.com/jetdev"}}}
```

In Codex: `codex mcp add jetdev --url https://mcp.example.com/jetdev`.

## Setting it up

The endpoint names a way to sign in:

```yaml
hosts:
  "mcp.example.com:443":
    endpoint:
      type: https2          # or https
      ssl_certificate: my_ssl_cert
      google_auth: jetdev
    locations:
    - path: /jetdev
      type: mcp-h2          # or mcp
      proxy_pass_to: http://10.0.0.5:8000/mcp
    - path: /
      proxy_pass_to: http://10.0.0.6:8000
```

Everything else is set over the encrypted API of the control port and kept in the
secure store ([secure-parameters.md](secure-parameters.md)); nothing of it is in a
settings file:

```sh
encrypted_call http://127.0.0.1:8000 /api/google-auth/v1/set ~/.network-key jetdev.json
```

```json
{
  "id": "jetdev",
  "client_id": "....apps.googleusercontent.com",
  "client_secret": "...",
  "emails": ["ivan@gmail.com"],
  "domains": ["company.com"],
  "same_ip_session_expiration": 10080,
  "other_ip_session_expiration": 1440,
  "whitelist": [
    {"email": "ivan@gmail.com", "ip": "203.0.113.5"}
  ],
  "ip_white_list": "office"
}
```

| Field | Meaning |
| --- | --- |
| `id` | What `google_auth:` of an endpoint names. An id which `g_auth:` of the settings has is refused with `409`: there the endpoint is served by that block. |
| `client_id`, `client_secret` | An OAuth client of Google, of the type "Web application". `https://<host>[:<port>]/authorized` of every endpoint which names the `id` has to be among its authorized redirect URIs. Left out in a later call, the secret which is kept for this `client_id` stays. |
| `emails` | The accounts which are let in. |
| `domains` | The domains all the accounts of are let in. `gmail.com` is refused: anybody can have an account there. |
| `same_ip_session_expiration` | Minutes. How long a person is let in from an address they have signed in from, counted from their last sign-in there. |
| `other_ip_session_expiration` | Minutes. How long they are let in from any other address, counted from the issue of the session. `0` - not at all. |
| `whitelist` | Whoever comes from `ip` is `email`, with no sign-in. One address is of one person. |
| `ip_white_list` | The id of an ip list which says the same: [whose the addresses of an ip list are](#whose-the-addresses-of-an-ip-list-are). |

It works from the next request on. `/api/google-auth/v1/list` (`{}`) gives back what
is set, without the secret; `/api/google-auth/v1/delete` (`{"id": "jetdev"}`) removes
it.

Over MCP, in admin mode ([secure-parameters.md](secure-parameters.md#mcp-admin-mode)), the
same is done by tools of the control port, with the same fields and the same rules:

| Tool | What it does |
| --- | --- |
| `get_google_auths` | Everything which is set, without the secret. Works from an address of the admin-read-mode-ip-whitelist too. |
| `set_google_auth` | Sets one: a full replace, but for `client_secret`, which may be left out. Why a call is refused is in `refused` of the answer. |
| `delete_google_auth` | Removes one. |
| `get_signed_in_users` | [Who is signed in](#who-is-signed-in). Works from an address of the admin-read-mode-ip-whitelist too. |

The library which serves MCP writes the arguments of a call which fails to the log, so
`set_google_auth` never fails for it: a refusal is an answer like any other
(`SecretArguments`). The secret still goes through the conversation with the agent. To keep
it out of there, give it over the encrypted API, and change the rest over MCP.

After every start the store is closed until `POST /api/initialize`. Until then - and
while nothing is set under the `id` - the endpoint answers `503` with `Retry-After`,
and never `401`: a client keeps its token, and goes on as soon as the store is open.
When the settings are loaded, the log names every endpoint whose `google_auth` is not
set.

## Who is let in

| The request is from | |
| --- | --- |
| an address of `whitelist`, or one which `ip_white_list` gives a user | let in, as that person |
| an address the person has signed in from | for `same_ip_session_expiration` after their last sign-in there |
| any other address | for `other_ip_session_expiration` after the session was issued |
| anywhere, later than that or with no session | asked to sign in: an MCP client with a `401`, a browser with a page |

- **One sign-in is enough for all the MCP servers.** The time at an address is counted
  from the last sign-in of the *person* there - in whichever browser, for whichever
  client. So the first server which asks to sign in brings the tokens of the others
  back, with nobody doing anything about them.
- **The session a request comes with goes first**, whose the address is after it: an
  address may be of a whole office. Whoever has signed in is who they are there too, and
  when their session is over they sign in again, and do not become the person of the
  address. Whoever has not signed in and comes from that address *is* that person, so do
  not list an address strangers share.
- The address is the one the proxy knows the client by, behind Cloudflare and behind a
  `load_balancer` too. An IPv6 address counts with its whole /64 network.
- claude.ai connects from the servers of Anthropic, whoever its user is. For its
  sessions all of those (`160.79.104.0/21`, `153.61.208.0/20`) are one address, and
  `whitelist` refuses them: every user of claude.ai would be let in as one person.
- The other clients which run on a server - ChatGPT, grok.com - come from the addresses
  of their makers too, and those are not known here: from another one than the client has
  come for its token from, it is let in for `other_ip_session_expiration`.

Taken out of `emails` or `domains`, a person is signed out everywhere at once, and so
is everybody when the way to sign in is removed. `/logout` signs out one browser.

## Whose the addresses of an ip list are

`whitelist` is kept by hand. Where there is a list of addresses already - the one an
endpoint names as `whitelisted_ip`, or the one of
[ip-whitelister](https://github.com/my-jet-tools/ip-whitelister) - `ip_white_list` takes
it by its id, from `ip_white_lists` of the settings files and of the urls of
`real_time_configurations`:

```yaml
ip_white_lists:
  office:
  - 203.0.113.7:ivan@gmail.com    # whoever comes from here is ivan@gmail.com
  - 203.0.113.8:petr              # a name in place of the email
  - 203.0.113.9                   # of nobody in particular: whoever comes from here signs in
  - 198.51.100.0/24               # so do these
```

- The user of an address is let in as the person of `whitelist` is, with no sign-in, and
  need not be in `emails` or `domains`: the list is who is let in. `whitelist` goes first
  for an address both have.
- **An address is of one user, or of nobody.** Two users at one address, or a user at an
  address which the list has once more with none - an office where one of the people has
  told that they are there -, and it is not known who comes: they sign in. The same goes for
  an address of Anthropic, whatever the list says. A range or a subnet around the address
  changes nothing.
- It follows the list: an address is of its user from the next read of the url or reload of
  the settings on, and no longer than the list has it. When the url has failed five reads in
  a row, its addresses are of nobody.
- Better an email than a name. Whoever signs in with Google is known by their email, so a
  name is another person for the service, for `allowed_users` - and for a session which is
  over: its person signs in again.
- A list which is not there lets nobody in, and is not refused: a url may give it later.
  [Who is signed in](#who-is-signed-in) shows whose addresses it has.

## Who is signed in

The table "Authorized users" of the admin ui has it: the email or the name, the IP address and
its country, the `id` of the way to sign in, when the person signed in there last, and until
when they are let in from there with no other sign-in. The same is in `signed_in_users` of
`GET /api/configuration/Current`, and over MCP `get_signed_in_users` gives it.

- A person has a row for each address they have signed in from, until their time there is
  out: the one of the browser, and the one an MCP client has come for its token from. An
  IPv6 address is told by its /64 network; `claude.ai` is any address of Anthropic.
- An address of `whitelist` is always there, whether anybody has come from it or not; so is
  one `ip_white_list` gives a user, with the id of the list - `while in office` - for as long as
  the list has it.
- Not there: an address somebody comes from and has not signed in from - they are let in
  from it for `other_ip_session_expiration`; who has come by a unix socket, with no address;
  and who signs in through a block of `g_auth` of the settings - the proxy keeps nothing of
  them.
- The admin ui asks for no login: whoever gets to the control port sees the emails and the
  addresses, as everything else there.

## What the service gets

`X-Forwarded-User: ivan@gmail.com`, in lowercase, whatever the client has sent under
that name - or the name an ip list has for the address, as it is written there. A request
to an MCP location comes without its `Authorization`: the token is between the client and
the proxy. A web application gets the `Authorization` of its own, and all the cookies but
those of the proxy.

`allowed_users` of the endpoint goes by the same email or name, so an endpoint can let in
some of the people of its `google_auth` alone: write the emails there in lowercase.

## How an MCP client signs in

It is OAuth 2.1 with PKCE, as the MCP authorization specification has it, and any client
which follows that signs in: the proxy does not have to know it.

1. A request with no token gets `401` and
   `WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource/<path>", scope="mcp"`.
2. The two documents - of the protected resource, and
   `/.well-known/oauth-authorization-server` - name `/claude/auth`, `/claude/auth/token`
   and `/claude/auth/register`. A client which has no document about itself comes to the
   last one first: see below.
3. The client opens the browser at `/claude/auth`. Who has signed in at this address
   sees at once which client asks, for which MCP server, and as whom it would act - with
   "Authorize", "Cancel" and "Use another account". Anybody else goes to Google first,
   and comes back to the same request. Neither an address which is of a person nor a session
   from another address is enough here: a client gets a session of its own, so it is let
   in by who has shown who they are.
4. The button sends the browser back to the client with a code, `state` as it came and
   `iss`. The client comes with the code to `/claude/auth/token` for its access token.
5. From then on it sends `Authorization: Bearer <token>`. When the token is good no
   more, the `401` has `error="invalid_token"`, and the client signs its person in again.

**Which client it is does not matter, where the code goes does.** Whoever gets the code
gets in as the person, so the browser is sent back to one of these, and nowhere else
(`src/oauth/return_address.rs`):

| Answered at | Which clients |
| --- | --- |
| `http://localhost[:<port>]/<path>`, the same with `127.0.0.1` and `[::1]`, without a query | every program on the computer of the browser: Claude Code, Codex, Grok Build, VS Code, ... |
| `https://claude.ai/api/mcp/auth_callback`, `https://claude.com/api/mcp/auth_callback` | Claude: the site, the desktop and the mobile applications |
| `https://chatgpt.com/connector_platform_oauth_redirect` | ChatGPT |
| `https://grok.com/connectors-oauth-exchange-code/` | Grok |
| `https://www.cursor.com/agents/mcp/oauth/callback` | the web agents of Grok Build, which were of Cursor |

With another address the person gets a page which names it, and the browser is sent
nowhere. Another site is one more line in that file.

A client says who it is in one of three ways, and none of them is checked - the page calls
a program it knows by its name, and says "It calls itself ..." of any other:

- `client_id` is the address of a document the client publishes about itself (a Client ID
  Metadata Document): Claude Code, Codex, claude.ai, ChatGPT, VS Code. The document is
  never downloaded.
- The client registers itself (RFC 7591) with a `POST` of its `client_name` and
  `redirect_uris` to `/claude/auth/register`: Grok Build, and most of the others. Its
  `client_id` is its name, `Grok`; nothing is kept, and it opens nothing by itself.
- A `client_id` typed into the settings of the client: any one, there is no secret.

The clients have no secret: what protects the exchange is PKCE (`S256` alone) and the
code, which is good once, for five minutes, and for the client, the address and the MCP
server it was given for.

A token opens the MCP server it was asked for and no other one of the endpoint: a client
asks for one of each, and each has its own "Authorize".

`expires_in` of a token is ten years, whatever the settings say. Claude Code stops
sending a token whose `expires_in` is over, and would ask for "Authorize" at every MCP
server again; as it is, it learns of the end of a session from the `401`, and goes on
with the token it has after one sign-in.

## The paths the proxy answers itself

`/authorized` (Google sends the browser back here) and `/logout`; and, when the endpoint
has a location of the type `mcp` or `mcp-h2`, `/claude/auth`, `/claude/auth/token`,
`/claude/auth/register`, `/.well-known/oauth-authorization-server`,
`/.well-known/openid-configuration` and `/.well-known/oauth-protected-resource/<path>`.
They are of no location: a `drop` location of `/` does not take them. The lists of the
endpoint, its client certificates and its `rate_limit` hold for them.

## What is kept, and where

The sessions, and when each person signed in from which address, are in memory and in a
file next to the secure store: `~/.my-reverse-proxy-secure.sessions`. The file is
encrypted with a key derived from the files key of `/api/initialize`, as the store is.
Of a cookie or a token there is only its SHA-256 in it: whoever has the file and the key
can still not come as anybody. One which can not be read - it is damaged, or was left by
another store - is put aside as `....unread-<time>`, and everybody signs in again.

A token whose time is over is kept until nobody has shown it for 90 days: the next
sign-in of its person brings it back. A browser has the cookie `__Host-mrp-session`
(`Secure`, `HttpOnly`, `SameSite=Lax` - `None` on an endpoint with `allowed_origins`).

## Limits

- An endpoint has either `oauth:` or a `google_auth:` which is set this way: both sign
  the MCP clients in, at the same `/.well-known/` addresses. The settings with both are
  refused.
- `google_auth` works on `https` and `https2` endpoints; the MCP servers are locations of
  the type `mcp` or `mcp-h2`. A location of another type is a web application: it is
  asked for with a cookie, and answers a client with a page.
- A client which is itself a page in a browser does not sign in: the documents and the
  answers of `/claude/auth/...` have no CORS headers, so the page can not read them. A
  program and a server need none. One which sends an `Origin` all the same is refused as
  any other request of another site is, with a `403`, until `allowed_origins` of the
  endpoint names that origin.
- `domains` goes by the email of the account, which Google has verified when the account
  was made. Whoever made one with an address of the company and has left it since is still
  of its domain: where that matters, name the people in `emails`.

## Files involved

- `src/google_sessions/` - who is let in, the sign-in and its pages, `/claude/auth`, the
  sessions and their file. `visitor.rs` is the table above.
- `src/oauth/` - the protocol, shared with the `oauth:` block
  ([mcp-oauth.md](mcp-oauth.md)): the documents, the `401`, PKCE, the codes;
  `return_address.rs` - where a code may go, `mcp_client.rs` and `register_client.rs` -
  who a client says it is.
- `src/google_auth/` - what is asked of Google, shared with `g_auth:`.
- `src/secure/google_auths.rs` - what is set over the API, checked; `sealed_file.rs` -
  the encryption of the store and of the sessions.
- `src/configurations/ip_list_users.rs` - whose the addresses of the ip lists are.
- `src/http_server/controllers/google_auth/` - the calls of the encrypted API.
- `src/h1_proxy_server/pipeline/oauth_gate.rs`, `src/h1_proxy_server/authorize.rs`;
  `src/http_proxy_pass/handle_oauth.rs`, `src/http_proxy_pass/http_proxy_pass.rs` - where
  the two pipelines ask.
