# Secure parameters of my-reverse-proxy

Status: draft, 2026-11-20. This document covers the proxy's own side: its keys, how it is
initialized, its store, and the operator's calls. The standard services follow to serve data to the
proxy is [encrypted-service-data.md](encrypted-service-data.md).

Built so far (`src/secure`): `/api/initialize` (over the control unix socket or the loopback), the
store with the network keys, the reading of encrypted sources, `ip_white_lists` in real-time
answers, the control port's servers decrypting encrypted calls and refusing replays, the private
keys of gateway clients (`/api/private-keys/v1/...`: installed, generated, given out;
`private_key:` of a client), the gateway server, the connections to gateways and the keys the
gateway server lets in (`/api/gateway-server/v1/...`, `/api/gateway-connections/v1/...`,
`/api/gateway-authorized-keys/v1/...`), the secure settings - hosts in the store
(`/api/secure-settings/v1/...`), the admin mode of MCP
(`/api/mcp/v1/admin-mode`), the pool of network keys by id (`/api/network-keys/v1/...`) which sources
are read with and proxied bodies are encrypted with (`network_key:` of an endpoint for its clients, of
a location for its upstream), the ways to sign in with Google (`/api/google-auth/v1/...`), and
`bin/encrypted_call` to send the calls. Body encryption is FlUrl's and my-http-server's: the proxy
has none of its own. Not built yet: the other parameters of the store.

## Two keys

| Key | What it encrypts | Where it lives |
|---|---|---|
| files key | the store on the proxy's disk, and nothing else | nowhere: it is given to `POST /api/initialize` after every start and kept in memory until the process stops |
| network keys - one pool, by their ids | every request and answer that carries secrets. The key `default`: the operator's calls of the encrypted control API, which take it alone. Every key of the pool: the data the proxy reads from services, and the proxied bodies - `network_key` of an endpoint for its clients, of a location for its upstream | in the store: the snapshot `POST /api/initialize` gives, changed over the encrypted API (`/api/network-keys/v1/...`) |

- Every key is 32 random bytes written as standard base64, 44 characters:
  `openssl rand -base64 32`.
- The proxy never writes a key to its settings, a plain file, a log or an answer.
- If the files key is lost, the store is lost too, because nothing else opens it.

## `/api/initialize`

Served on the control port (`global_settings.http_control_port`, `127.0.0.1:8000` by default).

### `GET /api/initialize`

| Answer | |
|---|---|
| `200 True` | `POST /api/initialize` has succeeded since the proxy started. |
| `200 False` | It has not. This is the state after every start until the files key is given. |

The answer is text, exactly `True` or `False`. The call takes no key.

### `POST /api/initialize`

```
curl -X POST --unix-socket /var/run/my-reverse-proxy/control.sock http://localhost/api/initialize \
     -H 'Content-Type: application/json' \
     -d '{"key": "<files key>", "network_keys": [{"id": "default", "key": "<network key>"}, {"id": "orders", "key": "<another network key>"}]}'
```

`network_keys` is optional.

| Answer | |
|---|---|
| `200 Created` | There was no store yet. The proxy created it, encrypted with this key, and saved the snapshot `network_keys` if it was given. |
| `200 Initialized` | The store opened with this key and is now in use. Also the answer when the proxy was already opened with this same key. |
| `400` | `key` or a key of `network_keys` is not base64 of 32 bytes, an id is empty or given twice, a key is given twice, or `network_keys` is an empty list. |
| `401 Invalid Key` | A store exists and this key does not open it, or the proxy is already initialized with another key. Nothing changed. |
| `500` | The store could not be read or written. The message names the file and the reason. |

- Once the store exists, it is the check for the key. The proxy keeps no hash of the key.
- `network_keys` is the snapshot of the pool: a list of `{id, key}` which replaces the whole pool - a key it
  does not list is gone. Without it, the pool stays as it is. `default` is the key of the encrypted control
  API: a snapshot without it leaves that API without a key until `/api/initialize` gives one again.
- Only one initialize runs at a time. Whitespace around a key is ignored.
- The keys travel in plain text, so they are taken only over the control unix socket
  (`global_settings.control_unix_socket`) or over TCP from this host's own loopback, where nobody
  can read them on the way. A request from anywhere else, or one a proxy relayed (it carries
  `X-Forwarded-For`), gets `403`.
- The store is the file `global_settings.secure_store_file` names, `~/.my-reverse-proxy-secure`
  when it names none. In a container it has to be on a volume the proxy can write to. The file is
  `MRPS`, a version byte, a nonce and AES-256-GCM of the protobuf, under a key derived from the
  files key with HKDF-SHA-256; it is written to a file next to it first and then renamed, `0600`.
- Right after a success the urls of `real_time_configurations` are read, and every certificate and
  CA of the settings which has a source and is not loaded is loaded again: what was encrypted opens
  now.

## The store

- Protobuf records, encrypted with the files key, on the proxy's disk. It is not a settings file.
  Nobody edits it by hand: it changes only through its own set of methods.
- Parameters agreed so far:
  - a TLS certificate: an id, the certificate and its private key. An endpoint refers to it by the
    id, the way `ssl_certificate:` does today;
  - a CA for client certificates: an id and the CA certificate. Endpoints that refer to the id
    verify client certificates against it, the way `client_certificate_ca:` does today;
  - the encryption key for Google sessions, which today is the `session_key` of
    `global_settings.connection_settings`;
  - the client secret of a Google login (`g_auth.<id>.client_secret`);
  - the ways to sign in with Google, for MCP servers and web applications - built: the OAuth client of
    Google with its secret, who is let in and for how long, by their ids; an endpoint names one with
    `google_auth: <id>`. See "Google sign-in" below;
  - the secrets of an `oauth:` block for MCP connectors: `client_secret`, `consent_password` and the
    key that signs the tokens. Today a generated signing key is written as plain JSON to
    `~/.my-reverse-proxy-oauth/<id>.json`;
  - API keys (`api_keys:`, sent by clients in `X-Api-Key`);
  - the secret header of `request_with_header_only` (the zone secret);
  - SSH credentials: passwords, passphrases, private keys (today these are files on disk) and the
    pass keys of `/api/SSH/InitPassKey` (today they live in memory only and are lost on restart);
  - the private key of a gateway client - built: a list of private keys by their ids, installed
    with `POST /api/private-keys/v1/set`, generated with `.../generate` (an id which has a key is
    refused), given out with `.../download` - the only answer which carries a private key - removed
    with `.../delete`, listed (public halves only) with `.../list`; a client names one with
    `private_key: <id>` and takes it at every connect. `private_key: <id>` of `gateway_server` names
    the key of the server the same way, taken at every handshake;
  - connections to gateways - built: what an entry of `gateway_clients` says, with the handshake
    signed by a private key of the store, by their ids. See "Gateways" below;
  - the public keys the gateway server lets in - built: by their ids, besides the
    `authorized_keys` files. See "Gateways" below;
  - the pool of network keys - built: a snapshot with `POST /api/initialize`; changed with
    `POST /api/network-keys/v1/set` (or `.../generate`, given out with `.../download`), removed with
    `.../delete`, listed (ids) with `.../list`; `default` encrypts the control API, sources are read
    with all of them, and an endpoint (its clients) or a location (its upstream) names the ones it
    takes with `network_key: <id>`. See "The pool of network keys" below;
  - IP whitelists.
- Everything in the store survives a restart. Today, uploaded certificates and SSH pass keys are
  held in memory only.

## Reading data from services

Two places read sources, and both decrypt: `load_file` (certificates, private keys, CAs and
revocation lists from a file, `http(s)://` or ssh) and the reading of real-time configurations.
Both send `Accept-Encoding: aes128gcm`, and both decrypt with every key of the pool
(`SecureState::read_source`): the default ones and those loaded by id. Each key is tried in turn
(my-http-utils' aes128gcm), and whichever opens the answer, it is read.

- An answer with `Content-Encoding: aes128gcm` has to open with one of the keys. Otherwise the read
  fails, saying whether the proxy has no keys or none of them opens it.
- Anything else is decrypted if one of the keys opens it, and taken as it is if none does. The
  standard says "parse, and decrypt if that fails"; trying the keys first gives the same outcome,
  because AES-GCM never opens data that was not encrypted with the key, and it is one place
  instead of one per parser.
- A real-time answer may carry `ip_white_lists` (ip-whitelister's export). The entries of one id
  are put together from the settings files and every url. An entry that is not an IPv4 address -
  alone, or with its user: `203.0.113.7:ivan@example.com` -, a range of them, a subnet or `*`
  refuses the whole answer. After each read, the lists whose entries changed are put into the live
  configuration, and whose their addresses are is published for the ways to sign in with Google
  which take a list (`ip_white_list`).
- The request says `Accept-Ip-Users: true`: a proxy before 0.4.53 refuses an entry with a user, so
  a service gives them only to one which says so.

## The operator's calls

The methods that change the store, and the one that reads it, take an encrypted body and answer
encrypted, with the network keys. Body encryption is supported by FlUrl and my-http-server: how it
works - the body decrypted before the action runs, a replayed body refused, the answer encrypted -
is in my-http-server's `docs/http-actions/encrypted-requests.md`. What the proxy adds:

- The control port's servers get the network key `default` (`set_body_encryption_keys`): one list for
  its TCP address and its unix socket, replaced whenever `default` changes. No other key of the pool
  opens the control port.
- An action refuses with `415` a body which did not come encrypted, and answers with the key that
  decrypted the request (`HttpResultBuilder::encode(&info.key)`).
- The path of a request is outside its encryption, so the sender writes it inside too: the first line
  of the encrypted body is `POST <path>`, and the JSON (or the YAML) goes after it -
  `POST /api/private-keys/v1/delete\n{"id": "london"}`. A body which names another route than the one
  it came to is refused with `400` (`EncryptedCall::open`), so nobody on the way turns one call into
  another. A client which does not know of the line is served: its body is taken as it is. Only the
  calls which change something and say nothing of it need the line - `gateway-server/v1/delete`, `{}`
  for `secure-settings/v1/set`, `mcp/v1/admin-mode` without `minutes`: `{}` is the body of every list
  as well.
- The operator encrypts the calls with a tool kept in this repository (like `gateway_keygen`). The
  tool reads the key from a local file, so the key never appears in a chat, and sends the body with
  FlUrl's `encrypted(&key)`. It writes the line with the route in the calls of the proxy; the other
  services with the same encryption, which it calls too, get the body as it is.

## Gateways

| Route (encrypted, `POST`) | Body | Answer |
|---|---|---|
| `/api/gateway-server/v1/set` | `{port, private_key?, allowed_ip?, debug?}` | the server as kept; `409` when the port can not be had, or the settings have a gateway server |
| `/api/gateway-server/v1/delete` | `{}` after the line with the route | `{deleted}` |
| `/api/gateway-server/v1/get` | `{}` | `{secure_store, running: {source, listen, public_key, clients}}` |
| `/api/private-keys/v1/generate` | `{id}` | `{id, public_key}`; `409` when the id has a key |
| `/api/private-keys/v1/download` | `{id}` | `{id, private_key, public_key}`: the key in OpenSSH form; `404` when there is none |
| `/api/gateway-connections/v1/set` | `{id, remote_host, private_key, server_public_key?, compress?, connect_timeout?, allow_incoming_forward_connections?, sync_ssl_certificates?, debug?}` | the connection as kept |
| `/api/gateway-connections/v1/delete` | `{id}` | `{id, deleted}` |
| `/api/gateway-connections/v1/list` | `{}` | `{gateway_connections: [{..., connected}]}` |
| `/api/gateway-authorized-keys/v1/set` | `{id, public_key, ip_white_list}` | `{id, public_key, ip_white_list}` |
| `/api/gateway-authorized-keys/v1/delete` | `{id}` | `{id, deleted}` |
| `/api/gateway-authorized-keys/v1/list` | `{}` | `{authorized_keys: [{id, public_key, ip_white_list}]}` |

- The gateway server of the store is `gateway_server` of the settings with no `authorized_keys`
  files - it lets in the keys of the store alone - listening at `0.0.0.0:<port>`. It is started
  when it is set and after every initialize, and stopped when it is removed. Set on another port,
  the new one listens before the one before stops, and a port which can not be had leaves the one
  before untouched; on the same port the one before stops first. While the settings have a
  `gateway_server`, the store's is refused.
- `private_key` of the server is the id of a private key of the store, which has to be there when the
  server is set: the server proves to every client that it holds it, and `server_public_key` of a
  connection is its public half - the client connects to that server and to no other one. The key
  deleted later, the server goes on without one, and the clients which check it do not connect.
- A connection of the store is a gateway client like one of the settings: started when it is set
  and after every initialize, replaced when it is set again (its gateway connection closed and
  opened anew), stopped when it is removed. The private key it names has to be in the store. The id
  of a gateway client of the settings is refused with `409`; ids are what a route names,
  `gateway:<id>->...`, so letters, digits, `-`, `_` and `.`.
- The gateway server checks every handshake against the keys of its `authorized_keys` files and the
  keys of the store as they are at that moment. `authorized_keys` may be left out: the server then
  lets in the store's keys alone - nobody before initialize.
- A key of the store is bound: its id is the gateway name the client comes in under, and its
  `ip_white_list` (at least one entry of `ip_white_lists`: an address, a range, a subnet, `*`) the
  addresses it comes from. Both are checked in the handshake, after the signature and before the
  server answers: a client under another name or from another address fails its handshake. A key
  of a file comes in under any name, from wherever `allowed_ip` lets in.
- Store fields: `gateway_connections` (tag 3), `gateway_authorized_keys` (tag 4) and
  `gateway_server` (tag 5) of the protobuf; an authorized key has its `ip_white_list` as tag 3.

## The pool of network keys

| Route (encrypted, `POST`) | Body | Answer |
|---|---|---|
| `/api/network-keys/v1/set` | `{id, key}` - `key` base64 of 32 bytes | `{id}`; `409` when the pool has this key under another id |
| `/api/network-keys/v1/generate` | `{id}` | `{id}`; `409` when the id has a key |
| `/api/network-keys/v1/download` | `{id}` | `{id, key}`; `404` when there is none |
| `/api/network-keys/v1/delete` | `{id}` | `{id, deleted}`; `409` for `default` |
| `/api/network-keys/v1/list` | `{}` | `{network_keys: [{id}]}` |

- One pool, kept in the store as `network_key_pool` (tag 7): `{id (1), key (2)}`. `/api/initialize`
  gives a snapshot of it; `set` of `default` replaces the key of the control API from the next call
  on, and `delete` of `default` is refused - this API is encrypted with it.
- In memory: every key of the pool in one `BodyEncryptionKeys` of my-http-server
  (`NetworkKeyPool`) - sources and proxied bodies, one replay guard: a body accepted once is a
  replay anywhere - and `default` in the list of the control port (`NetworkKeys`).
- A key is kept under one id: the key which opens a body names the id, and an endpoint takes the
  body only when that id is one of its own - a body of another key is refused as one no key opens.
- The control port decrypts with `default` alone: a client holding another key calls the endpoints
  which name it, and nothing of the proxy itself. `download` is the only answer which
  carries a key; MCP has no tool for them.
- Sources are read with every key of the pool (see "Reading data from services").
- `network_key: <id>` (or a list of ids) of an endpoint is the key of its client side, of a location
  the key of its upstream side: `src/encrypted_location.rs`, README "Network keys by id and
  locations". Opening a body and the replay check are my-http-server's
  `BodyEncryptionKeys::open_request_body`.

## Google sign-in

| Route (encrypted, `POST`) | Body | Answer |
|---|---|---|
| `/api/google-auth/v1/set` | `{id, client_id, client_secret?, emails?, domains?, same_ip_session_expiration, other_ip_session_expiration, whitelist?: [{email, ip}], ip_white_list?}` | what is kept, without the secret; `409` when `g_auth` of the settings has the id |
| `/api/google-auth/v1/delete` | `{id}` | `{id, deleted}` |
| `/api/google-auth/v1/list` | `{}` | `{google_auth: [...]}`, without the secrets |

- Kept in the store as `google_auths` (tag 9). `client_secret` left out - the one which is kept for this
  `client_id` stays; it is in no answer.
- The same over MCP in admin mode: `set_google_auth`, `delete_google_auth`, `get_google_auths` (the last
  one also for the addresses of the admin-read-mode-ip-whitelist). A secret given there goes through the
  conversation of the agent; it does not get to the log, even when the call is refused.
- Who is signed in now, and from which address and country: the admin ui, `signed_in_users` of
  `GET /api/configuration/Current`, and `get_signed_in_users` over MCP - in admin mode, or from an address
  of the admin-read-mode-ip-whitelist.
- Who has signed in is kept in a file next to the store, `<store>.sessions`: `MRPG`, a version byte, a
  nonce and AES-256-GCM of the protobuf, under a key derived from the files key with HKDF-SHA-256 - with
  an info of its own, so neither file opens as the other. It is read by the initialize which opens the
  store, and written at every sign-in.
- What it does, and who is let in: [google-sessions.md](google-sessions.md).

## Secure settings

| Route (encrypted, `POST`) | Body | Answer |
|---|---|---|
| `/api/secure-settings/v1/get` | `{}` | the document, YAML text - nothing when there is none |
| `/api/secure-settings/v1/set` | the whole document, YAML; blank - remove it | `{bytes_kept}` |

- One YAML document of the schema of the settings file - hosts with their endpoints and locations,
  variables, lists - kept in the store (`settings_yaml`, tag 6), set and read as a whole.
- Merged with the settings files like the dynamic settings file, after it
  (`SettingsCompiled::load_settings`): a host of the document replaces one of the files with the
  same id; the variables of every file and of the document are one set.
- `set` compiles the settings with the document first (`load_settings_with_secure`) - a document
  which is not settings YAML, or with which they do not compile, is refused with `400` and nothing
  is kept, the error quoting nothing of it - then keeps it. Like the dynamic settings file, it is
  applied by a reload: the MCP tool `reload_settings`, in admin mode. The initialize which opens the
  store applies the settings with the document, as the files are applied at the start.
- Over MCP: `set_secure_settings` (admin mode) keeps the document the same way;
  `get_secure_settings` reads it in admin mode, or from an address of the
  admin-read-mode-ip-whitelist (see below). `get_settings` and `get_applied_settings` show the hosts
  of the document - marked at the load, `SettingsCompiled::secure_host_ids` - with their names and
  errors on the same terms; to anybody else they are left out (`hidden_secure_hosts`). The admin ui
  is not gated.

## MCP admin mode

- `POST /api/mcp/v1/admin-mode`, encrypted, `{"minutes": N, "ip": "..."}`: open for N minutes from
  now, 60 at most, in place of the time and the address it had; 0 closes it, from any address;
  without `minutes` - 10, when the call names its route. Answer `{open, seconds_left, ip, country}`.
  It is closed after every start, and no MCP tool opens it.
- `POST /api/mcp/v1/admin-mode/get`, encrypted, `{}`: changes nothing; answer `{open, seconds_left,
  ip, country, your_ip, your_country, open_for_you}` - the address the admin commands of MCP are
  taken from, and the address of this call as the proxy sees it.
- It is open for the address `ip` of the call, which is inside the encryption. Without `ip`, for the
  address the call came from: the first entry of its `X-Forwarded-For`
  when it is an address, from any peer - the call is encrypted, its sender holds a network key - the
  peer address otherwise. The header is outside the encryption: over a way somebody else may stand
  on, give `ip`. An MCP request, signed by nothing, comes from the first entry of
  `X-Forwarded-For` only when it comes from this host - the loopback or the unix socket, one as the
  other, over which the proxy relays it after its own rules and writes the header itself:
  `<client>`, or `<client>, <Cloudflare server>` - from its peer address otherwise. The unix socket
  and the loopback with no address in the header are `this host`. A middleware in front of MCP writes down where the
  requests of each MCP session come from (`McpSessionCallers`), and a tool which needs admin mode
  runs only for a session which has come from that address alone.
- While it is open, the MCP tools which change the proxy work: `set_dynamic_settings`,
  `reload_settings`, `init_ssl_certificate`, `init_client_certificate_ca`,
  `generate_private_key`, `set_gateway_connection`, `delete_gateway_connection`,
  `set_gateway_authorized_key`, `delete_gateway_authorized_key`, `set_google_auth`,
  `delete_google_auth`, `set_secure_settings`, `set_admin_read_mode_ip_whitelist`. Closed, they
  answer that it is closed and how it is opened.
- The admin-read-mode-ip-whitelist (`admin_read_mode_ip_whitelist`, tag 8: IPv4 addresses, ranges,
  subnets, never `*`): the addresses from which a session reads everything admin mode guards, with
  no admin mode, and writes nothing - the tools which read what admin mode guards
  (`get_dynamic_settings`, `get_secure_settings`, `get_google_auths`, `get_signed_in_users`,
  `get_admin_read_mode_ip_whitelist`, and the hosts of the secure settings in `get_settings` /
  `get_applied_settings`) take admin mode or that list
  (`admin_read_is_open_for`); set with `set_admin_read_mode_ip_whitelist` in admin mode only. A
  session of this host or of several addresses is never in it.
- Reading anything else is never gated - `get_mcp_admin_mode`, `get_public_key`,
  `get_gateway_connections`, `get_gateway_authorized_keys`. No MCP tool gives a private key.
- It is of `/mcp`: the admin ui and the plain routes of `/api` - reloads, uploads of certificates -
  are the operator's, and work without it.

## Until initialize

Endpoints that do not depend on the store work as usual. An endpoint that needs a parameter from
the store serves nobody until initialize, the way an endpoint waiting for a manually uploaded
certificate does today.
