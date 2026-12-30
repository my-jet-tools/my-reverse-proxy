# Running

```sh
cargo build --release
./target/release/my-reverse-proxy
```

The process takes no command-line arguments: it reads `$HOME/.my-reverse-proxy` (see below), so a second
instance on the same machine is started by pointing `HOME` somewhere else:

```sh
HOME=/srv/proxy-b ./target/release/my-reverse-proxy
```

The Windows build has a command line - `--settings`, and `--install`, `--start`, `--uninstall` for running as a
Windows service; see "Running on Windows" at the end of this file. Linux and macOS have none of it.

On a settings-level error it refuses to start and prints the reason; a per-endpoint problem is reported through
the API instead (see "How a failure is reported").

On Windows, see "Running on Windows" at the end of this file.

# Configuration Example

File should be at `~/.my-reverse-proxy` location with yaml format:

```yaml
global_settings:
  http_control_port: 9000 # admin ui, REST API (/api/...), Swagger (/swagger) and MCP (/mcp) are
                          # served HERE - never on the ports under `hosts:`. A bare port is served on
                          # 127.0.0.1; the whole address opens it up: 0.0.0.0:9000, "[::]:9000".
                          # Absent = 127.0.0.1:8000 (see "Certificates provided at runtime")
  http_control_hosts: [proxy1.example.com] # Optional: names it is reached under besides its address, `localhost`, a name with no dot and the hosts below which lead to it
  control_unix_socket: /var/run/my-reverse-proxy/control.sock # the same, on a unix socket too
  connection_settings:
    buffer_size: 512Kb # Buffer, which is allocated twice (read/write) per connection to pass traffic by
    connect_to_remote_timeout: 5000 # ms — timeout to connect to remote host (type: tcp endpoints)
    session_key: # what Google sign-ins are sealed with: 16 characters or more, better `openssl rand -base64 32`. Without it the key is random, and everybody signs in again after a restart
  show_error_description_on_error_page: false # Optional: the error behind a 4xx/5xx page of the proxy, on the page - for the debug_ip sources only; everybody else gets the title alone
  default_h2_livness_url: /health # Optional: HTTP path used by the h2 upstream pool supervisor as an active liveness probe (see "HTTP/2 upstream pool" section)
  debug_ip: 10.0.0.5 # Optional: source ip (or a list of them) shown a detailed page instead of a bare 400 (see "Debug ip" section)
  ssh_known_hosts: ~/.ssh/known_hosts # the keys of ssh servers are checked against this file; without it any key is taken (see "Settings up SSH tunnels")
  
hosts:
  localhost:8000:
    endpoint:
      type: https
      ssl_certificate: my_ssl_cert  
      client_certificate_ca: ca_id

    locations:
    - type: http
      proxy_pass_to: ssh:username@ssh_host:22->remote_host:5123      

  localhost:8001:
    endpoint:
      type: http
    locations:      
    - type: http
      proxy_pass_to: http://remote_host:5123

  localhost:8002:
    endpoint:
      type: tcp  
    locations:        
    - proxy_pass_to: 10.0.0.5:5123    

  localhost:8003:
    endpoint:
      type: tcp
    locations:      
    - proxy_pass_to: ssh:username@ssh_host:22->10.0.0.5:5123    

  8005:
    endpoint:
      type: http2  

    locations:       
    - path: /service1
      type: http2          
      proxy_pass_to: ${my_ssh_config}->remote_host:5123
    - path: /service2
      type: http2     
      proxy_pass_to: http://remote_host:5123  

ssl_certificates:
  - id: my_ssl_cert
    certificate: ~/certs/cert.cer
    private_key: ~/certs/cert.key  

client_certificate_ca:
  - id: ca_id
    ca: ~/certs/ca.cer  
    revocation_list: ~/certs/revocation_list.crl  # an X.509 CRL in PEM, or a YAML array of the
                                                  # revoked serials: `- 5`, `[]` when none

  # The `ca:` source is optional: an entry without it means the certificate is uploaded at
  # runtime - see "Certificates provided at runtime". Everything ELSE about the ca (its
  # revocation list, `unlimited_expiration`) is always taken from this entry, so an endpoint may
  # only reference an id declared here.
  - id: uploaded_ca
    unlimited_expiration: true   # accept client certificates whose validity dates have passed


variables:
  my_ssh_config: ssh:user@10.12.13.14:22
```

A key the proxy does not know refuses the settings: one with a typo in it (`whitelisted_ips`), or one in a
place where it is not looked for (`allowed_users` of an endpoint template). Left out without a word, a guard
with a typo in its name would guard nothing. At start-up the proxy says which key it is and where, and does not
run; a reload leaves what is served as it is.

## Reaching a remote resource by ip (no A record needed)

Several settings point at a resource the proxy loads: a local path, `ssh:user@host:port->/path`, an
`http://` / `https://` url it downloads, or a service on a unix socket of the host (`http+unix://`, see "A
service on a unix socket of this host" below).

| Setting | What is loaded |
| --- | --- |
| `ssl_certificates` → `certificate:`, `private_key:` | the TLS certificate and its private key |
| `client_certificate_ca` → `ca:`, `revocation_list:` | the client ca and its revocation list |
| `ssh` → `private_key_file:` | the key for ssh connections (the gateway reads it only from a local file) |
| `type: static` location → `body:` | the response body |

A url addressed by a domain only works once the domain resolves: someone has to create an A record at the
registrar (or in the DNS zone) and keep it pointed at the right server. When you already know the server's
ip, write the domain first and the ip after an `@`. Taking the service that issues certificates as the
example:

```yaml
ssl_certificates:
  - id: my_ssl_cert
    # the usual form - needs an A record for certs.example.com:
    #   https://certs.example.com:8005/api/certificates/v1/certificate?domain=x-fine.online
    certificate: https://certs.example.com@12.3.3.2:8005/api/certificates/v1/certificate?domain=x-fine.online
    private_key: https://certs.example.com@12.3.3.2:8005/api/certificates/v1/private-key?domain=x-fine.online
```

No A record is needed at all: the proxy connects to `12.3.3.2:8005` directly and never asks DNS about
`certs.example.com`. Everything else works as if the domain had been resolved:

- the TLS handshake presents `certs.example.com` as the server name (SNI), so a server that holds several
  certificates picks the right one;
- the server certificate is verified against `certs.example.com` - an ip that answers with a certificate for
  another name is refused, so pinning the ip does not weaken TLS;
- the request carries `Host: certs.example.com:8005`, so the server routes it exactly as a request made by
  the domain.

The same form reaches a server that the domain's public A record does not point to - for example an internal
instance serving the same name.

Both parts can come from variables, like any other value in the settings:

```yaml
variables:
  certs_domain: certs.example.com
  certs_ip: 12.3.3.2

ssl_certificates:
  - id: my_ssl_cert
    private_key: https://${certs_domain}@${certs_ip}:8005/api/certificates/v1/private-key?domain=x-fine.online
```

Only `${lower_case}` names are substituted in a source - from `variables:`, then from the environment. An
`${UPPER_CASE}` name is reserved for the system variables resolved per request and is not substituted here.

The part after `@` must be an ip, optionally with a port (IPv6 in brackets: `[addr]` or `[addr]:port`); a
name there is refused, not resolved. The part before `@` is the bare domain - the port always goes after the
ip. A malformed url is reported the same way as an unreachable source. The form applies to the resources in the table above when they are fetched directly - not
behind `ssh:...->`, and not to `proxy_pass_to`, whose upstreams are connected to by a different path.

### A service on a unix socket of this host

The same settings read a service which listens on a unix socket of the host - certbot-api or ca-api in
`/root/system-sockets`, the way the services of one host are wired: the socket file, then after a `:` the path
and the query of the request, the form a service takes its `SETTINGS_URL` in:

```yaml
ssl_certificates:
  - id: my_ssl_cert
    certificate: http+unix:///root/system-sockets/certbot.http-sock:/api/certificates/v1/certificate?domain=x-fine.online
    private_key: http+unix:///root/system-sockets/certbot.http-sock:/api/certificates/v1/private-key?domain=x-fine.online
```

- `unix://` and `unix+http://` are read the same way; after the scheme the path is absolute however many
  slashes are written (`http+unix://root/...` is `/root/...`).
- The request is the one an `http://` source gets - a `GET` with `Accept-Encoding: aes128gcm` - and an
  encrypted answer opens with the network keys the same way.
- It works for every resource of the table above (the gateway still reads its ssh key from a local file
  only), and for `real_time_configurations.urls`.
- A unix socket is a file of this host: one behind `ssh:...->` is refused. There are no unix sockets on
  Windows.

A url behind `ssh:...->` can only be an `http://` one: what goes through an ssh tunnel goes as it is, without
TLS, and a private key would come in clear from the host of the url to the ssh host. An `https://` one is
refused.

## More names for one host (`additional_hosts`)

A host can have more names. A request for any of them is served by the host's configuration - the same
endpoint, the same locations, the same rules:

```yaml
hosts:
  example.com:443:
    additional_hosts:
    - www.example.com          # served on the port of the host: www.example.com:443
    - ${env}.example.com       # variables are substituted, as anywhere in a host
    - api.example.com:443      # the port may be written, and is the port of the host
    endpoint:
      type: https2
      ssl_certificate: wildcard_cert   # one certificate for all of them: it is to cover every name
    locations:
    - proxy_pass_to: http://10.0.0.5:8080
```

- A name is not a host of its own: it is the host's endpoint under another name. Nothing is compiled for it,
  and its requests go over the very upstream connections of the host. A request is routed to it by its
  SNI/`Host` as to the host itself.
- Logs, the connection count, the `debug` flag and the per-domain RPS are kept per name.
- A name is served on the port of its host only: a `domain:port` with another port is ignored.
- **An entry which can not be served is ignored, and the rest of the settings is loaded.** It is listed with
  the configuration errors under the host whose list has it: an entry on another port, one which is not a
  domain name (`*.example.com` is not one: a name is matched as it is written), one with a variable which is
  not there, one which is in the list twice, one which is the id of a host - a key of `hosts` always wins.
  A host without a domain name (a port alone, a unix socket) and `type: tcp` can not have names: their
  entries are ignored the same way.
- **A name is served by one host only.** A name in the lists of two hosts - in any files, letter case aside -
  is ignored by both: the order the files are read in decides nothing. A host written as a key again in
  another file replaces the one before, as it always has, and the names of that one go with it.
- A host without a name (`8000`) next to hosts with names on one port serves only what no other host or name
  of the port is named for: a request for a name always goes to the host which has it.
- `POST /api/configuration/ReloadEndpoint` with the host or any of its names reloads the host with all its
  names, and stops serving the ones its list does not have any more. A name which moved to another host - or
  became a host of its own - takes that host into the reload as well.
- `get_settings` / `get_applied_settings` (MCP) list each name as a host, with `additional_host_of` naming
  its host.
- The names can also be given by a url, while the configuration stays in the settings files: see
  `additional_hosts:` in "Real-time configurations".

## Real-time configurations

More hosts, api keys and ip lists can be read from urls, on a timer, next to what the settings files have:

```yaml
real_time_configurations:
  refresh_interval: 10000   # ms, optional, default 10000, at least 1000 - one for all the urls
  request_timeout: 10000    # ms, optional, default 10000 - a request and its whole answer
  urls:                     # variables are substituted, as in any source
  - https://config.internal/proxy/hosts?env=${env}
  - https://keys.internal/proxy/api-keys
```

This was `dynamic_hosts:` with one `url:` before. Settings which still have `dynamic_hosts:` are refused, with a
word on the new name.

Each url answers in YAML, read by the same parser as the settings files, with four sections - any of them may
be left out - and nothing else:

```yaml
hosts:                                  # hosts with a configuration of their own, written as in a settings file
  tenant1.example.com:443:
    endpoint:
      type: https2
      ssl_certificate: wildcard_cert    # declared in the settings files, or uploaded at runtime
    locations:
    - proxy_pass_to: http://10.0.0.5:8080

additional_hosts:                       # more names for a host which is there already
  example.com:443:                      # a host of the settings files - or of `hosts` of any of the urls
  - tenant2.example.com                 # served on its port: tenant2.example.com:443
  - tenant3.example.com:443

api_keys:                               # more keys for the sets of `api_keys:` - see "API keys"
  mcp_clients:
  - tenant7-issued-key

ip_white_lists:                         # more entries for the lists of `ip_white_lists:` - see "IP Whitelisting"
  office:                               # what ip-whitelister's `GET /api/export` answers with
  - 198.51.100.4
  - 203.0.113.7:ivan@gmail.com          # an address with its user
  - 10.0.1.1-10.0.1.9
```

`additional_hosts:` is what makes it possible to keep the configuration in the settings files and have a url
give only the list of names it is served under - as if they were written in `additional_hosts` of that host
(see the section above). A name of a host names that host.

- **The urls are read together, each on its own.** Every `refresh_interval` all of them are read at once: one
  which is down or slow does not hold up the others.
- **A host two urls give is served as the one lower in the list gives it.** The urls are gone through from the
  top, and the one below writes over the one above - the host with its names. Nothing is told about the host
  which is written over. The same goes for a name two urls give.
- **The keys of one id are put together** from the settings files and from every url: see "API keys". A url's
  keys are taken as it writes them - no variable is put into them. A set under the id `none`, an empty key, or
  a key with `${` in it refuses the whole answer of that url.
- **The entries of one ip list are put together** from the settings files and from every url, each once. An
  entry which is not an IPv4 address - alone, or with its user -, a `from-to` range of them, a subnet
  (`10.0.0.0/24`) or `*` refuses the whole answer of that url. The proxy asks with `Accept-Ip-Users: true`, which
  says that it reads the users: one before 0.4.53 does not, and is to be given the addresses alone.
  A list no settings file declares and no url gives any more is gone: an endpoint naming it lets nobody in.
- **An answer may be encrypted** with a network key (`Content-Encoding: aes128gcm`, RFC 8188): the proxy tries
  its keys on it - see "Initialize: the files key and the network keys" below, and
  [docs/encrypted-service-data.md](docs/encrypted-service-data.md) for what a service does to answer that way.
- **Each read of a url replaces what it gave the read before.** A host or a key the url does not give any more
  is no longer served. `hosts: {}` (or `additional_hosts: {}`, `api_keys: {}`) means it gives none.
- **A blank answer changes nothing.** A `2xx` - `204` included - whose body is empty, or nothing but spaces and
  line breaks, says nothing: what the url gave before stays served, and nothing is printed. It is not a
  failure.
- **Only the ports whose dynamic hosts or names changed are touched.** Such a port keeps what it serves of the
  settings files, and each dynamic host which did not change - its very endpoint, and its upstream connections
  with it. A dynamic host which changed is compiled anew; the names of the urls are put next to their hosts
  anew, and nothing is compiled for them: a read which changes only names changes only names - and one which
  changes only keys changes only keys. The settings files are not read again. A connection that is already
  open picks up the change on its next request, and a new connection sees it right away. A dynamic host can
  be on a port of its own: that port's listener is started, and stopped once it has no hosts left. A read that
  gives the same as the read before changes nothing.
- **A failed read changes nothing of that url** - but its ip lists, after five. If a url does not answer,
  answers with anything but `2xx`, or with something that is not a real-time configuration - one with a key
  the proxy does not know is not, as a settings file with one is not settings -, what it gave
  before - hosts and keys - stays served. The failure is printed once, and so is the url coming back.
- **Five failed reads in a row empty the ip lists of that url.** They stay declared, and let nobody in, until
  the url answers again: a whitelist is not served for ever from a source which is gone. Its hosts and keys
  stay. A read which does not fail - a blank answer too - starts the count again.
- **A host of the settings files is never replaced**, by any of the urls. A dynamic host with the same id
  (letter case aside) is refused. So is a `type: tcp` dynamic host on a port that already has hosts, and an
  http host on a port of a `type: tcp` endpoint. A dynamic host that can not be compiled (a
  `client_certificate_ca` that is not declared, a missing variable, a wrong type, an `auth_header`) is refused
  on its own, and the rest are served. Every refusal is printed. The reason is also listed with the
  configuration errors, under the host's id. A refusal for an id the settings files have is the exception: it
  is listed in `real_time_configurations.refused_hosts` instead, so it is not mistaken for that host's own
  error.
- **Each name - of `additional_hosts:`, or of a host of `hosts:` - is taken on its own.** One which another
  host or name has already, which is on another port, is not a domain name, or has a variable which is not
  there, is refused, and the rest of the list is served: one wrong entry does not take a long list down. If
  the host they are listed for is not there, or is refused itself, they are refused with it. Each is listed in
  the configuration errors under the name - or under the entry as it is written, if that is not a name.
- **A name is served by the endpoint its host is served by now.** After `ReloadEndpoint` of a host, its names
  - those of the urls as well - are served by its new endpoint, and so is a name a url gives later.
  `ReloadEndpoint` and a reload of a port also update the settings a read of the urls is checked against: a
  host `ReloadEndpoint` adds can be given names by a url right away.
- **An `ssl_certificate` id no settings file declares is not a refusal.** The host is served, and its TLS
  handshakes are cut until a certificate is uploaded under that id - see "Certificates provided at runtime".
  An uploaded certificate is held in memory only: after a restart it is to be uploaded again.
- **A reload of the settings keeps what the urls gave** and reads them right away, so a changed list takes
  effect immediately. A url taken out of the list gives nothing any more; one put into it gives nothing until
  it is read.
- `real_time_configurations` can be declared in one settings file only. `get_settings` /
  `get_applied_settings` (MCP) mark each host `dynamic`, and list each url with whether it has answered and
  its last read error, the refused hosts, and every set of keys with how many keys it has.
  `GET /api/configuration/Current` (the admin ui) lists in `remote_ip_lists` the ids of `ip_lists` a url gives.

Use `https://`: whoever can answer for a url decides where traffic for the hosts it names goes, and who gets
through what its keys guard.

## Initialize: the files key and the network keys

Two keys, each 32 random bytes in base64 (`openssl rand -base64 32`), each with one job:

- the **files key** encrypts the secure store on the proxy's disk and nothing else. The proxy writes it nowhere:
  it is given after every start and kept in memory until the process stops;
- the **network keys** encrypt every packet of the standard. They are one pool, by their ids, kept in the secure
  store: initialize gives a snapshot of it, and the encrypted control API changes it
  ([network keys by id](#network-keys-by-id-and-locations)). The key `default` encrypts the calls of the
  encrypted control API, sources are read with every key of the pool, and a location names any of them with
  `network_key:`.

The keys go in plain text, so `POST /api/initialize` is taken only over the control unix socket
(`global_settings.control_unix_socket`) or over TCP from the host's own loopback:

```sh
S=/var/run/my-reverse-proxy/control.sock
curl --unix-socket $S http://localhost/api/initialize      # True / False
curl --unix-socket $S -X POST http://localhost/api/initialize \
     -H 'Content-Type: application/json' \
     -d '{"key": "<files key>", "network_keys": [{"id": "default", "key": "<network key>"}, {"id": "orders", "key": "<network key>"}]}'
```

| Answer | |
|---|---|
| `200 Created` | There was no store: it is created, encrypted with this key. |
| `200 Initialized` | The store opened with this key - or it already was, with this same key. |
| `400` | A key is not base64 of 32 bytes, an id or a key is given twice, `network_keys` is an empty list, or the body is not this JSON. |
| `401 Invalid Key` | The store is there and this key does not open it, or the proxy is initialized with another key. |
| `403` | The request came over the network, or through a proxy (`X-Forwarded-For`): the keys go over the control unix socket or the loopback. |
| `500` | The store can not be read or written - the message names the file. |

- `network_keys` is optional: the snapshot of the pool, `{id, key}` each. Given, it replaces the whole pool - a
  key it does not list is gone; without it, the pool stays as the store keeps it. The store is the check for the
  files key: no hash of it is kept anywhere.
- The store is `~/.my-reverse-proxy-secure`, or the file `global_settings.secure_store_file` names. In a
  container, put it on a volume the proxy can write to.
- **What is read with the network keys:** the answers of the urls of `real_time_configurations`, and every
  certificate, private key, CA and revocation list loaded from a source - a file, `http(s)://`, over ssh. An
  answer with `Content-Encoding: aes128gcm` has to open with one of the keys; anything else is decrypted if a
  key opens it and read as it is if none does. The proxy asks with `Accept-Encoding: aes128gcm`. Every key of
  the pool is tried: whichever opens it, it is read.
- **Encrypted calls to the control port:** body encryption is supported by FlUrl and my-http-server - how it
  works is in my-http-server's `docs/http-actions/encrypted-requests.md`. The control port decrypts with the
  network key `default` alone, and a replayed body is refused.
- **Until initialize** nothing encrypted can be read: a certificate or CA from an encrypted source is not
  loaded, so its endpoints cut their TLS handshakes, and an encrypted real-time answer is a failed read (what
  the url gave before stays). Right after initialize the urls are read and every certificate and CA which is
  not loaded is loaded from its source again.

## Network keys by id and locations

The network keys are one pool, by their ids: the snapshot `/api/initialize` gives, changed over the encrypted API
of the control port - the calls encrypted with the key `default`, as the other calls of the store are
(`bin/encrypted_call`):

| Route (encrypted, `POST`) | Body | Answer |
|---|---|---|
| `/api/network-keys/v1/set` | `{"id": "orders-clients", "key": "<openssl rand -base64 32>"}` | `{id}`; `409` when the pool has this key under another id |
| `/api/network-keys/v1/generate` | `{id}` | `{id}`; `409` when the id has a key |
| `/api/network-keys/v1/download` | `{id}` | `{id, key}`: the only answer which carries one; `404` when there is none |
| `/api/network-keys/v1/delete` | `{id}` | `{id, deleted}`; `409` for `default` |
| `/api/network-keys/v1/list` | `{}` | `{network_keys: [{id}]}` |

`set` of `default` replaces the key of this API from the next call on; `default` is not deleted here - the API
would take no call after. The pool is used three ways:

- **the control API:** its calls are encrypted with the key `default` - no other key opens it;
- **reading sources:** every key of the pool is tried - whichever opens an answer of ip-whitelister, a
  real-time configuration or a certificate, it is read;
- **proxy-pass:** two sides, each with keys of its own, named with `network_key:` - any key of the pool,
  `default` too:
  - **the endpoint** - the client side: the key the clients outside hold. A request body comes encrypted with it
    and is decrypted; every answer with a body goes back encrypted with it.
  - **the location** - the upstream side: the key the service at the other end holds. The request body goes to
    it encrypted - with the clock the client sent its body at, or the proxy's own - and its encrypted answer is
    decrypted.

  The two are independent: a client does not care what is behind the endpoint, and each location speaks the key
  of its own service. The scheme is my-http-server's and FlUrl's: a client encrypts with `encrypted(&key)`, a
  service answers with `encode(&key)`.

```yaml
hosts:
  orders.example.com:443:
    endpoint:
      type: https
      ssl_certificate: orders
      network_key: clients               # the clients outside; a list while a key is rotated
    locations:
    - path: /api/
      proxy_pass_to: http://orders:8080  # a service with no key: it gets plain HTTP
    - path: /billing/
      proxy_pass_to: http://billing:8080
      network_key: billing               # the key of the billing service
```

| The client side (endpoint) | The upstream side (location) | The body of the request | The answer |
|---|---|---|---|
| a key | none | decrypted, goes upstream plain | encrypted for the client |
| none | a key | encrypted for the upstream (the proxy's clock) | decrypted, goes to the client plain |
| a key | another key | decrypted, encrypted again for the upstream with the client's clock | decrypted, encrypted again for the client |
| the same keys | the same keys | as it is | as it is: nothing is decrypted to be encrypted again |
| none | none | as it is | as it is |

- **The client side** takes a body encrypted with its keys only: a plain one is `415` (with `Accept-Encoding:
  aes128gcm`), one which no key of the endpoint opens - damaged, or encrypted with another key - `400`, a replay
  `403`: the sender's clock more than 10 s off the proxy's, or a body accepted already. These are
  my-http-server's own checks and texts (`BodyEncryptionKeys::open_request_body`). All the keys of the pool share
  one replay guard. Every answer with a body goes back encrypted - with the key which opened the request, or the
  first of the endpoint for a request with no body: `Content-Encoding: ..., aes128gcm`, `Cache-Control: no-store`
  unless the answer has one. What the proxy answers itself - a static or a files location - too.
- **The upstream side** encrypts the body with the first key of the location the pool has, and opens an answer
  which says it is encrypted (`Content-Encoding: ...aes128gcm`) with any key of the location; a plain answer goes
  on as it is. Decrypted for a client side with no key, the answer goes without a word of the encryption.
- A side none of whose keys the pool has - before initialize, or before the key is loaded - answers `503`. The
  client is not told which key.
- A compression applied before the encryption stays: `gzip, aes128gcm` goes upstream as `gzip`.
- Bodies are held whole where they are decrypted or encrypted - the encryption is of one buffer: a request body
  within `max_buffered_request_body` and `max_request_body` (`413` above them), an answer within
  `max_buffered_request_body` (`502` above it). `Expect: 100-continue` is answered by the proxy, which takes the
  body itself. An empty answer, one to a `HEAD`, a `204` or a `304` goes as it is; so does an answer the upstream
  encrypted itself when the location has no key.
- A WebSocket is not passed on (`400`) where a side has keys: its frames are neither decrypted nor encrypted.
- Refused at load time: a key on an `mcp` / `mcp-h2`, `static`, `drop` or files location (no upstream gets a
  body); a key on an endpoint with an `mcp` / `mcp-h2` location (every answer is encrypted whole, and those
  stream); a key on a `type: tcp` or `type: mcp` endpoint or any location of one (no HTTP layer).
- A client which encrypts a body itself for an endpoint with no key: the body and its answer pass as they are.
- The control port takes the key `default` alone: a client with another key calls the endpoints which name it,
  and nothing of the proxy itself.

## Certificates provided at runtime

A TLS server certificate and a client-certificate CA can both be **delivered while the proxy is running**,
from the admin ui or over the API, instead of being read from a file next to the configuration.

Everything below is served on the **control port** (`global_settings.http_control_port`, `9000` in these
examples) - the admin ui, `/api/...`, `/swagger` and `/mcp`. The ports under `hosts:` never serve it.

Nothing on the control port asks for a login, so by default it is the host's own: `127.0.0.1:8000`, and a bare
port is served on `127.0.0.1` as well. To reach it from anywhere else - from outside a Docker container, say -
give `http_control_port` the whole address:

```yaml
global_settings:
  http_control_port: 0.0.0.0:9000   # every IPv4 address; an IPv6 one in quotes: "[::]:9000"
```

`http_control_ip` is the other way of saying it - the address for a bare port:

```yaml
global_settings:
  http_control_port: 9000
  http_control_ip: 0.0.0.0          # an IPv6 address in quotes: "::"
```

A value which is neither a port nor an address with a port, an `http_control_ip` that is not an ip address, and an
address given in both settings fail the settings load, the same way a wrong `debug_ip` does - the port does not
end up on an address nobody meant. The address is bound at startup: a change takes effect after a restart.

The browser of whoever runs the proxy reaches the control port too, and so could a page of any site it opens.
So the control port answers only under a name which nobody outside can point at it, and only to pages of its
own; anything else gets `403`:

- by an address (`127.0.0.1:9000`), by a name with no dot (`localhost`, the name of a container), by a name of
  `.localhost`, `.local`, `.internal` or `.home.arpa`;
- by the name of a host of `hosts:` with a location which leads to the control port - the usual way to open it
  to the operator: the endpoint in front has the guards. The names of `additional_hosts` are not among them;
- through a [gateway](#gateway), by any name: the proxy on the other end serves it under a name of its own, and
  the endpoint there has the guards;
- by any other name - the control port reached at `proxy1.example.com:9000`, or through a front which is not this
  proxy - only when the settings have it:

  ```yaml
  global_settings:
    http_control_hosts:
    - proxy1.example.com     # no scheme, no port; `*` - any name
  ```

- a request with an `Origin` has to be of a page the control port served itself, or of a page of a host of
  `http_control_hosts`. A client which is not a browser sends none.

`http_control_hosts` is read at startup, as the address is.

A request to a [`dynamic`](#dynamic-proxy) location does not get there either: it reaches the control port - it
is on the same host, `127.0.0.1` for it too - only when `allowed_hosts` of that location names it with its port:
`127.0.0.1:9000`.

The control port can be served on a unix socket as well - the same admin ui, `/api`, `/swagger` and `/mcp`:

```yaml
global_settings:
  control_unix_socket: ~/sockets/my-reverse-proxy-control.sock   # `control-unix-socket` is read too
```

`~` is expanded. A file left at the path by a run before is removed when the socket is bound, at startup. The
TCP control port is served as before. Only processes that can reach the socket file can connect - in Docker,
mount its folder into the containers that call the control port. Whoever gets to the socket has the right to it:
neither `Host` nor `Origin` is looked at there. So a location of `hosts:` which leads to the socket opens the
control port to everyone its endpoint lets in. Unix sockets are not supported on Windows: there the setting fails
the settings load.

### 1. Declare it

```yaml
ssl_certificates:
  - id: my_ssl_cert          # no `certificate:` / `private_key:` -> uploaded at runtime
                             # (specifying only one of the two is an error)

client_certificate_ca:
  - id: partner_ca           # no `ca:` -> uploaded at runtime
    revocation_list: ~/certs/partners.crl   # optional; may be given even when the ca itself is
                                            # uploaded - it is read during an upload that sends no
                                            # `crl`, and kept refreshed from this file afterwards
    unlimited_expiration: false             # optional, see "How a client certificate is verified"

hosts:
  "partners.example.com:443":
    endpoint:
      type: https
      ssl_certificate: my_ssl_cert
      client_certificate_ca: partner_ca     # must be an id declared above
    locations:
      - proxy_pass_to: http://10.0.0.5:5123
```

The two certificate kinds differ in one important way: **a `client_certificate_ca` id must be declared**,
because its `unlimited_expiration` and its `revocation_list:` are read from that entry, while an
`ssl_certificate:` id may be referenced by an endpoint with no `ssl_certificates:` entry at all (declare one
only to give it a source).

| Configuration | Result |
| --- | --- |
| `client_certificate_ca` id on an endpoint, not declared in the `client_certificate_ca` section | **host** fails to compile |
| `client_certificate_ca` on a `type: http` / `http2` / `tcp` endpoint, or on its template | **host** fails to compile - there is no TLS handshake of its own to present a client certificate in |
| the same `id` twice in `ssl_certificates` or `client_certificate_ca` | the **settings load** fails - the duplicate would be silently ignored |
| `ssl_certificate` id on an endpoint, not declared in the `ssl_certificates` section | fine - the endpoint listens and reports `ssl_cert_missing: true` until something is uploaded under that id |
| an `ssl_certificates` entry with only one of `certificate:` / `private_key:` | not caught at load time - the endpoint behaves as if the entry were manual (`ssl_cert_missing: true`) and the reason is printed to the log |

**How a failure is reported.** A *settings-level* failure means the whole file does not compile: at start-up
the process refuses to run and prints the reason (there is no control port to ask), and a reload leaves the
previous configuration in place. A *host-level* failure at start-up or after a full reload drops that one host
- it disappears from its port's `endpoints` (the port itself disappears from `ports` only if no other host on
it compiled) and the reason appears in `errors` of `GET /api/configuration/Current`. The same mistake applied
through `POST /api/configuration/ReloadEndpoint` comes back as a `400` from that call instead, with the same
message.

### 2. What happens until the material arrives

The endpoint **starts and keeps listening**, but every TLS handshake on it is cut:

- no server certificate -> the handshake is aborted (the waiting client is *not* added to the ip blocklist);
- no client-certificate CA -> the same, so an endpoint that requires mTLS **never serves anyone unverified**.

From the client side that is indistinguishable from a rejected certificate: the connection dies with no HTTP
response (`curl` reports 35/55/56 depending on timing), and the proxy deliberately tells the client nothing
about which check failed. **Diagnose from the API**, where every endpoint object carries the state:

```bash
curl -s http://127.0.0.1:9000/api/configuration/Current
```
```json
{ "host": "partners.example.com:443",
  "ssl_cert_id": "my_ssl_cert",  "ssl_cert_missing": true,
  "client_cert_id": "partner_ca", "client_cert_missing": true,
  "client_cert_unlimited_expiration": false }
```

The admin ui shows the same as a red **SSL cert not loaded** / **Client cert CA not loaded** badge on the
endpoint; clicking the badge opens a dialog that takes the PEM text and performs the upload below.

### 3. Upload

Multipart form-data (what Swagger sends; `-F 'field=<file'` makes curl send the file *content* as the field):

```bash
# TLS server certificate -> 204 No Content, no body
curl -X POST http://127.0.0.1:9000/api/SslCertificates/Init \
     -F 'cert_id=my_ssl_cert' -F 'certificate=<fullchain.pem' -F 'private_key=<privkey.pem'

# client certificate CA (+ optional revocation list) -> 200 with the json summary below
curl -X POST http://127.0.0.1:9000/api/ClientCertificates/Init \
     -F 'ca_id=partner_ca' -F 'ca=<partner-ca.crt' -F 'crl=<partners.crl'
```

The same over a json body - this is what the admin ui uses. PEM travels **base64-encoded on a SINGLE line**
(`base64 < file | tr -d '\n'`), because a json string would otherwise carry unresolved escapes:

```bash
curl -X POST http://127.0.0.1:9000/api/ClientCertificates/InitFromPem \
     -H 'Content-Type: application/json' \
     -d '{"ca_id":"partner_ca","ca":"<base64 of the PEM>","crl":"<base64, optional>",
          "replace_different_ca":false}'
```

| endpoint | fields | answer |
| --- | --- | --- |
| `POST /api/SslCertificates/Init` (form-data) | `cert_id`, `certificate`, `private_key` (PEM text) | `204`, no body |
| `POST /api/SslCertificates/InitFromPem` (json) | `cert_id`, `cert`, `private_key` (base64 of PEM) | `200` with a summary |
| `POST /api/ClientCertificates/Init` (form-data) | `ca_id`, `ca`, `crl` (optional), `replace_different_ca` (optional) | `200` with the summary below |
| `POST /api/ClientCertificates/InitFromPem` (json) | the same fields, PEM ones base64 | `200` with the summary below |

```json
{ "ca_id": "partner_ca", "cn": "Partner Issuing CA",
  "expires": "2027-09-09T08:59:52+00:00", "expired": false, "is_ca": true,
  "endpoints": ["partners.example.com:443"],
  "crl_records": 12, "crl_source": "configured_revocation_list",
  "replaced_different_authority": false, "unlimited_expiration": false }
```

`crl_source` says where the revocation list came from: `uploaded`, `configured_revocation_list` (read from the
`revocation_list:` of the entry, and kept refreshed from it afterwards), `kept_from_previous` (the list of the
ca being replaced) or `none` - **nothing can be revoked**. Only the count is reported, never the serials; to
check that a particular certificate is covered, compare `openssl crl -in <file> -noout -text` with
`openssl x509 -in <client.crt> -noout -serial` yourself.

Rotating to a **different** authority carries the previous one's list over as `kept_from_previous` (nothing is
ever silently un-revoked), but those serials were issued by the old authority and mean nothing under the new
one - upload the new authority's own `crl` in the same request, or right after.

**To add or replace the revocation list of a ca that is already loaded**, upload the same ca again together
with the new `crl`. The subject and public key are unchanged, so it counts as a renewal and needs no
`replace_different_ca`; the answer reports the new `crl_records` / `crl_source`.

### 4. Why an upload is refused

Nothing is stored unless the whole check passes, so a refusal always leaves the previous state intact.

A **server certificate** is refused when the private key does not match the certificate, when no endpoint
references `cert_id`, or when the certificate does not cover every SNI required of it - the server name of each
referencing endpoint, and the domains of the certificate it replaces (so a replacement can not quietly narrow
what is served). One consequence is worth knowing before designing around it: an endpoint whose host key has no
server name (a bare port such as `8005:`, or a unix socket) offers no SNI to validate against, so the FIRST
upload for such an id is refused - there is nothing to check the certificate belongs to. Give the endpoint a
server name, or establish the certificate from a configured source once.

Error bodies are plain text and carry a `Validation error: ` prefix, e.g.
`Validation error: The uploaded PEM contains 2 certificates. ...`.

A **client certificate CA**:

| Message | Cause | What to do |
| --- | --- | --- |
| `No https endpoint requires client certificate ca 'x'` | no endpoint in the RUNNING configuration references the id (typo, or the host failed to compile) | fix the configuration and reload first, then upload |
| `The uploaded PEM contains N certificates` | a bundle was pasted | upload the single CA that **directly issues** the client certificates (for root -> issuing-ca -> client, the issuing ca) |
| `The pasted material contains a PRIVATE KEY block` | the wrong file, or a cert+key bundle | paste only the `-----BEGIN CERTIFICATE-----` block; treat the pasted key as compromised |
| `... is currently loaded with a DIFFERENT authority` | the uploaded ca is not a renewal of the loaded one (subject + public key differ), so it changes which clients are trusted | intended rotation: repeat with `replace_different_ca=true` |
| `... declares 'revocation_list: ...' which can not be read` | the configured revocation list is unreachable | fix the source, or upload the CRL together with the ca - the proxy refuses to install a ca without the revocations it is configured to enforce |
| `There is no '-----BEGIN X509 CRL-----' block signed by the ca ...`, `The provided CRL says it is of ... and is not signed with the key of that ca` | the CRL is of another ca, or of the same one with an older key | take the CRL of the ca which is uploaded; a file with the CRLs of a whole chain is fine, the ones of other cas in it are passed over |
| `Can not read the configuration to resolve the revocation list ...` | the settings files do not compile right now | fix the configuration; the upload reads it to find the ca entry |

### 5. Read back, and undo

```bash
GET    /api/SslCertificates/Current                  # every loaded server certificate
GET    /api/SslCertificates/Certificate?certId=...   # metadata: cn, expires, origin, domains
GET    /api/ClientCertificates/Ca?caId=...           # metadata: cn, expires, expired, is_ca, origin,
                                                     #           crl_records, unlimited_expiration
DELETE /api/ClientCertificates/Ca?caId=...           # drop a loaded ca (the undo for a wrong upload)
```

Reads return **metadata only** - no PEM material is ever handed out, and a private key never leaves the proxy.
Reading - or deleting - an id that is not loaded answers `404` with a plain-text message (error bodies are
text, not json).
`DELETE` answers `200` with the ca id and the endpoints it just disarmed; they go back to cutting **new**
handshakes until a ca is provided again - like a replacement, it does not drop connections that are already
open. A ca that has a `ca:` source comes back on the next `RefreshCaCertificate` or reload; a manually
uploaded one has to be uploaded again.

To apply a configuration change without restarting:

```bash
curl -X POST http://127.0.0.1:9000/api/configuration/ReloadEndpoint -F 'endpoint_id=partners.example.com:443'
curl -X POST http://127.0.0.1:9000/api/configuration/ReloadPort     -F 'port=443'
```

`endpoint_id` is the host key itself (`partners.example.com:443`), without the quotes it may carry in the yaml. Uploaded certificates survive a reload - they
live in the process, not in the configuration. **A restart does not**: see "Lifecycle".

Either of the two takes what its hosts name by an id - the ip and country lists, `allowed_users`, `g_auth`,
`oauth`, the certificates, the endpoint template, the api keys - from the files as they are now. A list or a
login is one for all the hosts which name it, so it changes for the others too. `global_settings` are applied
by a full reload only.

### 6. From an agent (MCP)

The control port also serves MCP at `/mcp`. The workflow is status -> inspect -> upload:

| tool | purpose |
| --- | --- |
| `get_ssl_endpoints_status` / `get_client_ca_endpoints_status` | which endpoints are missing material, with the `cert_id` / `ca_id` to use |
| `get_ssl_certificate` / `get_client_certificate_ca` | metadata of what is loaded under an id (check before replacing) |
| `init_ssl_certificate` / `init_client_certificate_ca` | the upload, same validation as the REST endpoints - in admin mode only (see "MCP admin mode") |

Over plain REST the equivalent of the two status tools is `GET /api/configuration/Current`, whose endpoint
objects carry `ssl_cert_id` / `ssl_cert_missing` and `client_cert_id` / `client_cert_missing`.

### 7. How a client certificate is verified

At the TLS handshake, in this order - failing any of them rejects the connection:

1. it is inside its own validity window - **unless** the ca entry declares `unlimited_expiration: true`;
2. it is issued for a client: a certificate which names its purposes (Extended Key Usage) has to have
   `clientAuth` or `anyExtendedKeyUsage` among them, so the certificate of a server, `serverAuth` alone, does
   not get its owner in. One which names none is taken;
3. it is signed by the loaded ca (the signature is verified against the ca's public key);
4. its serial is not in the ca's revocation list - of an X.509 CRL what this ca has signed counts, so it may be
   read over plain http; a list nobody signed, a YAML array, is only as good as its source;
5. the client proves it holds the certificate's private key (rustls hands the CertificateVerify signature to
   the proxy, which verifies it against the presented certificate - so a copy of someone else's certificate,
   or of the ca certificate itself, is not enough to authenticate).

Which of them a certificate did not pass is in the log of the endpoint; the client gets a TLS alert with no
reason in it. All five run on every connection: an endpoint which requires a client certificate never resumes a TLS session
(see [TLS session resumption](#tls-session-resumption)).

Per request, two more things are checked, because mTLS is bound to the handshake and a connection can carry
requests for another vhost (HTTP/2 coalescing, keep-alive with a different `Host`): the ca that verified the
connection must be the ca this endpoint requires, and a certificate that was accepted **past its expiry**
under `unlimited_expiration` is refused by an endpoint that does not declare it. Both answer `421 Misdirected
Request`, so the client re-opens a dedicated connection and performs mTLS against this endpoint.

`unlimited_expiration: true` turns off **only step 1**, and only for that ca - the escape hatch for a partner
whose certificates have expired but who still has to connect. The purpose, the signature, the revocation list,
the proof of possession and the per-request rules above all stay in force. It is reported by the dashboard, by
`GET /api/configuration/Current` (`client_cert_unlimited_expiration`), by `GET /api/ClientCertificates/Ca`,
by both MCP tools and by the upload result, so it can not be quietly forgotten. Because the flag is read from the
`client_certificate_ca:` entry into the endpoint's compiled configuration - not into the loaded certificate -
changing it applies on the next `ReloadEndpoint` of a host that references that ca, and the certificate does
not have to be re-uploaded.

What is deliberately **not** enforced, and worth knowing before relying on it:

- **no chain building**: exactly one certificate is the trust anchor and intermediates sent by the client are
  ignored, which is why an upload refuses a multi-certificate PEM;
- **the ca's own expiry** is not checked (an expired ca keeps verifying clients); it is reported as `expired`
  on every surface instead;
- **the `nextUpdate` of a CRL** does not end it: when it is over, the list goes on refusing the certificates it
  names, and the log says each time it is read that a certificate revoked since may not be in it;
- mTLS identity is decided **during the handshake**: replacing a compromised ca, uploading a new revocation
  list or deleting the ca does not drop connections that are already open.

### 8. Lifecycle

Uploaded material is held **in memory only**. It survives reloads, but a **restart of the proxy loses it**:
every endpoint that depends on it goes back to cutting handshakes until it is uploaded again. Treat a restart
of a host with runtime-provided certificates as an outage, or give the entry a real source.

An uploaded certificate is also **manually managed**: nothing re-reads or renews it, and the renewal timer
skips it, until the configured source is re-established with `POST /api/configuration/RefreshSslCertificate` /
`RefreshCaCertificate` (both take the id as form-data - `cert_id` / `ca_id`). `RefreshCaCertificate` answers
`400` for an entry that has no `ca:` source, because there is nothing to refresh from; `RefreshSslCertificate`
answers `204` in the same situation without doing anything.

The one exception is a client ca whose entry declares a `revocation_list:` **and that was uploaded without a
`crl` field**: that list is loaded during the upload (`crl_source: configured_revocation_list`) and keeps being
refreshed from its source by the CRL timer. An uploaded `crl` is the operator's explicit list and is never
overwritten from a source.

A client ca which was loaded from its source follows its entry: when `ca:` or `revocation_list:` names another
file, a reload loads the ca from there. If the file can not be read, the host which requires the ca fails to
compile - it does not go on with a ca, or with revocations, its settings do not name any more. The same `ca:`
with other content in the file is not noticed by a reload: that is what `RefreshCaCertificate` is for. (The
content of the revocation list is read again by the CRL timer.) An uploaded ca is not touched by a reload, but
for a `revocation_list:` which changed, under the rule above.

## Http request endpoints
### Headers
By default all the headers of each request are passed to headers of each response accordingly both ways (ServerRequest->RemoteRequest and RemoteResponse->ServerResponse);

What a request or an answer says of the connection it came through goes no further than the proxy
(RFC 9110 §7.6.1): `Connection` and every header it names, `Keep-Alive`, `Proxy-Connection`, `TE`
other than `trailers`, and `Upgrade` - other than the one of a websocket, or of a `426`. They are
taken away before the proxy adds headers of its own, so a client cannot name `X-Forwarded-For` or
another of them in its `Connection` and have it dropped on the way. `Connection: close` of a client
closes the client's connection behind the answer; the one of an upstream closes no connection of
a client, and no other request is sent through the upstream's.

It is possible to add custom headers to request by adding yaml section:

Globally - add or remove headers to each request on each endpoint
```yaml
global_settings:
  all_http_endpoints:
    modify_http_headers:
      add:
        request:
        - name: x-real-ip
          value: '${ENDPOINT_IP}'
        response:
        - name: header-name1
          value: value1
        - name: header-name2
          value: value2
      remove:
        request:
        - header-name1
        - header-name2
        response:
        - header-name3
        - header-name4

```

On endpoint level - add header to each endpoint
```yaml
hosts:
  localhost:8000:
    endpoint:
      type: http  
      modify_http_headers:      
        add:
          request:
          - name: x-real-ip
            value: '${ENDPOINT_IP}'
          response:
          - name: header-name1
            value: value1
          - name: header-name2
            value: value2
        remove:
          request:
          - header-name1
          - header-name2
          response:
          - header-name3
          - header-name4        
```

On location level - add header to each endpoint

```yaml
hosts:
  localhost:8001:
    endpoint:
      type: http
    locations:      
    - type: http
      proxy_pass_to: http://remote_host:5123
      modify_http_headers:         
        add:
          request:
          - name: x-real-ip
            value: '${ENDPOINT_IP}'
          response:
          - name: header-name1
            value: value1
          - name: header-name2
            value: value2
        remove:
          request:
          - header-name1
          - header-name2
          response:
          - header-name3
          - header-name4 
```

A name no header can have (a space or a `:` in it) refuses the endpoint, and the message names it. What can not be
in a value - a line break an environment variable ends with, say - is written as a space.

## Serving the folder with files

### Serving from the local folder
```yaml
hosts:
  localhost:8001:
    endpoint:
      type: http
    locations:      
    - proxy_pass_to: ~/web_content
      default_file: index.html
```
default_file - serves with '/' (root) path

### Serving from remote ssh folder

```yaml
hosts:
  localhost:8001:
    endpoint:
      type: http
    locations:      
    - proxy_pass_to: ssh:user@10.0.0.5:22->~/web_content
      default_file: index.html
```

### Serving from a folder behind a gateway

```yaml
hosts:
  localhost:8001:
    endpoint:
      type: http
    locations:
    - proxy_pass_to: gateway:gateway_name->/home/user/web_content
      default_file: index.html
```

The folder is one on the other end of the gateway `gateway_name`: any folder its proxy can read, with nothing to set there. Through a gateway a file travels as a single frame, so it can be at most about 4.9 MiB: a bigger one is answered 404.

### How a request picks a file

Whatever the folder is - local, behind ssh or behind a gateway:

- The request path is the path of the file inside the folder. The query string is not a part of it: `/index.html?v=1` serves `index.html`. To serve a folder under a prefix, give the location a `path` and `strip_path: true` (see [strip_path](#strip_path)): the request path without the prefix is then the path of the file.
- `default_file` is served for the root: `/`, and `/?utm=x` as well. Without `default_file` the root is answered 404.
- A path with a `..` segment is answered `400 Bad Request`, written as it is or percent-encoded - `/../x`, `/%2e%2e/x`, `/..%2fx`. So is a path with a control character in it - percent-encoded, or as it is where a request line can carry one. A request path does not get out of the folder.
- A path with an empty segment or a `.` segment - `//x`, `/./x` - is answered `400 Bad Request` as well. To the file system it is the file `/x`, and a location is picked by the path as it is written: served, it would get the file past the location which guards `/x` - its `drop`, its `api_keys_auth`. A file has one path.
- On Windows a name has more spellings than these, and a path which uses one is answered `400 Bad Request` too: a segment which ends with `.` or a space (`/private./x` is `/private/x` to Windows), holds a `\` or a `:` (`/private\x`, `/private::$INDEX_ALLOCATION/x`), is a device name - `CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`, `CONIN$`, `CONOUT$`, with an extension or without - or has a `~` and a digit in it, the way a short 8.3 name ends (`/PRIVAT~1/x` for `private-files`). That is wider than a short name: `report~2.html` is refused as well. The check is made by a proxy which runs on Windows, for every folder it serves; a folder on a Windows host behind ssh or a gateway is read by that host, and a proxy on Linux does not make it. And it does not cover all: letters other than `a`-`z` are told apart by case by a location and not by the file system, and short names on other file systems (an SMB share) take other forms. On Windows, do not guard a subfolder of a served folder with a location of its own - serve it from a folder of its own.
- It is the request path which is checked. A symbolic link inside the folder is followed wherever it points, a file whose name begins with a dot is served like any other, and `default_file` and the folder are taken from the settings as they are.
- A file name is not percent-decoded: `/my%20file.txt` is a file named `my%20file.txt`, not `my file.txt`.
- A file goes with the `Content-Type` its extension tells, one of an unknown extension with none, and each with `X-Content-Type-Options: nosniff`: a browser does not look into a file for a page - somebody could have uploaded one under the name of a picture. `modify_http_headers` of the location can take the header off (`remove`) or give it another value (`add`).
- A file which is not there is answered 404. So is a path which is there and is not a file - a directory, a pipe, a device - and a name longer than the file system takes, behind ssh the same as in a local folder.
- A file of up to 256 KB is read at once. A bigger one is sent piece by piece, each piece read once the client has taken the one before: the proxy does not hold the file whole, however big it is and however slowly it is taken. The client gets as many bytes as the file had when it was asked for; a file which is cut shorter meanwhile breaks the answer. Two kinds of files are held whole: one behind a gateway (see its limit above), and one of an endpoint with `network_key`, where the answer is encrypted - it can be at most `max_buffered_request_body`, a bigger one is answered 502.

Two things depend on the path of the request through the proxy:

- To the http/1.1 clients of `http` / `http2` endpoints and of `https` ones only `GET` and `HEAD` are served, any other method is answered 404. A `HEAD` is answered with the head of the response the same `GET` gets, and no body. The h2 clients of `http` / `http2` endpoints, and the clients of `https2` ones, get a `HEAD` answered the same way, and any other method as if it were a `GET`.
- When the ssh host or the gateway can not be reached, the answer is 503 to those http/1.1 clients, and 500 to the h2 clients of `http` / `http2` and on `https2` endpoints.


### Serving static content

Example of serving static content with custom headers and body

```yaml
  7700:
    endpoint:
      type: http

    locations:
    - type: static
      status_code: 200
      content_type: text/html
      body: <h2>Body H2</h2><h3>Body H3</h3>
```

`status_code` is a number from 200 to 999, `200` when it is not set. Any other refuses the endpoint.


Example of serving redirect to the same url but with https schema

```yaml
  7700:
    endpoint:
      type: http

    locations:
    - type: static
      status_code: 302
      modify_http_headers:
        add:
          response:
          - name: Location
            value: https://${HOST_PORT}${PATH_AND_QUERY}
```


### System Variables which can be used to populate headers or content

* ${ENDPOINT_IP} - ip of the client (through Cloudflare - of `CF-Connecting-IP`, through the `load_balancer` of the endpoint - the one it tells);
* ${ENDPOINT_SCHEMA} - http or https schema of listen endpoint;
* ${CLIENT_CERT_CN} - Common name of client certificate if endpoint is protected by client certificate, or the email of the Google sign-in on an endpoint with `google_auth` - the same user `X-Forwarded-User` carries (see "Auto-injected request headers"), and empty where that header is not sent;
* ${PATH_AND_QUERY} - path and query of request;
* ${HOST_PORT} - host and port of request;

### Environment variables

As well variables can be read from environment variables

Priory of reading is:
* System variables;
* Yaml variables
* Environment variables


### Variable tips.
* A `${lower_case}` name is put in when the settings are read, wherever it stands: from `variables:`, else from
  the environment variable of the very same - lower cased - name. One which is in neither refuses the settings;
* An `${UPPER_CASE}` name is put in per request, and into a header of `modify_http_headers` only: a system
  variable, else the environment variable of that name. Anywhere else it stays as it is written - so a secret
  with one in it (`client_secret`, `consent_password`, `signing_key`, `session_key`, a `password`, an api key) is
  refused: it would be the very text of the placeholder;


Example of custom variable:
```yaml
variables:
  my_ssh_config: ssh:user@10.12.13.14:22
```

## Types of endpoints

### Http
```yaml
hosts:
  localhost:8000:
    endpoint:
      type: http
```

`http` serves http/1.1 and h2 clients alike - see [Http2](#http2), the same type under another
name. Its http/1.1 clients, and those of `https`, are served by the proxy's own http/1.1
pipeline, which sends the lines of a request head on as they came. The upstream finds where the request ends by them on its own, so
a head it could read another way than the proxy is refused - the connection is closed and
nothing goes upstream, as nginx refuses it. Otherwise the upstream could find a second request
inside the body of the first and serve it past the checks of the location (request smuggling):

- `Content-Length` together with `Transfer-Encoding`;
- `Content-Length` twice, or one which is not a plain number;
- `Transfer-Encoding` twice, or anything but `chunked`;
- a header line which is not `name: value`: no colon, whitespace or another non-token byte in
  the name (`Name : value`, a folded line);
- a control character in a header value - a lone LF or CR, a NUL;
- `Host` twice.

The request line has to be `METHOD SP target SP HTTP/1.1`, with no other whitespace and no
control character.

A request without a `Host` is of the endpoint without a name (`8000:` in `hosts`), on `https` of the
endpoint of the TLS handshake - never of the one the request before it on the connection was for. When
there is no such endpoint, the connection is closed.

A chunked body is checked on its way: a size line which is not a plain hex number, data which goes
on past the size of its chunk, trailers which are not `name: value` lines or take more than 16 Kb
break the request, and the connections of both sides are closed. They are closed as well when the
client leaves in the middle of a body: an upstream connection with half a request in it serves no
other request. Trailers are read to their end and dropped, those of answers too.

An answer the proxy gives itself - a static page, a file, a `400`, a `401` of [oauth](#oauth-21-authorization-server) -
does not wait for the body of the request. The body is read behind the answer and thrown away, for the
next request of the connection comes after it: at most 16 Mb of it, for at most 30 seconds. Past that,
and when the client waits for a `100 Continue` before it sends the body, the connection is closed
behind the answer.

The body of an answer ends where its head says: at its `Content-Length`, at its last chunk, or -
with neither of the two - where the upstream closes the connection. A body of that last kind goes to
the client in chunks as it comes, and the connection of the client goes on behind it. An answer to a
`HEAD`, a `204` and a `304` have no body, whatever length their heads give. An answer which gives the
length twice, and not the same one, `Content-Length` together with `Transfer-Encoding`, or a
`Transfer-Encoding` other than `chunked` is a `502`, as in nginx: the client could find another end of
it than the proxy did.

An h2 request - and an http/1.1 one of an `https2` endpoint - which names two hosts gets `400`: a
`Host` header twice, or one which is not the `:authority` of the request. The endpoint, with its
access settings, is looked up by one of the names, and the upstream could serve the site of the
other.

A connection becomes a websocket when both sides say so: the request is a handshake - a `GET` with
`Upgrade: websocket`, `Connection: Upgrade` and a `Sec-WebSocket-Key` - and the upstream answers
`101`. Any other answer is an ordinary one, whatever its `Upgrade` says, and nothing the client
sends after it goes upstream unchecked. A `101` to a request which is no handshake is a `502`.

### Http2
```yaml
hosts:
  localhost:8000:
    endpoint:
      type: http2
```

`http2` and `http` are one type under two names: an endpoint of either serves http/1.1 and h2
clients alike, on a tcp port and on a unix socket, and hosts of the two names share a port.

There is no TLS on them, so no ALPN to agree on the protocol in: the proxy tells it by the first
bytes of a connection. An h2 client by prior knowledge (h2c - `curl --http2-prior-knowledge`, a
gRPC client) sends the h2 connection preface, `PRI * HTTP/2.0`..., before anything else; anything
else is http/1.1.

- An http/1.1 client is served by the proxy's own http/1.1 pipeline, as on `https`; an h2 client by
  hyper, as the h2 clients of `https2` are. Where this README tells `http` and `http2` apart, what
  it says of `http` is of the http/1.1 clients of a plain endpoint, and what it says of `http2` is
  of its h2 clients.
- A connection which does not tell its protocol within `header_read_timeout` - sends nothing, or a
  part of the preface - is closed without a word. The first request is due within
  `header_read_timeout` of the connect, whichever the protocol: the wait for the first bytes counts.

### Https

Serves http/1.1 over TLS1.3 and TLS1.2 - or over TLS 1.3 alone with `tls_min_version: 1.3` (on the
endpoint, or for every endpoint in `global_settings`; nginx's `ssl_protocols`). A client of an older
TLS is turned away in the handshake.

```yaml
hosts:
  localhost:8000:
    endpoint:
      type: https
      ssl_certificate: my_ssl_cert        
```

### Https2

Serves https/2 over TLS1.3 and TLS1.2 (`tls_min_version` as for `https`)
Fallbacks to http/1.1 if client does not support http2

```yaml
hosts:
  localhost:8000:
    endpoint:
      type: https2
      ssl_certificate: my_ssl_cert        
```

#### Https2 for sites

A site with more than a handful of files is better served by `https2`. Over `https` a browser opens up to six
connections per origin - six TLS handshakes - and each of them carries one request at a time. Over `https2` it
sends all its requests at once over one connection: one handshake, no queueing behind a slow response. On an
endpoint with `client_certificate_ca`, where every connection is a full handshake (see
[TLS session resumption](#tls-session-resumption)), that difference is larger still.

Routing by `Host`, `whitelisted_ip`, `client_certificate_ca`, `api_keys_auth`, `google_auth`, `oauth`,
`allowed_users`, `strip_path`, file and static locations and `hsts` all work the same on both types. `https2`
does not take the request through the same code as `https`, though - an `https2` endpoint serves its http/1.1
clients through its own path too - and these differences matter when a site moves:

- **http/1.1 upstreams get a body whole.** On `https2` a request body for an upstream of type `http` /
  `unix+http` is collected in memory first and sent with its `content-length` - whatever framing the client
  used, chunked or an h2 body of no stated length. To locations of type `http2` / `unix+http2` an upload is
  streamed, not held in memory.
- **`request_timeout` covers the wait for the response head.** On `https2` an upstream has `request_timeout`
  (15 s by default) to start answering; on `https` the limit is `read_timeout` (3 min). Raise
  `request_timeout` on locations that take longer, e.g. reports or long polls.
- **Pool size.** A browser's parallel requests reach an http/1.1 upstream through the location's pool
  (5 connections by default, one-shot connections above that). Raise `pool_size` on busy locations and on ones
  with SSE or long downloads, which hold a connection for as long as they last.
- **WebSockets with a subprotocol or compression stay on `https`.** A browser opens a WebSocket over h2 with an
  extended CONNECT, and the answer it gets does not carry the upstream's `Sec-WebSocket-Protocol` /
  `Sec-WebSocket-Extensions`: a requested subprotocol is never confirmed, and an upstream that turns on
  `permessage-deflate` sends frames the browser did not agree to. Plain WebSockets work.
- **`compress: true` takes effect.** It is applied only by `http2` / `https2` endpoints: a `compress: true`
  left on a location of an `https` endpoint starts compressing request bodies after the move.
- **`${HOST_PORT}`** is the host without the port on `https2`, and is empty for its http/1.1 clients.
- **An `mcp` endpoint can not share a port with an `https2` endpoint that was loaded before it.** The type of
  the first endpoint of a port decides which types may join it, and `https2` does not take `mcp`.
- **Connection coalescing.** A browser reuses an h2 connection for another host name that resolves to the same
  address and is covered by the same certificate (a wildcard). Such requests are routed by their `Host` and are
  checked per request - client certificate (`421`), IP lists - but they are served by the `https2` request
  path even when that host is `type: https`. A host which has to stay on the `https` path needs a certificate,
  or an address, of its own.
- `keep_alive: false` and per-domain traffic metrics are applied by `https` only.

`mcp` endpoints are not part of this choice: they are a byte bridge of their own type.

#### WebSocket support on Http2 / Https2

`Http2` and `Https2` endpoints accept WebSocket connections from the client
side. Supported endpoint × upstream combinations:

| Client endpoint | Upstream location type | Works |
|-----------------|------------------------|-------|
| `https2`        | `http`                 | yes   |
| `https2`        | `http2`                | yes   |
| `https1`        | `http`                 | yes   |
| `http` / `http2`, an http/1.1 client | `http` | yes |
| `http` / `http2`, an h2 client | `http` / `http2` | yes (non-browser h2 clients only) |

Notes:
- Browsers do WebSocket over HTTP/2 only on TLS — use `https2` for
  browser-initiated WebSocket.
- On `https2` the client's ALPN pick decides how a WebSocket arrives: an
  RFC 8441 extended CONNECT over h2 (browsers), or a plain HTTP/1.1 `Upgrade`
  when the client negotiates `http/1.1`. Cloudflare always reaches an origin
  the second way, even with "HTTP/2 to Origin" on. Both are proxied.
- For an upstream of type `http2` (or `unix+http2`) the upstream service must
  itself support WebSocket-over-HTTP/2. Services built on `MyHttpServer`
  support it from version `0.8.3`.
- Both WebSocket pumps (H1 and H2) honor the cascade `read_timeout` /
  `write_timeout` (defaults 180000 ms / 30000 ms, resolved global → endpoint;
  see [Timeouts & connection tuning](#timeouts--connection-tuning--overview)).
  An idle connection — no traffic in either direction — is torn down after
  `read_timeout`. Traffic in one direction keeps it open: a server pushing to
  a client which sends nothing is not cut. `read_timeout` **must exceed the
  heartbeat interval** (of either side) or quiet connections will be dropped
  falsely.

### TLS session resumption

`https`, `https2` and `mcp` endpoints let a returning client resume its TLS session. A resumed handshake is
abbreviated: the server sends no certificate and makes no signature, and under TLS 1.2 it is one round trip
shorter. A browser opening several connections to a site, or coming back after an idle connection was closed,
resumes instead of doing a full handshake every time. There is nothing to configure.

- **TLS 1.3** resumes from a session ticket the client keeps. The proxy encrypts the tickets with a key which
  rotates every 6 hours; a ticket is honoured for up to 12 hours.
- **TLS 1.2** resumes from a ticket too, or by session id from a cache of 4096 sessions.
- The ticket keys and the cache are shared by every endpoint and held **in memory only**: after a restart each
  client does one full handshake, then resumes again.
- A session is resumed only under the server name (SNI) it was made with: a session of one host never resumes
  on another.
- A resumed TLS 1.3 handshake still makes a fresh key exchange (`psk_dhe_ke`): forward secrecy is kept.
- **Early data (0-RTT) is not accepted.** A request sent as early data can be replayed by anyone who recorded
  it, and would reach the upstream twice.

**Off on an endpoint with `client_certificate_ca`.** Every connection to such an endpoint is a full handshake,
with the client certificate verified each time (see
[How a client certificate is verified](#7-how-a-client-certificate-is-verified)). The reasons:

- a resumed handshake carries no client certificate, so there would be nothing to verify - and nothing for
  `allowed_users` or `${CLIENT_CERT_CN}` to read;
- the cache and the ticket keys are shared, so a session made on one endpoint - verified against another ca,
  or with no certificate at all - could be resumed on an endpoint which requires a certificate of its own ca.

A client of an mTLS endpoint therefore pays a full handshake per connection. On `https2` a browser needs only
one connection per origin, which keeps that cost low.

### Tcp
```yaml
hosts:
  localhost:8000:
    endpoint:
      type: tcp
```

A tcp endpoint forwards bytes to its location - it has one. `whitelisted_ip`, of the endpoint and of the location, is checked by the address of the connection. `api_keys_auth`, `google_auth` and `allowed_users` can not be checked on it: see "An endpoint which can not apply an access setting".

### Mcp (Model Context Protocol)
MCP endpoints provide TCP forwarding with enhanced debugging capabilities for Model Context Protocol connections. They forward raw TCP traffic to remote MCP servers.

**Basic Configuration:**
```yaml
hosts:
  localhost:8000:
    endpoint:
      type: mcp
      debug: true  # Optional: enables debug logging for MCP connections
    locations:
    - proxy_pass_to: remote_host:5123
```


#### MCP endpoints examples
```yaml
hosts:
  mcp.domain.com:443:
    endpoint:
      type: mcp
    locations:
    - proxy_pass_to: http://internal_mcp_server:8100
```

A `type: mcp` endpoint bridges to its **first** location and reads no request, so it does not look at a `path`: one endpoint is one MCP server. To serve several MCP servers under the paths of one host, use `type: https` on the endpoint with locations of `type: mcp` (see "Location types").

**Access settings:**

- `whitelisted_ip` - of the endpoint and of the location - is checked by the address of the connection.
- `api_keys_auth` (of the endpoint or of a location), `google_auth` and `allowed_users` can not be checked: the bridge reads no header and no session. Settings with one of them load, and the endpoint serves nobody - see "An endpoint which can not apply an access setting". To guard an MCP server with them, use `type: https` on the endpoint with a location of `type: mcp`.
- `oauth` on a `type: mcp` endpoint is refused when the settings load.


**Remote Host Configuration:**
The `proxy_pass_to` field supports different formats:

1. **Direct TCP connection:**
```yaml
locations:
- proxy_pass_to: remote_host:5123
```

2. **With HTTP prefix (automatically stripped):**
```yaml
locations:
- proxy_pass_to: http://remote_host:5123
```

**Note:** HTTPS (`https://`), `ssh:` and `gateway:` are not supported as a remote host for MCP endpoints: the bridge opens a plain TCP connection to `host:port`. To reach an MCP server over ssh or a gateway, use `type: https` on the endpoint with a location of `type: mcp`.

**MCP Endpoint Features:**
- TLS on the listening side - with `ssl_certificate`, or a self-signed certificate when none is given - and a plain TCP connection to the MCP server, a fresh one for every client connection
- Bidirectional byte forwarding, nothing of it parsed
- Read/write timeouts and the buffer size of the connection (see "Connection Settings")

**Logging:**
Every connection is logged with its id (`MCP[id]`): the route it took, and how each direction ended - which side closed, a timeout, an error - with the bytes forwarded before that (`->To MCP Server->` for client-to-server, `<-From MCP Server<-` for server-to-client). `debug: true` adds a line for every accepted connection; the content of the messages is not logged.

**Connection Settings:**

All optional, in **milliseconds** (integer); the buffer size accepts a raw byte count or a `Kb`/`Mb` suffix (e.g. `512Kb`, `1Mb`). `read_timeout`/`write_timeout` are the generic transport timeouts from the [timeout cascade](#timeouts--connection-tuning--overview) (resolved global → endpoint) — the same keys also govern H1 transfer and TCP port-forward. `mcp_buffer_size` is endpoint-scoped only.

| Setting             | YAML key            | Default              | Description |
|---------------------|---------------------|----------------------|-------------|
| Read Timeout        | `read_timeout`      | 180000 ms (3 min)    | Max idle on either side before the tunnel is torn down. Also bounds how long a dropped upstream goes unnoticed. |
| Write Timeout       | `write_timeout`     | 30000 ms (30 sec)    | Max time to wait for write operations. |
| Buffer Size         | `mcp_buffer_size`   | 512 KB (`512Kb`)     | Per-connection read buffer. |

```yaml
hosts:
  localhost:8443:
    endpoint:
      type: mcp
      ssl_certificate: my_ssl_cert
      read_timeout: 600000       # ms — optional, default 180000 (3m)
      write_timeout: 15000       # ms — optional, default 30000 (30s)
      mcp_buffer_size: 1Mb       # optional, default 512Kb
    locations:
    - proxy_pass_to: mcp-server:5123
```

**Example: Multiple MCP Endpoints:**
```yaml
hosts:
  localhost:8443:
    endpoint:
      type: mcp
      ssl_certificate: mcp_cert  # Optional: without it the certificate is a self-signed one
      debug: true
    locations:
    - proxy_pass_to: mcp-server-1:5123

  localhost:8444:
    endpoint:
      type: mcp
      # No ssl_certificate - TLS with a self-signed certificate
      debug: false  # Disable debug for production
    locations:
    - proxy_pass_to: mcp-server-2:5123
```

**Troubleshooting:**
- If connections fail, check that the remote MCP server is accessible
- Enable `debug: true` to see detailed connection and data flow information
- Check firewall rules for both the listening port and remote host port

## Location types

None tls connections can not infer which type of HTTP protocol endpoint supports (HTTP/1.1 or HTTP2). For this reason it is possible to specify type of location explicitly.

### How a request picks a location

A request goes to the first location, in the order of the settings, whose `path` the request path starts with. The rules of that location - its `api_keys_auth`, its `whitelisted_ip` - are the rules of the request, and the path goes on to the upstream as it was received, unless the location has `strip_path` (see [strip_path](#strip_path)).

The match is by the start of the string, not by whole segments: the location `/a` takes `/ab/x` as well as `/a/x`. A `path` meant for a subtree should end with `/` - `/a/`.

The paths are compared percent-decoded (one pass) and without the case of letters: `/%73ecure/x` is a request of the location `/secure`, the same as `/secure/x` and `/SECURE/x`. An upstream decodes a path, so a location picked by the path as it is written would let such a request past the rules of `/secure`. The query string is not a part of the path.

A `path` starts with `/`. A host with a `path` no request can have - `api/`, `/a/../b`, `/search?type=x` - is
refused when the settings load: the rules of such a location would be of nobody, and the requests it was
written for would go to another one.

So a request is taken only when its path names the resource in one way. A path with a `..`, a `.` or an empty segment is answered `400 Bad Request` before a location is looked for, on every http endpoint and for every type of location:

- `/open/../secure/x`, `//secure/x`, `/./secure/x` - an upstream resolves such a segment, and would serve `/secure/x` to a request which was let in by another location;
- the same segment percent-encoded or set apart by a backslash - `%2e%2e`, `.%2e`, `%2e`, `..%2f`, `%2f` in the place of an empty segment, `..\`, `..%5c`;
- `..;` and `.;` - to an upstream which takes path parameters off first they are `..` and `.`, and `/;x/secure` is `//secure`.

A path is also refused when an upstream may read it as a path of another location. To some upstreams a backslash is a separator, and some take the path parameters - `;` and what follows it in a segment - off: `/api\admin/x`, `/api%5Cadmin/x` and `/api;x/admin/x` are `/api/admin/x` to them. Next to a location `/api/admin/` such a request is answered `400`. Where every reading is of the same location it is served, and the path goes on as it was received: `/api/users/CORP%5Cjohn`, `/api/orders;year=2026/total`. For the same reason a `path` with a `;` or a backslash in it is refused when the settings load.

A request line with a `#` in its target is answered `400` too: a target has no fragment, and the upstream would get what follows the `#` while the location is picked without it. (In a name it is written `%23`.)

The last segment may be empty (`/api/`), dots inside a name are a part of the name (`/a..b`, `/.well-known/x`), and the query string is not looked at. The request is answered as an ordinary one: its body is read, the connection goes on, nothing is counted against the source ip.

### strip_path

By default the upstream gets the path the client sent. With `strip_path: true` it gets the path without the part the location was picked by:

```yaml
hosts:
  9443:
    endpoint:
      type: https
      ssl_certificate: mt_fleet
    locations:
    - path: /mt4-direct-live-1/
      proxy_pass_to: http://127.0.0.1:8200
      strip_path: true
```

- `/mt4-direct-live-1/metrics?x=1` goes to the upstream as `/metrics?x=1`, and `/mt4-direct-live-1/` as `/`. What is left always starts with `/`.
- The query string is kept as it is.
- The part which is cut is the part which matched (see [How a request picks a location](#how-a-request-picks-a-location)): `/MT4-Direct-Live-1/metrics` and `/%6Dt4-direct-live-1/metrics` go as `/metrics` too. What is left goes on as it was received, escapes and all: `/mt4-direct-live-1/a%2Fb` goes as `/a%2Fb`.
- A `path` without a trailing `/` is cut the same way: the location `/mt4` sends `/mt4/metrics` as `/metrics` and `/mt4` as `/`, but also `/mt4x/metrics` as `/x/metrics`. End the `path` with `/`.
- The cut may join what was on its two sides into a `..`, a `.` or an empty segment which the path did not have as it came: the location `/a` would send `/a..%2Fx` as `/..%2Fx` and `/a%2Fx` as `/%2Fx`. Such a request is answered `400 Bad Request`, like a path which came so. With a `path` which ends with `/` it does not happen.
- The path of `proxy_pass_to` is not used, with or without `strip_path`: `proxy_pass_to: http://127.0.0.1:8200/base` sends `/metrics`, not `/base/metrics`. Only an `mcp` location uses that path (see [Mcp / Mcp-h2](#mcp--mcp-h2)).
- `${PATH_AND_QUERY}` in a request header of `modify_http_headers` stays the path the client sent.

It works for the location types which send the request on: `http`, `http2`, `unix+http`, `unix+http2` - direct, `ssh:...->http://...` and `gateway:<name>->http://...` - a `dynamic` location, and a folder of files. A folder is then served under a prefix: the location `/static/` serves `/static/css/a.css` from `<folder>/css/a.css`, and `/static/` is the `default_file`. It is the same on every type of http endpoint, for a WebSocket upgrade as well.

The settings are refused at load time where `strip_path: true` has no meaning:

- an `mcp` / `mcp-h2` location - every request goes to the path of its `proxy_pass_to`;
- a `static` location - it answers by itself;
- a `drop` location - it closes the connection;
- any location of a `type: tcp` or a `type: mcp` endpoint - they forward bytes, there is no request path;
- a `path` which, percent-decoded, is not UTF-8 text - the cut could fall inside a letter.

What the upstream sends back is not rewritten. A redirect (`Location: /login`) or a cookie path (`Set-Cookie: ...; Path=/`) of the upstream reaches the client as it is, without the prefix: an upstream which is published under a prefix has to know it, or use relative links.

A location with `strip_path` publishes every path of its upstream. When another location guards a part of the same upstream, the stripped one goes past it:

```yaml
    locations:
    - path: /admin/
      proxy_pass_to: http://127.0.0.1:5123
      api_keys_auth: admins
    - path: /public/
      proxy_pass_to: http://127.0.0.1:5123
      strip_path: true
```

`/public/admin/x` is a request of `/public/`, which has no `api_keys_auth`, and goes to the upstream as `/admin/x`.

### Http

Used for http/1.1 connections

```yaml
localhost:8001:
    endpoint:
      type: http
    locations:      
    - type: http
      proxy_pass_to: http://remote_host:5123
```

### Http2

Used for http/2 connections

```yaml
localhost:8001:
    endpoint:
      type: http
    locations:      
    - type: http2
      proxy_pass_to: http://remote_host:5123
```

### Unix+Http

Used for http/1.1 connections through a Unix domain socket.

Unix socket path must start with `/` or `~`. A leading `~/` is expanded to
`$HOME/…` at connect time, so configs are portable across users.

A path may follow the socket file after a `:` - `/var/run/myapp.sock:/api`. A
`unix+http` location sends the client's own path on, as an `http` location does
with the path of `http://host:8000/api`, so the path matters to an `mcp` /
`mcp-h2` location only (see [Mcp / Mcp-h2](#mcp--mcp-h2)).

```yaml
localhost:8001:
    endpoint:
      type: http
    locations:
    - type: unix+http
      proxy_pass_to: /var/run/myapp.sock

    - type: unix+http
      proxy_pass_to: ~/sockets/myapp.sock     # expands to $HOME/sockets/myapp.sock
```

### Unix+Http2

Used for http/2 connections through a Unix domain socket. Same path rules as
`unix+http` (leading `~/` expands to `$HOME/…`).

```yaml
localhost:8001:
    endpoint:
      type: http
    locations:
    - type: unix+http2
      proxy_pass_to: /var/run/myapp.sock

    - type: unix+http2
      proxy_pass_to: ~/sockets/myapp.sock
```

### Mcp / Mcp-h2

Publishes one MCP (Model Context Protocol) server under one path. `mcp` talks
HTTP/1.1 to the upstream, `mcp-h2` talks HTTP/2 — otherwise the two are the
same location type.

`mcp` lives on an ordinary `http` / `https` endpoint:

```yaml
mcp.domain.com:443:
    endpoint:
      type: https
      ssl_certificate: my_ssl_cert
    locations:
    - path: /service-a
      type: mcp
      proxy_pass_to: http://service-a:8000/mcp

    - path: /service-b
      type: mcp
      proxy_pass_to: http://service-b:8000/mcp
```

`mcp-h2` talks h2 to its upstream, under an endpoint of any http type (see the note below):

```yaml
mcp2.domain.com:443:
    endpoint:
      type: https2
      ssl_certificate: my_ssl_cert
    locations:
    - path: /service-c
      type: mcp-h2
      proxy_pass_to: http://service-c:8000/mcp
```

An MCP server on a unix socket of this host is written as its socket file, then
after a `:` the path the requests go to - the form FlUrl and the certificate
sources read:

```yaml
    locations:
    - path: /service-d
      type: mcp
      proxy_pass_to: /root/unix-sockets/service-d.sock:/mcp

    - path: /service-e
      type: mcp-h2
      proxy_pass_to: ~/unix-sockets/service-e.sock:/mcp   # ~/ is the home directory
```

- Everything after the first `:` that follows the socket file is the path, with
  its query if there is one, and it starts with `/`. Without a path the
  requests go to `/`, as they do for `http://host:8000`.
- `http+unix:///var/run/service.sock:/mcp` is read the same way, and so are
  `unix+http://` and `unix://`.
- The `type` has to be written: a location without one whose `proxy_pass_to`
  is a path is a folder of files, and a socket file with a path after it is
  refused at load time, with a message which says to add the type.
- The socket is a file of this host: a path after a socket behind `gateway:` or
  `ssh:` is refused at load time, and so is a unix socket under an endpoint of
  `type: mcp` (a byte bridge to a tcp `host:port`).

An MCP location differs from a plain `http` / `http2` location in exactly three
ways:

- **The request path is rewritten** onto the path in `proxy_pass_to`. The whole
  Streamable-HTTP protocol lives on one URL, so the client's path only picks the
  location and carries nothing the upstream can use — write the upstream path
  explicitly (`http://host:8000/mcp`, not `http://host:8000`, which rewrites to
  `/`).
- **The read timeout is the long MCP one** (1 hour). The listening SSE stream
  legitimately idles between server-initiated messages, and the ordinary read
  timeout would tear a healthy stream down.
- **A failed upstream drops the client connection** instead of substituting an
  HTML error page — a JSON-RPC client cannot read one, and the transport
  dropping is the one thing it does act on.

Everything else — connecting, pooling, liveness, retries — is the ordinary
`http` / `http2` upstream machinery. In particular the upstream pool is keyed by
`host:port` **plus the upstream path**, so several MCP servers published on one
`host:port` under different paths never share a connection.

Notes:

- MCP does not go through a gateway: a location of `type: mcp` / `type: mcp-h2`
  whose `proxy_pass_to` is `gateway:...` is refused at load time.

- `mcp-h2` works under `http`, `http2`, `https` and `https2` endpoints: the
  http/1.1 pipeline sends to an h2 upstream as well. Under an endpoint of
  `type: mcp` - a byte bridge, which parses no HTTP - the config is refused at
  load time with an explicit message.
- Do not set `compress: true` on an MCP location: it gzips the body of a
  request on its way to the upstream - the JSON-RPC messages - which an MCP
  server is not made to take, and holds every body whole in memory first.
- `type: mcp` on a **location** has nothing to do with `type: mcp` on an
  **endpoint** (the latter is a raw TCP bridge, see [Mcp
  endpoints](#mcp-model-context-protocol)).

### Drop

Silently drops the connection for any request matching this location. No
upstream connection is opened, no response template is written — on HTTP/1.1
the proxy just sends `FIN` and closes the TCP socket.

Use it on wildcard or catch-all hosts to refuse bot traffic, IP-literal
scanners, or any request that targets an unknown path you do not want to
respond to. Combine with `path:` to selectively drop a subtree.

```yaml
hosts:
  80:
    endpoint:
      type: http
    locations:
    - path: /.env
      proxy_pass_to: drop

    - path: /wp-admin
      proxy_pass_to: drop

    - proxy_pass_to: static
      status_code: 302
      modify_http_headers:
        add:
          response:
          - name: Location
            value: https://${HOST_PORT}${PATH_AND_QUERY}
```

Equivalent shorthand using the `type` field:

```yaml
locations:
- path: /.env
  type: drop
```

A drop location is as if nothing were behind it. The request head is read, its
endpoint is picked by `Host` and its location by the path - and the connection
is closed without a byte written back, on every endpoint type: `http`,
`https`, `http2` and `https2` (an h2 connection is closed as a whole, with every
request on it). The client sees a connection reset / EOF.

This is decided **before anything else** of the endpoint and of the location:
`cloudflare`, `request_with_header_only`, `whitelisted_ip`,
`whitelisted_country`, the mTLS check of a coalesced request (`421`), an
endpoint which serves nobody, `oauth`, `google_auth`, `allowed_users` and
`api_keys_auth`. A status, a sign-in page or a `WWW-Authenticate` answered first
would tell that something is here, worth trying to break into. What can not
wait for a request is not changed: the endpoint's own lists and its client
certificate refuse a TLS connection at the handshake, before a path is known.

The paths of the proxy's own OAuth server (`/.well-known/oauth-…`,
`/.well-known/openid-configuration`, `/oauth/authorize`, `/oauth/token`), on an
endpoint with `oauth:`, are of no location: a drop location of `/` does not take
them, so the clients of the endpoint's other locations still sign in. Nor does it
take the ones of a [Google sign-in for MCP
servers](#google-sign-in-for-mcp-servers-and-web-applications): `/authorized`,
`/logout`, `/claude/auth`, `/claude/auth/token`, `/claude/auth/register` and the same
`/.well-known/…`.

Drop locations:
- answer `400` to the `load_balancer` of an endpoint, which would take a closed connection for a
  broken target (see [Behind a load balancer](#behind-a-load-balancer-load_balancer)).
- never resolve an upstream — there is no `proxy_pass_to: drop://...` form.
- bypass per-domain metrics (`domain_rps`, `*_traffic_*`, `ws_*_*`) when the
  endpoint also satisfies the default strict mode (`track_metrics_by_all_domains`
  unset / false on a wildcard endpoint).

### Dynamic Proxy

A `dynamic` location forwards each request to an upstream URL specified by
the client in the `proxy-to` request header. Useful when one endpoint must
fan out to many different upstreams and the choice is per-request, not
per-config.

```yaml
hosts:
  localhost:8080:
    endpoint:
      type: http
    locations:
    - path: /
      proxy_pass_to: dynamic
      connect_timeout: 5000     # ms — optional, default 5s
      request_timeout: 15000    # ms — optional, default 15s
      allowed_hosts:            # optional whitelist (case-insensitive)
      - api.example.com         # any port of it
      - cdn.example.com:8443    # this port of it
```

Equivalent shorthand using the `type` field:

```yaml
locations:
- path: /
  type: dynamic
```

Request flow:

1. Client sends `proxy-to: https://target.example` (header name is
   case-insensitive) together with the original request.
2. The proxy parses the header value as a base URL: `http`, `https`, `ws` or
   `wss`, a host, and a port when it is not the usual one of the scheme (a path
   of it is not used). It strips the `proxy-to` header, rewrites the request
   `Host` to the target host, and forwards the original path + query as-is
   (without the location path when the location has `strip_path`, see
   [strip_path](#strip_path)).
3. The proxy connects to the target over HTTP/1.1 using the parsed scheme —
   `http` / `ws` use plain TCP, `https` / `wss` use TLS with the system CA
   bundle.
4. The upstream response is returned to the client unchanged.

Behavior notes:

- **HTTP version to upstream is always HTTP/1.1**, regardless of the listen
  endpoint type. A websocket goes through as to any other http/1.1 upstream.
- **`allowed_hosts` is optional**. When present, only listed hosts are
  accepted: `api.example.com` at any port, `api.example.com:8443` at this one;
  an IPv6 address is in brackets, `[::1]:8443`. The host of `proxy-to` is
  compared as it is written, letter case aside; anything else returns **403**.
  An entry which is not a host - a url, a wildcard, a subnet - refuses the
  settings of the location. When absent, any host is allowed — the location
  behaves as an open proxy and the caller is responsible for authentication
  (combine with `api_keys_auth` / `google_auth` / `whitelisted_ip`).
- **The control port of this proxy is not reached** by whatever name `proxy-to`
  has for it: **403**. Nothing on it asks for a login. Only `allowed_hosts`
  which has it with its port - `127.0.0.1:8000`, not `127.0.0.1` - lets the
  requests of the location there. It is told by the address the connection got
  to: one published once more under another address - a port mapping of Docker,
  a NAT - is another host for the proxy.
- **No pool of connections** — no upstream connection is shared between
  clients. An http/1.1 client which names the same target again on its
  connection goes on with the upstream connection it has; an h2 request, and
  any request on an `https2` endpoint, opens one of its own. This is
  intentional: the target host is unbounded, and a per-host pool with a TTL is
  not worth the complexity here.

Error responses:

| Condition                                | Status |
|------------------------------------------|--------|
| `proxy-to` header missing                | 421 Misdirected Request |
| `proxy-to` value is not the URL of a host | 421 Misdirected Request |
| Target host not in `allowed_hosts`       | 403 Forbidden |
| The control port of this proxy, not in `allowed_hosts` with its port | 403 Forbidden |
| Cannot connect to upstream               | 503 Upstream unavailable |

Example with auth and whitelist:

```yaml
hosts:
  proxy.example.com:443:
    endpoint:
      type: https
      ssl_certificate: my_ssl_cert
    locations:
    - path: /
      proxy_pass_to: dynamic
      api_keys_auth: dynamic_proxy_clients
      allowed_hosts:
      - api.internal
      - storage.internal

api_keys:
  dynamic_proxy_clients:
  - ${dynamic_proxy_key}
```

A request like:

```
GET /v1/users?limit=10 HTTP/1.1
Host: proxy.example.com
X-Api-Key: ...
proxy-to: https://api.internal
```

is forwarded to `https://api.internal/v1/users?limit=10` with `Host:
api.internal` and without the `proxy-to` header. The `X-Api-Key` goes on with it,
unless `modify_http_headers` takes it off (see "API keys").



## Access log (`access_log`)

A line for every request the `http`, `https`, `http2` and `https2` endpoints answer, in a file -
nginx's `access_log`. Off unless `global_settings` names the file:

```yaml
global_settings:
  access_log: ~/logs/access.log     # ~ is the home directory
  access_log_max_size: 100Mb        # turned over past it (default 100Mb)
  access_log_files: 5               # turned-over files kept: access.log.1 ... access.log.5 (default 5)
```

```text
2026-11-20T19:42:47.504+00:00 203.0.113.7 example.com "GET /api/x HTTP/2.0" 200 1532 23ms
```

The time the request came, its client - behind Cloudflare the one of `CF-Connecting-IP`, behind a
`load_balancer` the one it tells - the host, the request, the status, the bytes of the body sent, and
how long the answer took to its last byte. An answer which did not go out whole ends with ` cut`. A
value of the request is written with escapes: a quote, a backslash or a control character can not
start a line of its own.

A request never waits for the file: the lines go through a queue to a writer of their own. When the
disk can not keep up, the lines which do not fit are dropped, and the log tells how many in a line
starting with `#`. A reload of the settings starts, moves or stops the log.

The query of a request is in its line, as in nginx's: a token in a url is in this log too. The files are
created for their owner and its group alone (`0640`); one which is there already keeps its permissions.

## Debugging endpoints

Adding debug flag to endpoint will print all the traffic errors to the console

```yaml
hosts:
  localhost:8000:
    endpoint:
      type: http
      debug: true
```       

The logs of the proxy - this one, the ones of `/api/logs` and of the MCP tool `get_proxy_logs`, the console -
tell a request by its uri and headers without the secrets in them: every value of the query, `Authorization`,
`Cookie`, `X-Api-Key` and the headers of `request_with_header_only` are written as `***`. Neither the body of a
request nor a message of a websocket is logged.

### Debug ip

A request the proxy can not match to a configured host (unknown `Host` / `:authority`, or no host at
all) is answered with a bare `400 Bad Request` - it says nothing about the proxy or what it serves.

`debug_ip` in `global_settings` names the source ips that get a detailed html page instead: the host
that was looked up, the request (method, uri, headers), the listener it arrived on and the hosts
configured on that listener.

```yaml
global_settings:
  debug_ip: 10.0.0.5
```

or several of them:

```yaml
global_settings:
  debug_ip:
  - 10.0.0.5
  - 192.168.1.20
```

- Exact addresses only (IPv4 or IPv6) - no ranges. An entry that is not an ip address fails the
  settings load.
- It is matched against the address of the tcp connection, the same way `whitelisted_ip` is - behind
  a CDN or another proxy that is the address of that proxy, not of the browser.
- Applied on start and on every full settings reload (`reload_settings`).
- Covers `http2` and `https2` endpoints - the ones that answer such a request with `400`. `http` and
  `https` endpoints close the connection silently on an unknown host, for everybody.
- A debug ip is also told why an endpoint serves nobody - see the next section.
- With `show_error_description_on_error_page: true`, a debug ip also sees the error behind a 4xx/5xx page
  of the proxy on `http2` / `https2` endpoints (which upstream, which file, what failed). Everybody else gets
  the title of the page alone, whatever the flag says.

### An endpoint which can not apply an access setting

Some access settings can not be applied by a type of endpoint:

| Endpoint type | Can not apply |
|---|---|
| `mcp` | `api_keys_auth` (of the endpoint or of a location), `google_auth`, `allowed_users`, `cloudflare`, `request_with_header_only` |
| `tcp` | `api_keys_auth` (of the endpoint or of a location), `google_auth`, `allowed_users`, `cloudflare`, `request_with_header_only` |
| `http`, `http2` | `google_auth` - it works on `https` and `https2` endpoints |

Settings with one of these load: an endpoint written wrong does not take the others down with it. But the endpoint **serves nobody** until the setting is removed - otherwise it would be open to everybody while its settings say it is guarded.

- Everybody is refused without a word: `403 Forbidden` on `http` and `http2` endpoints, a closed connection on `mcp` and `tcp` ones.
- A source listed in `debug_ip` is told the reason - which setting, on which endpoint, and what to do about it: on the 403 page, as an HTTP response before the connection is closed on `mcp`, as a line of text before it is closed on `tcp`.

`whitelisted_ip` is not one of them: every type of endpoint checks it - the list of the endpoint and the list of a location. `mcp` and `tcp` endpoints go by the address of the connection, the others by the client of the request: see [Behind Cloudflare](#behind-cloudflare-cloudflare) and [Behind a load balancer](#behind-a-load-balancer-load_balancer).

## Auto-injected request headers

Regardless of `modify_http_headers` configuration, the reverse-proxy always injects
the following headers into proxied HTTP/1.1 and HTTP/2 requests:

* **`X-Forwarded-For`** — the address of the client, always the proxy's own: what
  the client sent under this name is removed (so are `Forwarded`, `X-Real-IP`,
  `True-Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP` and, unless the request
  came through Cloudflare, `CF-Connecting-IP` and `CF-IPCountry`). An upstream
  which looks for one of the others gets it from `modify_http_headers`:
  `X-Real-IP: ${ENDPOINT_IP}`. For a request through Cloudflare (see
  [Behind Cloudflare](#behind-cloudflare-cloudflare)) it is
  `<client>, <Cloudflare server>`. The `load_balancer` of the endpoint is not in
  it: the header is the same with one in front and without (see
  [Behind a load balancer](#behind-a-load-balancer-load_balancer)). No header is
  added for Unix socket clients. This cannot be disabled.

* **`X-Forwarded-User`** — who the request is of: the email of the Google sign-in
  on an endpoint with `google_auth`, else the CN of the client certificate on an
  endpoint with `client_certificate_ca` (the certificate that endpoint's ca
  verified). A request with no such user gets no header - on `http` and `http2`
  endpoints there never is one. The header is always the proxy's own: a
  client-supplied `X-Forwarded-User` is removed, also when spelled with `_` for
  `-` or with whitespace around the name, which some servers read as the same
  header; `modify_http_headers` can neither add nor remove it. A name that cannot
  travel in a header as it is (a control character, a space at either end) is
  not sent.

* **`X-Forwarded-ClientCertId`** — the id of the client certificate when the
  request's user is a client certificate (`X-Forwarded-User` carries its CN): the
  certificate's serial number in decimal, the `id` ca-api gives it (`42`). It is
  sent even when the CN cannot travel in `X-Forwarded-User`. A Google sign-in
  gets none, also on an endpoint that has both `google_auth` and
  `client_certificate_ca`. Like `X-Forwarded-User` it is always the proxy's own:
  a client-supplied copy is removed (`_` for `-`, whitespace around the name
  included), `modify_http_headers` can
  neither add nor remove it, and `request_with_header_only` cannot require it.

* **`CF-IPCountry`** — only when `inject_country: true` is set on the endpoint.
  The 2-letter ISO country code of the client IP is looked up from the bundled
  IPv4 geolocation database and written as `CF-IPCountry: XX`. Any `CF-IPCountry`
  the request came with is overwritten. If the IP cannot be resolved to a country,
  the header is not added.

```yaml
hosts:
  localhost:8000:
    endpoint:
      type: http
      inject_country: true
```

The IPv4 geolocation database is compiled into the binary as a static lookup
table. IPv6 lookups use an IP2Location LITE DB1 `.BIN` file
(`ip_v6/IP2LOCATION-LITE-DB1.IPV6.BIN`) loaded via mmap at startup; the file
is shipped alongside the binary in the Docker image. If the `.BIN` file is
missing, IPv6 clients simply do not receive the header.


## Behind Cloudflare (`cloudflare`)

`cloudflare:` on an endpoint says whether its hostname is proxied by Cloudflare (the orange
cloud):

* not set - each request by the way it came: from the networks of Cloudflare as on `true`,
  from anywhere else (or from anywhere, until the networks are read) as on `false`;
* `true` - only Cloudflare may connect, and the client of a request is its
  `CF-Connecting-IP`. Anything else is closed without a response;
* `false` - the client of a request is the address of the connection, a Cloudflare server too.

A request through Cloudflare without exactly one `CF-Connecting-IP` which is an address is
closed without a response.

```yaml
hosts:
  api.example.com:443:
    endpoint:
      type: https
      cloudflare: true
```

* The networks of Cloudflare are read from `https://api.cloudflare.com/client/v4/ips` at
  startup and then every hour: the proxy needs outbound https to it, and until the first
  read succeeds a `true` endpoint takes no connection.
* Every connection closed this way is written to `$HOME/logs/cloudflare-deviations-<date>-<hour>.log`
  (files are kept 24 hours). A line has the address of the connection with its country
  (`peer=203.0.113.7 peer_country=NL`) and, for a request which came through Cloudflare, the
  client of its `CF-Connecting-IP` with its country (`client=198.51.100.4 client_country=UA`). The
  country is the one of the country database the proxy carries; `-` - an address it has no
  country for (a private one, one it does not know). So is every Cloudflare server which
  connects to a `false` endpoint.
* `mcp` and `tcp` endpoints read no HTTP: with `cloudflare: true` they serve nobody. Without it
  their client is the address of the connection, a Cloudflare server too, and `whitelisted_ip` and
  `whitelisted_country` are checked against it.
* A load balancer between Cloudflare and the proxy hides Cloudflare from it: a `true` endpoint takes
  nothing it brings until it is named in `load_balancer`. See
  [Behind a load balancer](#behind-a-load-balancer-load_balancer).

### Required headers (`request_with_header_only`)

Every request to the endpoint has to come with these headers, each with exactly this value.
A request without one of them, with one of them twice or with another value is closed without
a response and written to the same journal (the header's name, never its value). The headers
never reach the upstream, and their values are shown as `***` in logs and in `get_settings`.

```yaml
hosts:
  api.example.com:443:
    endpoint:
      type: https
      cloudflare: true
      request_with_header_only:
      - X-Zone-Secret: ${zone_secret}
```

Behind Cloudflare it shuts out requests that reach the origin through Cloudflare but not through
your zone (a Worker of another account can name any `Host`). In the zone add a Transform Rule
that modifies the request header with **Set static**: `X-Zone-Secret` = the same long random
string. Keep the value in a variable; variable names are lower_cased.

## Behind a load balancer (`load_balancer`)

`load_balancer:` on an endpoint lists the addresses the load balancer in front of it connects from -
`10.0.0.2`, or a network, `10.0.0.0/29`. The client of a request from there is the one which came to the
balancer - the last address of `X-Forwarded-For`, the balancer writes it itself -, and everything goes
by it: the lists, the limits, the logs, the `X-Forwarded-For` to the upstream.

```yaml
hosts:
  test.example.com:80:
    endpoint:
      type: http
      cloudflare: true
      load_balancer:
      - 10.0.0.2
      - 10.0.0.3
    locations:
    - path: /
      proxy_pass_to: http://10.0.0.7:8000
```

| `cloudflare` | `load_balancer` | |
|---|---|---|
| `true` | not set | Cloudflare → proxy |
| `true` | set | Cloudflare → balancer → proxy; who came to the balancer past Cloudflare is answered `400` |
| not set | set | balancer → proxy; whether Cloudflare is in front of the balancer, each request tells |
| `false` | set | balancer → proxy; the client is who came to the balancer, a Cloudflare server too |

* A request which comes past the balancer is served as without the setting.
* Name the balancer alone: whoever connects from `load_balancer` is believed in whose request it brings.
  It has to be one which reads http - an `http` or an `https` service of a Hetzner Load Balancer; a `tcp`
  service writes no header, and `mcp` and `tcp` endpoints read none: they are refused with the setting.
* Until the address is written, it is the client in the access log, or the `peer` in the
  `cloudflare-deviations` log of a `cloudflare: true` endpoint.
* A health check of a `cloudflare: true` endpoint is a `tcp` one: an http one did not come from Cloudflare,
  and is answered `400`.
* Where a connection is closed without a response elsewhere, the balancer is answered `400`: it stops
  sending requests to a target which closes connections.

## Cross-site requests (`allowed_origins`)

A browser attaches what it holds for a host - its cookies, its client certificate - to every
request to that host, also to a request another site's page starts. A cookie can be held back
with `SameSite`; a client certificate can not. So a foreign page can post a hidden form, or
`fetch(url, {method: "POST", mode: "no-cors", credentials: "include"})`, and the action runs as
the owner of the certificate (it can not read the answer); and it can open a websocket and read
it - the same-origin rule does not cover websockets.

The proxy checks the `Origin` header on every `http`, `https`, `http2` and `https2` endpoint. It
is **on by default**: a request of another site is refused unless the endpoint lists that site.

```yaml
hosts:
  sa.example.com:443:
    endpoint:
      type: https2
      client_certificate_ca: admins_ca
      # the sites besides sa.example.com itself whose pages may post here
      allowed_origins:
      - https://admin.example.com
      - ops.example.com:8443        # a host means https://
      - http://localhost:3000
    locations:
    - proxy_pass_to: http://10.0.0.4:8080
```

* Checked: requests of any method but `GET`, `HEAD` and `OPTIONS` (the CORS preflight), and the
  opening of a websocket (`Upgrade: websocket`, and the h2 extended `CONNECT`). `GET`, `HEAD` and
  `OPTIONS` go on as before.
* No `Origin`: the request is not of a browser (curl, a service) - it goes on.
* `Origin` of the request's own site goes on: the scheme, host and port of its `Host` /
  `:authority`. The host in any case; a missing port is `443` / `80`. The scheme is `https` on an
  endpoint with TLS; on a plain one it is what `X-Forwarded-Proto` of the TLS front says, else
  `http` - so a plain endpoint behind Cloudflare takes the posts of its own `https` page.
* `wss://` and `ws://` in `Origin` count as `https://` and `http://`: some websocket clients of apps
  (Starscream on iOS, Socket.IO over it) send the socket's url there. A browser never does.
* Another origin goes on only if `allowed_origins` names it. `null`, a malformed origin and
  `Origin` sent twice are always refused.
* Refused: `403 Forbidden: cross-site request`, and nothing of the request reaches the upstream.
  Nothing is logged.
* `Origin` itself is passed to the upstream unchanged - it may check it as well.
* An entry is an origin (`scheme://host[:port]`, no path) or a host with its port for an `https`
  one. `null` is not accepted (every sandboxed frame and local file has it). `*` lets every site
  in - for an endpoint other sites really call through CORS.
* The proxy's own OAuth server paths (`oauth:`) are not checked; `tcp` and `mcp` endpoints read no
  requests and are not checked.

CORS of the sites listed in `allowed_origins` is done by the proxy, so the upstream may accept
only `application/json` and refuse every `OPTIONS`:

* A preflight from a listed site (`OPTIONS` with its `Origin` and `Access-Control-Request-Method`)
  is answered by the proxy with `204` and never reaches the upstream: `Access-Control-Allow-Origin:
  <the origin>`, `Access-Control-Allow-Credentials: true`, `Access-Control-Allow-Methods: <the
  method asked for>`, `Access-Control-Allow-Headers: <the headers asked for>`,
  `Access-Control-Max-Age: 600`.
* Every upstream answer to a request from a listed site gets `Access-Control-Allow-Origin: <the
  origin>`, `Access-Control-Allow-Credentials: true` (replacing the upstream's own) and
  `Vary: Origin` - without them the page can not read the answer.
* A preflight from any other origin, and everything of `*`, go to the upstream as before.
* Upgrading: a page that posts to **another** of your hosts (`ui.example.com` → `api.example.com`)
  is refused from this version on, until the target endpoint lists it in `allowed_origins`.

## Settings up SSH tunnels.

By default if there is no settings for SSH tunnel - SSH agent is used.

### To use password please specify
```yaml
ssh:
  ssh_user@10.0.0.5:
    password: password
```


### To use private key please specify
```yaml
ssh:
  ssh_user@10.0.0.5:
    private_key_file: ~/certs/private_key.key
    passphrase: passphrase
```

### What an upstream behind ssh can be

`ssh:user@host->` or `ssh:user@host:port->`, and then the upstream as the ssh host sees it: `http://10.0.0.5:5123`,
`ws://`, or `10.0.0.5:5123` with no scheme. The settings are refused at load time where the proxy can not do what they
say:

- an `https://` or a `wss://` upstream. A tunnel ends at the ssh host, and from there the requests would go on in
  clear: the proxy does not speak TLS through it. The same holds behind `gateway:...->`;
- a unix socket. On this host and behind a gateway it works;
- an ssh host written in another way, with the password in it for instance.

### The key of the server

```yaml
global_settings:
  ssh_known_hosts: ~/.ssh/known_hosts
```

With this setting the key of every ssh server the proxy connects to - for an upstream, a folder, a
certificate, a private key - is checked against the file, as `StrictHostKeyChecking yes` of OpenSSH
does it: a server which is not there, or is there with another key, is not connected to, and the log
says which.

**Without it any key is taken.** Whoever gets between the proxy and the server can answer as the
server then - and be given the password, and hand out the certificates and private keys which are
loaded over ssh. The log says so once.

- A server is written in the file as it is in the settings - by its ip, or by its name; with a port
  other than 22 as `[10.0.0.5]:2222`. `ssh-keyscan -p 22 10.0.0.5 >> ~/.ssh/known_hosts` adds it with
  all the keys it has: compare them with the ones on the server (`ssh-keygen -lf
  /etc/ssh/ssh_host_ed25519_key.pub`) before they are trusted.
- What is in the file is read at every connection: a server which is added there needs no restart. The
  name of the file is read at startup.
- A file which can not be read is an error of the settings.



## API keys

An endpoint, or one of its locations, can take only requests which carry a key of a set in the `X-Api-Key`
header. Any other request is answered **401** with the standard `NOT_AUTHORIZED_PAGE` body (`Unauthorized
access` - the page of every refusal answered 401, an IP list's too), and no upstream connection is opened.

```yaml
variables:
  ci_mcp_key: ...                   # or an environment variable of the same name

api_keys:
  mcp_clients:                      # the id of a set, and its keys
  - 6f1c2a9e-claude-desktop
  - ${ci_mcp_key}                   # a ${lower_case} variable
  admins:
  - very-secret-admin-key

hosts:
  mcp.domain.com:443:
    endpoint:
      type: https
      ssl_certificate: my_ssl_cert
      api_keys_auth: mcp_clients    # every location of the endpoint
    locations:
    - path: /mcp
      type: mcp
      proxy_pass_to: http://internal_mcp:8100/mcp
    - path: /admin
      proxy_pass_to: http://internal_mcp:8100/admin
      api_keys_auth: admins         # in place of mcp_clients
    - path: /health
      proxy_pass_to: http://internal_mcp:8100/health
      api_keys_auth: none           # open, although the endpoint is guarded
```

A client sends the key as `X-Api-Key: 6f1c2a9e-claude-desktop`.

Where `api_keys_auth` goes:

- **On the endpoint** - every location of the endpoint is guarded by the set. `endpoint_templates` can give it
  too; `api_keys_auth` of the endpoint takes the place of the template's, and `none` there takes the
  template's away.
- **On a location** - in place of the set of the endpoint. `none` opens the location.

Where the keys come from - a set is put together from every place which declares keys under its id:

- `api_keys:` of the settings file, of the files it includes, and of the dynamic settings file;
- `api_keys:` of the answers of the urls of `real_time_configurations` (see "Real-time configurations"). A key
  a url does not give any more is not taken after its next read.

A set with no keys - one nothing declares, or one a url has not given yet - lets nobody through: the endpoint
is served, and what the set guards answers everybody with 401. `get_settings` / `get_applied_settings` (MCP)
list every set with how many keys it has, and whether an `api_keys_auth` names it; the keys themselves are
never shown.

The check:

- The header **name** is matched case-insensitively; the **value** byte for byte - letter case included -
  without the spaces around it. A key of the settings is taken without the spaces around it as well.
- The request has to carry **exactly one** `X-Api-Key`. Two are refused, whatever they are: the header goes on
  to the upstream, which might read the other one.
- Every key of the set is compared, each in a time which does not depend on where the two differ.
- A missing key and a wrong one get the same 401.
- A request with a wrong key counts as a **hard failure** for the IP block-list: five within 15 seconds block
  the client for 5 minutes. One with no key at all guesses nothing and counts as a soft failure: thirty of them
  block. A connection which gets through to an endpoint does not take a hard failure back - only the soft ones.
  See "The IP block-list".
- The key is checked before anything of the request goes on, and before the headers of the endpoint and of
  the location are applied. On an endpoint with `oauth`, a guarded location takes a request which carries
  both: the token in `Authorization`, and the key in `X-Api-Key`.
- Its value is never written out: in the logs (with debug on) and on the debug page it is `***`, in every
  spelling of the name (`X_Api_Key` too). So are `Authorization`, `Proxy-Authorization`, `Cookie` and
  `Set-Cookie`, and the headers of `request_with_header_only`. The keys of `api_keys:` - and the other secrets
  of the settings: `variables`, `client_secret` of `g_auth` and of `oauth`, `consent_password`, `signing_key`,
  the `password` and `passphrase` of `ssh` - are kept as such from the moment the settings are read.
- `X-Api-Key` is **forwarded to the upstream as it came**: the upstream may tell its clients apart by it. To
  keep it from the upstream, take it off with `modify_http_headers` of the location, of the endpoint or of its
  template:

```yaml
    - path: /mcp
      api_keys_auth: mcp_clients
      modify_http_headers:
        remove:
          request:
          - x-api-key
```

- A change of the keys - by a reload of the settings, of a port or of an endpoint, or by a url - applies to the
  connections already open from their next request.

What refuses the settings:

- `api_keys:` with the id `none`: it is what opens a location. A url which answers with one has that answer
  refused.
- A key which is empty, has a control character, or still has `${` in it once the variables are put in. A key
  takes `${lower_case}` variables only: a `${UPPER_CASE}` name is one of the system variables, which are put
  into headers per request, and would stay in the key as the very text of the placeholder.
- `auth_header`, which `api_keys_auth` took the place of - with a word on `api_keys_auth`: a location with it
  left in would otherwise be open to everybody.

`api_keys_auth` can not be checked by a `type: mcp` or a `type: tcp` endpoint, which read no request: such an
endpoint serves nobody - see "An endpoint which can not apply an access setting". To guard an MCP server, use
`type: https` on the endpoint with a location of `type: mcp`, as above. On `http`, `https`, `http2` and
`https2` endpoints it works the same, for every location type: `http`, `http2`, `mcp`, `mcp-h2`,
`unix+http`, files, static, `dynamic`.

More: [docs/api-keys.md](docs/api-keys.md).

## Google OAuth authentication

It is possible to use Google OAuth authentication for the endpoints.

```yaml
hosts:
  localhost:8000:
    endpoint:
      type: https
      ssl_certificate: my_ssl_cert  
      google_auth: g_auth_id

g_auth:
  g_auth_id:
    client_id: ...
    client_secret: ...
    whitelisted_domains: domain1.com;domain2.com
```

`whitelisted_domains` is required: the domains of the emails which are let in, separated by `;` or `,`.
`"*"` lets in any email Google signs in. An account is let in only with an email which Google has verified. A reload
applies a changed `g_auth` block at once: who is signed in with an email of a domain which is not in the list any
more is refused from the next request on.

Two paths of the endpoint are the proxy's own and never reach the upstream: `/authorized`, where Google sends the
browser back to - register `https://<host>[:<port>]/authorized` as a redirect URI of the client at Google -, and
`/logout`, which ends the sign-in. Who is not signed in gets a page with the link to Google in place of whatever
was asked for; these pages are not to be cached (`Cache-Control: no-store`).

A sign-in lasts 24 hours. It is kept in the cookie `x-authorized`, encrypted with a key derived from
`session_key` of `global_settings.connection_settings`, and it is good for the `g_auth` block it was made
with. Without a `session_key`, or with one shorter than 16 characters, the key is random: everybody signs in
again after the proxy restarts. The cookie is between the browser and the proxy: the upstream gets the other
cookies of the request and never this one.

No script of a page sees the cookie (`HttpOnly`), and it does not come with the requests which pages of other sites
make (`SameSite=Lax`) - so an application opened in a frame of another site asks to sign in. An endpoint with
`allowed_origins` is called by the pages of the listed sites on behalf of its user: there the cookie is
`SameSite=None`, and it is the check of `Origin` which tells the listed sites from the rest (see "Cross-site
requests").

`google_auth` works on `https` and `https2` endpoints. An endpoint of another type which names it serves nobody: see "An endpoint which can not apply an access setting".

### Google sign-in for MCP servers and web applications

A `g_auth` block signs browsers in. For MCP servers - and for web applications on the same terms - name an id which
is no block of `g_auth`:

```yaml
hosts:
  "mcp.example.com:443":
    endpoint:
      type: https2
      ssl_certificate: my_ssl_cert
      google_auth: jetdev
    locations:
    - path: /jetdev
      type: mcp-h2
      proxy_pass_to: http://10.0.0.5:8000/mcp
```

What it is, is set over the encrypted API of the control port, and kept in the secure store (see "Initialize: the files
key and the network keys"):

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
  "whitelist": [{"email": "ivan@gmail.com", "ip": "203.0.113.5"}],
  "ip_white_list": "office"
}
```

- A person signs in with Google in the browser, and lets their MCP client in with a button, once for every MCP server.
  The client is given the address of the server alone: no client id, no secret. The services behind the proxy do no
  authentication, and get the email in `X-Forwarded-User`.
- Both expirations are in minutes. From an address a person has signed in from they are let in for
  `same_ip_session_expiration` after their last sign-in there - one sign-in is enough for all of their MCP servers -,
  from any other one for `other_ip_session_expiration` after the session was issued. Whoever comes from an address of
  `whitelist` is let in as its email with no sign-in.
- `ip_white_list` is the id of a ready list of `ip_white_lists` - of the settings, or of a url, as ip-whitelister gives
  it: whoever comes from an address which has its user there (`203.0.113.7:ivan@gmail.com`, see
  [IP Whitelisting](#ip-whitelisting)) is let in as this user, with no sign-in too. The other entries of the list say
  nothing here: whoever comes from them signs in.
- `emails` and `domains` are who is let in. Taken out of them, a person is signed out at once.
- Register `https://<host>[:<port>]/authorized` of every such endpoint as a redirect URI of the client at Google.
- `client_secret` can be left out when something else is changed: the one which is kept stays.
  `/api/google-auth/v1/list` (`{}`) gives back all but the secret, `/api/google-auth/v1/delete` (`{"id": "jetdev"}`)
  removes it.
- The same over MCP, in [admin mode](#mcp-admin-mode): `set_google_auth`, `get_google_auths`, `delete_google_auth`. The
  secret is written to no log, but it goes through the conversation with the agent: to keep it out of there, give it
  over the encrypted API and leave `client_secret` out of the call of the tool.
- Who is let in now - the user, the IP address and its country, until when - is in the admin ui ("Authorized
  users"), in `signed_in_users` of `GET /api/configuration/Current`, and over MCP: `get_signed_in_users`.
- The sessions are kept in an encrypted file next to the secure store, and go on after a restart. Until
  `POST /api/initialize` the endpoint answers `503`: nobody is asked to sign in again because of it.
- Any MCP client signs in this way: every program on the computer of the person - Claude Code, Codex, Grok Build, ... -,
  and of the clients on a site Claude, ChatGPT and Grok. An endpoint has either this or `oauth`.

How it works, the rules in full and the paths the proxy answers itself:
[docs/google-sessions.md](docs/google-sessions.md).


## OAuth 2.1 authorization server

An endpoint can make the proxy act as an OAuth 2.1 authorization server, so
clients that only offer a **Client ID** and **Client Secret** — the "Add custom
connector" dialog on claude.ai is the motivating one — can reach an upstream
that does no authentication of its own.

Prefer `api_keys_auth` (see [API keys](#api-keys)) whenever the client can be
configured with a static key in a header. Use `oauth` when it cannot. When the
service has to know who comes, let people sign in with Google: a client needs
neither an id nor a secret then (see [Google sign-in for MCP servers and
web applications](#google-sign-in-for-mcp-servers-and-web-applications)).

```yaml
oauth:
  claude:
    client_id: "${mcp_oauth_client_id}"
    client_secret: "${mcp_oauth_client_secret}"
    consent_password: "${mcp_consent_password}"

hosts:
  "mcp-home.jetdev.eu:443":
    endpoint:
      type: https              # NOT `type: mcp` — see below
      ssl_certificate: my_ssl_cert
      oauth: claude
    locations:
    - path: /mt-risks
      type: mcp
      proxy_pass_to: http://127.0.0.1:8123/mt-risks
```

The user then enters `https://mcp-home.jetdev.eu/mt-risks` as the URL, the same
`client_id` / `client_secret`, and the `consent_password` on the consent screen
the proxy renders.

### `oauth` block fields

| Field | Required | Meaning |
| --- | --- | --- |
| `client_id` | yes | The pre-registered client. There is no dynamic client registration. |
| `client_secret` | yes | Checked on the token endpoint, via the form body or HTTP Basic. |
| `consent_password` | yes | What a human types on the consent screen to approve the connector. |
| `public_url` | no | Issuer override. Defaults to the request's own scheme + `Host`. Set it when something in front rewrites either. |
| `signing_key` | no | Pins the token signing key. A random string of 32 characters or more: `openssl rand -base64 32`. |
| `signing_key_file` | no | Where a generated key is kept. Default `~/.my-reverse-proxy-oauth/{block_id}.json`. |
| `access_token_ttl_sec` | no | Default `3600`. |
| `refresh_token_ttl_sec` | no | Default `2592000` (30 days). |

All fields go through `${variable}` substitution, so the secrets can stay out of
the settings file: a name is lower cased, in `variables:` and in the environment
alike. `oauth` can also be set on an `endpoint_templates` entry.

### Behavior

- The endpoint answers `/.well-known/oauth-authorization-server`,
  `/.well-known/openid-configuration`,
  `/.well-known/oauth-protected-resource/<location path>`, `/oauth/authorize`
  and `/oauth/token` itself. These are matched before locations, so a location
  under `/oauth` or `/.well-known` is shadowed on such an endpoint.
- Every other request on the endpoint must carry `Authorization: Bearer <token>`
  minted by this proxy; otherwise it gets **401** with a `WWW-Authenticate`
  header pointing at the resource metadata.
- Authorization Code + **PKCE S256** only. `plain` is refused.
- Accepted redirect URIs are `https://claude.ai/api/mcp/auth_callback` and RFC
  8252 loopback (`127.0.0.1`, `localhost`, `[::1]`) on any port, which is what
  Claude Code uses.
- The `Authorization` header is **stripped before proxying** — the token belongs
  to the proxy, not to the upstream, as the MCP authorization spec requires. If
  the upstream needs its own credential, add it with endpoint-level
  `modify_http_headers.add`.
- Tokens are stateless and signed; the signing key is generated once and kept on
  disk so a restart does not log the connector out. Delete its file and reload the
  settings to take back every token of the block.
- A token opens the resource the client asked for - or, when it named none, the
  endpoint it was authorized at - and only with the `oauth:` block it was issued
  by. Another endpoint with the same block asks for a token of its own.
- A wrong consent password or client secret counts as a hard failure for the IP
  block-list: see "The IP block-list".
- `whitelisted_ip`, `client_certificate_ca` and `allowed_users` still apply, and
  they apply to the OAuth endpoints too. `api_keys_auth` is checked in addition
  to the OAuth gate, on the proxied requests: those carry the token in
  `Authorization` and the key in `X-Api-Key`.

### Endpoint type

`oauth` works on `type: http`, `https`, `http2` and `https2`. It does **not**
work on `type: mcp` and `type: tcp`, which are raw bridges that never parse
HTTP: a host with that combination is refused when the configuration is
compiled, and is not served. Use `type: https` on the endpoint with `type: mcp`
on the location, as in the example above.

Full details, the request flow and troubleshooting: [docs/mcp-oauth.md](docs/mcp-oauth.md).


## IP Whitelisting

It's possible to IP whitelist and given endpoint

```yaml
hosts:
  localhost:8000:
    endpoint:
      type: http
      whitelisted_ip: id_of_ip_list
      
      
ip_white_lists:
  id_of_ip_list:
    - "10.0.0.5"
    - "10.0.0.1-10.0.0.5"
    - "10.0.1.0/24"
    - "203.0.113.7:ivan@gmail.com"
```

An entry is an IPv4 address, a `from-to` range of them (both ends in it), a subnet - `10.0.1.0/24`, a prefix of
0 to 32 bits; `10.0.1.7/24` is the same subnet - or `*`, which lets every address in. An entry which is none of
them fails the settings load, with the list it is in. The lists hold IPv4 addresses: an IPv6 client is in none of
them (unless the list has `*`), and one behind a dual-stack socket (`::ffff:10.0.0.5`) is the IPv4 address it
carries. The same entries are taken by `global_settings.ip_blocklist_white_list` and `allowed_ip` of the gateway
server.

One address may have its user after a `:` - an email, or a name: `203.0.113.7:ivan@gmail.com`, `203.0.113.7:ivan`.
What has an `@` has to be an email. A range, a subnet and `*` have no user. `whitelisted_ip` lets the address in either
way; whose it is matters to a [Google sign-in](#google-sign-in-for-mcp-servers-and-web-applications) which takes the
list (`ip_white_list`): the user is let in with no sign-in, and the service gets them in `X-Forwarded-User`. An address
which the list gives to two users, or to a user and once more to nobody, is of nobody: whoever comes from it signs in.

Same rules can be applied to any location

```yaml
hosts:
  localhost:443:
    endpoint:
      type: https

    locations:
    - proxy_pass_to: http://10.0.0.4:7702
      whitelisted_ip: id_of_ip_list 
```

* `"*"` among the entries lets every address in.
* A list with no entry (`id_of_ip_list: []`) lets nobody in.
* A `whitelisted_ip` naming a list which `ip_white_lists` does not declare lets nobody in as well.
  The host loads all the same; the proxy prints that the list is not declared. A list taken out
  of the settings stops letting in whom it let in at the next reload.
* A refused request is answered `401` with the page a refused api key gets, `Unauthorized access`:
  it tells neither that a list refused it nor the address the endpoint listens on.

```yaml
ip_white_lists:
  everybody:
    - "*"
  nobody: []
```


## Rate limiting (`rate_limit`)

How many requests one client may make - nginx's `limit_req`. Set on an endpoint (every location
of it together) and/or on a location (its own, on top of the endpoint's):

```yaml
hosts:
  example.com:443:
    endpoint:
      type: https2
      rate_limit: 50/s          # one client, all locations together
    locations:
    - path: /login
      proxy_pass_to: http://10.0.0.5:8080
      rate_limit: 5/m           # and no more than 5 a minute here
      rate_limit_burst: 5
    - proxy_pass_to: http://10.0.0.5:8080
```

- `rate_limit`: `<requests>/s`, `/m` or `/h`.
- `rate_limit_burst`: the requests a client may make at once; absent - the number of the rate (`5/m`
  lets 5 come at once, then one every 12 seconds).
- A request over it is answered `429 Too Many Requests` with a `Retry-After`; on `http` / `https` the
  connection is closed after it.
- A client is its address - through Cloudflare the one of `CF-Connecting-IP`, through the
  `load_balancer` of the endpoint the one it tells - and an IPv6 client its /64 network. A client of a
  unix socket is not limited.
- Counted before `api_keys_auth`, so guessing a key is limited as well. The one of the endpoint covers
  everything the endpoint answers: the pages of its `oauth` server too. A reload of the settings starts every
  count anew.
- A `type: tcp` and a `type: mcp` endpoint see no requests: with a `rate_limit`, of their own or of a location, they
  are refused, and so they are with `max_request_body`, `allowed_origins` and `load_balancer`. The connections
  of one client are limited by `max_connections_per_ip` of `global_settings`.

## The IP block-list

A client which misbehaves is not served for 5 minutes. Counted within 15 seconds:

- **5 hard failures** block it: a wrong key of `api_keys_auth`, a wrong consent password or client secret of
  `oauth`, bytes on a TLS port which are no TLS;
- **30 soft ones** do: a request without a key where `api_keys_auth` asks for one, malformed HTTP, a TLS
  handshake which fails or is for a host nothing here serves. A connection which gets through to an endpoint
  forgives them.

A new connection of a blocked client is closed as it is accepted. A request of it - through a connection it had
already, through Cloudflare or a load balancer - is answered `429 Too Many Requests` with a `Retry-After`. The
connections of `tcp` and `mcp` endpoints which are open stay open.

A client is counted as it is for `rate_limit`: by its address - through Cloudflare the one of
`CF-Connecting-IP`, through the `load_balancer` of the endpoint the one it tells - and an IPv6 one by its /64
network. The servers of Cloudflare and the balancers themselves are never counted, and neither is an address of
`global_settings.ip_blocklist_white_list`: put there whoever brings the requests of many people from one address -
an office, the servers of a hosted MCP client. (A proxy in front of this one goes to `load_balancer`: see
[Behind a load balancer](#behind-a-load-balancer-load_balancer).)

`GET /api/IpBlocklist/Check?ip=` of the control port tells whether an address is blocked, and
`POST /api/IpBlocklist/Unblock` lifts its block.

## Country whitelisting

An endpoint or a location can be served only to clients of some countries. The countries are
declared as a list under an id, and `whitelisted_country` names the list - the same way as
`whitelisted_ip` names a list of `ip_white_lists`.

```yaml
hosts:
  domain.com:443:
    endpoint:
      type: https
      whitelisted_country: id_of_country_list

    locations:
    - proxy_pass_to: http://10.0.0.4:7702
    - path: /admin
      proxy_pass_to: http://10.0.0.4:7703
      whitelisted_country: only_ua

country_white_lists:
  id_of_country_list:
    - UA
    - DE
    - POL
  only_ua:
    - UA
```

* A country is the ISO 3166 code of two letters (`UA`) or of three (`UKR`), in any letter case.
  A code which is not a country - the host does not load, and says why: a typo must not quietly
  keep a country out.
* `"*"` among the entries lets every client in, whatever its country - and with no country at
  all.
* A list with no entry (`[]`) lets nobody in, and so does a `whitelisted_country` naming a list
  which `country_white_lists` does not declare: the host loads, and the proxy prints that the list
  is not declared.
* The country of a client is looked up by the address of its connection, in the country
  database the proxy carries (the same one `inject_country` uses: IPv4 built in, IPv6 from
  `ip_v6/` next to the binary). An address it has no country for - a private one (`10.x`,
  `172.16-31.x`, `192.168.x`), the loopback, one it does not know - is in no list: such a client
  is refused by every country list but `"*"`. A client which comes through another proxy or a NAT
  has the country of that proxy's address - except through Cloudflare, where the client is the
  address of `CF-Connecting-IP` (see [Behind Cloudflare](#behind-cloudflare-cloudflare)), and
  through the `load_balancer` of the endpoint, where it is the address the balancer tells (see
  [Behind a load balancer](#behind-a-load-balancer-load_balancer)).
* `whitelisted_country` can be set on the endpoint, on an endpoint template, and on a location.
  A location's list applies on top of its endpoint's: a client has to be in both.
* With `whitelisted_ip` and `whitelisted_country` both set, a client has to pass both: adding a
  country list never lets in anybody an ip list keeps out.
* A refused client gets what a client refused by `whitelisted_ip` gets: `401` on an http
  endpoint, a closed connection on `tcp` and `mcp` endpoints (and on `https` / `https2` when the
  endpoint's list refuses it at the TLS handshake). A connection from a unix socket has no address
  and is not restricted.
* The lists are checked for every request, by the host the request is routed to - not only when
  the connection is opened.



## Endpoint templates 

If several endpoints have the same configuration it is possible to use templates

```yaml
hosts:
  domain.com:443:
    endpoint:
      type: https
      template_id: endpoint_template_id


endpoint_templates:
  endpoint_template_id:
    ssl_certificate: ssl_cert_id
    google_auth: google_auth_id
    whitelisted_ip: 10.0.0.0
    modify_http_headers:
      add:
        request:
        - name: x-real-ip
          value: '${ENDPOINT_IP}'
        response:
        - name: header-name1
          value: value1
        - name: header-name2
          value: value2
      remove:
        request:
        - header-name1
        - header-name2
        response:
        - header-name3
        - header-name4
```

A template takes `ssl_certificate`, `client_certificate_ca`, `google_auth`, `oauth`, `whitelisted_ip`,
`whitelisted_country` and `api_keys_auth` - an endpoint which names its own one has that one in the place of
the template's - and `modify_http_headers`, which goes together with the endpoint's own: first the headers of
`global_settings`, then those of the template, then those of the endpoint, a header of the same name added by
the later one. Every other setting is one of an endpoint, and refuses the settings in a template.

## Allowed users list

It is possible to specify allowed users list for the endpoints which has authentication

```yaml
hosts:
  domain.com:443:
    endpoint:
      type: https
      allowed_users: list_id

allowed_users:
  list_id: 
  - email1@domain.com
  - email2@domain.com
  - email3@domain.com

```

Allowed users can be located in remote file. To specify remote file please use next example:

```yaml
hosts:
  domain.com:443:
    endpoint:
      type: https
      allowed_users: list_id

allowed_users:
  from_file: 
  - http://remote_host:5123/allowed_users_list.yaml
  - ~/allowed_users_list.yaml
  - root@127.0.0.1->~/allowed_users_list.yaml

```

In this case - allowed_users configuration with id='list_id' must be located inside of one of remote files specified in yaml.



### Compressing the http body
Sometimes if proxy pass is done to remote endpoint by ssh - it would be wise to compress http body

`compress: true` of a location gzips the body of a request on its way to the upstream - a body of 2048 bytes and more, held whole in memory for it - and the upstream has to take a gzipped body. It works for the h2 clients of `http` / `http2` endpoints and on `https2` endpoints; to the requests of http/1.1 clients of `http` / `http2`, and on `https` endpoints, it is not applied.

```yaml


  8005:
    endpoint:
      type: http2  

    locations:       
    - path: /service1
      type: http2  
      compress: true

```




### Timeouts for Remote HTTP Endpoints
Remote HTTP endpoints have default timeouts: 5 seconds (`connect_timeout`) for establishing a connection and 15 seconds (`request_timeout`) for completing a request.

Values are in milliseconds (`1000` = 1 second). Both are part of the [timeout cascade](#timeouts--connection-tuning--overview): the example below sets them per-location, but you can also set defaults on the `endpoint:` or in `global_settings`, with the more specific level winning.

```yaml

  8989:
    endpoint:
      type: http

    locations:
      - path: /
        proxy_pass_to: http://127.0.0.1:8080
        connect_timeout: 1000  # ms — 1 second connection timeout
        request_timeout: 2000  # ms — 2 second request timeout

```

# GATEWAY

Two or more instances of reverse proxy can be connected as network and forward traffic through gateway.

A gateway is there to use everything on the other machine as if from that machine itself, and there is nothing to list for it: every address and unix socket it reaches - the control port of its proxy too, which asks for no login -, any file its proxy can read, up to about 4.9 MiB, and the certificates of the server with their private keys. The client has all of it on the server. The server has the files of the client, and connects to what the client reaches once the client has `allow_incoming_forward_connections`.

So connect machines which are all yours, and see that nobody else is let in: `authorized_keys` and `allowed_ip` of the server say who is, `server_public_key` of the client says which server it takes for its own.

Gateway authentication is based on SSH Ed25519 keys, both ways. The server holds a list of authorized public keys; each client signs the handshake with its private key. The server signs it with a key of its own, and a client which knows the public half connects to that server and to no other one. There are no shared secrets.

The two ends of a gateway speak the same version of the protocol: update them together. An end of another version is refused, with both versions in the log.

## Generating a key pair

A standalone helper generates an OpenSSH-format Ed25519 key pair ready to drop into the settings:

```sh
cargo run --bin gateway_keygen -- ~/gateway_keys/client_identity
```

It writes two files:

- `~/gateway_keys/client_identity` — the private key, referenced from the client's `ssh:` registry entry (`private_key_file`).
- `~/gateway_keys/client_identity.pub` — the public key, added to the server's `gateway_server.authorized_keys`.

Generate one key pair per client, and one for the server: its private key stays with the server (`gateway_server.ssh_credentials`), the line of its `.pub` file goes to every client (`server_public_key`).

## Server side

```yaml
ssh:
  gateway_server_identity:
    private_key_file: ~/gateway_keys/server_identity

gateway_server:
  port: 30000
  ssh_credentials: gateway_server_identity   # the key the clients know this server by
  authorized_keys:
    - ~/gateway_keys/client_identity.pub
    - ~/gateway_keys/another_client.pub
  allowed_ip:        # optional, restricts which source IPs may connect
    - 10.0.0.5
    - 10.0.1.10-10.0.1.20
  debug: false       # optional, default false
```

- `ssh_credentials` or `private_key` - optional, one of them. The key of the server: the id of an `ssh:` entry with a `private_key_file` (Ed25519), or the id of a private key of the secure store. The clients which have its public half in `server_public_key` connect to this server and to no other one. The server says the line for them in its log when it starts. Without a key the server works, and its clients can not check that it is the one they connect to; a key of the secure store counts from the next handshake after it is installed, and until then the server goes on without it.
- `authorized_keys` - optional. List of paths to OpenSSH public key files (one per allowed client), read at startup. Must be Ed25519. A key of a file comes in under any gateway name. Besides them the server lets in the keys the secure store authorizes - each under its own gateway name and from its own ip white list only, set over the encrypted API or MCP and counted from the next handshake on, with no restart (see "Gateways set over the API or MCP" below). With no files the server lets in only those: nobody until the proxy is initialized.
- `allowed_ip` - optional. If present, only connections from the listed IPs are accepted; any other connection is closed right after `accept`, before the handshake. Entries are IPv4 addresses, `from-to` ranges and subnets (`10.0.0.0/24`), the same as in `ip_white_lists`. An invalid entry fails the startup.

## Client side

```yaml
ssh:
  gateway_identity:
    private_key_file: ~/gateway_keys/client_identity
    passphrase: optional_passphrase   # optional, only if the key is encrypted

gateway_clients:
  gateway_name:
    remote_host: 10.0.0.0:30000
    ssh_credentials: gateway_identity   # id of the ssh: registry entry above
    server_public_key: ssh-ed25519 AAAA...   # the key of the server: the client connects to no other one
    connect_timeout: 5000 # ms, optional, default 5000
    compress: 2 # compression level, optional, default 0 - no compression
    allow_incoming_forward_connections: true
    sync_ssl_certificates:
      - my_ssl_cert
      - another_ssl_cert
```

- `ssh_credentials` - id of an entry in the `ssh:` registry that points to the client's private key (`private_key_file`). The key must be Ed25519; password-only ssh entries are not supported for gateway. Either this or `private_key`.
- `private_key` - the id of a private key of the secure store, installed over the encrypted API (see "A gateway key in the secure store" below). Either this or `ssh_credentials`.
- `server_public_key` - optional, and worth setting: the public key of the gateway server, the line `ssh-ed25519 AAAA...` itself and not a file. The client connects to the server which proves to hold the key; with any other one - or with one which has no key - the handshake fails, and nothing is sent to it. Take the line from the server: its log, its `.pub` file, or `/api/gateway-server/v1/get`. Without the setting the client connects to whoever answers at `remote_host`, and its log says so once, with the key it was shown. A line which is not a key fails the startup.
- `compress` - is optional: the compression level of this gateway connection. `0`, the default, is no compression; `1` is LZ4, the fastest; `2`, `3`, `4` and `5` are Zstandard of its levels 1, 3, 6 and 9 - they pack better than LZ4 and slower, the higher the level the slower; `6`, `7`, `8` and `9` are the same Zstandard levels as one stream for the whole connection - every batch is packed with what went before it, so small requests and answers pack 3 to 5 times better than at `2`-`5`, at the cost of a stream kept on both ends. Everything that travels over the connection is packed with the level, in both directions: the client says it in its handshake, and the server packs what it sends to it with the same. The server has no setting of its own. What can not be made smaller - TLS, media, what is packed already - travels as it is. A level which is not in the table fails the startup. How much every level saves and how fast it is - measured on real data - and which one suits which link: [docs/gateway-compression.md](docs/gateway-compression.md).
- allow_incoming_forward_connections - is optional. Without this parameters - no Forward connections are allowed through gateway from Server side to Client side. Forward connections from Client side to Server side need no setting.
- sync_ssl_certificates - is optional. List of SSL certificate ids to pull from the remote Gateway Server. See the `SSL Certificate Sync via Gateway` section below.


### A gateway key in the secure store

The private key of a client need not be a file on the disk. It can be kept in the secure store (see
"Initialize: the files key and the network keys") and named by its id:

```yaml
gateway_clients:
  gateway_name:
    remote_host: 10.0.0.0:30000
    private_key: london        # in place of ssh_credentials
```

The client takes the key at every connect. Until the proxy is initialized and the key is installed it does
not connect, and says once that it waits. A key installed, or replaced, is used by the next connect.

`private_key:` of `gateway_server` names the key of the server the same way. A server does not wait for it: until
the key is there it lets in the clients which do not check it.

The keys are installed over the encrypted API of the control port: every call is encrypted with a network
key, and answered encrypted with the same key. Body encryption is supported by FlUrl and my-http-server;
`bin/encrypted_call` is a client for it, which reads the network key from a file:

```sh
# install (or replace) the key `london` - an Ed25519 key in OpenSSH form, what gateway_keygen writes
jq -n --rawfile key london.key '{id: "london", private_key: $key}' \
  | encrypted_call http://127.0.0.1:8000 /api/private-keys/v1/set ~/.network-key
# -> {"id":"london","public_key":"ssh-ed25519 AAAA..."}   the line for authorized_keys of the server

echo '{}' | encrypted_call http://127.0.0.1:8000 /api/private-keys/v1/list ~/.network-key
echo '{"id": "london"}' | encrypted_call http://127.0.0.1:8000 /api/private-keys/v1/delete ~/.network-key
```

- `passphrase` goes with a key encrypted with one: `{id, private_key, passphrase}`. The store keeps the key
  itself, so the passphrase is not needed later.
- The control port may be its unix socket: `http+unix:///var/run/my-reverse-proxy/control.sock`.
- The first line of the encrypted body names the route the call is for - `POST /api/private-keys/v1/delete`,
  and the JSON after it: the path of a request is outside its encryption, and a body which came to another
  route than its own is refused with `400`. `encrypted_call` writes the line; a client of your own should too.
  A body without it is taken as it is, except by the calls which change something and say nothing of it (`{}`).
- A call in plain text is refused with `415`, one before initialize with `503`. Only
  `/api/private-keys/v1/download` gives a private key; every other answer carries the public halves only, and
  MCP never gives a private key.

A key can be generated by the proxy itself, and given out to connect with it:

```sh
# a new Ed25519 key `london`; an id which has a key is refused with 409
echo '{"id": "london"}' | encrypted_call http://127.0.0.1:8000 /api/private-keys/v1/generate ~/.network-key
# -> {"id":"london","public_key":"ssh-ed25519 AAAA..."}

# the key itself, in OpenSSH form - what /api/private-keys/v1/set of another proxy installs
echo '{"id": "london"}' | encrypted_call http://127.0.0.1:8000 /api/private-keys/v1/download ~/.network-key
# -> {"id":"london","private_key":"-----BEGIN OPENSSH PRIVATE KEY-----\n...","public_key":"ssh-ed25519 AAAA..."}
```

### Gateways set over the API or MCP

The gateway server, a connection to a gateway, and the keys a gateway server lets in can be kept in the
secure store instead of the settings files: set over the encrypted API (the connections and the keys over MCP
in its admin mode too), and in effect at once - no settings file, no restart.

| Route (encrypted, `POST`) | Body | Answer |
|---|---|---|
| `/api/gateway-server/v1/set` | `{port, private_key?, allowed_ip?, debug?}` | the server as kept |
| `/api/gateway-server/v1/delete` | `{}` | `{deleted}` |
| `/api/gateway-server/v1/get` | `{}` | `{secure_store, running: {source, listen, public_key, clients}}` |
| `/api/gateway-connections/v1/set` | `{id, remote_host, private_key, server_public_key?, compress?, connect_timeout?, allow_incoming_forward_connections?, sync_ssl_certificates?, debug?}` | the connection as kept |
| `/api/gateway-connections/v1/delete` | `{id}` | `{id, deleted}` |
| `/api/gateway-connections/v1/list` | `{}` | `{gateway_connections: [{..., connected}]}` |
| `/api/gateway-authorized-keys/v1/set` | `{id, public_key, ip_white_list}` | `{id, public_key, ip_white_list}` |
| `/api/gateway-authorized-keys/v1/delete` | `{id}` | `{id, deleted}` |
| `/api/gateway-authorized-keys/v1/list` | `{}` | `{authorized_keys: [{id, public_key, ip_white_list}]}` |

- The gateway server is `gateway_server` of the settings with no `authorized_keys` files: it lets in the keys
  of the store alone. It listens at `0.0.0.0:<port>` as soon as it is set and after every initialize. Set
  again, it replaces the one before, whose clients are disconnected: on another port the new one listens
  first, and a port which can not be had is refused with `409`, the one before running on untouched; on the
  same port the one before stops first. Removed, its port is closed. While the settings have a
  `gateway_server`, the one of the store is refused. `private_key` names the key of the server, which has to be
  in the store; `running.public_key` is its public half - the `server_public_key` of the clients.
- A connection has the fields of an entry of `gateway_clients`, and signs its handshake with the private key
  of the store `private_key` names - which has to be there. Its client starts as soon as it is set, and after
  every initialize from then on; routes name it as `gateway:<id>->...`. Set again, it is replaced: its client
  starts over, and what went through the old gateway connection is closed. Removed, its client stops and
  its gateway connection is closed. The id of a gateway client of the settings is refused with `409`.
- An authorized key is bound: its `id` is the gateway name the client comes in under - the id of its
  connection or of its `gateway_clients` entry - and `ip_white_list` the addresses it connects from (entries
  of `ip_white_lists`: addresses, `from-to` ranges, subnets, `*` for any; at least one). A handshake under
  another name, or from another address, is refused - so one client can not take the name, and the routes, of
  another. The gateway server takes it from the next handshake on, besides the keys of its `authorized_keys`
  files. Removed, it is refused at the next handshake; a connection it let in stays up.

Two ways to connect proxy B to the gateway server of proxy A, with no file on either side:

```sh
# The link is named `b` on both sides: routes name it as gateway:b->... on A and on B.

# 0. The gateway server of A, with a key of its own: B connects to the one which holds it.
server_key=$(echo '{"id": "gateway-server"}' \
  | encrypted_call http://a:8000 /api/private-keys/v1/generate ~/.network-key-a | jq -r .public_key)
echo '{"port": 30000, "private_key": "gateway-server"}' \
  | encrypted_call http://a:8000 /api/gateway-server/v1/set ~/.network-key-a

# 1. The key made by A, given to B over the encrypted API.
public_key=$(echo '{"id": "for-b"}' \
  | encrypted_call http://a:8000 /api/private-keys/v1/generate ~/.network-key-a | jq -r .public_key)
jq -n --arg key "$public_key" '{id: "b", public_key: $key, ip_white_list: ["203.0.113.7"]}' \
  | encrypted_call http://a:8000 /api/gateway-authorized-keys/v1/set ~/.network-key-a
echo '{"id": "for-b"}' | encrypted_call http://a:8000 /api/private-keys/v1/download ~/.network-key-a \
  | jq '{id: "to-a", private_key}' | encrypted_call http://b:8000 /api/private-keys/v1/set ~/.network-key-b
jq -n --arg key "$server_key" \
  '{id: "b", remote_host: "a.example.com:30000", private_key: "to-a", server_public_key: $key}' \
  | encrypted_call http://b:8000 /api/gateway-connections/v1/set ~/.network-key-b

# 2. The key made by B - it never leaves B - which is what MCP does in admin mode:
#    generate_private_key on B -> get_public_key on B
#    -> set_gateway_authorized_key on A (id b, B's address) -> set_gateway_connection b on B, with
#    get_public_key of the server's key on A as its server_public_key.
```

### Secure settings: hosts in the secure store

Hosts with their endpoints and locations - and anything else of the settings schema: `variables:`,
`ip_white_lists:`, `ssl_certificates:`, ... - can be kept in the secure store as one YAML document, the
secure settings. They are merged with the settings files like the dynamic settings file, after it: a host of
theirs takes the place of a host of the files with the same id. They are read and set over the encrypted API
only, as a whole - read the document, change it, give the whole of it back - and, like the dynamic settings
file, applied by a reload:

```sh
# the document as it was set - nothing when there is none
echo '{}' | encrypted_call http://127.0.0.1:8000 /api/secure-settings/v1/get ~/.network-key > secure.yaml

# edit secure.yaml, then set it: the body is the YAML itself
encrypted_call http://127.0.0.1:8000 /api/secure-settings/v1/set ~/.network-key secure.yaml
# -> {"bytes_kept":212}
# then reload - the MCP tool reload_settings, in admin mode - to apply it

# a blank document removes it
echo | encrypted_call http://127.0.0.1:8000 /api/secure-settings/v1/set ~/.network-key
```

```yaml
# secure.yaml
variables:
  billing_upstream: http://10.0.0.17:8080
hosts:
  billing.example.com:443:
    endpoint:
      type: https2
      ssl_certificate: wildcard
    locations:
    - proxy_pass_to: ${billing_upstream}
```

- The settings are compiled with the document before it is kept: one which is not settings YAML, or with
  which the settings do not compile, is refused with `400`, and nothing is kept. The error never quotes the
  document - it says where, or which field is unknown or missing.
- Kept is not applied: like a change of the dynamic settings file, it is applied by a reload - the MCP tool
  `reload_settings`, which works in admin mode only (see "MCP admin mode" below). A reload applies every part
  at once: the files, the dynamic settings file and the secure settings.
- The store opens at initialize: until then the hosts of the document are not served. The initialize which
  opens it applies the settings with the document - as the files are applied at the start.
- Once applied, the hosts are what the proxy runs. Over MCP, `get_settings` and `get_applied_settings` show them -
  with their names and errors - only in admin mode or to a session from an address of the
  admin-read-mode-ip-whitelist; to any other session they are left out, and `hidden_secure_hosts` says how many.
  The admin ui shows them like the hosts of the files.

Over MCP the document is read with `get_secure_settings` and set with `set_secure_settings` - the same full
replace, applied by `reload_settings`. `set_secure_settings` works in admin mode; `get_secure_settings` in admin
mode, or from an address of the admin-read-mode-ip-whitelist (see "MCP admin mode").

### MCP admin mode

The MCP tools which change the proxy work only while admin mode is open: `set_dynamic_settings`,
`reload_settings`, `init_ssl_certificate`, `init_client_certificate_ca`, `generate_private_key`,
`set_gateway_connection`, `delete_gateway_connection`, `set_gateway_authorized_key`,
`delete_gateway_authorized_key`, `set_google_auth`, `delete_google_auth`, `set_secure_settings`,
`set_admin_read_mode_ip_whitelist`; and so do the tools which read what admin mode guards -
`get_dynamic_settings` (the file is given as it is, the secrets in it too), `get_secure_settings`,
`get_google_auths`, `get_signed_in_users`, `get_admin_read_mode_ip_whitelist` - but these work without it too, for
an MCP session from an address of the admin-read-mode-ip-whitelist. Only the operator opens admin mode, with an
encrypted call - no MCP tool does - and it is open for the address that call came from only:

```sh
echo '{"minutes": 10}' | encrypted_call https://admin.example.com /api/mcp/v1/admin-mode ~/.network-key
# -> {"open":true,"seconds_left":600,"ip":"203.0.113.7","country":"DE"}
echo '{"minutes": 0}' | encrypted_call https://admin.example.com /api/mcp/v1/admin-mode ~/.network-key   # closes it
```

- An MCP session from another address is refused, and so is one which has come from more than one address:
  the tools need the session to come from the address admin mode was opened from. Closing it is a call from any
  address.
- The call may name the address to open it for: `{"minutes": 10, "ip": "203.0.113.7"}` - inside the
  encryption, so nobody on the way changes it. Without `ip` it is the address of the call - encrypted, so its
  sender holds a network key: the first entry of
  its `X-Forwarded-For` when it is an address, the real address of the client, from whatever peer, over the unix
  socket as over TCP; without it, the peer address. The answer says which address it is open for.
- The address of an MCP request - not signed by anything - is, when it comes from this host (the loopback or
  the unix socket, one as the other: the proxy relays to either after its own rules), the first entry of the
  `X-Forwarded-For` the proxy writes: the client - the address Cloudflare gives for a request through
  Cloudflare, the one the `load_balancer` of the endpoint tells for a request through it, the address of the
  connection otherwise. The header of a request from the network is not believed, so nobody can name the
  operator's address in it.
- The unix socket and the loopback with no address in `X-Forwarded-For` are `this host`: opened from there,
  admin mode is open for MCP sessions of this host only - a session the proxy relays to the control socket
  from a client is that client, not this host. A client of the public port which is on this host itself (an
  ssh tunnel to the port) is the address the proxy writes for it, `127.0.0.1`.
- The admin-read-mode-ip-whitelist: the addresses from which MCP sessions read everything admin mode guards,
  with no admin mode, and write nothing. IPv4 addresses, `from-to` ranges, subnets - never `*`; kept encrypted in
  the store; set with `set_admin_read_mode_ip_whitelist` in admin mode only, read with
  `get_admin_read_mode_ip_whitelist` like any guarded read. Empty - reading needs admin mode too. A session of
  this host, or one which has come from more than one address, is never in it.
- `get_mcp_admin_mode` tells the address it is open for and its country, where the session comes from, and
  whether it is open for it, and whether the guarded reads work for it (`admin_read_for_this_session`). The same over the encrypted API, changing nothing - with the address of the call
  itself, as the proxy sees it:

  ```sh
  echo '{}' | encrypted_call https://admin.example.com /api/mcp/v1/admin-mode/get ~/.network-key
  # -> {"open":true,"seconds_left":412,"ip":"203.0.113.7","country":"DE",
  #     "your_ip":"203.0.113.7","your_country":"DE","open_for_you":true}
  ```
- It is open for the minutes given, 60 at most (`{}` - 10), in place of the time and the address it had, and
  closes by itself. It is closed after every start.
- Reading is never gated: `get_mcp_admin_mode`, `get_public_key`, `get_gateway_connections`,
  `get_gateway_authorized_keys`.
- A private key never leaves the proxy over MCP: `generate_private_key` and `get_public_key` give public keys
  only. Neither does the `client_secret` of a way to sign in with Google: `get_google_auths` leaves it out.
- Admin mode is of `/mcp`. The admin ui and the rest of `/api` - the reloads, the uploads of certificates,
  `Unblock` - are the operator's and work without it: whoever reaches them runs the proxy. Give an agent
  `/mcp` alone, not the whole control port.

To Setup location through gateway
```yaml
hosts:
  7777:
    endpoint:
      type: tcp
    locations:
    - proxy_pass_to: gateway:gateway_name->192.168.1.1:5123

  5203:
    endpoint:
      type: http
    locations:
    - proxy_pass_to: gateway:gateway_name->http://localhost:8000

  5204:
    endpoint:
      type: http2
    locations:
    - proxy_pass_to: gateway:gateway_name->http://localhost:8000   # http/1.1 upstream
    - path: /grpc
      type: http2
      proxy_pass_to: gateway:gateway_name->http://localhost:9000   # cleartext http2 (h2c) upstream
```

Gateway locations work on `http` and `http2` endpoints, for http/1.1 upstreams and for
cleartext http2 (h2c) upstreams (`type: http2`). A unix socket
upstream works the same way - `gateway:gateway_name->unix+http:///var/run/app.sock` - since
the far side connects to the socket path itself. The gateway only carries the connection:
TLS to the upstream through a gateway is not supported, and an `https://` one is refused at
load time. Neither is MCP: a location of
`type: mcp` / `type: mcp-h2`, or an endpoint of `type: mcp`, whose `proxy_pass_to` is a
gateway is refused at load time.



allow_incoming_forward_connections  - is optional. It is a setting of the gateway client (`gateway_clients`, see "Client side" above), not of a location. Without this parameters - no Forward connections are allowed through gateway from Server side to Client side.



## SSL Certificate Sync via Gateway

SSL certificates can be distributed centrally from the Gateway Server to one or more Gateway Clients. The server stores and renews certificates as usual; clients request the ones they need by id through the Gateway channel and keep them in memory.

### How it works

1. The Gateway Server holds the source of truth: certificates are loaded from `ssl_certificates:` (local files, SSH, etc.) the same way as a standalone proxy. It gives any of them, with its private key, to any client it lets in. One which no host of the server uses is loaded when a client asks for it.
2. Each Gateway Client lists the certificate ids it wants in `sync_ssl_certificates`.
3. Right after the handshake, the client sends a `SyncSslCertificatesRequest` with its list. For each requested id the server replies either with a `SyncSslCertificates` packet (if it has that cert) or with `SyncSslCertificateNotFound` (if it does not). The client caches received certs in-memory, overwriting any existing entry with the same id. It takes only the ids of its own list: a certificate it did not ask for is not taken, whatever the server sends.
4. A timer on the client wakes up every 60 seconds, checks the cached sync-origin certificates, and re-requests any id that is missing or has 1 day or less before expiry. Fresh certs on the server are therefore picked up automatically without a reconnect.
5. If the server responds with `SyncSslCertificateNotFound` for a previously cached gateway-pushed cert, the client removes it from its cache. Local (non-gateway-pushed) certificates with the same id are never touched — the client's own `ssl_certificates:` entries are safe. If the server restarts and a cert hasn't finished loading when a request arrives, the client temporarily loses it and then re-fetches it on the next 60s tick — so transient gaps self-heal in under a minute.
6. On client reconnect the full list is requested again, so transient disconnects never leave the client out of date.

The certificate with id `self_signed` is never pushed over the wire — self-signed certs are generated locally on demand.

### Server side

No extra configuration is required on the server beyond the usual `ssl_certificates:` block and a running `gateway_server`:

```yaml
gateway_server:
  port: 30000
  authorized_keys:
    - ~/gateway_keys/client_identity.pub

ssl_certificates:
  - id: my_ssl_cert
    certificate: ~/certs/cert.cer
    private_key: ~/certs/cert.key
  - id: another_ssl_cert
    certificate: ~/certs/another_cert.cer
    private_key: ~/certs/another_cert.key
```

### Client side

Add `sync_ssl_certificates` to the Gateway Client entry with the list of certificate ids that should be pulled from the server. The ids must match those defined on the server.

```yaml
ssh:
  gateway_identity:
    private_key_file: ~/gateway_keys/client_identity

gateway_clients:
  gateway_name:
    remote_host: 10.0.0.0:30000
    ssh_credentials: gateway_identity
    sync_ssl_certificates:
      - my_ssl_cert
      - another_ssl_cert

hosts:
  localhost:443:
    endpoint:
      type: https
      ssl_certificate: my_ssl_cert
    locations:
    - type: http
      proxy_pass_to: http://backend:5123
```

The client does not need its own `ssl_certificates:` entry for ids listed in `sync_ssl_certificates` — HTTPS listeners resolve the certificate from the in-memory cache that the gateway sync populates. If both a local `ssl_certificates:` entry and a pushed cert share an id, the pushed one overwrites the local one on each sync.

On the console the client prints a line for every cert it receives, e.g.:

```
received ssl_certificate 'my_ssl_cert' from gateway [gateway_name]
```

And when the server reports a cert as missing, the client removes its cached copy:

```
removed ssl_certificate 'my_ssl_cert' — not present on gateway [gateway_name]
```

### When to use it

- One or more edge proxies (clients) need to terminate TLS for domains whose certificates are managed centrally (Let's Encrypt renewals, rotation, compliance).
- You want to avoid distributing private keys via configuration management or SSH to each node.
- Certificates on the server are renewed by the existing `SslCertsRefreshTimer` — clients converge to the new cert within a minute without a restart or reconnect.



## Gateway reliability

The gateway TCP transport uses a race-free single-channel writer internally —
outgoing payloads travel through an `mpsc` channel that carries the bytes
themselves rather than separate "wake the writer" signal events. This eliminates
a class of lost-wakeup bugs that could cause a long-running gateway to silently
stall after extended uptime under heavy traffic. A frame is never dropped for
want of room in the channel; data frames instead wait for a share of a 2 MiB
write budget per gateway connection, so a fast upstream is read at the speed of
the gateway link rather than buffered in memory.

What else holds under failures, without any configuration:

- A connection closed by either end delivers everything sent before the close.
- A failure reaches the other end as a failure, not as a clean end: when the
  client of a tunnelled connection resets, a byte pump fails or a write times
  out, the target's connection is reset, and when the target resets, so is the
  client's; a gateway connection going down resets the targets behind it. A
  clean close still arrives as the end of the stream: the gateway says which
  it was (`FIN` / `RST`). A unix-socket target can not be reset - it sees the
  end of the stream.
- If any part of a tunnelled connection fails - either direction of its byte
  pumps, the write to the target, the peer - the whole connection is closed on
  both ends, and every loop working for it stops as soon as it has delivered
  what was sent before the close.
- A tunnelled connection lives as long as bytes move either way: a one-way
  stream is not cut by the silence of its other direction, a connection silent
  both ways for `read_timeout` is closed.
- A reader or target slower than the gateway link slows down only its own
  connection: each tunnelled connection holds at most 8 MiB per direction in
  memory, a connection waiting for its reader takes nothing from the others,
  and the credit which lets it go on never waits behind other connections'
  data.
- A client which leaves in the middle of a streaming response (SSE) takes the
  upstream connection with it - through a gateway or directly - instead of
  handing it back to the pool while it is still busy with that response.
- An upload the target does not take within 30 seconds of the close is given
  up on, and the target's TCP connection is reset rather than closed, so the
  target does not take a stream cut short for a complete one.
- When a gateway connection goes down, every connection tunnelled through it is
  closed at once - nothing waits for a timeout - and its target is reset.
- A gateway link too slow for its traffic is torn down rather than kept alive:
  pings get no priority, so a client whose uplink stays saturated for over 9
  seconds with nothing coming back reconnects.
- A client which vanished without closing its socket is dropped by the server
  after 30 seconds of silence; the client itself detects a dead server in 10-13
  seconds and reconnects. A handshake must complete within 10 seconds.
- After a reconnect the new connection stays registered, whenever the old one is
  finally torn down.

The exact rules are in [docs/gateway-protocol.md](docs/gateway-protocol.md).



## Timeouts & connection tuning — overview

Read this first to decide which knob you need and where to set it.

### The cascade — where a timeout wins

The **timeout set** below can be specified at three config levels. They are
layered, lowest priority first, each overriding the one before it, on top of the
compiled-in defaults:

```
HardCode  <  global_settings  <  endpoint (listen endpoint)  <  location
```

So a value set on a `location` beats the same value on its `endpoint`, which
beats `global_settings`, which beats the hardcoded default. A level that leaves
a field unset simply lets the level below show through — you only set what you
want to change, at the broadest level that makes sense.

### Units

**Every timeout is an integer number of milliseconds.** `1000` = 1 second,
`60000` = 1 minute. ⚠️ `5` means **5 milliseconds**, not 5 seconds — a common
foot-gun. The only non-millisecond knobs are the **buffer sizes**, which take a
raw byte count or a `Kb` / `Mb` / `Gb` suffix (e.g. `512Kb`, `1Mb`, `2Gb`).

### The timeout set

Every key below is written the same way at any level it supports — same name,
same unit. The **Levels** column says how far down the cascade each key is read:

- **global → endpoint → location**: per-request knobs; the most specific level wins.
- **global → endpoint**: transport-level idle timeouts. They live on the connection (one reader/writer shared by all requests), so they resolve at the endpoint and a `location`-level value is ignored.

| Key | Unit | Default | Levels | Controls |
|-----|------|---------|--------|----------|
| `connect_timeout` | ms | 5000 | global→endpoint→location | TCP/TLS connect to the HTTP upstream (also the pool's connect). |
| `request_timeout` | ms | 15000 | global→endpoint→location | Time to complete a full HTTP request/response to the upstream. |
| `pool_size` | int | 5 | global→endpoint→location | Connections held in the h1/h2 upstream pool. |
| `pool_ping_timeout` | ms | 1000 | global→endpoint→location | Per-probe timeout of the h2 liveness check. **h2 + liveness URL only.** |
| `pool_hot_window` | ms | 3000 | global→endpoint→location | Idle window after a success during which the h2 probe is skipped. **h2 + liveness URL only.** |
| `read_timeout` | ms | 180000 (3m) | global→endpoint | Idle read timeout on every byte pump — H1 request/response body transfer, MCP tunnel, TCP port-forward, WebSocket. A TCP port-forward or WebSocket session is torn down only when neither direction has moved bytes for this long; a one-way stream keeps it open. Doubles as dead-peer detection. On `http2` / `https2` it is also the longest silence inside a request body the proxy holds whole before sending it on (to an http/1.1 upstream): the client gets `408`. |
| `write_timeout` | ms | 30000 (30s) | global→endpoint | Idle write timeout on every byte pump (same paths as `read_timeout`). On `http2` / `https2` it is also how long a client may take nothing of an answer - an h2 stream whose window it keeps shut, an http/1.1 client which reads nothing: then the connection is cut (nginx's `send_timeout`). |
| `header_read_timeout` | ms | 30000 (30s) | global→endpoint | The whole head of a request has to arrive within this, at whatever pace — `http`, `https`, `http2`, `https2` endpoints. Covers the wait of a keep-alive connection for its next request, and everything before the first request - on `http` / `http2` from the connect, the first bytes which tell h2 from http/1.1 included. See [Slow clients](#slow-clients). |
| `tls_handshake_timeout` | ms | 10000 (10s) | global→endpoint | The TLS handshake of `https`, `https2` and `mcp` endpoints, from the accepted connection — the ClientHello included. |
| `h2_keep_alive_interval` | ms | 30000 (30s) | global→endpoint | How often an h2 client of an `http2` / `https2` endpoint is sent a PING. |
| `h2_keep_alive_timeout` | ms | 20000 (20s) | global→endpoint | How long the answer to that PING may take before the connection is closed. |
| `h2_idle_timeout` | ms | 180000 (3m) | global→endpoint | An h2 connection of an `http2` / `https2` endpoint with no request on it for this long is closed with a GOAWAY (nginx's `keepalive_timeout`). A browser opens a new one when it needs it. |

Keys that don't apply to a given endpoint type (e.g. `pool_size` on a `type: tcp`
endpoint) are simply ignored there.

Until it is known which endpoint of a port a connection is for — during the TLS handshake (the
endpoint is picked by the ClientHello), and on a port of several vhosts until the first request
names its host — the **longest** value among the endpoints of the port applies to
`header_read_timeout`, `tls_handshake_timeout` and `h2_keep_alive_*`, so no endpoint is held to
less than its own setting.

### Slow clients

A client that opens a connection and never finishes what it has to send — sends nothing, or a
request head a byte at a time (slowloris), or a body that stops coming — must not hold a socket
and a task for ever: a few thousand of them would use up the file descriptors of the process.
What cuts each of them, by default:

| What the client does | Endpoints | Cut by | Default |
|---|---|---|---|
| Connects to a TLS port, sends nothing (or a ClientHello a byte at a time) | `https`, `https2`, `mcp` | `tls_handshake_timeout` | 10 s |
| Sends a request head that does not end, at any pace | `http`, `https`, `http2`, `https2` | `header_read_timeout` | 30 s |
| Keeps a keep-alive connection open and sends no next request | `http`, `https`, and http/1.1 clients of `https2` | `header_read_timeout` | 30 s |
| Connects to `http` / `http2` and sends nothing - or not enough to tell h2 from http/1.1, or the h2 preface and no request | `http`, `http2` | `header_read_timeout`, from the connect | 30 s |
| Finishes the TLS handshake and sends no request | `https2` | `header_read_timeout` | 30 s |
| Stops answering h2 PINGs (gone without a FIN) | `http2`, `https2` | `h2_keep_alive_interval` + `h2_keep_alive_timeout` | 30 s + 20 s |
| Goes silent in the middle of a request body | `http`, `https`; `http2`, `https2` to an http/1.1 upstream | `read_timeout` (between two pieces) | 3 min |
| Takes nothing of an answer - keeps its h2 window shut, or reads nothing | all four | `write_timeout` | 30 s |
| Keeps an h2 connection open with no request on it | `http2`, `https2` | `h2_idle_timeout` | 3 min |

What is deliberately **not** cut, so that long-lived exchanges keep working:

- `header_read_timeout` is about the head only. On `http` / `https` the wait for the next request
  starts when the answer to the previous one is out: a slow upstream, a long download or a long
  poll is not timed as the client's wait. A body, a websocket or an SSE stream is never timed by
  it.
- A request body the proxy streams to an h2 upstream (an `http2` location) is not timed: a gRPC
  stream may rightly be silent for long, and its upstream sees every byte as it comes. A client
  that is gone is still noticed by the PINGs.
- An answer which waits for its upstream - an SSE stream between its events, a long poll - is not
  timed by `write_timeout`: the client is not to blame for that. A client which pauses a large
  download for longer than `write_timeout` is cut, as nginx cuts it at `send_timeout`.
- `tcp` and `mcp` endpoints forward bytes and never read a head: only `tls_handshake_timeout`
  (for `mcp`) and `read_timeout` apply to them.

The head of an http/1.1 request is limited by `max_request_head_size` (64 KB) - on `http` /
`https`, and for the http/1.1 clients of `https2` - and answered `431` past it; the headers of an
h2 request by `h2_max_header_list_size` (16 KB). A connection serves at most
`max_requests_per_connection` requests (1000) and is then closed - an h2 one with a GOAWAY, once
the requests on it are answered - and an h2 client may have `h2_max_concurrent_streams` (128) of
them open at once. All four are keys of `global_settings`; see the table below.

The connections themselves are limited too, as they are accepted - before a byte of them is read:
at most `max_connections` at once on all the ports of `hosts` together (half the open files limit
of the process, `ulimit -n`, unless given), and `max_connections_per_ip` from one address (1000).
A connection over either is closed and written to the log of its port. The addresses of
Cloudflare and of every `load_balancer` - they bring the connections of all their clients - and of
`ip_blocklist_white_list` are held to `max_connections` only. Unix sockets are of the host itself
and are not limited.

The **control port** (`global_settings.http_control_port`: the admin ui, the API, MCP) is served
by `my-http-server`, which times the head of every http/1.1 request and the first bytes of a
connection itself; it takes `header_read_timeout` from `global_settings`. An h2 client of it is
not timed past its preface, and the other keys above do not apply there. It is not meant for the
internet: it listens on `127.0.0.1` unless `http_control_port` names another address.

### Request bodies held in memory

Where the upstream can not take a request body as a stream, the proxy reads the whole body into
memory and sends it on in one piece. On `http2` / `https2` endpoints that is the body of a request:

- to a location whose upstream is not an h2 one - an h2 request to an http/1.1 upstream always;
- to a location with `compress: true`;
- of a websocket handshake.

A body streamed to an h2 upstream, and every body on `http` / `https` endpoints (the proxy's own
pipeline), is not held: it goes through as it comes.

A held body is limited twice:

| Setting | Where (YAML) | Default | When it is reached |
|---|---|---|---|
| `max_buffered_request_body` | `global_settings`, `endpoint` (the endpoint wins) | `100Mb` | A larger body is answered `413 Payload Too Large`. One which says so in its `content-length` is refused before a byte of it is read. |
| `max_buffered_request_bodies_total` | `global_settings` | `512Mb` | All held bodies together, every endpoint. A body which would take them over it is answered `503`, and the answer is written to the log of 5xx answers. |

The total is what limits the memory: the first alone would not, since an h2 connection carries up
to 200 requests at once and the connections are not counted. A body is counted as it arrives, and
no longer once the upstream has answered. The default of `100Mb` is the upload limit of the Free
and Pro plans of Cloudflare: what passes Cloudflare passes here.

Sizes are a raw byte count or a number with `Kb`, `Mb` or `Gb`. `0`, a value which is not a size,
and a `max_buffered_request_body` larger than `max_buffered_request_bodies_total` fail the
settings load.

```yaml
global_settings:
  max_buffered_request_body: 20Mb          # every endpoint which says nothing of its own
  max_buffered_request_bodies_total: 1Gb

hosts:
  uploads.example.com:443:
    endpoint:
      type: https2
      max_buffered_request_body: 500Mb     # this one takes large uploads
    locations:
      - proxy_pass_to: http://10.0.0.5:8080
```

#### Any request body (`max_request_body`)

`max_request_body` (`global_settings`, `endpoint` - the endpoint wins) limits every request body,
streamed or held - nginx's `client_max_body_size`. Unlike the two above it is not there by default:
it is a rule of what a site takes, not a guard of the memory.

- A body which says it is larger (`content-length`) is answered `413` before anything goes upstream
  - on `http` / `https` the connection is closed after it.
- A body which does not say - chunked, or an h2 one without `content-length` - is cut as it passes
  the limit: on `http` / `https` the connection is closed, and an h2 upstream gets an error of the
  body instead of the rest of it. (Counted as it comes on the wire: on `http` / `https` the framing
  of the chunks is counted too.)
- A body held in memory is held to the smaller of `max_request_body` and
  `max_buffered_request_body`.

### Outside the cascade (fixed scope)

| Setting | Where (YAML) | Unit | Default | Controls |
|---------|--------------|------|---------|----------|
| `pool_supervisor_interval` | `global_settings` | ms | 10000 (10s) | How often the single global supervisor sweeps every pool. One timer for all pools, so it can't be per-endpoint/location. |
| `default_h2_livness_url` | `global_settings` | path | (unset) | Enables the h2 active liveness probe (without it, pool recovery is reactive only). |
| `connect_to_remote_timeout` | `global_settings.connection_settings` | ms | 5000 | Connect timeout for **`type: tcp`** port-forward endpoints. |
| `buffer_size` | `global_settings.connection_settings` | bytes/`Kb`/`Mb` | `512Kb` | Pump buffer for `type: tcp` port-forward endpoints. |
| `mcp_buffer_size` | `endpoint` (`type: mcp`) | bytes/`Kb`/`Mb` | `512Kb` | Per-connection MCP read buffer (endpoint-scoped). |
| `max_buffered_request_body` | `global_settings`, `endpoint` | bytes/`Kb`/`Mb`/`Gb` | `100Mb` | One request body held in memory. See [Request bodies held in memory](#request-bodies-held-in-memory). |
| `max_buffered_request_bodies_total` | `global_settings` | bytes/`Kb`/`Mb`/`Gb` | `512Mb` | All request bodies held in memory at once. |
| `max_request_body` | `global_settings`, `endpoint` | bytes/`Kb`/`Mb`/`Gb` | none | Any request body, streamed or held (nginx's `client_max_body_size`). See [Request bodies held in memory](#request-bodies-held-in-memory). |
| `tls_min_version` | `global_settings`, `endpoint` | `1.2` / `1.3` | `1.2` | The oldest TLS a client of `https`, `https2` or `mcp` may connect with (nginx's `ssl_protocols`). |
| `max_requests_per_connection` | `global_settings` | int | 1000 | Requests a client connection serves before it is closed - an h2 one with a GOAWAY (nginx's `keepalive_requests`). |
| `max_request_head_size` | `global_settings` | bytes/`Kb`/`Mb` | `64Kb` | The head of an http/1.1 request, `8Kb` to `1Mb`; larger is answered `431`. |
| `h2_max_concurrent_streams` | `global_settings` | int | 128 | Requests open at once on one h2 connection. |
| `h2_max_header_list_size` | `global_settings` | bytes/`Kb`/`Mb` | `16Kb` | The decoded headers of one h2 request. |
| `max_connections` | `global_settings` | int | half of `ulimit -n` | Client connections held at once on all the ports of `hosts` (nginx's `worker_connections`). |
| `max_connections_per_ip` | `global_settings` | int | 1000 | ... of them from one address; Cloudflare, every `load_balancer` and `ip_blocklist_white_list` aside (nginx's `limit_conn`). |
| `connect_timeout` | `gateway_clients.<name>` | ms | 5000 | Connect timeout for a gateway-client link. |

### Example — defaults at global, override at endpoint and location

```yaml
global_settings:
  connect_timeout: 3000      # default connect for every upstream
  request_timeout: 20000     # default request budget for every upstream

hosts:
  8005:
    endpoint:
      type: http2
      request_timeout: 60000 # this endpoint's locations get 60s by default
    locations:
      - path: /slow
        proxy_pass_to: https2://api.internal:443
        request_timeout: 120000   # this one location overrides to 120s
      - path: /
        proxy_pass_to: https2://api.internal:443
        # inherits 60000 from the endpoint, 3000 connect from global
```

### Which knob for which symptom

- **HTTP upstream slow to fail when down** → lower `connect_timeout` (set it at the level you want it to apply).
- **Long-running HTTP request being cut off** → raise `request_timeout`.
- **Too few / too many upstream connections** → `pool_size`.
- **Dead h2 upstream detected too slowly** → set `default_h2_livness_url`, then tune `pool_supervisor_interval` (sweep rate) and `pool_hot_window`.
- **MCP tunnel / body transfer dropped on a long-idle peer** → raise `read_timeout` (on the endpoint or globally).
- **WebSocket drops while idle (no app traffic)** → raise `read_timeout`, or make either side send a heartbeat shorter than `read_timeout`.
- **`type: tcp` forward hangs connecting** → lower `connect_to_remote_timeout`.
- **Uploads answered `413`** on `http2` / `https2` → raise `max_buffered_request_body` on the endpoint.
- **Uploads answered `503` while many are on their way** → raise `max_buffered_request_bodies_total`.
- **Gateway link slow to fail** → `connect_timeout` on the gateway client.
- **Clients behind slow links cut while sending a request head** → raise `header_read_timeout`.
- **Idle keep-alive connections closed too early / kept too long** → `header_read_timeout` (it is also the keep-alive idle time of http/1.1 clients).
- **A load balancer in front answers `502` now and then, after a silence** → raise `header_read_timeout` above the time the balancer keeps its idle connections: it sent a request into one the proxy was closing.
- **Many half-open connections to a TLS port** → lower `tls_handshake_timeout`.

Detailed sections: [Remote HTTP endpoint timeouts](#timeouts-for-remote-http-endpoints),
MCP **Connection Settings** (under the MCP endpoint docs), and
[HTTP/2 upstream pool](#http2-upstream-pool) below.



## HTTP/2 upstream pool

All HTTP/2 upstreams (`http2`, `https2`, `unix+http2`) share a single named pool
per endpoint instead of opening one connection per request or per incoming
connection. This lets the proxy multiplex tens of thousands of concurrent
requests over a fixed-size set of upstream h2 connections.

### Behavior

- **Pool key**: `(scheme, host, port)`. Two locations pointing to the same
  endpoint share the same pool — opening a second `https2://api:443` location
  does not double the upstream FD count.
- **Pool size**: **5** connections per endpoint by default, overridable
  per-location via `pool_size`.
- **Cold start**: the pool is created at config load / hot-reload, and a
  background supervisor immediately starts filling the 5 slots. If a request
  arrives before any slot is connected, the proxy returns **503**
  `Upstream unavailable`.
- **Reactive recovery**: a dead `MyHttp2Client` auto-reconnects on the next
  `do_request` (transient drops self-heal). If the upstream stays down, slots
  remain empty and the supervisor retries on every tick (10s by default).

### Active liveness check (optional)

If `default_h2_livness_url` is set in `global_settings`, the supervisor
periodically issues a `GET` to that path on each connected slot that has been
idle longer than the **hot window**. Statuses in `200..=205` keep the slot;
anything else (including a timeout or hyper error) tears the slot down on the
spot, and the supervisor reconnects it on the next tick. There is no
multi-failure counter — a single failed probe is enough.

This active probe is **HTTP/2 only**. HTTP/1 pools (`http`, `https`,
`unix+http`, `ws`, `wss`) never probe — their supervisor only refills empty
slots — so `pool_ping_timeout` and `pool_hot_window` have no effect on h1
locations (only `pool_size` does).

```yaml
global_settings:
  default_h2_livness_url: /health
```

Pool tuning parameters. Everything below is in **integer milliseconds** (except
`pool_size`). `pool_size`, `pool_ping_timeout` and `pool_hot_window` are part of
the [timeout cascade](#timeouts--connection-tuning--overview) — settable at
`global_settings`, the `endpoint:`, or the `location`, most-specific wins. The
supervisor tick is **outside** the cascade: one timer sweeps every pool, so it
lives only in `global_settings`.

| Parameter         | YAML key                  | Scope                       | Unit | Default | Effective when |
|-------------------|---------------------------|-----------------------------|------|---------|----------------|
| Pool size         | `pool_size`               | cascade (global→ep→location)| int  | 5       | always (h1 + h2) |
| Connect timeout   | `connect_timeout`         | cascade (global→ep→location)| ms   | 5000    | always (also the pool's connect) |
| Ping timeout      | `pool_ping_timeout`       | cascade (global→ep→location)| ms   | 1000    | **h2 only**, and only if `default_h2_livness_url` is set |
| Hot window        | `pool_hot_window`         | cascade (global→ep→location)| ms   | 3000    | **h2 only**, and only if `default_h2_livness_url` is set |
| Health-check tick | `pool_supervisor_interval`| `global_settings` only      | ms   | 10000   | always |

The **hot window** is how long a connection is considered "hot" after its last
successful use — within that window the supervisor skips the liveness probe.

```yaml
hosts:
  8005:
    endpoint:
      type: http2
    locations:
      - path: /
        proxy_pass_to: https2://api.internal:443
        pool_size: 10          # optional, default 5
        pool_ping_timeout: 500 # ms, optional, default 1000
        pool_hot_window: 2000  # ms, optional, default 3000

global_settings:
  default_h2_livness_url: /health
  pool_supervisor_interval: 5000  # ms, optional, default 10000
```

If `default_h2_livness_url` is not set, the supervisor only refills empty slots
and never actively probes — recovery is purely reactive on the next request.

### Settings cases

**1. Minimal — pool with reactive recovery only**

```yaml
hosts:
  8005:
    endpoint:
      type: http2
    locations:
    - type: http2
      proxy_pass_to: http://backend:5123
```

5 connections to `backend:5123` are opened at startup. No active probe; if the
upstream dies, requests fail until the supervisor refills slots on the next
10s tick.

**2. With active liveness probe**

```yaml
global_settings:
  default_h2_livness_url: /health

hosts:
  8005:
    endpoint:
      type: http2
    locations:
    - type: http2
      proxy_pass_to: http://backend:5123
```

Same as above, plus every 10s (the default `pool_supervisor_interval`) the
supervisor sends `GET /health` on each connected slot that has been idle past
the hot window. A single non-`200..=205` response (or a timeout) recreates the
slot.

**3. Two locations on the same upstream → one shared pool**

```yaml
hosts:
  8005:
    endpoint:
      type: http2
    locations:
    - path: /api/v1
      type: http2
      proxy_pass_to: http://backend:5123
    - path: /api/v2
      type: http2
      proxy_pass_to: http://backend:5123
```

`backend:5123` still gets only **5** upstream connections — both paths
multiplex over the same pool.

**4. Unix socket upstream**

```yaml
global_settings:
  default_h2_livness_url: /health

hosts:
  8005:
    endpoint:
      type: http2
    locations:
    - type: unix+http2
      proxy_pass_to: ~/sockets/myapp.sock
```

5 UDS connections to the socket; liveness probe uses `:authority = localhost`.

### Authority handling

For TCP/TLS upstreams the probe `:authority` is the canonical `host:port`. For
`unix+http2` the supervisor uses `localhost` as a placeholder (the upstream
must accept that authority — services built on `MyHttpServer >= 0.8.3` do).

### Telemetry

The `/configuration` admin endpoint exposes `remote_connections` with new keys
for the h2 pools:

- `h2://host:port`
- `h2s://host:port`
- `uds-h2://path`

Each value is the number of currently connected (ready) slots out of 5.

## Include other files

You can split config files into several config files and include them to .my_reverse_proxy file

```yaml
include:
- ~/other_config_file.yaml
- ~/other_config_file2.yaml
```

`hosts` is not required in any of the files - the main one included. The hosts may all be in
the included files, and a file may hold nothing but variables, certificates or ssh settings.
`hosts:` with nothing under it is the same as no `hosts`. A host id which is in two files is
taken from the file read last: the main file first, then the includes in their order, then the
dynamic settings file.

## Dynamic settings file

A single settings file can be designated as the **dynamic settings file** — a
config fragment that is editable at runtime over MCP and merged into the running
configuration exactly like an `include:` file.

```yaml
dynamic_configurations_file: ~/.my-reverse-proxy-dynamic
```

Behavior:

- It is merged the same way as an `include:` entry — same schema as the main
  `~/.my-reverse-proxy` file. Anything you can put in the main file (hosts,
  variables, ssl_certificates, …) can go here.
- It is **allowed to be missing**. Unlike a regular `include:`, a non-existent
  dynamic settings file is silently skipped (it may not have been written yet),
  so the proxy starts fine before the file exists.
- It is **allowed to be blank**. A file that is empty or holds nothing but
  spaces and line breaks is not parsed at all and contributes no settings.
- Leading `~/` is expanded to `$HOME/…`.

### Editing over MCP

The MCP server exposes tools to read and write this file without touching the
main config:

- **`get_dynamic_settings`** — returns the resolved path, whether the file
  exists, and its raw YAML content (empty if it does not exist yet) - the
  secrets in it too, so it works in MCP admin mode, or for a session from an
  address of the admin-read-mode-ip-whitelist.
- **`set_dynamic_settings`** — full-file replace. The YAML is validated against
  the settings schema before writing; on a parse error nothing is written, and
  the error tells the place without quoting a value of the file.
  Empty or whitespace-only content is accepted as-is (no data). A file which is
  not there yet is created for its owner alone (`0600`); one which is keeps its
  permissions. It works in
  MCP admin mode only: what is written is applied by any reload, and by the
  next start.
- **`reload_settings`** — applies the written file to the running proxy, with the files and the secure
  settings. It works in MCP admin mode only (see "MCP admin mode").

The intended workflow is always: `get_dynamic_settings` → edit the returned
content → `set_dynamic_settings` (full body) → `reload_settings`. Because
`set_dynamic_settings` is a full-file replace, the content you send must already
contain everything you want to keep plus your changes.

### Inspecting what is applied

- **`get_settings`** — what the files declare *now* (a fresh compile).
- **`get_applied_settings`** — what is *currently live* (a snapshot from the
  last successful reload).

Diffing the two shows whether there are pending changes that a
`reload_settings` would apply.

# Running on Windows

On Windows the proxy is built with the MSVC toolchain and reads the same settings. This section lists what differs
from Linux.

## Build prerequisites

- Rust stable with the MSVC toolchain, `x86_64-pc-windows-msvc` - what `rustup` installs by default on Windows;
- Visual Studio Build Tools 2017 or later with the "Desktop development with C++" workload (the MSVC compiler and
  the Windows SDK) - it compiles the C code of `aws-lc-sys`, `ring`, `zstd-sys` and `lz4-sys`;
- NASM on `PATH`, for `aws-lc-sys` - or set `AWS_LC_SYS_PREBUILT_NASM=1`, and it uses the NASM objects it ships;
- Git, to get the repository.

`my-ssh` builds on Windows since 0.1.2: the unix-socket port forward and the unix-socket ssh agent are unix-only
there (on Windows the agent is the OpenSSH named pipe, see "Other differences").

CMake is not needed: `aws-lc-sys` needs it only for its FIPS build, which is not used here.

In PowerShell, from the repository root:

```powershell
$env:AWS_LC_SYS_PREBUILT_NASM = '1'   # only when NASM is not on PATH
cargo build --release
.\target\release\my-reverse-proxy.exe
```

In cmd it is `set AWS_LC_SYS_PREBUILT_NASM=1`, then the same `cargo build --release` and
`target\release\my-reverse-proxy.exe`.

A release tag also builds it on GitHub: the release of the tag gets
`my-reverse-proxy-<tag>-x86_64-pc-windows-msvc.exe`.

## Working directory

The admin ui (`wwwroot\`) and the IPv6 country database (`ip_v6\`) are read relative to the working directory, as
in the Docker image. Start the exe from the repository root, or copy both folders into the folder you start it
from. With the exe of a release, take them from the repository at the same tag. Installed as a service, the proxy
makes the folder of the exe its working directory, so both folders go next to the exe.

## Settings file location

The settings are read from `%HOME%\.my-reverse-proxy` when `HOME` is set, otherwise from
`%USERPROFILE%\.my-reverse-proxy` (`C:\Users\<name>\.my-reverse-proxy`). A leading `~` in the settings is the same
folder. When neither variable is set, the proxy does not start: it prints why and exits.

`--settings <file>` reads that file instead, and makes its folder the home directory - a service is told its
settings this way (see "Running as a Windows service"):

```powershell
.\my-reverse-proxy.exe --settings C:\proxy-b\settings.yaml
```

A second instance is also started by pointing `HOME` somewhere else, as on Linux. In PowerShell (this sets `HOME`
for the rest of that window):

```powershell
$env:HOME = 'C:\proxy-b'; .\my-reverse-proxy.exe
```

In cmd:

```bat
set HOME=C:\proxy-b
my-reverse-proxy.exe
```

A local path in the settings - a certificate, a key, a folder of files - can be written either way:
`C:\certs\cert.pem` or `C:/certs/cert.pem`. A path behind `ssh:` or a gateway is a path of the other host, written
the way that host writes it. Write a path with
`\` without quotes or in single quotes - in double quotes YAML reads `\` as an escape.

## Running as a Windows service

The exe registers itself with the Service Control Manager - no wrapper such as NSSM or WinSW. From an elevated
PowerShell, with the exe in the folder it is going to stay in (`wwwroot\` and `ip_v6\` next to it):

```powershell
.\my-reverse-proxy.exe --install --settings C:\my-reverse-proxy\settings.yaml
.\my-reverse-proxy.exe --start
```

`--install` registers the service `my-reverse-proxy`: started automatically at boot, restarted 10 seconds after it
fails - a crash, or a start which fails - for as long as it fails. Its command line is this exe with
`--run-as-service` and the settings file as it was at install time, so a moved exe or settings file leaves a
service which does not start - `--uninstall` and `--install` again.

**The account.** The service runs as `NT SERVICE\<service name>` - an account Windows makes for this one service,
with the rights of a plain user: a proxy which faces the network is not given the machine. `--install` gives that
account the folder of the settings file to change (the secure store, the dynamic settings and the logs are
written there) and the folder of the exe to read. `--account local-system` (or `local-service`,
`network-service`) installs it under that account instead.

**The folders.** `--install` is refused when the folder of the exe or the folder of the settings file - or the
exe, or the settings file - can be changed by an account which is not the system, the administrators or a
service: whoever changes the settings or the exe runs what they like as the service. The message names the
accounts and the commands which close the folder - the owner becomes the administrators, the folder stops
inheriting and is given to the system and the administrators alone:

```powershell
icacls "C:\my-reverse-proxy" /setowner *S-1-5-32-544 /T /C
icacls "C:\my-reverse-proxy" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
icacls "C:\my-reverse-proxy\*" /reset /T /C
```

The folders above them are checked as well, up to the root of the drive: `--install` is refused when such an
account owns one, or can delete it, delete what is in it, or change its access list. A closed `C:\tools\proxy`
is no use while a user can rename `C:\tools` and put a `proxy` folder of their own in its place - the service is
started by the path. A folder an administrator makes in the root of `C:` inherits exactly that for every user,
so keep the service in a folder of its own in the root of the drive (`C:\my-reverse-proxy`), or in
`%ProgramFiles%`. Adding files to a folder above is not counted: every user may add a folder to `C:\`.

A settings folder which plain accounts can only read is a warning: the secure store is encrypted, key files
kept next to the settings are not. Windows has no `0600`: a file is as open as its folder.

**The keys** (see "Initialize: the files key and the network keys"). There are no unix sockets on Windows, so
`POST /api/initialize` is taken from the loopback only - `http://127.0.0.1:<control port>/api/initialize`, called
on the machine itself. The files key is kept in memory, so it is given again after every start of the service -
the restart after a failure included; until then nothing encrypted is read. Any program of the machine reaches
the loopback: the first which calls creates the store with its key.

**No debugger.** A release build keeps the keys in its memory to itself: it does not start under a debugger and
stops when one is attached, and it closes the process - nobody opens it to read or write its memory, to attach
to it or to take its handles; the system, the administrators and the account it runs as can end it. An
administrator has the debug privilege, which passes over this, as the kernel does: the line is between the
administrators and everybody else. A debug build (`cargo build`) does none of it, and is what is debugged.

The settings file is required: `--settings <file>`, or a `settings.yaml` next to the exe, which is taken when
`--settings` is not given. The service does not run as you: the profile folder of its account holds nobody's
`.my-reverse-proxy`. The folder of the file named is
the home directory of the service - what a leading `~` in the settings stands for - so `~/.my-reverse-proxy-dynamic`
and `~/.my-reverse-proxy-oauth` are next to the settings file, and a path which is neither absolute nor under `~`
is read from the folder of the exe.

| Command | What it does |
|---|---|
| `--install [--name <service>] [--description <text>] [--settings <file>] [--account <account>]` | registers the service and exits. `--name` is the service name, `my-reverse-proxy` when not given; `--description` is what services.msc shows in its Description column; `--account` is `virtual` (the default, `NT SERVICE\<service>`), `local-system`, `local-service` or `network-service` |
| `--start [--name <service>]` | starts the installed service, as `sc start my-reverse-proxy` does |
| `--uninstall [--name <service>]` | stops the service when it runs, and removes it |
| no option | runs in the console, as before; `--settings <file>` is honored here too |

Two proxies on one machine are two services - `--name proxy-b --settings C:\proxy-b\settings.yaml` - each with a
control port of its own.

A service has no console, so what the proxy prints goes nowhere. Before installing, run the exe in the console
with the same `--settings`: a settings error is printed there. The installed service stops right after it is
started, and is started again every 10 seconds; the System event log records each stop - "terminated with the
following service-specific error", event 7024, followed by 7031 for the restart - but not the reason. Once it
runs, the admin ui and the API on
the control port show the endpoints, their errors (`GET /api/configuration/Current`) and the proxy logs, as for a
console run.

Windows Firewall does not ask about a service the way it asks about a console program; a port the proxy listens on
is opened with a rule for the exe:

```powershell
New-NetFirewallRule -DisplayName my-reverse-proxy -Direction Inbound -Action Allow -Program C:\my-reverse-proxy\my-reverse-proxy.exe
```

## What is not available on Windows

Unix sockets:

- listening on a unix socket (a `hosts:` key that is a path);
- `unix+http` and `unix+http2` locations;
- `unix+http://`, `http+unix://` and `unix://` upstreams, and the bare path of a socket file as the upstream of
  another type (`type: mcp` with `/var/run/app.sock:/mcp`);
- a gateway target on a unix socket.

Such an endpoint is refused when the settings load, with `unix sockets are not supported on this platform`. It is
reported like any other endpoint error - in the log and in `errors` of `GET /api/configuration/Current` - and the
other endpoints run.

## Other differences

- An ssh connection with no password or key under `ssh:` uses the ssh agent (see "Settings up SSH tunnels"). On
  Windows that is the OpenSSH agent's named pipe, `\\.\pipe\openssh-ssh-agent`, or the pipe `SSH_AUTH_SOCK`
  names.
- A files location answers `400 Bad Request` to the paths Windows reads as another name - `/private./x`,
  `/private\x`, `/CON` - see "How a request picks a file".
- A TCP reset discards what the other side has not read yet - on Linux it is read first, then the error. So
  behind a gateway on Windows, a target which reads an upload slowly while it keeps sending, and goes on
  sending after the client has closed, can lose the tail of the upload: the gateway lets the socket go
  2 seconds after it has handed the target the last bytes, and the target's next send is answered with a
  reset. A target which answers a request and then closes or waits is not concerned.
- Ctrl+C stops a proxy run in the console; an installed service is stopped by the Service Control Manager - see
  "Running as a Windows service".

## Example: local exporters behind one https port

Prometheus scrapes exporters which listen on `127.0.0.1:8200`, `127.0.0.1:8201`, ... through one https port, one
path each. `strip_path: true` cuts the path of the location off, so `/mt4-direct-live-1/metrics` reaches the
exporter as `/metrics` (see `strip_path` under "Location types").

```yaml
global_settings:
  http_control_port: 9000      # 127.0.0.1:9000 - the admin ui and the API for this machine only

hosts:
  9443:
    endpoint:
      type: https
      ssl_certificate: mt_fleet
    locations:
    - path: /mt4-direct-live-1/
      proxy_pass_to: http://127.0.0.1:8200
      strip_path: true
    - path: /mt4-direct-live-2/
      proxy_pass_to: http://127.0.0.1:8201
      strip_path: true

ssl_certificates:
  - id: mt_fleet
    certificate: C:\certs\mt_fleet.pem
    private_key: C:\certs\mt_fleet.key
```

Prometheus then scrapes `https://<host>:9443/mt4-direct-live-1/metrics`,
`https://<host>:9443/mt4-direct-live-2/metrics` and so on.
