# PQCove Chat

PQCove Chat is a Python CLI peer-to-peer messenger designed for private,
secure communication in the post-quantum era.

Each node acts as both a client and a server. Messages are protected with a
hybrid cryptographic design combining classical key exchange with
post-quantum cryptography.

## Security warning

This is a research prototype for hybrid post-quantum encrypted peer-to-peer messaging.
It has not been independently audited and must not be used as the sole protection
mechanism for high-risk production communications.

The secure default expects `liboqs-python` for ML-KEM-768 and ML-DSA-65. If OQS
is not installed, `--insecure-dev-mode` enables a clearly marked classical
development shim so local demos and tests can still run. Do not use that mode
for real communications.

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

For real post-quantum operations, install OQS support too:

```bash
python -m pip install -e ".[pqc,dev]"
```

## Initialize identity

```bash
pqcove init --name Alice --data-dir ./alice --insecure-dev-mode
```

Without `--insecure-dev-mode`, initialization requires a working OQS backend.
Private identity keys are encrypted with a passphrase using scrypt
(N=2^17, r=8, p=1) and AES-256-GCM. `pqcove init` asks for a passphrase of at
least 12 characters; several unrelated words work well. Unlocking takes about
half a second by design. An identity created by an older version is re-encrypted
at the current cost the first time it is unlocked.

The database keeps your peer list, message metadata and pairing PINs unencrypted,
so PQCove keeps other ordinary accounts on the computer out of it. On Linux and
macOS the database file gets mode 600. On Windows it gets an access control list
for your account, SYSTEM and Administrators, with nothing inherited from the
parent folder. A data directory that PQCove creates is restricted the same way.
One that already existed is left as it is, and only the database file inside it
is restricted. See [Known limitations](#known-limitations) for what this does
not cover on Windows.

## Run the cove-style client

The friendly client keeps the existing peer-to-peer node behavior but adds a
faster cove-style terminal interface:

- PQCove ASCII art on launch
- slash commands, such as `/connect`, `/peers`, `/use`, `/msg`, and `/pin`
- TAB completion for commands and peer IDs
- `/lazy` quick connection for Alice/Bob on a local network
- a bottom status bar with active peer, listener, connection count, and crypto mode
- built-in `PQCove`, `Dark`, and `Light` themes
- custom theme files in TOML

Terminal 1:

```bash
pqcove client --listen 127.0.0.1:7443 --data-dir ./alice --insecure-dev-mode
```

Terminal 2:

```bash
pqcove init --name Bob --data-dir ./bob --insecure-dev-mode
pqcove client --listen 127.0.0.1:7444 --connect 127.0.0.1:7443 --data-dir ./bob --insecure-dev-mode
```

The older `pqcove node` command is still available for compatibility and uses
the same interactive client unless `--no-shell` is passed.

## Connect remote peer

Inside a running client:

```text
/connect 192.168.1.20:7443
```

Or start with one or more outbound peers:

```bash
pqcove client --listen 0.0.0.0:7443 --connect 192.168.1.20:7443 --connect 192.168.1.30:7443
```

Inside the client, `/help` opens a chat-style two-IP walkthrough using Alice at
`192.168.1.20` and Bob at `192.168.1.30`.

## Lazy quick connection

`/lazy` is the fastest local-network setup path. It asks whether you are Alice
or Bob, suggests the IP from the default network interface, asks whether this
client is a Node or a Client, then uses the standard ports:

- Node: `7443`
- Client: `7444`

A Client always connects to a Node. After the connection is established,
`/lazy` shows the 9-digit pairing PIN, asks you to confirm it, marks the peer
verified when you type `YES`, and selects the other party with `/use` behavior
so messages can be sent immediately.

## Pairing PIN

Every established session derives the same 9-digit pairing PIN on both peers,
formatted as:

```text
XXX-XXX-XXX
```

Show it in the shell:

```text
/pin <peer-id>
```

Or from the CLI after a session has been stored:

```bash
pqcove pairing-pin <peer-id> --data-dir ./alice
```

Compare the pairing PIN out of band before trusting a new peer.

The PIN is only meaningful because neither peer can influence it: the connecting
side commits to a secret random value in its first handshake message and reveals
it only after the other side has answered, and the PIN is derived from both. An
attacker in the middle therefore gets a single blind 1-in-a-billion guess per
connection attempt. If the PINs differ, do not type `YES`.

## Protocol version

PQCove Chat 0.3.0 speaks wire protocol `pqcove/1.1`. It adds a third handshake
message (`HELLO_CONFIRM`) for key confirmation, binds the responder's signature
to the initiator's message, and rejects handshake messages with unknown fields.
ACK, PING and PONG frames are encrypted and authenticated with the session key,
so nobody on the network path can fake a delivery receipt or keep a dead session
looking alive. It cannot connect to PQCove Chat 0.2.1 or earlier, which speak
`pqcove/1.0`; both peers must be updated.

## Verify peer

```bash
pqcove peers --data-dir ./alice
pqcove verify <peer-id> --sas --data-dir ./alice
```

Compare both the fingerprint and pairing PIN out of band. Type `YES` only if
they match what the other person sees.

## Block a peer

```bash
pqcove block <peer-id> --data-dir ./alice
pqcove unblock <peer-id> --data-dir ./alice
```

Inside the shell, `/block <peer-id>` also drops the peer's open session. A
blocked peer is refused at the handshake. Unblocking returns it as unverified,
so it has to be verified again.

## Security and network settings

`pqcove.toml` in the data directory controls who may connect:

```toml
[security]
require_verified_peers = false
allow_unverified_first_contact = true

[network]
heartbeat_interval_seconds = 30
```

- With `require_verified_peers = true` or `allow_unverified_first_contact = false`,
  sessions with peers that are not marked verified are refused. The refused peer
  is still recorded, so you can check its fingerprint out of band, run
  `pqcove verify <peer-id>`, and let it connect again.
- Every `heartbeat_interval_seconds` the node pings each peer and drops one that
  has been silent for three intervals. Set it to `0` to turn this off.

A node also limits itself to 64 peer sessions and 32 connections that are still
in the handshake, and gives each handshake 15 seconds to finish. A peer that
keeps its connection open but stops reading is dropped: a send that cannot be
handed to the network within 30 seconds fails, and a heartbeat interval shorter
than that drops such a peer sooner. A message that was still waiting to leave
when its connection was dropped is reported as failed and is not kept in the
history. When a connection is closed, on `/disconnect` or on exit, a send that
is under way and data that is still unsent get 2 seconds each to leave; what a
slow peer has not taken by then is discarded.

## Message history

By default message bodies are not kept: `/history` then lists only when each
message was sent or received. Session keys are discarded when a session ends, so
those messages cannot be recovered later.

```toml
[security]
store_plaintext_history = true
```

With this setting the body of every message is kept in the database, encrypted
with a key derived from your identity keys. It can be read only after the
identity has been unlocked with the passphrase. Bodies that an older version
stored as plain text are encrypted the next time the node starts.

## Send messages

Inside the shell:

```text
/peers
/use <peer-id>
Hello Alice, this is a hybrid encrypted message.
```

You can also send directly when the peer has a stored address:

```bash
pqcove send <peer-id> "Hello" --data-dir ./bob --insecure-dev-mode
```

## Themes

The default theme is `PQCove`, based on the omarchy.lt dark palette with cyan
and green accents. Built-in themes:

```bash
pqcove theme list
pqcove client --theme PQCove
pqcove client --theme dark
pqcove client --theme light
```

Create an editable custom theme:

```bash
pqcove theme create my-theme --out my-theme.toml
pqcove client --theme-file my-theme.toml
```

You can also put custom themes under `<data-dir>/themes/<name>.toml` and set
them in `pqcove.toml`:

```toml
[ui]
theme = "my-theme"
# theme_file = "themes/my-theme.toml"
```

## Known limitations

- This prototype has not been audited.
- The OQS dependency is optional and environment dependent.
- The development PQC shim is intentionally insecure and must be explicitly enabled.
- There is no relay, NAT traversal, group chat, file transfer, or multi-device sync.
- Message history is disabled by default; when enabled it is encrypted at rest.
- Peer IDs, public keys, display names, session IDs, message counters and
  message sizes travel unencrypted. An observer on the network path can see who
  is talking to whom and when, but not what is said.
- Chat text and peer names are shown with control characters replaced, so a
  message cannot repaint the terminal. Line breaks inside a message appear as spaces.
- On Windows the protection of the database file has these limits:
  - SYSTEM and members of the Administrators group can still read the database.
  - In a data directory that already existed, the temporary journal file that
    SQLite writes during a change takes that folder's access rules, not the
    database's. If other people use the computer, use a directory that PQCove
    created or one inside your user profile.
  - A database in a folder you share with other accounts on purpose becomes
    unreadable to them the next time PQCove opens it.
  - An automated test checks the entries of the access control list. Nobody has
    tested it by signing in as a second account.
- On a volume without access control, such as FAT32 or exFAT, the database file
  cannot be restricted on any system, and PQCove does not warn about it.

## License

PQCove Chat is released under the Quantum General Public License (QGPL) v3.0 —
Quantum-Safe Edition. The canonical license source is available at
<https://qgpl.org/>.

## Development commands

```bash
python -m pytest
ruff check .
ruff format .
mypy src
```
