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
Private identity keys are encrypted with a passphrase using scrypt and
AES-256-GCM.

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

## Verify peer

```bash
pqcove peers --data-dir ./alice
pqcove verify <peer-id> --sas --data-dir ./alice
```

Compare both the fingerprint and pairing PIN out of band. Type `YES` only if
they match what the other person sees.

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
- Plaintext history is disabled by default.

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
