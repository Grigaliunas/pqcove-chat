# PQCove Chat Installation

PQCove Chat 0.2.1 is a Python CLI peer-to-peer chat prototype. It requires
Python 3.11 or newer.

## Verify the ZIP

Use the companion `pqcove-chat-0.2.1.zip.sha256` file published next to the
ZIP. The release page also displays the same SHA-256 value.

Windows PowerShell:

```powershell
Get-FileHash .\pqcove-chat-0.2.1.zip -Algorithm SHA256
```

Linux or macOS:

```bash
shasum -a 256 pqcove-chat-0.2.1.zip
```

## Windows

```powershell
Expand-Archive .\pqcove-chat-0.2.1.zip -DestinationPath .\pqcove-chat-0.2.1
cd .\pqcove-chat-0.2.1\pqcove-chat-0.2.1

py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install .

pqcove --help
```

## Linux

```bash
unzip pqcove-chat-0.2.1.zip
cd pqcove-chat-0.2.1

python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .

pqcove --help
```

## macOS

```bash
unzip pqcove-chat-0.2.1.zip
cd pqcove-chat-0.2.1

python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .

pqcove --help
```

## Start a Two-IP Local Chat

Example local network:

- Alice: `192.168.1.20`
- Bob: `192.168.1.30`

Alice creates an identity and listens:

```bash
pqcove init --name Alice --data-dir ./alice --insecure-dev-mode
pqcove client --listen 0.0.0.0:7443 --data-dir ./alice --insecure-dev-mode
```

Bob creates an identity and connects:

```bash
pqcove init --name Bob --data-dir ./bob --insecure-dev-mode
pqcove client --listen 0.0.0.0:7444 --connect 192.168.1.20:7443 --data-dir ./bob --insecure-dev-mode
```

Inside the client:

```text
/help
/lazy
/peers
/pin <peer-id>
/verify <peer-id>
/use <peer-id>
Hello from the other IP address
```

`/lazy` asks whether you are Alice or Bob, suggests your default-interface IP,
asks whether this client is a Node or Client, uses port `7443` for Node and
`7444` for Client, verifies the pairing PIN, and selects the other peer for
immediate messaging.

Use `--insecure-dev-mode` only for local demos when liboqs is not available.
For real post-quantum operation, install a working liboqs/liboqs-python backend
and install with:

```bash
python -m pip install ".[pqc]"
```

## Themes

The default theme is `PQCove`, based on the omarchy.lt dark palette. Built-in
themes:

```bash
pqcove theme list
pqcove client --theme PQCove
pqcove client --theme dark
pqcove client --theme light
```

Create and edit your own theme:

```bash
pqcove theme create my-theme --out my-theme.toml
pqcove client --theme-file my-theme.toml
```
