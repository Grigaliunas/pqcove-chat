from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import cast

import typer
from rich.table import Table

from pqcchat.config import (
    AppConfig,
    default_data_dir,
    load_config,
    parse_host_port,
    write_default_config,
)
from pqcchat.constants import (
    ALG_CLASSICAL_KEX,
    ALG_CLASSICAL_SIGNATURE,
    ALG_KEM,
    ALG_PQC_SIGNATURE,
    FULL_PRODUCT_NAME,
    MIN_PASSPHRASE_LENGTH,
)
from pqcchat.crypto.errors import CryptoProviderUnavailableError
from pqcchat.crypto.identity import LocalIdentity, create_identity
from pqcchat.crypto.provider import OqsHybridProvider
from pqcchat.logging_config import configure_logging
from pqcchat.network.dialer import connect_once, connect_with_backoff
from pqcchat.network.listener import InboundListener
from pqcchat.network.peer_manager import PeerManager
from pqcchat.protocol.errors import PeerBlockedError
from pqcchat.shell.interactive import run_interactive_shell
from pqcchat.shell.rendering import render_peers, themed_console
from pqcchat.shell.theme import (
    builtin_theme_names,
    load_theme,
    user_theme_dir,
    write_theme_template,
)
from pqcchat.storage.database import Database
from pqcchat.utils.encoding import b64encode

app = typer.Typer(no_args_is_help=True)
theme_app = typer.Typer(no_args_is_help=True, help="Manage PQCove client themes.")
app.add_typer(theme_app, name="theme")
console = themed_console(load_theme())
LOGGER = logging.getLogger(__name__)


def _provider(insecure_dev_mode: bool) -> OqsHybridProvider:
    return OqsHybridProvider(allow_insecure_dev_pqc=insecure_dev_mode)


def _prompt_passphrase(confirm: bool = False) -> str:
    return cast(str, typer.prompt("Passphrase", hide_input=True, confirmation_prompt=confirm))


def _prompt_new_passphrase() -> str:
    """Ask for the passphrase of a new identity until it is long enough."""
    console.print(
        f"Choose a passphrase of at least {MIN_PASSPHRASE_LENGTH} characters. "
        "Several unrelated words work well."
    )
    while True:
        passphrase = _prompt_passphrase(confirm=True)
        if len(passphrase) >= MIN_PASSPHRASE_LENGTH:
            return passphrase
        console.print(
            f"[red]Passphrase is too short: use at least {MIN_PASSPHRASE_LENGTH} characters.[/red]"
        )


def _load_identity(database: Database, passphrase: str) -> LocalIdentity:
    try:
        return database.load_local_identity(passphrase=passphrase)
    except FileNotFoundError:
        raise typer.BadParameter("Run `pqcove init` first.") from None
    except Exception as exc:
        raise typer.BadParameter(f"Could not unlock local identity: {exc}") from exc


@app.command("init")
def init_command(
    profile: str = typer.Option("default", "--profile"),
    name: str = typer.Option("User", "--name"),
    data_dir: Path = typer.Option(default_data_dir(), "--data-dir"),
    insecure_dev_mode: bool = typer.Option(
        False,
        "--insecure-dev-mode",
        help="Use the insecure classical PQC shim only for local development.",
    ),
) -> None:
    """Initialize encrypted local PQCove identity and SQLite storage."""
    del profile
    configure_logging(debug=False)
    data_dir = data_dir.expanduser()
    try:
        provider = _provider(insecure_dev_mode)
    except CryptoProviderUnavailableError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    database = Database(data_dir)
    if database.has_local_identity():
        console.print(f"[red]Local identity already exists in {data_dir}.[/red]")
        raise typer.Exit(1)
    passphrase = _prompt_new_passphrase()
    identity = create_identity(provider, name)
    database.save_local_identity(identity, passphrase=passphrase, provider=provider)
    write_default_config(data_dir, display_name=name, insecure_dev_mode=insecure_dev_mode)
    if provider.insecure:
        console.print("[yellow]INSECURE DEV MODE: PQC operations use a classical shim.[/yellow]")
    console.print(f"\nLocal {FULL_PRODUCT_NAME} identity created.\n")
    console.print("Peer ID:")
    console.print(f"  {identity.peer_id}\n")
    console.print("Fingerprint:")
    console.print(f"  {identity.fingerprint}\n")
    console.print("Store this fingerprint safely.")


@app.command("identity")
def identity_command(
    data_dir: Path = typer.Option(default_data_dir(), "--data-dir"),
) -> None:
    """Show the local PQCove public identity."""
    database = Database(data_dir.expanduser())
    record = database.get_local_identity_record()
    table = Table(title=f"{FULL_PRODUCT_NAME} local identity")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("Peer ID", record.peer_id)
    table.add_row("Display name", record.display_name)
    table.add_row("Fingerprint", record.fingerprint)
    table.add_row("PQC signature algorithm", ALG_PQC_SIGNATURE)
    table.add_row("PQC KEM algorithm", ALG_KEM)
    table.add_row("Classical signature algorithm", ALG_CLASSICAL_SIGNATURE)
    table.add_row("Classical KEX algorithm", ALG_CLASSICAL_KEX)
    console.print(table)


@app.command("peers")
def peers_command(
    data_dir: Path = typer.Option(default_data_dir(), "--data-dir"),
) -> None:
    """Show known peers."""
    render_peers(console, Database(data_dir.expanduser()).list_peers())


@app.command("verify")
def verify_command(
    peer_id: str,
    sas: bool = typer.Option(False, "--sas", help="Show latest 9-digit pairing PIN if present."),
    data_dir: Path = typer.Option(default_data_dir(), "--data-dir"),
) -> None:
    """Mark a peer as verified after out-of-band fingerprint and PIN comparison."""
    database = Database(data_dir.expanduser())
    peer = database.get_peer(peer_id)
    if peer is None:
        console.print(f"[red]Unknown peer: {peer_id}[/red]")
        raise typer.Exit(1)
    console.print("Peer fingerprint:")
    console.print(peer.fingerprint)
    pairing_pin = database.latest_pairing_pin(peer_id)
    if sas or pairing_pin is not None:
        console.print("Pairing PIN:")
        console.print(pairing_pin or "[dim]No session PIN stored yet.[/dim]")
    answer = typer.prompt("Type YES to mark this peer as verified")
    if answer == "YES":
        try:
            database.mark_peer_verified(peer_id)
        except PeerBlockedError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(1) from exc
        console.print("Peer marked as verified.")
    else:
        console.print("Peer not changed.")


@app.command("block")
def block_command(
    peer_id: str,
    data_dir: Path = typer.Option(default_data_dir(), "--data-dir"),
) -> None:
    """Refuse all future connections from a known peer."""
    _set_blocked(Database(data_dir.expanduser()), peer_id, blocked=True)


@app.command("unblock")
def unblock_command(
    peer_id: str,
    data_dir: Path = typer.Option(default_data_dir(), "--data-dir"),
) -> None:
    """Lift a block. The peer returns as unverified."""
    _set_blocked(Database(data_dir.expanduser()), peer_id, blocked=False)


def _set_blocked(database: Database, peer_id: str, *, blocked: bool) -> None:
    try:
        if blocked:
            database.block_peer(peer_id)
        else:
            database.unblock_peer(peer_id)
    except KeyError:
        console.print("[red]Unknown peer.[/red]")
        raise typer.Exit(1) from None
    console.print("Peer blocked." if blocked else "Peer unblocked; it is now unverified.")


@app.command("pairing-pin")
def pairing_pin_command(
    peer_id: str,
    data_dir: Path = typer.Option(default_data_dir(), "--data-dir"),
) -> None:
    """Show the latest stored 9-digit pairing PIN for a peer."""
    database = Database(data_dir.expanduser())
    peer = database.get_peer(peer_id)
    if peer is None:
        console.print(f"[red]Unknown peer: {peer_id}[/red]")
        raise typer.Exit(1)
    pairing_pin = database.latest_pairing_pin(peer_id)
    if pairing_pin is None:
        console.print("[yellow]No pairing PIN stored for this peer yet.[/yellow]")
        raise typer.Exit(1)
    console.print(pairing_pin)


@app.command("export-public")
def export_public_command(
    out: Path = typer.Option(..., "--out"),
    data_dir: Path = typer.Option(default_data_dir(), "--data-dir"),
) -> None:
    """Export only public identity material."""
    database = Database(data_dir.expanduser())
    record = database.get_local_identity_record()
    identity = {
        "type": "pqcove.public_identity.v1",
        "peer_id": record.peer_id,
        "display_name": record.display_name,
        "fingerprint": record.fingerprint,
        "algorithms": {
            "kem": ALG_KEM,
            "pqc_signature": ALG_PQC_SIGNATURE,
            "classical_signature": ALG_CLASSICAL_SIGNATURE,
            "classical_kex": ALG_CLASSICAL_KEX,
        },
        "public_keys": {
            "ed25519": b64encode(record.ed25519_public),
            "ml_dsa_65": b64encode(record.ml_dsa_public),
        },
    }
    out.write_text(json.dumps(identity, indent=2, sort_keys=True), encoding="utf-8")
    console.print(f"Exported public identity to {out}")


@app.command("send")
def send_command(
    peer_id: str,
    message: str,
    data_dir: Path = typer.Option(default_data_dir(), "--data-dir"),
    insecure_dev_mode: bool = typer.Option(False, "--insecure-dev-mode"),
    debug: bool = typer.Option(False, "--debug"),
) -> None:
    """Send a non-interactive message to a known reachable peer."""
    asyncio.run(_send_async(peer_id, message, data_dir.expanduser(), insecure_dev_mode, debug))


@app.command("client")
def client_command(
    listen: str | None = typer.Option(None, "--listen"),
    connect: list[str] | None = typer.Option(None, "--connect"),
    data_dir: Path = typer.Option(default_data_dir(), "--data-dir"),
    insecure_dev_mode: bool = typer.Option(False, "--insecure-dev-mode"),
    theme: str | None = typer.Option(None, "--theme", help="Theme name: PQCove, dark, light."),
    theme_file: Path | None = typer.Option(None, "--theme-file", help="Load a custom theme TOML."),
    debug: bool = typer.Option(False, "--debug"),
) -> None:
    """Start the cove-style interactive PQCove client."""
    asyncio.run(
        _node_async(
            listen,
            connect or [],
            data_dir,
            insecure_dev_mode,
            debug,
            no_shell=False,
            theme_name=theme,
            theme_file=theme_file,
        )
    )


@app.command("node")
def node_command(
    listen: str | None = typer.Option(None, "--listen"),
    connect: list[str] | None = typer.Option(None, "--connect"),
    data_dir: Path = typer.Option(default_data_dir(), "--data-dir"),
    insecure_dev_mode: bool = typer.Option(False, "--insecure-dev-mode"),
    theme: str | None = typer.Option(None, "--theme", help="Theme name: PQCove, dark, light."),
    theme_file: Path | None = typer.Option(None, "--theme-file", help="Load a custom theme TOML."),
    debug: bool = typer.Option(False, "--debug"),
    no_shell: bool = typer.Option(False, "--no-shell", help="Run node services without shell."),
) -> None:
    """Start a peer node with listener, optional outbound connections, and shell."""
    asyncio.run(
        _node_async(
            listen,
            connect or [],
            data_dir,
            insecure_dev_mode,
            debug,
            no_shell,
            theme_name=theme,
            theme_file=theme_file,
        )
    )


@theme_app.command("list")
def theme_list_command() -> None:
    """List built-in themes."""
    table = Table(title="PQCove client themes")
    table.add_column("Theme")
    table.add_column("Mode")
    table.add_column("Default")
    for theme_name in builtin_theme_names():
        theme = load_theme(theme_name)
        table.add_row(theme.name, theme.mode, "yes" if theme.name == "PQCove" else "")
    console.print(table)


@theme_app.command("show")
def theme_show_command(
    name: str = typer.Argument("PQCove"),
    data_dir: Path = typer.Option(default_data_dir(), "--data-dir"),
    theme_file: Path | None = typer.Option(None, "--theme-file"),
) -> None:
    """Print a theme as editable TOML."""
    theme = load_theme(name, data_dir=data_dir.expanduser(), theme_file=theme_file)
    console.print(theme.to_toml(), markup=False)


@theme_app.command("create")
def theme_create_command(
    name: str,
    out: Path | None = typer.Option(None, "--out"),
    base: str = typer.Option("PQCove", "--base", help="Base theme to copy."),
    data_dir: Path = typer.Option(default_data_dir(), "--data-dir"),
) -> None:
    """Create an editable custom theme TOML file."""
    destination = (
        out.expanduser() if out else user_theme_dir(data_dir) / f"{_theme_slug(name)}.toml"
    )
    created = write_theme_template(destination, name=name, base=base)
    console.print(f"Created theme template: {created}")
    console.print("Edit the colors, then use: pqcove client --theme-file PATH")


async def _send_async(
    peer_id: str,
    message: str,
    data_dir: Path,
    insecure_dev_mode: bool,
    debug: bool,
) -> None:
    configure_logging(debug=debug)
    provider = _provider(insecure_dev_mode)
    database = Database(data_dir)
    identity = _load_identity(database, _prompt_passphrase())
    peer = database.get_peer(peer_id)
    if peer is None or not peer.last_known_host or not peer.last_known_port:
        console.print("[red]Peer is unknown or has no reachable address.[/red]")
        raise typer.Exit(1)
    manager = PeerManager(
        local_identity=identity,
        database=database,
        provider=provider,
        require_verified_peers=_require_verified_peers(load_config(data_dir)),
    )
    try:
        await connect_once(manager, peer.last_known_host, peer.last_known_port)
        await manager.send_message(peer_id, message)
        console.print("Message sent.")
    finally:
        await manager.shutdown()


async def _node_async(
    listen: str | None,
    connect: list[str],
    data_dir: Path,
    insecure_dev_mode: bool,
    debug: bool,
    no_shell: bool,
    *,
    theme_name: str | None = None,
    theme_file: Path | None = None,
) -> None:
    configure_logging(debug=debug)
    config = load_config(data_dir)
    insecure = insecure_dev_mode or config.security.insecure_dev_mode
    try:
        provider = _provider(insecure)
    except CryptoProviderUnavailableError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    database = Database(config.data_dir)
    identity = _load_identity(database, _prompt_passphrase())
    manager = PeerManager(
        local_identity=identity,
        database=database,
        provider=provider,
        require_verified_peers=_require_verified_peers(config),
        store_plaintext_history=config.security.store_plaintext_history,
        heartbeat_interval=config.network.heartbeat_interval_seconds,
    )
    if provider.insecure:
        console.print("[yellow]INSECURE DEV MODE: PQC operations use a classical shim.[/yellow]")
    configured_theme_file = _configured_theme_file(config.data_dir, config.ui.theme_file)
    shell_theme = load_theme(
        theme_name or config.ui.theme,
        data_dir=config.data_dir,
        theme_file=theme_file or configured_theme_file,
    )
    listen_address = (
        parse_host_port(listen)
        if listen
        else (
            config.network.listen_host,
            config.network.listen_port,
        )
    )
    listener = InboundListener(manager, listen_address[0], listen_address[1])
    outbound_tasks: list[asyncio.Task[None]] = []
    try:
        await listener.start()
        bound = listener.bound_address()
        for address in connect:
            host, port = parse_host_port(address)
            task = asyncio.create_task(
                connect_with_backoff(
                    manager,
                    host,
                    port,
                    connect_timeout=config.network.connect_timeout_seconds,
                    reconnect=config.network.reconnect,
                    initial_delay=config.network.reconnect_initial_delay_seconds,
                    max_delay=config.network.reconnect_max_delay_seconds,
                )
            )
            outbound_tasks.append(task)
        if no_shell:
            await asyncio.Event().wait()
        else:
            await run_interactive_shell(
                manager,
                listen_address=bound,
                connect_timeout=config.network.connect_timeout_seconds,
                theme=shell_theme,
                data_dir=config.data_dir,
            )
    finally:
        for task in outbound_tasks:
            task.cancel()
        await listener.close()
        await manager.shutdown()


def _require_verified_peers(config: AppConfig) -> bool:
    """Whether sessions with peers that are not yet marked verified are refused.

    Either setting turns this on. A refused peer is still recorded, so it can
    be verified by fingerprint with `pqcove verify` and then connect.
    """
    security = config.security
    return security.require_verified_peers or not security.allow_unverified_first_contact


def _configured_theme_file(data_dir: Path, value: str | None) -> Path | None:
    if not value:
        return None
    path = Path(value).expanduser()
    return path if path.is_absolute() else data_dir / path


def _theme_slug(name: str) -> str:
    return "".join(ch.lower() if ch.isalnum() else "-" for ch in name).strip("-") or "theme"
