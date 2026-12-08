from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from pqcchat.network.peer_manager import HistoryEntry, IncomingMessage, PeerManager
from pqcchat.shell.theme import ChatTheme, load_theme
from pqcchat.storage.models import PeerRecord
from pqcchat.utils.text import sanitize_text
from pqcchat.utils.time import format_local_time


def safe(value: str | None) -> str:
    """Peer-controlled text prepared for printing: no control characters, no Rich markup."""
    return escape(sanitize_text(value or ""))


def render_incoming(console: Console, message: IncomingMessage) -> None:
    verified = "verified" if message.verification_status == "verified" else "unverified"
    # Escaped as a whole: Rich would otherwise read "[verified, PQC]" as a style
    # tag and print nothing, hiding the one marker that tells peers apart.
    status = escape(f"[{verified}, {message.crypto_label}]")
    console.print(
        f"[pqc_time][{format_local_time()}][/pqc_time] "
        f"[pqc_nick]{safe(message.display_name)}[/pqc_nick] "
        f"[pqc_meta]{status}[/pqc_meta] "
        f"[pqc_text]{safe(message.body)}[/pqc_text]"
    )


def render_system(console: Console, message: str) -> None:
    console.print(
        f"[pqc_time][{format_local_time()}][/pqc_time] "
        f"[pqc_system]*[/pqc_system] [pqc_text]{message}[/pqc_text]"
    )


def render_notice(console: Console, message: str) -> None:
    console.print(f"[pqc_system]{message}[/pqc_system]")


def render_error(console: Console, message: str) -> None:
    console.print(f"[pqc_error]{message}[/pqc_error]")


def themed_console(theme: ChatTheme | None = None) -> Console:
    return Console(theme=(theme or load_theme()).rich_theme())


def render_peers(console: Console, peers: list[PeerRecord]) -> None:
    table = Table(title="Known peers", border_style="pqc_border", header_style="pqc_system")
    table.add_column("Peer ID")
    table.add_column("Name")
    table.add_column("Verified")
    table.add_column("Last Seen")
    table.add_column("Address")
    for peer in peers:
        address = ""
        if peer.last_known_host and peer.last_known_port:
            address = f"{peer.last_known_host}:{peer.last_known_port}"
        table.add_row(
            escape(peer.peer_id),
            safe(peer.display_name),
            "yes" if peer.verification_status == "verified" else peer.verification_status,
            safe(peer.last_seen_at),
            safe(address),
        )
    console.print(table)


def render_status(console: Console, manager: PeerManager, listen: tuple[str, int] | None) -> None:
    table = Table(title="Node status", border_style="pqc_border", header_style="pqc_system")
    table.add_column("Field")
    table.add_column("Value")
    if listen is not None:
        table.add_row("listening", f"{listen[0]}:{listen[1]}")
    table.add_row("peer_id", manager.local_identity.peer_id)
    table.add_row("display_name", safe(manager.local_identity.display_name))
    table.add_row("connected_peers", str(len(manager.connected_peers())))
    table.add_row("crypto", "INSECURE DEV SHIM" if manager.provider.insecure else "OQS hybrid")
    console.print(table)
    connections = manager.connected_peers()
    if not connections:
        return
    peer_table = Table(
        title="Active peer sessions", border_style="pqc_border", header_style="pqc_system"
    )
    peer_table.add_column("Peer ID")
    peer_table.add_column("Name")
    peer_table.add_column("Pairing PIN")
    peer_table.add_column("Direction")
    for connection in connections:
        peer_table.add_row(
            connection.peer_id,
            safe(connection.session.peer_display_name),
            connection.session.pairing_pin,
            connection.direction,
        )
    console.print(peer_table)


def render_history(console: Console, entries: list[HistoryEntry]) -> None:
    table = Table(title="Message history", border_style="pqc_border", header_style="pqc_system")
    table.add_column("When")
    table.add_column("Direction")
    table.add_column("Counter")
    table.add_column("Body")
    for entry in reversed(entries):
        if entry.body is not None:
            body = safe(entry.body)
        elif entry.stored:
            body = escape("[stored body could not be decrypted]")
        else:
            # Session keys are discarded when a session ends, so a message
            # whose body was not kept cannot be recovered later.
            body = escape("[body not kept: history is off]")
        table.add_row(safe(entry.when), entry.direction, str(entry.counter), body)
    console.print(table)
