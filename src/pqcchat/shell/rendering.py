from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from pqcchat.network.peer_manager import IncomingMessage, PeerManager
from pqcchat.shell.theme import ChatTheme, load_theme
from pqcchat.storage.models import MessageRecord, PeerRecord
from pqcchat.utils.time import format_local_time


def render_incoming(console: Console, message: IncomingMessage) -> None:
    verified = "verified" if message.verification_status == "verified" else "unverified"
    console.print(
        f"[pqc_time][{format_local_time()}][/pqc_time] "
        f"[pqc_nick]{escape(message.display_name)}[/pqc_nick] "
        f"[pqc_meta][{verified}, PQC][/pqc_meta] [pqc_text]{escape(message.body)}[/pqc_text]"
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
            peer.peer_id,
            peer.display_name or "",
            "yes" if peer.verification_status == "verified" else peer.verification_status,
            peer.last_seen_at or "",
            address,
        )
    console.print(table)


def render_status(console: Console, manager: PeerManager, listen: tuple[str, int] | None) -> None:
    table = Table(title="Node status", border_style="pqc_border", header_style="pqc_system")
    table.add_column("Field")
    table.add_column("Value")
    if listen is not None:
        table.add_row("listening", f"{listen[0]}:{listen[1]}")
    table.add_row("peer_id", manager.local_identity.peer_id)
    table.add_row("display_name", manager.local_identity.display_name)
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
            connection.session.peer_display_name,
            connection.session.pairing_pin,
            connection.direction,
        )
    console.print(peer_table)


def render_history(console: Console, records: list[MessageRecord]) -> None:
    table = Table(title="Message history", border_style="pqc_border", header_style="pqc_system")
    table.add_column("When")
    table.add_column("Direction")
    table.add_column("Counter")
    table.add_column("Body")
    for record in reversed(records):
        body = (
            record.plaintext_optional.decode("utf-8", errors="replace")
            if record.plaintext_optional
            else "[ciphertext stored]"
        )
        table.add_row(
            record.received_at or record.created_at,
            record.direction,
            str(record.counter),
            body,
        )
    console.print(table)
