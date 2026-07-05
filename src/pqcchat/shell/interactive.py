from __future__ import annotations

import asyncio
from contextlib import suppress

from prompt_toolkit import PromptSession
from rich.console import Console

from pqcchat.config import parse_host_port
from pqcchat.network.dialer import connect_once
from pqcchat.network.peer_manager import PeerManager
from pqcchat.shell.commands import parse_command
from pqcchat.shell.rendering import render_history, render_incoming, render_peers, render_status

HELP_TEXT = """Commands:
  /help
  /connect <host:port>
  /peers
  /use <peer-id>
  /msg <peer-id> <message>
  /verify <peer-id>
  /pin <peer-id>
  /fingerprint <peer-id>
  /history <peer-id>
  /disconnect <peer-id>
  /status
  /quit
"""


async def run_interactive_shell(
    manager: PeerManager,
    *,
    listen_address: tuple[str, int] | None = None,
    connect_timeout: float = 10,
) -> None:
    console = Console()
    session: PromptSession[str] = PromptSession()
    active_peer: str | None = None

    async def render_loop() -> None:
        while True:
            message = await manager.incoming.get()
            render_incoming(console, message)

    render_task = asyncio.create_task(render_loop())
    console.print("[bold]PQCove node ready[/bold]")
    render_status(console, manager, listen_address)
    try:
        while True:
            try:
                line = await session.prompt_async("pqcove> ")
            except (EOFError, KeyboardInterrupt):
                break
            stripped = line.strip()
            if not stripped:
                continue
            command = parse_command(stripped)
            try:
                if command is None:
                    if active_peer is None:
                        console.print("[red]No active peer. Use /use <peer-id> first.[/red]")
                        continue
                    await manager.send_message(active_peer, stripped)
                    continue
                if command.name in {"quit", "exit"}:
                    break
                if command.name == "help":
                    console.print(HELP_TEXT)
                elif command.name == "connect":
                    host, port = parse_host_port(command.args[0])
                    connection = await connect_once(
                        manager, host, port, connect_timeout=connect_timeout
                    )
                    if connection is not None:
                        console.print(f"connected: {connection.peer_id}")
                        console.print(f"pairing PIN: {connection.session.pairing_pin}")
                elif command.name == "peers":
                    render_peers(console, manager.database.list_peers())
                elif command.name == "use":
                    active_peer = command.args[0]
                    peer = manager.database.get_peer(active_peer)
                    if peer is None:
                        console.print(f"[red]Unknown peer: {active_peer}[/red]")
                        active_peer = None
                    else:
                        console.print(f"active peer: {peer.display_name or peer.peer_id}")
                elif command.name == "msg":
                    peer_id = command.args[0]
                    body = " ".join(command.args[1:])
                    await manager.send_message(peer_id, body)
                elif command.name == "verify":
                    peer_id = command.args[0]
                    peer = manager.database.get_peer(peer_id)
                    if peer is None:
                        console.print(f"[red]Unknown peer: {peer_id}[/red]")
                        continue
                    console.print(f"Peer fingerprint:\n{peer.fingerprint}")
                    pairing_pin = _pairing_pin_for_peer(manager, peer_id)
                    if pairing_pin is not None:
                        console.print(f"Pairing PIN:\n{pairing_pin}")
                    answer = await session.prompt_async(
                        "Compare out-of-band. Type YES to mark verified: "
                    )
                    if answer == "YES":
                        manager.database.mark_peer_verified(peer_id)
                        console.print("Peer marked as verified.")
                    else:
                        console.print("Peer not changed.")
                elif command.name in {"pin", "pairing-pin"}:
                    peer_id = command.args[0]
                    pairing_pin = _pairing_pin_for_peer(manager, peer_id)
                    if pairing_pin is None:
                        console.print(f"[yellow]No pairing PIN for peer: {peer_id}[/yellow]")
                    else:
                        console.print(pairing_pin)
                elif command.name == "fingerprint":
                    peer = manager.database.get_peer(command.args[0])
                    if peer is None:
                        console.print(f"[red]Unknown peer: {command.args[0]}[/red]")
                    else:
                        console.print(peer.fingerprint)
                elif command.name == "history":
                    render_history(console, manager.database.message_history(command.args[0]))
                elif command.name == "disconnect":
                    await manager.disconnect(command.args[0])
                    console.print("disconnected")
                elif command.name == "status":
                    render_status(console, manager, listen_address)
                else:
                    console.print(f"[red]Unknown command: /{command.name}[/red]")
            except (IndexError, ValueError) as exc:
                console.print(f"[red]Usage error: {exc}[/red]")
            except Exception as exc:
                console.print(f"[red]Error: {exc}[/red]")
    finally:
        render_task.cancel()
        with suppress(asyncio.CancelledError):
            await render_task


def _pairing_pin_for_peer(manager: PeerManager, peer_id: str) -> str | None:
    connection = manager.connections.get(peer_id)
    if connection is not None:
        return connection.session.pairing_pin
    return manager.database.latest_pairing_pin(peer_id)
