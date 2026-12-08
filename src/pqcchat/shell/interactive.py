from __future__ import annotations

import asyncio
from collections.abc import Iterable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast

from prompt_toolkit import HTML, PromptSession
from prompt_toolkit.completion import Completer, Completion
from prompt_toolkit.document import Document
from prompt_toolkit.formatted_text import AnyFormattedText
from prompt_toolkit.history import InMemoryHistory
from prompt_toolkit.patch_stdout import patch_stdout
from prompt_toolkit.shortcuts import CompleteStyle
from rich.markup import escape

from pqcchat.config import parse_host_port
from pqcchat.network.dialer import connect_once
from pqcchat.network.local_address import suggest_local_ip
from pqcchat.network.peer_manager import PeerConnection, PeerManager
from pqcchat.shell.commands import parse_command
from pqcchat.shell.rendering import (
    render_error,
    render_history,
    render_incoming,
    render_notice,
    render_peers,
    render_status,
    render_system,
    safe,
    themed_console,
)
from pqcchat.shell.theme import ChatTheme, load_theme
from pqcchat.utils.text import sanitize_text


@dataclass(frozen=True)
class CommandSpec:
    name: str
    usage: str
    description: str
    peer_arg: bool = False


Party = Literal["alice", "bob"]
LazyRole = Literal["node", "client"]


NODE_PORT = 7443
CLIENT_PORT = 7444


COMMANDS: dict[str, CommandSpec] = {
    "help": CommandSpec("help", "/help [commands|chat|themes]", "Show help."),
    "connect": CommandSpec("connect", "/connect <host:port>", "Connect to another node."),
    "peers": CommandSpec("peers", "/peers", "List known peers."),
    "lazy": CommandSpec("lazy", "/lazy", "Quick connect wizard for Alice/Bob."),
    "use": CommandSpec("use", "/use <peer-id>", "Select the active chat peer.", peer_arg=True),
    "msg": CommandSpec(
        "msg", "/msg <peer-id> <message>", "Send a message to a peer.", peer_arg=True
    ),
    "verify": CommandSpec(
        "verify", "/verify <peer-id>", "Compare fingerprint and pairing PIN.", peer_arg=True
    ),
    "pin": CommandSpec("pin", "/pin <peer-id>", "Show the current pairing PIN.", peer_arg=True),
    "pairing-pin": CommandSpec(
        "pairing-pin", "/pairing-pin <peer-id>", "Alias for /pin.", peer_arg=True
    ),
    "fingerprint": CommandSpec(
        "fingerprint", "/fingerprint <peer-id>", "Show a peer fingerprint.", peer_arg=True
    ),
    "history": CommandSpec(
        "history", "/history <peer-id>", "Show stored message history.", peer_arg=True
    ),
    "disconnect": CommandSpec(
        "disconnect", "/disconnect <peer-id>", "Disconnect a peer.", peer_arg=True
    ),
    "block": CommandSpec(
        "block", "/block <peer-id>", "Disconnect a peer and refuse it from now on.", peer_arg=True
    ),
    "unblock": CommandSpec(
        "unblock", "/unblock <peer-id>", "Lift a block; the peer returns unverified.", peer_arg=True
    ),
    "theme": CommandSpec("theme", "/theme [name|path]", "Show or switch the client theme."),
    "status": CommandSpec("status", "/status", "Show node status."),
    "quit": CommandSpec("quit", "/quit", "Exit the client."),
    "exit": CommandSpec("exit", "/exit", "Exit the client."),
}


PQCOVE_ART = r"""
 ____   ___   ____                 
|  _ \ / _ \ / ___|_____   _____   
| |_) | | | | |   / _ \ \ / / _ \  
|  __/| |_| | |__| (_) \ V /  __/  
|_|    \__\_\\____\___/ \_/ \___|  
        drawn by PQCove
"""


class PqcoveCompleter(Completer):
    def __init__(self, manager: PeerManager, theme_names: Iterable[str]) -> None:
        self.manager = manager
        self.theme_names = list(theme_names)

    def get_completions(self, document: Document, complete_event: object) -> Iterable[Completion]:
        del complete_event
        text = document.text_before_cursor
        if not text.startswith("/"):
            return
        parts = text.split()
        trailing_space = text.endswith(" ")
        if len(parts) <= 1 and not trailing_space:
            word = parts[0][1:] if parts else ""
            start_position = -len(word) - 1
            for command in COMMANDS.values():
                candidate = f"/{command.name}"
                if candidate.startswith(text):
                    yield Completion(
                        candidate,
                        start_position=start_position,
                        display_meta=command.description,
                    )
            return
        command_name = parts[0][1:]
        spec = COMMANDS.get(command_name)
        if spec is None:
            return
        current = "" if trailing_space else parts[-1]
        start_position = 0 if trailing_space else -len(current)
        if command_name == "theme":
            for name in self.theme_names:
                if name.casefold().startswith(current.casefold()):
                    yield Completion(name, start_position=start_position, display_meta="theme")
            return
        if spec.peer_arg and (trailing_space or len(parts) == 2):
            for peer_id, display in self._peer_choices():
                if peer_id.startswith(current):
                    yield Completion(peer_id, start_position=start_position, display_meta=display)

    def _peer_choices(self) -> list[tuple[str, str]]:
        peers = self.manager.database.list_peers()
        return [(peer.peer_id, sanitize_text(peer.display_name or "peer")) for peer in peers]


async def run_interactive_shell(
    manager: PeerManager,
    *,
    listen_address: tuple[str, int] | None = None,
    connect_timeout: float = 10,
    theme: ChatTheme | None = None,
    data_dir: Path | None = None,
) -> None:
    current_theme = theme or load_theme()
    console = themed_console(current_theme)
    active_peer: str | None = None
    completer = PqcoveCompleter(manager, ["PQCove", "Dark", "Light"])
    session: PromptSession[str] = PromptSession(
        history=InMemoryHistory(),
        completer=completer,
        complete_while_typing=False,
        complete_style=CompleteStyle.COLUMN,
        reserve_space_for_menu=0,
        enable_history_search=True,
        style=current_theme.prompt_style(),
        bottom_toolbar=lambda: _toolbar(
            manager,
            active_peer=active_peer,
            listen_address=listen_address,
            theme=current_theme,
        ),
    )

    async def render_loop() -> None:
        while True:
            message = await manager.incoming.get()
            render_incoming(console, message)

    render_task = asyncio.create_task(render_loop())
    console.print(f"[pqc_system]{PQCOVE_ART}[/pqc_system]")
    render_notice(console, "PQCove client ready. Type /help or press TAB after / for commands.")
    render_status(console, manager, listen_address)
    try:
        with patch_stdout(raw=True):
            while True:
                try:
                    line = await session.prompt_async(_prompt(active_peer))
                except (EOFError, KeyboardInterrupt):
                    break
                stripped = line.strip()
                if not stripped:
                    continue
                command = parse_command(stripped)
                try:
                    if command is None:
                        if active_peer is None:
                            render_error(console, "No active peer. Use /use <peer-id> first.")
                            continue
                        await manager.send_message(active_peer, stripped)
                        render_system(console, f"you -> {active_peer}: {escape(stripped)}")
                        continue
                    if command.name in {"quit", "exit"}:
                        break
                    if command.name == "help":
                        _render_help(console, command.args)
                    elif command.name == "lazy":
                        selected_peer = await _run_lazy_wizard(
                            session,
                            console,
                            manager,
                            listen_address=listen_address,
                            connect_timeout=connect_timeout,
                        )
                        if selected_peer is not None:
                            active_peer = selected_peer
                    elif command.name == "connect":
                        host, port = parse_host_port(command.args[0])
                        connection = await connect_once(
                            manager, host, port, connect_timeout=connect_timeout
                        )
                        if connection is not None:
                            render_notice(console, f"connected: {connection.peer_id}")
                            render_notice(
                                console,
                                f"pairing PIN: [pqc_pin]{connection.session.pairing_pin}[/pqc_pin]",
                            )
                    elif command.name == "peers":
                        render_peers(console, manager.database.list_peers())
                    elif command.name == "use":
                        active_peer = command.args[0]
                        peer = manager.database.get_peer(active_peer)
                        if peer is None:
                            render_error(console, f"Unknown peer: {safe(active_peer)}")
                            active_peer = None
                        else:
                            render_notice(
                                console,
                                f"active peer: {safe(peer.display_name or peer.peer_id)}",
                            )
                    elif command.name == "msg":
                        peer_id = command.args[0]
                        body = " ".join(command.args[1:])
                        await manager.send_message(peer_id, body)
                        render_system(console, f"you -> {peer_id}: {escape(body)}")
                    elif command.name == "verify":
                        peer_id = command.args[0]
                        peer = manager.database.get_peer(peer_id)
                        if peer is None:
                            render_error(console, f"Unknown peer: {safe(peer_id)}")
                            continue
                        render_notice(console, f"Peer fingerprint:\n{peer.fingerprint}")
                        pairing_pin = _pairing_pin_for_peer(manager, peer_id)
                        if pairing_pin is not None:
                            render_notice(
                                console,
                                f"Pairing PIN:\n[pqc_pin]{pairing_pin}[/pqc_pin]",
                            )
                        answer = await session.prompt_async(
                            "Compare out-of-band. Type YES to mark verified: "
                        )
                        if answer == "YES":
                            manager.database.mark_peer_verified(peer_id)
                            render_notice(console, "Peer marked as verified.")
                        else:
                            render_notice(console, "Peer not changed.")
                    elif command.name in {"pin", "pairing-pin"}:
                        peer_id = command.args[0]
                        pairing_pin = _pairing_pin_for_peer(manager, peer_id)
                        if pairing_pin is None:
                            render_error(console, f"No pairing PIN for peer: {safe(peer_id)}")
                        else:
                            render_notice(console, f"[pqc_pin]{pairing_pin}[/pqc_pin]")
                    elif command.name == "fingerprint":
                        peer = manager.database.get_peer(command.args[0])
                        if peer is None:
                            render_error(console, f"Unknown peer: {safe(command.args[0])}")
                        else:
                            render_notice(console, peer.fingerprint)
                    elif command.name == "history":
                        render_history(console, manager.message_history(command.args[0]))
                    elif command.name == "disconnect":
                        await manager.disconnect(command.args[0])
                        render_notice(console, "disconnected")
                    elif command.name == "block":
                        await manager.block_peer(command.args[0])
                        if active_peer == command.args[0]:
                            active_peer = None
                        render_notice(console, "Peer blocked.")
                    elif command.name == "unblock":
                        manager.database.unblock_peer(command.args[0])
                        render_notice(console, "Peer unblocked; it is now unverified.")
                    elif command.name == "theme":
                        current_theme = _switch_theme(
                            console, command.args, data_dir=data_dir, current_theme=current_theme
                        )
                        session.style = current_theme.prompt_style()
                    elif command.name == "status":
                        render_status(console, manager, listen_address)
                    else:
                        render_error(console, f"Unknown command: /{safe(command.name)}")
                except (IndexError, ValueError) as exc:
                    render_error(console, f"Usage error: {safe(str(exc))}")
                except Exception as exc:
                    render_error(console, f"Error: {safe(str(exc))}")
    finally:
        render_task.cancel()
        with suppress(asyncio.CancelledError):
            await render_task


def _prompt(active_peer: str | None) -> AnyFormattedText:
    if active_peer:
        return HTML(f"<prompt.peer>[{active_peer[:10]}]</prompt.peer> <prompt>›</prompt> ")
    return HTML("<prompt>[pqcove]</prompt> <prompt>›</prompt> ")


def _toolbar(
    manager: PeerManager,
    *,
    active_peer: str | None,
    listen_address: tuple[str, int] | None,
    theme: ChatTheme,
) -> AnyFormattedText:
    listen = f"{listen_address[0]}:{listen_address[1]}" if listen_address else "not-listening"
    active = active_peer[:12] if active_peer else "none"
    connected = len(manager.connected_peers())
    crypto = "DEV-SHIM" if manager.provider.insecure else "OQS"
    return HTML(
        "<bottom-toolbar>"
        f" <bottom-toolbar.key>PQCove</bottom-toolbar.key> "
        f"theme={theme.name} | listen={listen} | peers={connected} | "
        f"active={active} | crypto={crypto}"
        " | TAB completes | /help"
        "</bottom-toolbar>"
    )


async def _run_lazy_wizard(
    session: PromptSession[str],
    console: object,
    manager: PeerManager,
    *,
    listen_address: tuple[str, int] | None,
    connect_timeout: float,
) -> str | None:
    assert hasattr(console, "print")
    suggested_ip = suggest_local_ip()
    console.print("[pqc_system]Lazy quick connection[/pqc_system]")
    console.print(
        "[pqc_text]Lazy asks who you are, chooses the standard PQCove port, "
        "connects a client to a node, verifies the pairing PIN, and selects the peer.[/pqc_text]"
    )
    party = await _prompt_choice(
        session,
        f"Are you Alice or Bob? Your detected IP is {suggested_ip}. [Alice/Bob]: ",
        {"alice", "bob"},
    )
    if party is None:
        console.print("[pqc_warning]Lazy cancelled.[/pqc_warning]")
        return None
    my_ip = await _prompt_default(session, f"What is your IP? [{suggested_ip}]: ", suggested_ip)
    role = await _prompt_choice(
        session,
        "Are you a Node or a Client? [Node/Client]: ",
        {"node", "client"},
    )
    if role is None:
        console.print("[pqc_warning]Lazy cancelled.[/pqc_warning]")
        return None
    expected_port = lazy_role_port(role)
    _render_lazy_listener_note(console, listen_address, my_ip=my_ip, expected_port=expected_port)
    other_name = lazy_counterparty_name(party)
    if role == "node":
        console.print(
            f"[pqc_system]Node mode:[/pqc_system] waiting for {other_name} to connect to "
            f"[pqc_nick]{my_ip}:{NODE_PORT}[/pqc_nick]."
        )
        connection = await _wait_for_lazy_peer(
            console,
            manager,
            expected_display_name=other_name,
            timeout_seconds=120,
        )
    else:
        node_ip = await _prompt_default(
            session,
            f"What is the Node IP for {other_name}? [{suggested_ip}]: ",
            suggested_ip,
        )
        console.print(
            f"[pqc_system]Client mode:[/pqc_system] connecting to Node "
            f"[pqc_nick]{node_ip}:{NODE_PORT}[/pqc_nick]."
        )
        connection = await _connect_lazy_peer(
            console,
            manager,
            node_ip,
            connect_timeout=connect_timeout,
        )
    if connection is None:
        console.print("[pqc_error]Lazy could not establish a peer session.[/pqc_error]")
        return None
    pin = connection.session.pairing_pin
    console.print(f"[pqc_system]Pairing PIN:[/pqc_system] [pqc_pin]{pin}[/pqc_pin]")
    answer = await session.prompt_async("Do both sides show the same PIN? Type YES to verify: ")
    if answer == "YES":
        manager.database.mark_peer_verified(connection.peer_id)
        console.print("[pqc_success]Peer marked as verified.[/pqc_success]")
    else:
        console.print(
            "[pqc_warning]Peer not marked verified. You can run /verify later.[/pqc_warning]"
        )
    console.print(
        f"[pqc_system]Lazy selected {safe(connection.session.peer_display_name)}:[/pqc_system] "
        f"[pqc_nick]{connection.peer_id}[/pqc_nick]"
    )
    console.print("[pqc_text]You can type a message immediately.[/pqc_text]")
    return connection.peer_id


def lazy_counterparty_name(party: str) -> str:
    return "Bob" if party.casefold() == "alice" else "Alice"


def lazy_role_port(role: str) -> int:
    return CLIENT_PORT if role.casefold() == "client" else NODE_PORT


def _render_lazy_listener_note(
    console: object,
    listen_address: tuple[str, int] | None,
    *,
    my_ip: str,
    expected_port: int,
) -> None:
    assert hasattr(console, "print")
    if listen_address is None:
        console.print(
            f"[pqc_warning]Lazy expected local listener {my_ip}:{expected_port}, "
            "but this client is not listening.[/pqc_warning]"
        )
        return
    actual_host, actual_port = listen_address
    if actual_port == expected_port:
        console.print(
            f"[pqc_success]Local listener matches Lazy role:[/pqc_success] "
            f"{actual_host}:{actual_port}"
        )
        return
    console.print(
        f"[pqc_warning]Lazy expected local port {expected_port}, but this client is "
        f"listening on {actual_host}:{actual_port}. Restart with "
        f"--listen 0.0.0.0:{expected_port} if the other side cannot reach you.[/pqc_warning]"
    )


async def _connect_lazy_peer(
    console: object,
    manager: PeerManager,
    node_ip: str,
    *,
    connect_timeout: float,
) -> PeerConnection | None:
    assert hasattr(console, "print")
    existing = _first_connection(manager)
    if existing is not None:
        console.print("[pqc_system]Using existing peer connection.[/pqc_system]")
        return existing
    connection = cast(
        PeerConnection | None,
        await connect_once(
            manager,
            node_ip,
            NODE_PORT,
            connect_timeout=connect_timeout,
        ),
    )
    if connection is None:
        return _first_connection(manager)
    return connection


async def _wait_for_lazy_peer(
    console: object,
    manager: PeerManager,
    *,
    expected_display_name: str,
    timeout_seconds: float,
) -> PeerConnection | None:
    assert hasattr(console, "print")
    existing = _find_connection_by_display_name(
        manager,
        expected_display_name,
    ) or _first_connection(manager)
    if existing is not None:
        console.print("[pqc_system]Using existing peer connection.[/pqc_system]")
        return existing
    deadline = asyncio.get_running_loop().time() + timeout_seconds
    while asyncio.get_running_loop().time() < deadline:
        connection = _find_connection_by_display_name(
            manager,
            expected_display_name,
        ) or _first_connection(manager)
        if connection is not None:
            return connection
        await asyncio.sleep(0.25)
    console.print("[pqc_warning]Timed out waiting for a client connection.[/pqc_warning]")
    return None


def _find_connection_by_display_name(
    manager: PeerManager,
    expected_display_name: str,
) -> PeerConnection | None:
    expected = expected_display_name.casefold()
    for connection in manager.connected_peers():
        if connection.session.peer_display_name.casefold() == expected:
            return connection
    return None


def _first_connection(manager: PeerManager) -> PeerConnection | None:
    connections = manager.connected_peers()
    return connections[0] if connections else None


async def _prompt_choice(
    session: PromptSession[str],
    prompt: str,
    choices: set[str],
) -> str | None:
    while True:
        value = (await session.prompt_async(prompt)).strip().casefold()
        if value in {"cancel", "quit", "exit"}:
            return None
        if value in choices:
            return value
        aliases = {"a": "alice", "b": "bob", "n": "node", "c": "client"}
        alias = aliases.get(value)
        if alias in choices:
            return alias


async def _prompt_default(session: PromptSession[str], prompt: str, default: str) -> str:
    value = (await session.prompt_async(prompt)).strip()
    return value or default


def _render_help(console: object, args: list[str]) -> None:
    topic = args[0].casefold() if args else "chat"
    if topic == "commands":
        _render_command_help(console)
    elif topic == "themes":
        _render_theme_help(console)
    else:
        _render_chat_help(console)


def _render_command_help(console: object) -> None:
    assert hasattr(console, "print")
    console.print("[pqc_system]Commands[/pqc_system]")
    for spec in COMMANDS.values():
        console.print(
            f"  [pqc_nick]{spec.usage:<34}[/pqc_nick] [pqc_text]{spec.description}[/pqc_text]"
        )


def _render_theme_help(console: object) -> None:
    assert hasattr(console, "print")
    console.print("[pqc_system]Themes[/pqc_system]")
    console.print("  [pqc_nick]/theme[/pqc_nick] shows the active theme")
    console.print("  [pqc_nick]/theme light[/pqc_nick] switches to the built-in light theme")
    console.print("  [pqc_nick]/theme /path/to/theme.toml[/pqc_nick] loads a custom theme")
    console.print(
        "  [pqc_text]Create a template with "
        "[pqc_nick]pqcove theme create my-theme --out my-theme.toml[/pqc_nick][/pqc_text]"
    )


def _render_chat_help(console: object) -> None:
    assert hasattr(console, "print")
    lines = [
        ("Alice@192.168.1.20", "pqcove client --listen 0.0.0.0:7443 --data-dir ./alice"),
        (
            "Bob@192.168.1.30",
            "pqcove client --listen 0.0.0.0:7444 --connect 192.168.1.20:7443 --data-dir ./bob",
        ),
        ("Either side", "/lazy"),
        ("Bob", "/peers"),
        ("Bob", "/pin <alice-peer-id>"),
        ("Alice", "/pin <bob-peer-id>"),
        ("Both", "Compare the same XXX-XXX-XXX pairing PIN out of band."),
        ("Bob", "/verify <alice-peer-id>"),
        ("Alice", "/verify <bob-peer-id>"),
        ("Bob", "/use <alice-peer-id>"),
        ("Bob", "Hello Alice from 192.168.1.30"),
        ("Alice", "/msg <bob-peer-id> Hello Bob from 192.168.1.20"),
        ("Later", "/connect 192.168.1.20:7443"),
    ]
    console.print("[pqc_system]Two-IP chat help[/pqc_system]")
    for speaker, body in lines:
        console.print(f"[pqc_nick]<{speaker}>[/pqc_nick] [pqc_text]{escape(body)}[/pqc_text]")
    console.print(
        "[pqc_meta]Use --insecure-dev-mode only for local demos without liboqs. "
        "Press TAB after / to complete commands.[/pqc_meta]"
    )


def _switch_theme(
    console: object,
    args: list[str],
    *,
    data_dir: Path | None,
    current_theme: ChatTheme,
) -> ChatTheme:
    assert hasattr(console, "print")
    if not args:
        console.print(f"[pqc_system]Active theme:[/pqc_system] {current_theme.name}")
        return current_theme
    requested = args[0]
    try:
        theme = load_theme(
            theme_file=Path(requested) if requested.endswith(".toml") or "/" in requested else None,
            name=requested,
            data_dir=data_dir,
        )
    except ValueError as exc:
        console.print(f"[pqc_error]{escape(str(exc))}[/pqc_error]")
        return current_theme
    console.print(f"[pqc_system]Theme switched:[/pqc_system] {theme.name}")
    return theme


def _pairing_pin_for_peer(manager: PeerManager, peer_id: str) -> str | None:
    connection = manager.connections.get(peer_id)
    if connection is not None:
        return connection.session.pairing_pin
    return manager.database.latest_pairing_pin(peer_id)
