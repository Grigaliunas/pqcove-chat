from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pqcchat.constants import DEFAULT_PORT
from pqcchat.utils.toml import toml_string

user_data_dir: Any = None
try:
    from platformdirs import user_data_dir as _imported_user_data_dir
except Exception:  # pragma: no cover - fallback for minimal environments
    pass
else:
    user_data_dir = _imported_user_data_dir


@dataclass(frozen=True)
class NetworkConfig:
    listen_host: str = "0.0.0.0"
    listen_port: int = DEFAULT_PORT
    connect_timeout_seconds: int = 10
    reconnect: bool = True
    reconnect_initial_delay_seconds: int = 2
    reconnect_max_delay_seconds: int = 60
    heartbeat_interval_seconds: int = 30


@dataclass(frozen=True)
class SecurityConfig:
    require_verified_peers: bool = False
    allow_unverified_first_contact: bool = True
    store_plaintext_history: bool = False
    insecure_dev_mode: bool = False


@dataclass(frozen=True)
class UIConfig:
    theme: str = "PQCove"
    theme_file: str | None = None


@dataclass(frozen=True)
class AppConfig:
    profile_name: str
    data_dir: Path
    network: NetworkConfig
    security: SecurityConfig
    ui: UIConfig


def default_data_dir() -> Path:
    if user_data_dir is not None:
        return Path(user_data_dir("pqcove", "pqcove"))
    return Path.home() / ".local" / "share" / "pqcove"


def load_config(data_dir: Path | None = None, profile_name: str = "default") -> AppConfig:
    root = (data_dir or default_data_dir()).expanduser()
    config_path = root / "pqcove.toml"
    if not config_path.exists() and (root / "config.toml").exists():
        config_path = root / "config.toml"
    if not config_path.exists():
        return AppConfig(
            profile_name=profile_name,
            data_dir=root,
            network=NetworkConfig(),
            security=SecurityConfig(),
            ui=UIConfig(),
        )
    raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    network = raw.get("network", {})
    security = raw.get("security", {})
    profile = raw.get("profile", {})
    ui = raw.get("ui", {})
    theme_file_value = ui.get("theme_file")
    return AppConfig(
        profile_name=str(profile.get("name", profile_name)),
        data_dir=Path(profile.get("data_dir", str(root))).expanduser(),
        network=NetworkConfig(
            listen_host=str(network.get("listen_host", "0.0.0.0")),
            listen_port=int(network.get("listen_port", DEFAULT_PORT)),
            connect_timeout_seconds=int(network.get("connect_timeout_seconds", 10)),
            reconnect=bool(network.get("reconnect", True)),
            reconnect_initial_delay_seconds=int(network.get("reconnect_initial_delay_seconds", 2)),
            reconnect_max_delay_seconds=int(network.get("reconnect_max_delay_seconds", 60)),
            heartbeat_interval_seconds=int(network.get("heartbeat_interval_seconds", 30)),
        ),
        security=SecurityConfig(
            require_verified_peers=bool(security.get("require_verified_peers", False)),
            allow_unverified_first_contact=bool(
                security.get("allow_unverified_first_contact", True)
            ),
            store_plaintext_history=bool(security.get("store_plaintext_history", False)),
            insecure_dev_mode=bool(security.get("insecure_dev_mode", False)),
        ),
        ui=UIConfig(
            theme=str(ui.get("theme", "PQCove")),
            theme_file=str(theme_file_value) if theme_file_value else None,
        ),
    )


def write_default_config(
    data_dir: Path,
    *,
    display_name: str,
    insecure_dev_mode: bool,
    store_plaintext_history: bool = False,
) -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    config_path = data_dir / "pqcove.toml"
    if config_path.exists():
        return config_path
    config_path.write_text(
        f"""[profile]
name = {toml_string(display_name)}
data_dir = {toml_string(str(data_dir))}

[network]
listen_host = "0.0.0.0"
listen_port = 7443
connect_timeout_seconds = 10
reconnect = true
reconnect_initial_delay_seconds = 2
reconnect_max_delay_seconds = 60
heartbeat_interval_seconds = 30

[security]
require_verified_peers = false
allow_unverified_first_contact = true
store_plaintext_history = {str(store_plaintext_history).lower()}
insecure_dev_mode = {str(insecure_dev_mode).lower()}

[ui]
theme = "PQCove"
# theme_file = "themes/my-theme.toml"

[crypto]
kem = "ML-KEM-768"
pqc_signature = "ML-DSA-65"
classical_signature = "Ed25519"
classical_kex = "X25519"
aead = "AES-256-GCM"
kdf = "HKDF-SHA256"
""",
        encoding="utf-8",
    )
    return config_path


def parse_host_port(value: str) -> tuple[str, int]:
    if ":" not in value:
        raise ValueError("address must be in host:port form")
    host, port_text = value.rsplit(":", 1)
    if not host:
        raise ValueError("address host is empty")
    return host, int(port_text)
