"""utility functions"""

import os
from pathlib import Path
from typing import Any, Dict, Optional, Union, overload

import toml

ENV_PREFIX = "KUBIDM_"
LEGACY_ENV_PREFIX = "KANIDM_"

DEFAULT_CONFIG_PATH = "/etc/kubidm/config"
LEGACY_CONFIG_PATH = "/etc/kanidm/config"


def legacy_env_name(name: str) -> Optional[str]:
    """Returns the legacy ``KANIDM_*`` name for a ``KUBIDM_*`` variable, or None if it has no legacy name"""
    if name.startswith(ENV_PREFIX):
        return LEGACY_ENV_PREFIX + name[len(ENV_PREFIX) :]
    return None


@overload
def getenv_compat(name: str) -> Optional[str]: ...


@overload
def getenv_compat(name: str, default: str) -> str: ...


@overload
def getenv_compat(name: str, default: Optional[str]) -> Optional[str]: ...


def getenv_compat(name: str, default: Optional[str] = None) -> Optional[str]:
    """Reads a ``KUBIDM_*`` environment variable, falling back to the legacy ``KANIDM_*`` name.

    The ``KUBIDM_*`` variable always takes precedence when it is set (even to an empty string);
    the legacy name is only consulted when it is unset.
    """
    value = os.environ.get(name)
    if value is not None:
        return value
    legacy_name = legacy_env_name(name)
    if legacy_name is not None:
        value = os.environ.get(legacy_name)
        if value is not None:
            return value
    return default


def setenv_compat(name: str, value: str) -> None:
    """Sets a ``KUBIDM_*`` environment variable and its legacy ``KANIDM_*`` twin, so readers of either name see it"""
    os.environ[name] = value
    legacy_name = legacy_env_name(name)
    if legacy_name is not None:
        os.environ[legacy_name] = value


def default_config_path() -> Path:
    """Returns the default client configuration path.

    This is ``/etc/kubidm/config``, falling back to the legacy ``/etc/kanidm/config`` when the former doesn't exist.
    """
    config_path = Path(DEFAULT_CONFIG_PATH)
    if not config_path.exists():
        legacy_path = Path(LEGACY_CONFIG_PATH)
        if legacy_path.exists():
            return legacy_path
    return config_path


def load_config(filename: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """loads the configuration file, defaults to `default_config_path()`"""
    if filename is None:
        config_filepath = default_config_path()
    elif isinstance(filename, Path):
        config_filepath = filename
    else:
        config_filepath = Path(filename).expanduser().resolve()

    if not config_filepath.exists():
        raise FileNotFoundError(
            f"Failed to find configuration file ({config_filepath}), quitting!",
        )
    config_data: Dict[str, Any] = toml.load(config_filepath.open(encoding="utf-8"))
    return config_data
