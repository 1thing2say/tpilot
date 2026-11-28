"""Distro providers. Importing this package registers the built-in families."""

from tuxpilot.providers.base import (
    DistroProvider,
    GenericLinuxProvider,
    detect_provider,
    parse_os_release,
    read_os_release,
    register_provider,
    registered_providers,
)
from tuxpilot.providers.arch import ArchProvider
from tuxpilot.providers.debian import DebianProvider
from tuxpilot.providers.fedora import FedoraProvider
from tuxpilot.providers.suse import SuseProvider

__all__ = [
    "ArchProvider",
    "DebianProvider",
    "DistroProvider",
    "FedoraProvider",
    "GenericLinuxProvider",
    "SuseProvider",
    "detect_provider",
    "parse_os_release",
    "read_os_release",
    "register_provider",
    "registered_providers",
]
