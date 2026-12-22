"""Exceptions shared by the engine package.

Kept in its own tiny module (no Scapy import) so the web app and ``engine.runner`` can
catch :class:`PrivilegeError` even on a machine where Scapy is not installed.
"""
from __future__ import annotations


class PrivilegeError(RuntimeError):
    """Raw packets cannot be sent or sniffed on this machine.

    Raised when the process lacks administrator/root rights (or ``CAP_NET_RAW`` on
    Linux), or when Npcap is missing on Windows. The message always says how to fix
    it. Callers are expected to catch this and switch to ``engine.fallback`` (the OS
    ``tracert``/``traceroute`` wrapper), which needs no special rights.
    """


class TraceError(RuntimeError):
    """A trace could not measure anything, for a reason that is not the user's input.

    The OS tool is missing, failed or timed out, or not one hop replied. The message is
    shown to the user as it is (HTTP 503 from the web app).
    """
