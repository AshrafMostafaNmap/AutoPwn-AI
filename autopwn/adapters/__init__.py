"""The only code that runs scanners or sends packets. Used by the worker alone.

Importing this package registers every adapter.
"""
from . import ffuf, httpx, katana, nmap, nse, nuclei, openvas, passive, tlsx  # noqa: F401  (registration)
from .base import ADAPTERS, AdapterJob, AdapterResult, ScannerAdapter, get, register

__all__ = ["ADAPTERS", "AdapterJob", "AdapterResult", "ScannerAdapter", "get", "register"]
