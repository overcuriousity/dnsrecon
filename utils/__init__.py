# dnsrecon-reduced/utils/__init__.py

"""
Utility modules for DNSRecon.
Contains helper functions, export management, and supporting utilities.
"""

from .helpers import is_valid_target, _is_valid_domain, _is_valid_ip, get_ip_version, normalize_ip
from .export_manager import export_manager, ExportManager, CustomJSONEncoder

__all__ = [
    'is_valid_target',
    '_is_valid_domain', 
    '_is_valid_ip',
    'get_ip_version',
    'normalize_ip',
    'export_manager',
    'ExportManager',
    'CustomJSONEncoder'
]

__version__ = "1.0.0"