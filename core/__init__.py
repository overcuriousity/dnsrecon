"""
Core modules for DNSRecon passive reconnaissance tool.
Contains graph management, scanning orchestration, and forensic logging.
"""

from .graph_manager import GraphManager, NodeType
from .scanner import Scanner, ScanStatus  
from .logger import ForensicLogger, get_forensic_logger, new_session
from .session_manager import session_manager 
from .session_config import SessionConfig, create_session_config 

__all__ = [
    'GraphManager',
    'NodeType', 
    'Scanner',
    'ScanStatus',
    'ForensicLogger',
    'get_forensic_logger',
    'new_session',
    'session_manager', 
    'SessionConfig',
    'create_session_config'
]

__version__ = "1.0.0-phase2"