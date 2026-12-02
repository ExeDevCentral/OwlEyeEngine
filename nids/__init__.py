"""
OwlEyeEngine NIDS Subsystem.
Unified low-level packet observability and Client-Server NIDS module
consolidated from legacy `owleye-nids` and `-OwlEye-NIDS-` repositories.
"""

from nids.analyzer import NidsAnalyzer
from nids.database import NidsDatabase
from nids.integrators import NidsIntegrator
from nids.pipeline import NidsPipeline

__all__ = [
    "NidsAnalyzer",
    "NidsDatabase",
    "NidsIntegrator",
    "NidsPipeline",
]
