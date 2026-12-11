"""Deterministic DNS delegation/glue generation convergence validator.

The package is a offline, standard-library simulation and protocol reference.
It does not open sockets or send real DNS packets.  All time is logical
milliseconds supplied by the scenario or caller.
"""

from .bounded import BoundedCache, BoundedMap, CapacityExceeded, ResourceLimits
from .engine import run_acceptance, run_canonical, run_memory_pressure
from .model import (
    DelegationGeneration,
    DnsRecord,
    GlueSet,
    QueryRequest,
    Resolution,
    ResolutionHop,
)
from .resolver import SafeResolver, ResolverConfig
from .scenario import CanonicalScenario, build_canonical_scenario
from .update import DelegationUpdateManager
from .verifier import InvariantMonitor

__all__ = [
    "BoundedCache",
    "BoundedMap",
    "CapacityExceeded",
    "ResourceLimits",
    "DelegationGeneration",
    "DnsRecord",
    "GlueSet",
    "QueryRequest",
    "Resolution",
    "ResolutionHop",
    "SafeResolver",
    "ResolverConfig",
    "CanonicalScenario",
    "build_canonical_scenario",
    "DelegationUpdateManager",
    "InvariantMonitor",
    "run_acceptance",
    "run_canonical",
    "run_memory_pressure",
]

__version__ = "1.0.0"
