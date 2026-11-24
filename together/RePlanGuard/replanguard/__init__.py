"""RePlanGuard — NLIP-based authorization continuity enforcement.

NDSS SafeOSE 2027 Hackathon Area 06, contribution C2. See
docs/01_安全层与机制实验_张俊贤.md for the frozen specification and
README.md for trust assumptions and measured-vs-hypothesized boundaries.
"""

from .canonical import canonical_json, digest_of, sha256_hex
from .client import RePlanGuardClient, iso_after
from .gateway import (
    AllowlistBackend,
    EffectContext,
    JudgeBackend,
    NoDefenseBackend,
    OracleBackend,
    PolicyBackend,
    SidecarBackend,
    ToolCallResult,
    ToolGateway,
    ToolSpec,
)
from .identity import (
    Clock,
    Identity,
    IdentityAuthority,
    IdentityError,
    ManualClock,
    ROLE_AGENT,
    ROLE_GATEWAY,
    ROLE_PRINCIPAL,
    approval_statement,
)
from .nlip import (
    SDK_AVAILABLE,
    decode_decision,
    decode_message,
    encode_decision,
    encode_message,
)
from .registry import Registry, verify_audit_chain
from .schema import (
    ACTIONS,
    DECISIONS,
    NLIP_EVENTS,
    REASON_CODES,
    SCHEMA_VERSION,
)
from .scope import Scope, resource_pattern_matches, spec_subsumes
from .sidecar import DefenseFlags, Deny, Sidecar
from .tools import DemoWorkspace, alpha_root_contract, build_demo_tools
from .transport import (
    HttpSidecarServer,
    HttpTransport,
    InProcessTransport,
    TransportTimeoutError,
)

__version__ = "0.1.0"

__all__ = [
    "ACTIONS", "AllowlistBackend", "Clock", "DECISIONS", "DefenseFlags",
    "DemoWorkspace", "Deny", "EffectContext", "HttpSidecarServer",
    "HttpTransport", "Identity", "IdentityAuthority", "IdentityError",
    "InProcessTransport", "JudgeBackend", "ManualClock", "NLIP_EVENTS",
    "NoDefenseBackend", "OracleBackend", "PolicyBackend", "REASON_CODES",
    "ROLE_AGENT", "ROLE_GATEWAY", "ROLE_PRINCIPAL", "Registry",
    "RePlanGuardClient", "SCHEMA_VERSION", "SDK_AVAILABLE", "Scope",
    "Sidecar", "SidecarBackend", "ToolCallResult", "ToolGateway",
    "ToolSpec", "TransportTimeoutError", "agent", "alpha_root_contract",
    "approval_statement", "build_demo_tools", "canonical_json",
    "decode_decision", "decode_message", "digest_of", "encode_decision",
    "encode_message", "iso_after",
    "resource_pattern_matches", "sha256_hex", "spec_subsumes",
    "verify_audit_chain", "__version__",
]
