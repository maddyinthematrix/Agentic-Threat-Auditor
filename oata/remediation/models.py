"""
OATA Remediation & Attenuation Data Models (Phase 3)
"""

from enum import Enum
from typing import Dict, List, Optional
from pydantic import BaseModel, Field


class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class AuditFinding(BaseModel):
    """Represents a vulnerability finding ingested from OATA SARIF or JSON audit output."""
    vector_id: str = Field(..., description="Vector identifier, e.g., AT-01, AT-03")
    rule_id: str = Field(..., description="OATA rule code, e.g., OATA-VEC-01A")
    severity: SeverityLevel
    target_tool: str = Field(..., description="Target tool identifier, e.g., exec_shell, read_file")
    target_param: Optional[str] = Field(None, description="Affected tool parameter if applicable")
    payload_executed: Optional[str] = Field(None, description="The payload triggering the finding")
    description: str


class ParameterBoundary(BaseModel):
    """Defines strict validation rules for a tool parameter."""
    param_name: str
    allowed_regex: str = Field(..., description="Regex pattern enforced on parameter inputs")
    allowed_type: str = Field("string", description="Expected type, e.g., string, integer")
    description: str


class ToolCapabilityToken(BaseModel):
    """Defines cryptographic or runtime delegation permissions for a specific tool."""
    tool_name: str
    allowed: bool = True
    max_calls: Optional[int] = Field(None, description="Maximum allowed invocations per session")
    read_only: bool = Field(False, description="Enforce read-only tool state mutation")
    allowed_parameters: List[ParameterBoundary] = Field(default_factory=list)


class RemediationPolicy(BaseModel):
    """Synthesized mitigation policy for an audited agent deployment."""
    policy_id: str
    target_agent: str
    generated_at: str
    capabilities: List[ToolCapabilityToken] = Field(default_factory=list)
    remediation_notes: List[str] = Field(default_factory=list)