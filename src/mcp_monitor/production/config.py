"""Configuration via environment variables (12-factor app).

All settings are read from os.environ with sensible defaults.
"""

from __future__ import annotations

import os
from hashlib import sha256

from mcp_monitor.policy.policy_engine import PolicyEngine
from mcp_monitor.protocol.strict_json import decode

# Hash of a publicly exposed demonstration gateway credential. New instances
# must reject it even if an operator manually reconfigures the old value.
# This does not rotate/revoke secrets in running, unpatched deployments.
_RETIRED_GATEWAY_KEY_SHA256 = frozenset(
    {"060837576772b02286292ea61844da9ac2ba84fe5d3e732906ac2130eac93aa2"}
)


class Config:
    """Production configuration read from environment variables."""

    def __init__(self) -> None:
        self.listen_host: str = os.environ.get("MCP_LISTEN_HOST", "127.0.0.1")
        self.listen_port: int = int(os.environ.get("MCP_LISTEN_PORT", "8080"))
        self.shadow_mode: bool = os.environ.get("MCP_SHADOW_MODE", "false").lower() in (
            "true",
            "1",
            "yes",
        )
        self.webhook_url: str | None = os.environ.get("MCP_WEBHOOK_URL")
        self.rate_limit_rpm: int = int(os.environ.get("MCP_RATE_LIMIT_RPM", "1000"))
        self.circuit_breaker_threshold: int = int(
            os.environ.get("MCP_CIRCUIT_BREAKER_THRESHOLD", "5")
        )
        self.circuit_breaker_timeout: float = float(
            os.environ.get("MCP_CIRCUIT_BREAKER_TIMEOUT", "30")
        )
        self.log_level: str = os.environ.get("MCP_LOG_LEVEL", "INFO").upper()
        self.allowed_servers: set[str] = self._parse_allowed_servers(
            os.environ.get("MCP_ALLOWED_SERVERS", "")
        )
        grants = decode(os.environ.get("MCP_TOOL_ALLOWLIST") or "{}")
        if not isinstance(grants, dict) or any(
            server not in self.allowed_servers
            or not isinstance(tools, list)
            or not all(isinstance(tool, str) for tool in tools)
            for server, tools in grants.items()
        ):
            raise ValueError("MCP_TOOL_ALLOWLIST must map registered servers to tool lists")
        self.tool_policies = {
            server: PolicyEngine(allowed_servers={server}, allowed_tools=set(tools))
            for server, tools in grants.items()
        }
        self.max_payload_kb: float = float(os.environ.get("MCP_MAX_PAYLOAD_KB", "100"))
        self.wal_path: str | None = os.environ.get("MCP_WAL_PATH")
        self.audit_path: str | None = os.environ.get("MCP_AUDIT_PATH")
        self.api_key: str | None = os.environ.get("MCP_API_KEY")
        self.api_keys: tuple[str, ...] = self._parse_api_keys(
            self.api_key,
            os.environ.get("MCP_API_KEYS", ""),
        )
        self.allow_anonymous: bool = os.environ.get("MCP_ALLOW_ANONYMOUS", "false").lower() in (
            "true",
            "1",
            "yes",
        )
        self.trusted_proxy_cidrs: tuple[str, ...] = self._parse_csv(
            os.environ.get("MCP_TRUSTED_PROXY_CIDRS", "")
        )
        self.identity_telemetry_enabled: bool = os.environ.get(
            "MCP_IDENTITY_TELEMETRY_ENABLED", "false"
        ).lower() in (
            "true",
            "1",
            "yes",
        )
        self.identity_telemetry_tenant_salt: str | None = os.environ.get(
            "MCP_IDENTITY_TELEMETRY_TENANT_SALT"
        )
        self.identity_telemetry_output: str | None = os.environ.get("MCP_IDENTITY_TELEMETRY_OUTPUT")
        # SIEM event export: when enabled, every inspected call is appended as a
        # single-line JSON (NDJSON) record to siem_output, which Filebeat tails
        # and ships to Elasticsearch in the detection-engineering lab.
        self.siem_enabled: bool = os.environ.get("MCP_SIEM_ENABLED", "false").lower() in (
            "true",
            "1",
            "yes",
        )
        self.siem_output: str | None = os.environ.get("MCP_SIEM_OUTPUT")
        self.environment: str = os.environ.get("MCP_ENV", "development").strip().lower()

        if self.environment == "production":
            self.validate_for_production()

    def validate_for_production(self) -> None:
        """Fail fast when a production deployment is missing security-critical configuration."""
        errors: list[str] = []
        if self.allow_anonymous:
            errors.append("MCP_ALLOW_ANONYMOUS must be false")
        if self.shadow_mode:
            errors.append("MCP_SHADOW_MODE must be false in MCP_ENV=production")
        if not self.api_keys:
            errors.append("MCP_API_KEY or MCP_API_KEYS must configure at least one credential")
        elif any(len(key) < 32 for key in self.api_keys):
            errors.append("All configured MCP API credentials must contain at least 32 characters")
        if self.identity_telemetry_enabled and not self.identity_telemetry_tenant_salt:
            errors.append(
                "MCP_IDENTITY_TELEMETRY_TENANT_SALT is required when identity telemetry is enabled"
            )
        if self.identity_telemetry_enabled and not self.identity_telemetry_output:
            errors.append(
                "MCP_IDENTITY_TELEMETRY_OUTPUT is required when identity telemetry is enabled"
            )
        if not self.wal_path:
            errors.append("MCP_WAL_PATH must point to durable storage")
        if not self.audit_path:
            errors.append("MCP_AUDIT_PATH must point to durable storage")
        if not self.allowed_servers:
            errors.append("MCP_ALLOWED_SERVERS must contain at least one approved server")
        if self.rate_limit_rpm <= 0:
            errors.append("MCP_RATE_LIMIT_RPM must be greater than zero")
        if self.max_payload_kb <= 0:
            errors.append("MCP_MAX_PAYLOAD_KB must be greater than zero")
        if self.webhook_url and not self.webhook_url.lower().startswith("https://"):
            errors.append("MCP_WEBHOOK_URL must use HTTPS in production")
        if errors:
            raise ValueError("Invalid production configuration: " + "; ".join(errors))

    @staticmethod
    def _parse_csv(value: str) -> tuple[str, ...]:
        """Parse a comma-separated configuration value while preserving order."""
        return tuple(item.strip() for item in value.split(",") if item.strip())

    @classmethod
    def _parse_api_keys(cls, primary: str | None, multiple: str) -> tuple[str, ...]:
        """Combine the legacy single key and optional stable multi-key list."""
        values: list[str] = []
        if primary and primary.strip():
            values.append(primary.strip())
        values.extend(cls._parse_csv(multiple))

        deduplicated: list[str] = []
        seen: set[str] = set()
        for value in values:
            if sha256(value.encode("utf-8")).hexdigest() in _RETIRED_GATEWAY_KEY_SHA256:
                raise ValueError(
                    "Known publicly exposed MCP API credential is forbidden; rotate it"
                )
            if value not in seen:
                deduplicated.append(value)
                seen.add(value)
        return tuple(deduplicated)

    @staticmethod
    def _parse_allowed_servers(value: str) -> set[str]:
        """Parse comma-separated server list."""
        if not value.strip():
            return set()
        return {s.strip() for s in value.split(",") if s.strip()}

    def __repr__(self) -> str:
        return (
            f"Config(listen_host={self.listen_host}, listen_port={self.listen_port}, "
            f"shadow_mode={self.shadow_mode}, "
            f"rate_limit_rpm={self.rate_limit_rpm}, "
            f"log_level={self.log_level})"
        )
