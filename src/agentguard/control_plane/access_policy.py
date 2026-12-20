"""Access Policy Service: which data a principal may reach through a tool.

Two deterministic rules:
* clearance: a tool's data classification may not exceed the principal's clearance;
* tenancy: when a tool declares `tenant_field`, the argument must equal the
  principal's tenant (cross-tenant access is impossible, not just discouraged).
"""

from __future__ import annotations

from ..config import ToolConfig
from ..models import CheckResult, Classification, ToolCall
from .transaction_limits import extract_field


class AccessPolicyService:
    def check(self, call: ToolCall, tool: ToolConfig) -> CheckResult:
        required = Classification.parse(tool.data_classification)
        if required > call.principal.clearance:
            return CheckResult.failed(
                "insufficient_clearance", required=required.name.lower(), held=call.principal.clearance.name.lower()
            )
        if tool.tenant_field:
            if call.principal.tenant is None:
                return CheckResult.failed("tenant_required", field=tool.tenant_field)
            value = extract_field(call.arguments, tool.tenant_field)
            if value is None:
                return CheckResult.failed("tenant_field_missing", field=tool.tenant_field)
            if value != call.principal.tenant:
                return CheckResult.failed("cross_tenant_access", field=tool.tenant_field)
        return CheckResult.passed()
