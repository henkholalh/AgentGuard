// Cedar authorization policies for the example deployment.
// Default is deny: a call is allowed only if a permit matches and no forbid does.
// Context available: context.risk_tier (0-3, after escalation rules).
// Tool attributes: resource.risk_tier, resource.classification (0-3), resource.server.
// Principal attributes: principal.clearance (0-3), principal.tenant (optional).

@id("it-ops-tools")
permit (principal in Role::"it_ops", action == Action::"call_tool", resource in ToolGroup::"it_ops");

@id("support-tools")
permit (principal in Role::"support", action == Action::"call_tool", resource in ToolGroup::"support");

@id("finance-tools")
permit (principal in Role::"finance", action == Action::"call_tool", resource in ToolGroup::"payments");

@id("research-tools")
permit (principal, action == Action::"call_tool", resource in ToolGroup::"research");

// Defence in depth: the access-policy service enforces this too.
@id("clearance-guard")
forbid (principal, action == Action::"call_tool", resource)
when { resource.classification > principal.clearance };

// Trainee agents never run tier 3 actions, even with approval.
@id("no-tier3-for-trainees")
forbid (principal in Role::"trainee", action == Action::"call_tool", resource)
when { context.risk_tier >= 3 };

// --- Agent-to-agent delegation (PEP3 message bus) ---------------------------
// Context available: context.task, context.depth (chain length), context.root (no parent).
// Resource is the recipient agent, with its roles as parents.

// Only the orchestrator starts delegation chains, and only to support or IT agents.
@id("orchestrator-starts-chains")
permit (principal in Role::"orchestrator", action == Action::"delegate", resource)
when { context.root && (resource in Role::"support" || resource in Role::"it_ops") };

// Support may ask IT ops for a diagnostic as part of a task it was given.
@id("support-asks-it-for-diagnostics")
permit (principal in Role::"support", action == Action::"delegate", resource in Role::"it_ops")
when { !context.root && context.task == "diagnose" };

// Nobody delegates to the finance agent through the bus.
@id("finance-is-not-a-delegate")
forbid (principal, action == Action::"delegate", resource in Role::"finance");

// --- Memory and RAG stores (PEP5 data gateway) -------------------------------
// Resource MemoryStore::"<name>" has attribute classification (0 public .. 3 restricted).

@id("it-ops-writes-runbooks")
permit (principal in Role::"it_ops", action == Action::"write_memory", resource == MemoryStore::"runbooks")
unless { principal in Role::"trainee" };

@id("agents-read-runbooks")
permit (principal, action == Action::"read_memory", resource == MemoryStore::"runbooks");

@id("support-uses-case-memory")
permit (principal in Role::"support", action in [Action::"read_memory", Action::"write_memory"],
        resource == MemoryStore::"support_cases");
