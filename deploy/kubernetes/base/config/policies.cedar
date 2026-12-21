@id("support-tickets")
permit (principal in Role::"support", action == Action::"call_tool", resource in ToolGroup::"support");

@id("clearance")
forbid (principal, action == Action::"call_tool", resource)
when { resource.classification > principal.clearance };
