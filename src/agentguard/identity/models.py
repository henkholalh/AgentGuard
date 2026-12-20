"""The only kind of approver the Approval Service accepts."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

OIDC = "oidc"
SLACK = "slack"
UNVERIFIED_CLI = "unverified-cli"
TEST = "test"


class IdentityError(Exception):
    """Identity could not be verified. The message is safe to show; details go to the audit log."""

    def __init__(self, message: str, detail: str | None = None) -> None:
        super().__init__(message)
        self.detail = detail or message


@dataclass(frozen=True)
class VerifiedApprover:
    identity: str            # the approver name from configuration
    method: str              # oidc | slack | unverified-cli | test
    subject: str             # who the IdP / Slack says this is (issuer|sub, team|user)
    mfa: bool = False        # a second factor was proven for this session
    claims: dict[str, Any] = field(default_factory=dict, compare=False)

    @property
    def verified(self) -> bool:
        return self.method != UNVERIFIED_CLI

    def record(self) -> dict[str, Any]:
        return {"identity": self.identity, "method": self.method, "subject": self.subject, "mfa": self.mfa}
