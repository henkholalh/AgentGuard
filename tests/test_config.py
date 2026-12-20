import pytest
from pydantic import ValidationError

from conftest import make_config


def test_unknown_keys_rejected():
    with pytest.raises(ValidationError):
        make_config(budgets={"max_tool_cals": 3})


def test_tier3_requires_four_eyes():
    with pytest.raises(ValidationError, match="four-eyes"):
        make_config(approvals={"approvers": ["a"], "required_approvals": {2: 1, 3: 1}})


def test_agent_cannot_be_approver():
    with pytest.raises(ValidationError, match="agents cannot approve"):
        make_config(approvals={"approvers": ["ops-agent"]})


def test_unconfigured_tool_defaults_to_tier3():
    cfg = make_config(tools={"x": {"input_schema": {"type": "object"}}})
    assert cfg.tools["x"].risk_tier == 3


def test_bad_ids_rejected():
    with pytest.raises(ValidationError):
        make_config(principals={'evil"agent': {}})


def test_tool_must_reference_known_server():
    with pytest.raises(ValidationError, match="unknown server"):
        make_config(tools={"x": {"server": "nope"}})
