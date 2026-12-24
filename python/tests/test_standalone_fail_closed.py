"""The standalone Python helpers never pass a rule they can't check."""

import pytest

from vak.policy import PolicyCondition, PolicyEngine, PolicyRule
from vak.reasoner import Constraint


def decide(condition: PolicyCondition, effect: str, context: dict) -> bool:
    """Whether a request is allowed when `condition` guards a rule of `effect`."""
    rules = [PolicyRule(id="guard", effect=effect, conditions=[condition])]
    if effect == "forbid":
        rules.append(PolicyRule(id="allow-all", effect="permit"))
    engine = PolicyEngine()
    engine.add_rules(rules)
    return engine.evaluate(role="a", action="b", resource="c", context=context).is_allowed()


@pytest.mark.parametrize(
    ("condition", "context"),
    [
        (PolicyCondition("trusted", "equals", False), {}),
        (PolicyCondition("trusted", "equals", False), {"trusted": "false"}),
        (PolicyCondition("amount", "greater_than", 100), {"amount": "500"}),
        (PolicyCondition("amount", "greater_than", 100), {"amount": float("nan")}),
        (PolicyCondition("amount", "bigger_than", 100), {"amount": 500}),
        (PolicyCondition("path", "regex", "("), {"path": "x"}),
        (PolicyCondition("team", "not_in", "ops"), {"team": "ops"}),
        (PolicyCondition("tags", "not_contains", "safe"), {"tags": 7}),
    ],
)
def test_a_condition_that_cannot_be_checked_denies(condition, context):
    assert not decide(condition, "forbid", context)
    assert not decide(condition, "permit", context)


def test_a_condition_that_can_be_checked_still_works():
    condition = PolicyCondition("amount", "greater_than", 100)
    assert decide(condition, "forbid", {"amount": 5})
    assert not decide(condition, "forbid", {"amount": 500})
    assert decide(condition, "permit", {"amount": 500})


def test_a_misspelt_rule_is_refused():
    with pytest.raises(ValueError):
        PolicyRule(id="x", effect="deny")
    with pytest.raises(ValueError):
        PolicyRule.from_dict({"id": "x", "effect": "permit", "conditons": []})


def test_an_unknown_constraint_kind_does_not_pass():
    assert not Constraint(name="x", kind="max_stpes", value=1).check({}).passed


def test_a_blocked_list_given_as_a_tuple_still_blocks():
    constraint = Constraint(name="x", kind="blocked_actions", value=("delete",))
    assert not constraint.check({"action": "delete"}).passed
