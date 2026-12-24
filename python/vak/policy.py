"""
VAK Policy Engine

Policy types, and a standalone Python ABAC engine with Cedar-style
permit/forbid rules, glob pattern matching, and conditional evaluation.

The kernel does not consult this engine (ADR 0011). ``VakKernel``'s
policy decisions come from the Rust kernel, configured by its config file
or ``KernelConfig`` (allowed and blocked tools, the default decision, YAML
or Cedar policy files). Use ``PolicyEngine`` to evaluate rules of your own,
in your own code::

    from vak.policy import PolicyRule, PolicyCondition, permit, deny

    # Define rules declaratively
    rules = [
        PolicyRule(
            id="allow-analysts-read",
            effect="permit",
            principal="analyst",
            action="data.read",
            resource="reports/*",
        ),
        PolicyRule(
            id="block-untrusted-delete",
            effect="forbid",
            action="*.delete",
            resource="*",
            conditions=[
                PolicyCondition("trusted", "equals", False),
            ],
        ),
    ]

    engine = PolicyEngine(default_effect="deny")
    engine.add_rules(rules)
    decision = engine.evaluate(role="analyst", action="data.read", resource="reports/q4")
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field, fields
from enum import Enum
from typing import Any


# =============================================================================
# Core Enums
# =============================================================================


class PolicyEffect(Enum):
    """The effect of a policy decision."""
    ALLOW = "allow"
    DENY = "deny"
    AUDIT = "audit"


class ConditionOperator(Enum):
    """Operators for policy condition evaluation."""
    EQUALS = "equals"
    NOT_EQUALS = "not_equals"
    CONTAINS = "contains"
    NOT_CONTAINS = "not_contains"
    STARTS_WITH = "starts_with"
    ENDS_WITH = "ends_with"
    GREATER_THAN = "greater_than"
    LESS_THAN = "less_than"
    IN = "in"
    NOT_IN = "not_in"
    EXISTS = "exists"
    REGEX = "regex"


# =============================================================================
# Policy Data Structures
# =============================================================================


@dataclass(frozen=True)
class PolicyDecision:
    """
    Represents the result of a policy evaluation.

    Attributes:
        effect: The decision effect (allow, deny, or audit).
        policy_id: Identifier of the policy that made this decision.
        reason: Human-readable explanation for the decision.
        matched_rules: List of rule IDs that matched during evaluation.
        metadata: Additional context or data from the evaluation.
    """
    effect: PolicyEffect
    policy_id: str
    reason: str
    matched_rules: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def is_allowed(self) -> bool:
        """Check if the decision permits the action."""
        return self.effect == PolicyEffect.ALLOW

    def is_denied(self) -> bool:
        """Check if the decision denies the action."""
        return self.effect == PolicyEffect.DENY


@dataclass
class PolicyCondition:
    """A condition that must be satisfied for a policy rule to match.

    Conditions are evaluated against the request context attributes.

    Attributes:
        attribute: The context attribute to check (e.g., "role", "trusted", "department").
        operator: The comparison operator.
        value: The value to compare against.

    Example::

        # Only match if agent role is "admin"
        PolicyCondition("role", "equals", "admin")

        # Only match if trust score is above threshold
        PolicyCondition("trust_score", "greater_than", 0.8)

        # Only match if department is in allowed list
        PolicyCondition("department", "in", ["engineering", "security"])
    """
    attribute: str
    operator: str
    value: Any

    def evaluate(self, context: dict[str, Any]) -> bool:
        """Evaluate this condition against a context dictionary.

        Args:
            context: The request context with attribute values.

        Returns:
            True only if the condition is known to be satisfied. A condition
            that can't be checked is not, see :meth:`check`.
        """
        return self.check(context) is True

    def check(self, context: dict[str, Any]) -> bool | None:
        """Check this condition, saying so when it can't be checked.

        Args:
            context: The request context with attribute values.

        Returns:
            True or False, or None when there is no answer: the attribute is
            missing, the operator is unknown, or the types don't compare.
        """
        op = self.operator
        if op == "exists":
            return self.attribute in context

        actual = context.get(self.attribute)
        if actual is None or _is_nan(actual) or _is_nan(self.value):
            return None

        expected = self.value
        collection = (list, tuple, set, frozenset)

        if op in ("equals", "not_equals"):
            if _kind(actual) != _kind(expected):
                return None
            return bool((actual == expected) == (op == "equals"))
        if op in ("contains", "not_contains"):
            if isinstance(actual, str):
                if not isinstance(expected, str):
                    return None
            elif not isinstance(actual, collection):
                return None
            elif actual and _kind(expected) not in {_kind(item) for item in actual}:
                return None
            return (expected in actual) == (op == "contains")
        if op in ("in", "not_in"):
            if not isinstance(expected, collection):
                return None
            if expected and _kind(actual) not in {_kind(item) for item in expected}:
                return None
            return (actual in list(expected)) == (op == "in")
        if op in ("starts_with", "ends_with", "regex"):
            if not isinstance(actual, str) or not isinstance(expected, str):
                return None
            if op == "starts_with":
                return actual.startswith(expected)
            if op == "ends_with":
                return actual.endswith(expected)
            try:
                return re.search(expected, actual) is not None
            except re.error:
                return None
        if op in ("greater_than", "less_than"):
            kind = _kind(actual)
            if kind != _kind(expected) or kind not in ("number", "str"):
                return None
            return bool(actual > expected if op == "greater_than" else actual < expected)

        return None


def _kind(value: Any) -> str:
    """The family of types a value can be compared within."""
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    return type(value).__name__


def _is_nan(value: Any) -> bool:
    return isinstance(value, float) and value != value


@dataclass
class PolicyRule:
    """A single access control rule in the policy engine.

    Rules are evaluated in priority order. Forbid rules override permit rules
    at the same priority level (deny-overrides).

    Attributes:
        id: Unique identifier for this rule.
        effect: "permit" or "forbid".
        principal: Glob pattern matching agent roles (e.g., "admin", "analyst*", "*").
        action: Glob pattern matching actions (e.g., "data.read", "tool.*", "*").
        resource: Glob pattern matching resources (e.g., "reports/*", "*.py", "*").
        conditions: Additional conditions that must all be true for the rule to match.
        priority: Higher priority rules are evaluated first (default 0).
        description: Human-readable description of this rule's purpose.

    Example::

        from vak.policy import PolicyRule, PolicyCondition

        # Permit analysts to read reports
        PolicyRule(
            id="analyst-read-reports",
            effect="permit",
            principal="analyst",
            action="data.read",
            resource="reports/*",
            description="Allow analysts to read report files",
        )

        # Forbid untrusted agents from deleting anything
        PolicyRule(
            id="block-untrusted-delete",
            effect="forbid",
            action="*.delete",
            resource="*",
            conditions=[PolicyCondition("trusted", "equals", False)],
            priority=100,
            description="Block all delete operations from untrusted agents",
        )
    """
    id: str
    effect: str  # "permit" or "forbid"
    principal: str = "*"
    action: str = "*"
    resource: str = "*"
    conditions: list[PolicyCondition] = field(default_factory=list)
    priority: int = 0
    description: str = ""

    def __post_init__(self) -> None:
        # The engine only acts on these two. A rule with any other effect
        # would be silently ignored, which for a forbid rule means allowed.
        if self.effect not in ("permit", "forbid"):
            raise ValueError(
                f"Rule '{self.id}': effect must be 'permit' or 'forbid', not {self.effect!r}"
            )

    def matches(
        self,
        role: str,
        action: str,
        resource: str,
        context: dict[str, Any] | None = None,
    ) -> bool:
        """Check if this rule matches the given request parameters.

        Args:
            role: The agent's role.
            action: The requested action.
            resource: The target resource.
            context: Additional context for condition evaluation.

        Returns:
            True if the patterns match and the conditions hold. A condition
            that can't be checked counts against the request: it holds for a
            forbid rule and not for a permit rule.
        """
        context = context or {}

        if not fnmatch.fnmatch(role, self.principal):
            return False
        if not fnmatch.fnmatch(action, self.action):
            return False
        if not fnmatch.fnmatch(resource, self.resource):
            return False

        results = (cond.check(context) for cond in self.conditions)
        if self.effect == "permit":
            return all(result is True for result in results)
        return all(result is not False for result in results)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this rule to a dictionary."""
        return {
            "id": self.id,
            "effect": self.effect,
            "principal": self.principal,
            "action": self.action,
            "resource": self.resource,
            "conditions": [
                {"attribute": c.attribute, "operator": c.operator, "value": c.value}
                for c in self.conditions
            ],
            "priority": self.priority,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PolicyRule:
        """Deserialize a rule from a dictionary.

        Args:
            data: Dictionary with rule fields.

        Returns:
            A PolicyRule instance.

        Raises:
            ValueError: If a rule or condition has a key that isn't one of
                its fields, since a misspelt one would be dropped.
        """
        _refuse_unknown_keys(data, {f.name for f in fields(cls)})
        for c in data.get("conditions", []):
            _refuse_unknown_keys(c, {f.name for f in fields(PolicyCondition)})
        conditions = [
            PolicyCondition(
                attribute=c["attribute"],
                operator=c["operator"],
                value=c["value"],
            )
            for c in data.get("conditions", [])
        ]
        return cls(
            id=data["id"],
            effect=data["effect"],
            principal=data.get("principal", "*"),
            action=data.get("action", "*"),
            resource=data.get("resource", "*"),
            conditions=conditions,
            priority=data.get("priority", 0),
            description=data.get("description", ""),
        )


def _refuse_unknown_keys(data: dict[str, Any], known: set[str]) -> None:
    unknown = sorted(set(data) - known)
    if unknown:
        raise ValueError(f"Unknown keys in policy rule: {', '.join(unknown)}")


# =============================================================================
# Policy Engine (Pure Python, evaluates rules locally)
# =============================================================================


class PolicyEngine:
    """Local policy engine for evaluating rules in pure Python.

    Use this to define and evaluate policies of your own, in Python. The
    kernel does not consult it: its decisions come from its own
    configuration (ADR 0011).

    Example::

        from vak.policy import PolicyEngine, PolicyRule

        engine = PolicyEngine(default_effect="deny")

        engine.add_rule(PolicyRule(
            id="allow-read",
            effect="permit",
            action="data.read",
            resource="*",
        ))

        decision = engine.evaluate(
            role="analyst",
            action="data.read",
            resource="report.csv",
        )
        assert decision.is_allowed()
    """

    def __init__(self, default_effect: str = "deny") -> None:
        """Initialize the policy engine.

        Args:
            default_effect: Default decision when no rules match ("deny" or "allow").
        """
        self._rules: list[PolicyRule] = []
        self._default_effect = default_effect

    @property
    def rules(self) -> list[PolicyRule]:
        """Get all loaded rules."""
        return list(self._rules)

    def add_rule(self, rule: PolicyRule) -> None:
        """Add a policy rule.

        Args:
            rule: The rule to add.
        """
        self._rules.append(rule)
        self._rules.sort(key=lambda r: r.priority, reverse=True)

    def add_rules(self, rules: list[PolicyRule]) -> None:
        """Add multiple policy rules.

        Args:
            rules: List of rules to add.
        """
        self._rules.extend(rules)
        self._rules.sort(key=lambda r: r.priority, reverse=True)

    def remove_rule(self, rule_id: str) -> bool:
        """Remove a rule by ID.

        Args:
            rule_id: The ID of the rule to remove.

        Returns:
            True if a rule was removed.
        """
        before = len(self._rules)
        self._rules = [r for r in self._rules if r.id != rule_id]
        return len(self._rules) < before

    def clear_rules(self) -> None:
        """Remove all rules."""
        self._rules.clear()

    def evaluate(
        self,
        role: str = "*",
        action: str = "*",
        resource: str = "*",
        context: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        """Evaluate all rules against the given request.

        Uses deny-overrides: if any matching forbid rule exists, the request
        is denied regardless of permit rules at the same or lower priority.

        Args:
            role: The agent's role.
            action: The requested action.
            resource: The target resource.
            context: Additional context for condition evaluation.

        Returns:
            A PolicyDecision with the evaluation result.
        """
        context = context or {}
        matched_permits: list[PolicyRule] = []
        matched_forbids: list[PolicyRule] = []

        for rule in self._rules:
            if rule.matches(role, action, resource, context):
                if rule.effect == "forbid":
                    matched_forbids.append(rule)
                elif rule.effect == "permit":
                    matched_permits.append(rule)

        # Deny-overrides: any forbid rule wins
        if matched_forbids:
            top = matched_forbids[0]
            return PolicyDecision(
                effect=PolicyEffect.DENY,
                policy_id=top.id,
                reason=top.description or f"Denied by rule '{top.id}'",
                matched_rules=[r.id for r in matched_forbids],
            )

        if matched_permits:
            top = matched_permits[0]
            return PolicyDecision(
                effect=PolicyEffect.ALLOW,
                policy_id=top.id,
                reason=top.description or f"Permitted by rule '{top.id}'",
                matched_rules=[r.id for r in matched_permits],
            )

        # Default decision
        if self._default_effect == "allow":
            return PolicyDecision(
                effect=PolicyEffect.ALLOW,
                policy_id="default",
                reason="No matching rules; default allow",
            )

        return PolicyDecision(
            effect=PolicyEffect.DENY,
            policy_id="default-deny",
            reason="No matching rules; default deny",
        )

    def load_rules_from_list(self, rules_data: list[dict[str, Any]]) -> None:
        """Load rules from a list of dictionaries (e.g., parsed from YAML/JSON).

        Args:
            rules_data: List of rule dictionaries.

        Example::

            import yaml

            with open("policies.yaml") as f:
                data = yaml.safe_load(f)

            engine.load_rules_from_list(data["rules"])
        """
        for rule_data in rules_data:
            self.add_rule(PolicyRule.from_dict(rule_data))


# =============================================================================
# Convenience Factory Functions
# =============================================================================


def permit(
    policy_id: str = "custom",
    reason: str = "Explicitly permitted",
    matched_rules: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
) -> PolicyDecision:
    """Create an ALLOW policy decision.

    Convenience factory for custom evaluators.

    Args:
        policy_id: Identifier for this policy rule.
        reason: Human-readable explanation.
        matched_rules: List of matched rule IDs.
        metadata: Additional context.

    Returns:
        A PolicyDecision with ALLOW effect.

    Example::

        from vak.policy import permit

        def evaluate(role, action):
            if role == "admin":
                return permit(policy_id="admin-override", reason="Admin access")
            return None
    """
    return PolicyDecision(
        effect=PolicyEffect.ALLOW,
        policy_id=policy_id,
        reason=reason,
        matched_rules=matched_rules or [],
        metadata=metadata or {},
    )


def deny(
    policy_id: str = "custom",
    reason: str = "Explicitly denied",
    matched_rules: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
) -> PolicyDecision:
    """Create a DENY policy decision.

    Convenience factory for custom evaluators.

    Args:
        policy_id: Identifier for this policy rule.
        reason: Human-readable explanation.
        matched_rules: List of matched rule IDs.
        metadata: Additional context.

    Returns:
        A PolicyDecision with DENY effect.

    Example::

        from vak.policy import deny

        def evaluate(role, action):
            if action.startswith("system."):
                return deny(policy_id="safety", reason="System actions blocked")
            return None
    """
    return PolicyDecision(
        effect=PolicyEffect.DENY,
        policy_id=policy_id,
        reason=reason,
        matched_rules=matched_rules or [],
        metadata=metadata or {},
    )
