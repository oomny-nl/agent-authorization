"""Azure roles: IDs, definitions (Actions and NotActions) and what a role effectively allows.

The definitions of built-in roles come from `az role definition list` (21-10-2026). A role does not
count as dangerous by name but by what it effectively allows: Actions minus NotActions, with the
wildcard semantics of Azure (case-insensitive, `*` across path segments). That way a custom role
with `Microsoft.Authorization/*` stands out just as much as Owner.
"""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import cache

_READ = (
    "Microsoft.Authorization/*/read",
    "Microsoft.Insights/alertRules/*",
    "Microsoft.Resources/deployments/*",
    "Microsoft.Resources/subscriptions/resourceGroups/read",
    "Microsoft.Support/*",
)
_CONTRIBUTOR_NOT = (
    "Microsoft.Authorization/*/Delete",
    "Microsoft.Authorization/*/Write",
    "Microsoft.Authorization/elevateAccess/Action",
    "Microsoft.Blueprint/blueprintAssignments/write",
    "Microsoft.Blueprint/blueprintAssignments/delete",
    "Microsoft.Compute/galleries/share/action",
    "Microsoft.Purview/consents/write",
    "Microsoft.Purview/consents/delete",
    "Microsoft.Resources/deploymentStacks/manageDenySetting/action",
    "Microsoft.Subscription/cancel/action",
    "Microsoft.Subscription/enable/action",
)
FIC_WRITE = "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write"
FIC_DELETE = "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/delete"
IDENTITY_ATTACH = "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action"


@dataclass(frozen=True)
class Definition:
    """A role definition the way Azure enforces it (only the control plane counts here)."""

    name: str
    id: str
    actions: tuple[str, ...]
    not_actions: tuple[str, ...] = ()
    data_actions: tuple[str, ...] = ()


# Public role IDs; gitleaks takes the ones with Key, Secret or Access in the name for keys.
BUILT_IN: tuple[Definition, ...] = (
    Definition("Owner", "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", ("*",)),
    Definition("Contributor", "b24988ac-6180-42a0-ab88-20f7382dd24c", ("*",), _CONTRIBUTOR_NOT),
    Definition("Reader", "acdd72a7-3385-48ef-bd42-f606fba81ae7", ("*/read",)),
    Definition(
        "User Access Administrator",
        "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",  # gitleaks:allow
        ("*/read", "Microsoft.Authorization/*", "Microsoft.Support/*"),
    ),
    Definition(
        "Role Based Access Control Administrator",
        "f58310d9-a9f6-439a-9e8d-f62e7b41a168",
        (
            "Microsoft.Authorization/roleAssignments/write",
            "Microsoft.Authorization/roleAssignments/delete",
            "*/read",
            "Microsoft.Support/*",
        ),
    ),
    Definition(
        "Managed Identity Contributor",
        "e40ec5ca-96e0-45a2-b4ff-59039f2c2b59",
        (
            "Microsoft.ManagedIdentity/userAssignedIdentities/read",
            "Microsoft.ManagedIdentity/userAssignedIdentities/write",
            "Microsoft.ManagedIdentity/userAssignedIdentities/delete",
            "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read",
            FIC_WRITE,
            FIC_DELETE,
            "Microsoft.ManagedIdentity/userAssignedIdentities/revokeTokens/action",
            *_READ,
        ),
    ),
    Definition(
        "Managed Identity Operator",
        "f1a07417-d97a-45cb-824c-7a7467783830",
        (
            "Microsoft.ManagedIdentity/userAssignedIdentities/*/read",
            "Microsoft.ManagedIdentity/userAssignedIdentities/*/assign/action",
            *_READ,
        ),
    ),
    Definition(
        "AcrPull",
        "7f951dda-4ed3-4680-a7ca-43fe172d538d",
        ("Microsoft.ContainerRegistry/registries/pull/read",),
    ),
    Definition(
        "AcrPush",
        "8311e382-0749-4cb8-b61a-304f252e45ec",
        (
            "Microsoft.ContainerRegistry/registries/pull/read",
            "Microsoft.ContainerRegistry/registries/push/write",
        ),
    ),
    Definition(
        "Key Vault Administrator",
        "00482a5a-887f-4fb3-b363-3b7fe8e74483",  # gitleaks:allow
        (*_READ, "Microsoft.KeyVault/vaults/*/read"),
        data_actions=("Microsoft.KeyVault/vaults/*",),
    ),
    Definition(
        "Key Vault Secrets User",
        "4633458b-17de-408a-b874-0445c86b69e6",  # gitleaks:allow
        (),
        data_actions=("Microsoft.KeyVault/vaults/secrets/getSecret/action",),
    ),
    Definition(
        "Key Vault Secrets Officer",
        "b86a8fe4-44ce-4948-aee5-eccb2c155cd7",  # gitleaks:allow
        (*_READ, "Microsoft.KeyVault/vaults/*/read"),
        data_actions=("Microsoft.KeyVault/vaults/secrets/*",),
    ),
    Definition(
        "Storage Account Contributor",
        "17d1049b-9a84-46fb-8f53-869881c3d3ab",
        (*_READ, "Microsoft.Insights/diagnosticSettings/*", "Microsoft.Storage/storageAccounts/*"),
    ),
    Definition(
        "Storage Account Key Operator Service Role",
        "81a9662b-bebf-436f-a333-f67b29880f12",  # gitleaks:allow
        (
            "Microsoft.Storage/storageAccounts/listkeys/action",
            "Microsoft.Storage/storageAccounts/regeneratekey/action",
        ),
    ),
    # Shortened to the parts that count here (ListKeys); the real role lists 31 actions.
    Definition(
        "Communication and Email Service Owner",
        "09976791-48a7-449e-bb21-39d1a415f350",
        (
            "Microsoft.Communication/CommunicationServices/ListKeys/action",
            "Microsoft.Communication/CommunicationServices/write",
            "Microsoft.Communication/EmailServices/*",
        ),
    ),
)

# Whoever effectively has one of these actions can make themselves or someone else Owner, or
# switch off the Policy safety net on that scope.
OWNER_ACTIONS = (
    "Microsoft.Authorization/roleAssignments/write",
    "Microsoft.Authorization/roleDefinitions/write",
    "Microsoft.Authorization/policyAssignments/write",
    "Microsoft.Authorization/policyAssignments/delete",
    "Microsoft.Authorization/policyExemptions/write",
    "Microsoft.Authorization/policyDefinitions/write",
)
# Actions with which an identity can read keys outside Entra ID; a key stays valid after the
# identity has been cleaned up.
KEY_ACTIONS = (
    "Microsoft.Storage/storageAccounts/listkeys/action",
    "Microsoft.Communication/CommunicationServices/ListKeys/action",
)
KEY_DATA = ("Microsoft.KeyVault/vaults/secrets/setSecret/action",)


@cache
def _pattern(wildcard: str) -> re.Pattern[str]:
    return re.compile(".*".join(re.escape(d) for d in wildcard.split("*")), re.IGNORECASE)


def _matches(actions: Iterable[str], action: str) -> bool:
    return any(_pattern(a).fullmatch(action) for a in actions)


def allows(definition: Definition, action: str) -> bool:
    """Does this role effectively give this control plane action?"""
    return _matches(definition.actions, action) and not _matches(definition.not_actions, action)


def allows_data(definition: Definition, action: str) -> bool:
    """Does this role effectively give this data plane action?"""
    return _matches(definition.data_actions, action)


def owner_equivalent(definition: Definition) -> bool:
    """Can whoever has this role change role assignments or the Policy safety net?"""
    return any(allows(definition, a) for a in OWNER_ACTIONS)


def only_manages_assignments(definition: Definition) -> bool:
    """Is writing role assignments the only Owner-equivalent power of this role?

    Only then can an ABAC condition on `roleAssignments/write` and `/delete` limit that power.
    Owner, User Access Administrator and a custom role with for example `policyAssignments/delete`
    keep their other Owner-equivalent actions, with or without a condition.
    """
    return not any(
        allows(definition, a)
        for a in OWNER_ACTIONS
        if a != "Microsoft.Authorization/roleAssignments/write"
    )


def federation_writer(definition: Definition) -> bool:
    """Can whoever has this role add a federation to an identity?"""
    return allows(definition, FIC_WRITE)


def attacher(definition: Definition) -> bool:
    """Can whoever has this role attach an identity to compute of their own?"""
    return allows(definition, IDENTITY_ATTACH)


def key_reader(definition: Definition) -> bool:
    """Can whoever has this role read or set keys or secrets outside Entra ID?"""
    return any(allows(definition, a) for a in KEY_ACTIONS) or any(
        allows_data(definition, a) for a in KEY_DATA
    )


def read_only(definition: Definition) -> bool:
    """Does the role consist of read actions only, without data actions?"""
    return not definition.data_actions and all(
        a.lower().endswith("/read") for a in definition.actions
    )


@dataclass(frozen=True)
class Catalog:
    """Built-in roles plus the custom roles of a tenant or policy."""

    definitions: tuple[Definition, ...] = BUILT_IN

    def extended(self, extra: Iterable[Definition]) -> "Catalog":
        """A catalog with extra (custom) roles."""
        return Catalog((*self.definitions, *extra))

    def find(self, role: str) -> Definition:
        """The definition for a name, GUID or full roleDefinitionId.

        Raises:
            KeyError: the role is unknown; add the custom role to policy.yaml or tenant.yaml.
        """
        key = role.rsplit("/", 1)[-1].lower()
        for d in self.definitions:
            if key in (d.name.lower(), d.id.lower()):
                return d
        raise KeyError(
            f"Unknown role {role!r}: add its definition under `roles` in policy.yaml or "
            "tenant.yaml (name, id, actions, not_actions)."
        )

    def id(self, role: str) -> str:
        """The GUID for a role name or GUID."""
        return self.find(role).id

    def name(self, role: str) -> str:
        """The name for a roleDefinitionId or GUID; an unknown one returns the input."""
        try:
            return self.find(role).name
        except KeyError:
            return role


DEFAULT = Catalog()


def definition(d: Mapping[str, object]) -> Definition:
    """A custom role definition from YAML (name, id, actions, not_actions, data_actions)."""

    def listing(key: str) -> tuple[str, ...]:
        value = d.get(key) or []
        assert isinstance(value, list), f"{key} must be a list"  # noqa: S101
        return tuple(str(w) for w in value)

    return Definition(
        str(d["name"]),
        str(d["id"]),
        listing("actions"),
        listing("not_actions"),
        listing("data_actions"),
    )


def role_id(role: str) -> str:
    """The GUID of a built-in role, by name or already as a GUID."""
    return DEFAULT.id(role)


def role_name(role_definition: str) -> str:
    """The name for a built-in roleDefinitionId (path or bare GUID)."""
    return DEFAULT.name(role_definition)
