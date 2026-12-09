"""Dangerous-authority taxonomy and account-level categorisation.

DHIS2 ships ~250 authority strings. Most are harmless data-entry flags; a
few dozen unlock capabilities an attacker (or a misconfigured role) can
chain into instance takeover. This module groups the riskiest ones into
named categories so every security check reports on them consistently.

Every string below is verified to exist in the live `/api/authorities`
inventory of v41, v42, v43 and v44: the contract test
`tests/test_security_taxonomy_contract.py` enforces this against the play
instances, minus the strings a major does not define, which it lists with
their evidence in `ABSENT_BY_VERSION`. A category matches on whichever of its
strings the running major defines. Whether that route answers is a property of
the deployment rather than the major -- an instance that answers 500 skips the
check instead of failing it (DHIS2_ISSUES.md #45).

Note on matching: `/api/me/authorization` reports *granted* strings, which
on long-lived databases can include residual names from older DHIS2
versions that the running server no longer defines (and therefore no
longer checks). The taxonomy deliberately keys on current-version names
only, so matches always describe capabilities the server enforces today.

Route authority name: DHIS2 derives the public-route authority from the
``Route`` schema descriptor as ``F_ROUTE_PUBLIC_ADD`` (verified in
``RouteSchemaDescriptor.java`` on v41, v42, and the 2.44 dev line). It exists
across the whole v41-v43 window, so the taxonomy entry matches uniformly. See
DHIS2_ISSUES.md #57 for the naming divergence vs the auditor app's constant.

References:
- ``GET /api/authorities`` on a live DHIS2 instance lists every authority
  string that version defines.
"""

from __future__ import annotations

from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict

from dhis2w_security.core.controls import CheckOutcome, ControlLog
from dhis2w_security.core.findings import AuditFinding, Severity
from dhis2w_security.core.models import AccountAuthorities, CategoryMatch


class AuthorityCategory(BaseModel):
    """One named risk category plus the authorities that put a role inside it."""

    model_config = ConfigDict(frozen=True)

    key: str
    label: str
    description: str
    authorities: frozenset[str]


# `ALL` short-circuits every other category, so it sits in its own bucket.
SUPERUSER = AuthorityCategory(
    key="superuser",
    label="Superuser (ALL)",
    description="Grants every authority. Instance-wide takeover.",
    authorities=frozenset({"ALL"}),
)

# Account / role provisioning. Anyone holding these can grant themselves
# more authorities indirectly by editing roles and group memberships, or
# directly by impersonating a more privileged account. Adding members to a
# read-only group is enough to hand an account everything shared with it.
USER_MANAGEMENT = AuthorityCategory(
    key="user_management",
    label="User & role management",
    description=(
        "Provision accounts, edit user roles + groups, impersonate users. "
        "Privilege escalation by editing membership or switching identity."
    ),
    authorities=frozenset(
        {
            "F_USER_ADD",
            "F_USER_ADD_WITHIN_MANAGED_GROUP",
            "F_USER_DELETE",
            "F_USER_DELETE_WITHIN_MANAGED_GROUP",
            "F_USER_VIEW",
            "F_REPLICATE_USER",
            "F_IMPERSONATE_USER",
            "F_USERROLE_PUBLIC_ADD",
            "F_USERROLE_PRIVATE_ADD",
            "F_USERROLE_DELETE",
            "F_USERGROUP_PUBLIC_ADD",
            "F_USERGROUP_PRIVATE_ADD",
            "F_USERGROUP_DELETE",
            "F_USER_GROUPS_READ_ONLY_ADD_MEMBERS",
        }
    ),
)

# App management and custom JS/CSS both let you ship arbitrary frontend
# code that runs in every operator's browser session: persistent XSS /
# token theft via a malicious app zip or an injected script block.
APP_MANAGEMENT = AuthorityCategory(
    key="app_management",
    label="App management & custom scripts",
    description=(
        "Install / remove DHIS2 apps or inject custom JS/CSS. Either yields persistent XSS for every operator session."
    ),
    authorities=frozenset({"M_dhis-web-app-management", "F_INSERT_CUSTOM_JS_CSS"}),
)

# SQL views run as the DHIS2 server's database user; the right SELECTs can
# read tracker data wholesale. Execution of an existing view is gated by
# the view's sharing, so authoring a view is the dangerous step.
SQL_VIEWS = AuthorityCategory(
    key="sql_views",
    label="SQL views",
    description="Author SQL views that run as the server's database user. Direct SELECT on tracker/data tables.",
    authorities=frozenset(
        {
            "F_SQLVIEW_PUBLIC_ADD",
            "F_SQLVIEW_PRIVATE_ADD",
            "F_SQLVIEW_DELETE",
        }
    ),
)

# Route management lets a user register DHIS2 Routes, which proxy outbound
# requests from the server to a configured destination URL. A user who can
# add a public route can create the very SSRF targets the `routes` check
# flags: a route to an internal/cloud-metadata host turns the server into a
# request relay. The dangerous step is authoring the route.
ROUTE_MANAGEMENT = AuthorityCategory(
    key="route_management",
    label="Route management",
    description=(
        "Register DHIS2 Routes that proxy server-side outbound requests. "
        "A public route to an internal host is an SSRF relay (see the routes check)."
    ),
    authorities=frozenset(
        {
            "F_ROUTE_PUBLIC_ADD",
            "F_ROUTE_PRIVATE_ADD",
            "F_ROUTE_DELETE",
        }
    ),
)

# System configuration includes credential-bearing strings (SMTP / SMS
# provider keys, App Hub URL), behavioural toggles (account
# self-registration), and OAuth2 client registration.
SYSTEM_SETTINGS = AuthorityCategory(
    key="system_settings",
    label="System configuration",
    description=(
        "Read / write system settings and register OAuth2 clients. "
        "Includes SMTP credentials, App Hub URL, self-registration toggles."
    ),
    authorities=frozenset(
        {
            "F_SYSTEM_SETTING",
            "F_VIEW_SERVER_INFO",
            "F_MOBILE_SETTINGS",
            "F_OAUTH2_CLIENT_MANAGE",
        }
    ),
)

# Metadata import/export is the cleanest path to exfiltrating an
# instance's data model (forms, programs, tracker config) and to
# back-dooring it (re-imported metadata can carry malicious app refs,
# scheduled jobs, etc.). Skipping the import audit hides the trail.
METADATA_IO = AuthorityCategory(
    key="metadata_io",
    label="Metadata import / export",
    description=(
        "Bulk metadata import + export. Wholesale exfiltration of the data model; "
        "re-import can carry back-doors; the audit-skip flag hides the trail."
    ),
    authorities=frozenset(
        {
            "F_METADATA_IMPORT",
            "F_METADATA_EXPORT",
            "F_EXPORT_DATA",
            "F_SKIP_DATA_IMPORT_AUDIT",
        }
    ),
)

# Tracker admin overrides the org-unit sharing model and rewrites or erases
# patient-level records: cross-org-unit search reads data outside the user's
# assigned units, merge rewrites records, cascade delete removes a tracked
# entity or enrollment together with everything captured under it, and
# program rules assign values into records as every user captures them.
TRACKER_ADMIN = AuthorityCategory(
    key="tracker_admin",
    label="Tracker admin",
    description=(
        "Search tracked entities across all org units (overrides the sharing model), "
        "merge or cascade-delete patient-level records, and author program rules that assign values into them."
    ),
    authorities=frozenset(
        {
            "F_TRACKED_ENTITY_INSTANCE_SEARCH_IN_ALL_ORGUNITS",
            "F_TRACKED_ENTITY_MERGE",
            "F_TEI_CASCADE_DELETE",
            "F_ENROLLMENT_CASCADE_DELETE",
            "F_PROGRAM_RULE_ADD",
            "F_PROGRAM_RULE_MANAGEMENT",
        }
    ),
)

# Metadata merge folds one or more source objects into a target and moves
# every data value, reference and assignment across, instance-wide. A merge
# cannot be undone short of restoring a backup.
METADATA_MERGE = AuthorityCategory(
    key="metadata_merge",
    label="Metadata merge",
    description=(
        "Merge org units, data elements, indicators and category objects. "
        "Rewrites every data value and reference to the merged objects, irreversibly."
    ),
    authorities=frozenset(
        {
            "F_ORGANISATION_UNIT_MERGE",
            "F_DATA_ELEMENT_MERGE",
            "F_INDICATOR_MERGE",
            "F_INDICATOR_TYPE_MERGE",
            "F_CATEGORY_MERGE",
            "F_CATEGORY_COMBO_MERGE",
            "F_CATEGORY_OPTION_MERGE",
            "F_CATEGORY_OPTION_COMBO_MERGE",
        }
    ),
)

# Data administration covers maintenance jobs (analytics regen, integrity
# checks), the job scheduler, which runs server-side tasks, and analytics
# explain, which returns the SQL and query plans the analytics engine runs.
DATA_ADMIN = AuthorityCategory(
    key="data_admin",
    label="Data administration",
    description=(
        "Server-side maintenance and the job scheduler: analytics regen, integrity checks, scheduled tasks, "
        "and the analytics SQL and query plans."
    ),
    authorities=frozenset(
        {
            "F_PERFORM_MAINTENANCE",
            "F_DATA_APPROVAL_LEVEL",
            "F_GENERATE_MIN_MAX_VALUES",
            "F_PREDICTOR_RUN",
            "F_SCHEDULING_ADMIN",
            "F_PERFORM_ANALYTICS_EXPLAIN",
        }
    ),
)

# Data approval overrides decide what counts as final: approving or
# accepting on behalf of every lower level skips the review those levels
# exist for, viewing unapproved data reads figures before sign-off, and the
# workflow authority defines who approves at all.
DATA_APPROVAL = AuthorityCategory(
    key="data_approval",
    label="Data approval overrides",
    description=(
        "Approve or accept data on behalf of every lower level, read unapproved data, "
        "and define the approval workflows themselves."
    ),
    authorities=frozenset(
        {
            "F_APPROVE_DATA_LOWER_LEVELS",
            "F_ACCEPT_DATA_LOWER_LEVELS",
            "F_VIEW_UNAPPROVED_DATA",
            "F_DATA_APPROVAL_WORKFLOW",
        }
    ),
)


AUTHORITY_CATEGORIES: tuple[AuthorityCategory, ...] = (
    SUPERUSER,
    USER_MANAGEMENT,
    APP_MANAGEMENT,
    SQL_VIEWS,
    ROUTE_MANAGEMENT,
    SYSTEM_SETTINGS,
    METADATA_IO,
    METADATA_MERGE,
    TRACKER_ADMIN,
    DATA_ADMIN,
    DATA_APPROVAL,
)


def categorise_authorities(authorities: list[str] | set[str] | frozenset[str]) -> list[AuthorityCategory]:
    """Return every category whose authority set overlaps with the input.

    Categories are returned in :data:`AUTHORITY_CATEGORIES` order so
    renderers can rely on a stable display order. ``ALL`` does not
    suppress the other matches here; callers that want to collapse a
    superuser row decide that at the rendering layer.
    """
    auth_set = set(authorities)
    return [cat for cat in AUTHORITY_CATEGORIES if auth_set & cat.authorities]


def build_account_authorities(authorities: Iterable[str]) -> AccountAuthorities:
    """Categorise an account's effective authorities into the typed summary model."""
    names = sorted({str(authority) for authority in authorities})
    name_set = set(names)
    matches = [
        CategoryMatch(
            key=category.key,
            label=category.label,
            description=category.description,
            matched=sorted(name_set & category.authorities),
        )
        for category in categorise_authorities(names)
    ]
    return AccountAuthorities(
        authorities=names,
        is_superuser="ALL" in name_set,
        categories=matches,
    )


def evaluate_account_authorities(account: AccountAuthorities) -> CheckOutcome:
    """Record the audited account's own privileged reach as informational controls, flagging what it holds.

    These describe the reach of the credential running the audit, not an
    instance-wide weakness, so they are INFO. The CRITICAL/HIGH role and user
    findings come from the instance-wide `roles` and `hygiene` checks.
    """
    log = ControlLog("authorities")
    log.mark_passed("authorities-audited-superuser", "authorities-audited-category")
    if account.is_superuser:
        log.record(
            AuditFinding(
                check="authorities",
                severity=Severity.INFO,
                title="Audited account is a superuser (ALL)",
                detail="The credential used for this audit holds the ALL authority.",
                control="authorities-audited-superuser",
            )
        )
    for match in account.categories:
        if match.key == "superuser":
            continue
        log.record(
            AuditFinding(
                check="authorities",
                severity=Severity.INFO,
                title=f"Audited account holds {match.label} authorities",
                detail=match.description,
                evidence={"matched": ", ".join(match.matched)} if match.matched else None,
                control="authorities-audited-category",
            )
        )
    return log.result()
