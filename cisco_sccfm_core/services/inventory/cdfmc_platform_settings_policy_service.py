# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from scc_firewall_manager_sdk import ApiClient

from cisco_sccfm_core.factories import ApiClientFactory
from cisco_sccfm_core.services.inventory.cdfmc_device_lookup import (
    get_fmc_device_id as _get_fmc_device_id,
)
from cisco_sccfm_core.services.inventory.cdfmc_raw_request import cdfmc_raw_request
from cisco_sccfm_core.types import ConfigLike

# WARNING: this service (platform settings policy lookup + device assignment)
# has not yet been exercised against a live cdFMC tenant - it mirrors the
# documented FMC "Policy Assignments" REST contract (the same assignment
# model FMC uses for NAT, QoS, health, and platform settings policies), but
# has not been confirmed with a real request/response the way
# cdfmc_access_policy_service and ftd_physical_interface_service have been.
# Confirm the exact request/response shape via API Explorer against a live
# tenant before relying on this in production - see the "metadata"/"links"
# PUT-body lesson already learned the hard way in
# ftd_physical_interface_service.configure_interface.

_PLATFORM_SETTINGS_POLICIES_PATH = (
    "/v1/cdfmc/api/fmc_config/v1/domain/{domain_uid}" "/policy/ftdplatformsettingspolicies"
)
_POLICY_ASSIGNMENTS_PATH = (
    "/v1/cdfmc/api/fmc_config/v1/domain/{domain_uid}/assignment/policyassignments"
)
_POLICY_ASSIGNMENT_PATH = (
    "/v1/cdfmc/api/fmc_config/v1/domain/{domain_uid}"
    "/assignment/policyassignments/{assignment_id}"
)

# Fallback only, used if a list response ever omits "type" - FMC normally
# reports this as FTDPlatformSettingsPolicy. assign_policy_to_device always
# prefers the type read off the actual fetched policy object over this.
_PLATFORM_SETTINGS_POLICY_TYPE = "FTDPlatformSettingsPolicy"
_POLICY_PAGE_SIZE = 200
_ASSIGNMENT_PAGE_SIZE = 200


@dataclass
class FmcPlatformSettingsPolicy:
    uid: str
    name: str
    type: str


@dataclass
class PolicyAssignmentResult:
    assignment_id: str
    policy_uid: str
    policy_name: str
    device_id: str
    target_ids: list[str] = field(default_factory=list)
    already_assigned: bool = False


class CdfmcPlatformSettingsPolicyService:
    def __init__(self, config: ConfigLike) -> None:
        self._api_client: ApiClient = ApiClientFactory().build(config)

    def list_platform_settings_policies(
        self,
        *,
        domain_uid: str,
        limit: int = 50,
        offset: int = 0,
        query: str | None = None,
    ) -> list[FmcPlatformSettingsPolicy]:
        path = _PLATFORM_SETTINGS_POLICIES_PATH.format(domain_uid=domain_uid)
        query_params: dict[str, Any] = {"limit": limit, "offset": offset}
        if query is not None:
            query_params["filter"] = query
        data = cdfmc_raw_request(
            self._api_client,
            method="GET",
            resource_path=path,
            query_params=query_params,
        )
        return [
            FmcPlatformSettingsPolicy(
                uid=item["id"],
                name=item["name"],
                type=item.get("type", _PLATFORM_SETTINGS_POLICY_TYPE),
            )
            for item in data.get("items", [])
        ]

    def find_platform_settings_policy_by_name(
        self, *, domain_uid: str, name: str
    ) -> FmcPlatformSettingsPolicy | None:
        """Read-only lookup of an existing platform settings policy by exact name.

        Walks every page of policies in the domain until a match is found or
        the pages run out, rather than trusting a single page.
        """
        offset = 0
        while True:
            page = self.list_platform_settings_policies(
                domain_uid=domain_uid, limit=_POLICY_PAGE_SIZE, offset=offset
            )
            match = next((p for p in page if p.name == name), None)
            if match is not None:
                return match
            if len(page) < _POLICY_PAGE_SIZE:
                return None
            offset += _POLICY_PAGE_SIZE

    def get_policy_uid_by_name(self, *, domain_uid: str, name: str) -> str:
        match = self.find_platform_settings_policy_by_name(domain_uid=domain_uid, name=name)
        if match is None:
            raise ValueError(
                f"Platform settings policy '{name}' not found in cdFMC domain '{domain_uid}'."
            )
        return match.uid

    def get_fmc_device_id(self, *, domain_uid: str, device_name: str) -> str:
        return _get_fmc_device_id(self._api_client, domain_uid=domain_uid, device_name=device_name)

    def find_assignment_for_policy(self, domain_uid: str, policy_uid: str) -> dict[str, Any] | None:
        """Read-only lookup of an existing policy assignment by policy id, or None.

        Shared by assign_policy_to_device and by the Ansible module's check
        mode (so check mode can report real drift instead of always claiming
        changed=true). Policy assignments aren't reliably filterable
        server-side by policy id across FMC versions, so every page is
        walked and filtered client-side - same approach
        FtdSecurityZoneService uses for name lookups.
        """
        path = _POLICY_ASSIGNMENTS_PATH.format(domain_uid=domain_uid)
        offset = 0
        while True:
            data = cdfmc_raw_request(
                self._api_client,
                method="GET",
                resource_path=path,
                query_params={
                    "expanded": "true",
                    "limit": _ASSIGNMENT_PAGE_SIZE,
                    "offset": offset,
                },
            )
            items = data.get("items", [])
            for item in items:
                policy_ref = item.get("policy") or {}
                if policy_ref.get("id") == policy_uid:
                    return dict(item)
            if len(items) < _ASSIGNMENT_PAGE_SIZE:
                return None
            offset += _ASSIGNMENT_PAGE_SIZE

    def assign_policy_to_device(
        self,
        domain_uid: str,
        policy_uid: str,
        policy_name: str,
        device_id: str,
        *,
        policy_type: str = _PLATFORM_SETTINGS_POLICY_TYPE,
    ) -> PolicyAssignmentResult:
        existing = self.find_assignment_for_policy(domain_uid, policy_uid)

        if existing is None:
            body: dict[str, Any] = {
                "type": "PolicyAssignment",
                "policy": {"id": policy_uid, "type": policy_type},
                "targets": [{"id": device_id, "type": "Device"}],
            }
            path = _POLICY_ASSIGNMENTS_PATH.format(domain_uid=domain_uid)
            method = "POST"
        else:
            existing_targets = existing.get("targets") or []
            target_ids = {t.get("id") for t in existing_targets}
            if device_id in target_ids:
                return PolicyAssignmentResult(
                    assignment_id=str(existing["id"]),
                    policy_uid=policy_uid,
                    policy_name=policy_name,
                    device_id=device_id,
                    target_ids=sorted(str(i) for i in target_ids if i),
                    already_assigned=True,
                )
            # "metadata" and "links" are server-generated response envelope
            # fields - echoing them back verbatim on PUT causes cdFMC to
            # reject the request, the same failure mode already confirmed
            # live for physical interface PUTs. Strip them here too.
            writable_raw = {k: v for k, v in existing.items() if k not in ("metadata", "links")}
            body = {
                **writable_raw,
                "targets": [*existing_targets, {"id": device_id, "type": "Device"}],
            }
            path = _POLICY_ASSIGNMENT_PATH.format(
                domain_uid=domain_uid, assignment_id=existing["id"]
            )
            method = "PUT"

        updated = cdfmc_raw_request(
            self._api_client,
            method=method,
            resource_path=path,
            body=body,
        )
        if "id" not in updated:
            # Same "2xx without an id means the write wasn't actually
            # applied" guard used by ftd_physical_interface_service - don't
            # trust the HTTP status code alone.
            raise RuntimeError(
                f"{method} to {path} succeeded but the response did not contain "
                f"the assignment's 'id' - the write was likely not applied. "
                f"Response body: {updated!r}"
            )
        target_ids = {t.get("id") for t in updated.get("targets", [])}
        if device_id not in target_ids:
            # Build target_ids from the response only - adding device_id
            # unconditionally would mask a write that silently dropped it.
            raise RuntimeError(
                f"{method} to {path} succeeded but the response's targets did not "
                f"include device '{device_id}' - the assignment write may not have "
                f"been applied. Response targets: {sorted(str(i) for i in target_ids if i)}"
            )
        return PolicyAssignmentResult(
            assignment_id=str(updated["id"]),
            policy_uid=policy_uid,
            policy_name=policy_name,
            device_id=device_id,
            target_ids=sorted(str(i) for i in target_ids if i),
            already_assigned=False,
        )
