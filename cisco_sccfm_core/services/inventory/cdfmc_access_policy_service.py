# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from scc_firewall_manager_sdk import ApiClient

from cisco_sccfm_core.constants import (
    DEFAULT_POLLING_INTERVAL_SEC,
    DEFAULT_TRANSACTION_TIMEOUT_SEC,
)
from cisco_sccfm_core.factories import ApiClientFactory
from cisco_sccfm_core.services.inventory.cdfmc_raw_request import cdfmc_raw_request
from cisco_sccfm_core.types import ConfigLike

# cdFMC's own async job system (NOT the CDO-level TransactionService/CdoTransaction -
# this is the fmc_config-internal job queue, same family used by bulk CLI commands in
# FtdCommandLineService's job/taskstatuses polling). Clonepolicies uses this family too.
_CLONE_TERMINAL_STATUSES = frozenset({"SUCCESS", "FAILED", "COMPLETED"})
_CLONE_FAILURE_STATUSES = frozenset({"FAILED"})
_POLICY_PAGE_SIZE = 200


@dataclass
class FmcAccessPolicy:
    uid: str
    name: str


@dataclass
class FmcAccessPolicyPage:
    items: list[FmcAccessPolicy]
    count: int
    limit: int
    offset: int


class CdfmcAccessPolicyService:
    def __init__(self, config: ConfigLike) -> None:
        self._api_client: ApiClient = ApiClientFactory().build(config)

    def get_access_policies(
        self,
        domain_uid: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> FmcAccessPolicyPage:
        resource_path = f"/v1/cdfmc/api/fmc_config/v1/domain/{domain_uid}/policy/accesspolicies"
        data = cdfmc_raw_request(
            self._api_client,
            method="GET",
            resource_path=resource_path,
            query_params={"limit": limit, "offset": offset},
        )
        items = [
            FmcAccessPolicy(uid=item["id"], name=item["name"]) for item in data.get("items", [])
        ]
        paging = data.get("paging") or {}
        return FmcAccessPolicyPage(
            items=items,
            count=int(paging.get("count", data.get("count", len(items)))),
            limit=int(paging.get("limit", data.get("limit", limit))),
            offset=int(paging.get("offset", data.get("offset", offset))),
        )

    def create_access_policy(
        self,
        domain_uid: str,
        name: str,
        payload: dict[str, Any] | None = None,
    ) -> FmcAccessPolicy:
        """Create a new access policy from a caller-supplied payload.

        ``name`` and ``type`` are always forced onto the payload (overriding
        anything the caller passed for those two keys) so the created
        policy's name follows the caller's own naming convention
        (e.g. tied to a device name) regardless of what the raw payload
        contains. FMC's minimum required fields for AccessPolicy are
        ``name``, ``type``, and ``defaultAction`` - the caller is
        responsible for providing ``defaultAction`` (and anything else)
        via ``payload``.
        """
        resource_path = f"/v1/cdfmc/api/fmc_config/v1/domain/{domain_uid}/policy/accesspolicies"
        body = {**(payload or {}), "name": name, "type": "AccessPolicy"}
        created = cdfmc_raw_request(
            self._api_client,
            method="POST",
            resource_path=resource_path,
            body=body,
        )
        return FmcAccessPolicy(uid=created["id"], name=created["name"])

    def find_access_policy_by_name(self, domain_uid: str, name: str) -> FmcAccessPolicy | None:
        """Read-only lookup of an existing access policy by exact name, or None.

        Shared by the create/clone Ansible modules so neither reimplements
        this lookup inline. There is no server-side exact-name filter for
        this endpoint, so every page of policies in the domain is walked
        until a match is found or the pages run out.
        """
        offset = 0
        while True:
            page = self.get_access_policies(domain_uid, limit=_POLICY_PAGE_SIZE, offset=offset)
            match = next((p for p in page.items if p.name == name), None)
            if match is not None:
                return match
            if len(page.items) < _POLICY_PAGE_SIZE:
                return None
            offset += _POLICY_PAGE_SIZE

    def get_or_create_access_policy(
        self,
        domain_uid: str,
        *,
        name: str,
        payload: dict[str, Any] | None = None,
    ) -> tuple[FmcAccessPolicy, bool]:
        """Idempotently ensure an access policy with ``name`` exists.

        Returns ``(policy, created)`` - ``created`` is False when a policy
        with this name already existed (in which case ``payload`` is never
        sent - the existing policy is returned as-is), True when this call
        just created it.
        """
        existing = self.find_access_policy_by_name(domain_uid, name)
        if existing is not None:
            return existing, False
        return self.create_access_policy(domain_uid, name, payload), True

    def clone_access_policy(
        self,
        domain_uid: str,
        source_policy_id: str,
        clone_name: str,
        *,
        polling_interval_sec: int = DEFAULT_POLLING_INTERVAL_SEC,
        timeout_sec: int = DEFAULT_TRANSACTION_TIMEOUT_SEC,
    ) -> FmcAccessPolicy:
        """Clone an existing access policy via cdFMC's clonepolicies operation.

        Unlike ``create_access_policy`` (a plain POST of a caller-built payload), this
        carries over the source policy's full configuration as cdFMC itself understands
        it - including sub-resources a bare POST /accesspolicies create does NOT
        populate, such as the "Network Analysis and Intrusion Policies" advanced
        settings (see CdfmcNetworkAnalysisAndIntrusionPolicySettingService's docstring
        for the saga on why that sub-resource can't reliably be set on a freshly-POSTed
        policy). This is the whole reason this method exists: clone from a known-good,
        already-correctly-configured source policy instead of trying to reconstruct
        its advanced settings field by field.

        This endpoint (POST .../policy/operational/clonepolicies) is NOT in the
        documented cdFMC OpenAPI spec - reverse-engineered from a real request captured
        via browser devtools while using FMC/CDO's own "Copy" action on an access
        policy. It is asynchronous: the POST only submits a background job and returns
        immediately (the cloned policy does not exist yet when this call returns) - the
        response shape is ``{"policies": [{"id": <source id echoed back>, "type":
        "AccessPolicy", "cloneName": ..., "metadata": {"task": {"id": <task id>}}}]}``.
        This method submits the clone, polls cdFMC's own job/taskstatuses endpoint
        (same family FtdCommandLineService polls for bulk CLI commands) until the job
        reaches a terminal status, then looks up the new policy by ``clone_name`` -
        the completed task body does not echo back the new policy's own id, so finding
        it by name afterward is the reliable way to get its uid.
        """
        task_id = self._submit_clone(domain_uid, source_policy_id, clone_name)
        self._poll_clone_task(
            domain_uid,
            task_id,
            polling_interval_sec=polling_interval_sec,
            timeout_sec=timeout_sec,
        )
        return self._find_access_policy_by_name(domain_uid, clone_name)

    def _submit_clone(self, domain_uid: str, source_policy_id: str, clone_name: str) -> str:
        resource_path = (
            f"/v1/cdfmc/api/fmc_config/v1/domain/{domain_uid}/policy/operational/clonepolicies"
        )
        body = {
            "policies": [{"id": source_policy_id, "type": "AccessPolicy", "cloneName": clone_name}]
        }
        data = cdfmc_raw_request(
            self._api_client,
            method="POST",
            resource_path=resource_path,
            body=body,
        )
        policies = data.get("policies") or []
        if not policies:
            raise ValueError(f"clonepolicies response had no 'policies' entry: {data}")
        task_id = policies[0].get("metadata", {}).get("task", {}).get("id")
        if not task_id:
            raise ValueError(f"No task ID in clonepolicies response: {data}")
        return str(task_id)

    def _poll_clone_task(
        self,
        domain_uid: str,
        task_id: str,
        *,
        polling_interval_sec: int,
        timeout_sec: int,
    ) -> dict[str, Any]:
        resource_path = (
            f"/v1/cdfmc/api/fmc_config/v1/domain/{domain_uid}/job/taskstatuses/{task_id}"
        )
        deadline = time.monotonic() + timeout_sec
        status = ""
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"cdFMC clonepolicies task '{task_id}' did not complete within "
                    f"{timeout_sec}s (last status: '{status}')"
                )
            body: dict[str, Any] = cdfmc_raw_request(
                self._api_client,
                method="GET",
                resource_path=resource_path,
                request_timeout_sec=remaining,
            )
            status = body.get("status", "")
            if status in _CLONE_TERMINAL_STATUSES:
                if status in _CLONE_FAILURE_STATUSES:
                    raise RuntimeError(
                        f"cdFMC clonepolicies task '{task_id}' failed with status "
                        f"'{status}': {body.get('message', body)}"
                    )
                return body
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"cdFMC clonepolicies task '{task_id}' did not complete within "
                    f"{timeout_sec}s (last status: '{status}')"
                )
            time.sleep(min(polling_interval_sec, remaining))

    def _find_access_policy_by_name(self, domain_uid: str, name: str) -> FmcAccessPolicy:
        match = self.find_access_policy_by_name(domain_uid, name)
        if match is None:
            raise ValueError(
                f"clonepolicies task completed but no access policy named '{name}' "
                f"was found in domain '{domain_uid}'."
            )
        return match
