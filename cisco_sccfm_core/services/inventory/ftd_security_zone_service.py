# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from scc_firewall_manager_sdk import ApiClient

from cisco_sccfm_core import ApiClientFactory
from cisco_sccfm_core.services.inventory.cdfmc_raw_request import cdfmc_raw_request
from cisco_sccfm_core.types import ConfigLike

_SECURITY_ZONES_PATH = "/v1/cdfmc/api/fmc_config/v1/domain/{domain_uid}/object/securityzones"
_ZONE_PAGE_SIZE = 100

InterfaceMode = Literal["ROUTED", "INLINE", "PASSIVE", "TAP", "ERSPAN"]


@dataclass
class SecurityZone:
    id: str
    name: str
    interface_mode: str


class FtdSecurityZoneService:
    def __init__(self, config: ConfigLike) -> None:
        self._api_client: ApiClient = ApiClientFactory().build(config)

    def list_security_zones(
        self,
        *,
        domain_uid: str,
        limit: int = 50,
        offset: int = 0,
        query: str | None = None,
    ) -> list[SecurityZone]:
        path = _SECURITY_ZONES_PATH.format(domain_uid=domain_uid)
        # expanded=true is required to get interfaceMode back; without it
        # cdFMC returns trimmed collection entries that always read as
        # ROUTED regardless of the zone's actual mode.
        query_params: dict[str, Any] = {"expanded": "true", "limit": limit, "offset": offset}
        if query is not None:
            query_params["filter"] = query
        data = cdfmc_raw_request(
            self._api_client,
            method="GET",
            resource_path=path,
            query_params=query_params,
        )
        return [
            SecurityZone(
                id=item["id"],
                name=item["name"],
                interface_mode=item.get("interfaceMode", "ROUTED"),
            )
            for item in data.get("items", [])
        ]

    def create_security_zone(
        self,
        domain_uid: str,
        name: str,
        interface_mode: InterfaceMode = "ROUTED",
    ) -> SecurityZone:
        path = _SECURITY_ZONES_PATH.format(domain_uid=domain_uid)
        body = {"name": name, "type": "SecurityZone", "interfaceMode": interface_mode}
        created = cdfmc_raw_request(
            self._api_client,
            method="POST",
            resource_path=path,
            body=body,
        )
        return SecurityZone(
            id=created["id"],
            name=created["name"],
            interface_mode=created.get("interfaceMode", interface_mode),
        )

    def find_security_zone_by_name(self, domain_uid: str, name: str) -> SecurityZone | None:
        """Read-only lookup of an existing security zone by exact name, or None.

        Shared by the create_security_zone Ansible module so it doesn't
        reimplement this lookup inline. There is no server-side name filter
        for this endpoint, so every page of zones in the domain is walked
        until a match is found or the pages run out.
        """
        offset = 0
        while True:
            page = self.list_security_zones(
                domain_uid=domain_uid, limit=_ZONE_PAGE_SIZE, offset=offset
            )
            match = next((z for z in page if z.name == name), None)
            if match is not None:
                return match
            if len(page) < _ZONE_PAGE_SIZE:
                return None
            offset += _ZONE_PAGE_SIZE
