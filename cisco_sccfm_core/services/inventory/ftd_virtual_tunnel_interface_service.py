# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from scc_firewall_manager_sdk import ApiClient

from cisco_sccfm_core import ApiClientFactory
from cisco_sccfm_core.services.inventory.cdfmc_device_lookup import (
    get_fmc_device_id as _get_fmc_device_id,
)
from cisco_sccfm_core.services.inventory.cdfmc_raw_request import cdfmc_raw_request
from cisco_sccfm_core.types import ConfigLike

_VIRTUAL_TUNNEL_INTERFACES_PATH = (
    "/v1/cdfmc/api/fmc_config/v1/domain/{domain_uid}"
    "/devices/devicerecords/{device_id}/virtualtunnelinterfaces"
)
_VTI_PAGE_SIZE = 100

# NOTE: Confirmed from the FMC API Explorer's documented request/response
# schemas for the "virtualtunnelinterfaces" resource (not yet exercised
# against a live cdFMC tenant by this collection). The GET/response shape
# additionally carries id/links/metadata/name, which are server-assigned and
# intentionally omitted from the POST body built below.


@dataclass
class FtdVirtualTunnelInterface:
    id: str
    name: str
    ifname: str
    tunnel_id: int
    enabled: bool
    raw: dict[str, Any] = field(repr=False, default_factory=dict)


@dataclass
class Ipv4Config:
    address: str
    netmask: str


class FtdVirtualTunnelInterfaceService:
    def __init__(self, config: ConfigLike) -> None:
        self._api_client: ApiClient = ApiClientFactory().build(config)

    def get_fmc_device_id(self, *, domain_uid: str, device_name: str) -> str:
        return _get_fmc_device_id(self._api_client, domain_uid=domain_uid, device_name=device_name)

    def list_vti_interfaces(
        self,
        *,
        domain_uid: str,
        device_id: str,
        limit: int = 50,
        offset: int = 0,
        query: str | None = None,
    ) -> list[FtdVirtualTunnelInterface]:
        path = _VIRTUAL_TUNNEL_INTERFACES_PATH.format(domain_uid=domain_uid, device_id=device_id)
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
            FtdVirtualTunnelInterface(
                id=item["id"],
                name=item.get("name", ""),
                ifname=item.get("ifname", ""),
                tunnel_id=item.get("tunnelId", -1),
                enabled=item.get("enabled", False),
                raw=item,
            )
            for item in data.get("items", [])
        ]

    def find_vti_by_tunnel_id(
        self, *, domain_uid: str, device_id: str, tunnel_id: int
    ) -> FtdVirtualTunnelInterface | None:
        """Read-only lookup of an existing VTI by tunnel_id.

        Walks every page of VTIs on the device until a match is found or the
        pages run out, rather than trusting a single page - mirrors
        FtdSecurityZoneService.find_security_zone_by_name.
        """
        offset = 0
        while True:
            page = self.list_vti_interfaces(
                domain_uid=domain_uid, device_id=device_id, limit=_VTI_PAGE_SIZE, offset=offset
            )
            match = next((vti for vti in page if vti.tunnel_id == tunnel_id), None)
            if match is not None:
                return match
            if len(page) < _VTI_PAGE_SIZE:
                return None
            offset += _VTI_PAGE_SIZE

    def create_vti_interface(
        self,
        domain_uid: str,
        device_id: str,
        *,
        tunnel_id: int,
        tunnel_source_interface_id: str,
        tunnel_source_interface_name: str,
        ifname: str,
        tunnel_type: str = "STATIC",
        ipsec_mode: str = "ipv4",
        ipv4: Ipv4Config | None = None,
        enabled: bool = True,
        security_zone_uid: str | None = None,
    ) -> tuple[bool, FtdVirtualTunnelInterface]:
        """Create a VTI, idempotently by tunnel_id.

        Returns (changed, interface). If a VTI with the same tunnel_id already
        exists on the device, it is returned unchanged (changed=False) instead
        of creating a duplicate - mirroring create_security_zone's idempotency,
        since this resource has no natural unique key enforced client-side.
        """
        existing = self.find_vti_by_tunnel_id(
            domain_uid=domain_uid, device_id=device_id, tunnel_id=tunnel_id
        )
        if existing is not None:
            return False, existing

        body: dict[str, Any] = {
            "type": "VTIInterface",
            "ifname": ifname,
            "enabled": enabled,
            "tunnelId": tunnel_id,
            "tunnelType": tunnel_type,
            "ipsecMode": ipsec_mode,
            "tunnelSource": {
                "id": tunnel_source_interface_id,
                "name": tunnel_source_interface_name,
                "type": "PhysicalInterface",
            },
        }
        if ipv4 is not None:
            body["ipv4"] = {
                "static": {
                    "address": ipv4.address,
                    "netmask": ipv4.netmask,
                }
            }
        if security_zone_uid is not None:
            body["securityZone"] = {"id": security_zone_uid, "type": "SecurityZone"}

        path = _VIRTUAL_TUNNEL_INTERFACES_PATH.format(domain_uid=domain_uid, device_id=device_id)
        created = cdfmc_raw_request(
            self._api_client,
            method="POST",
            resource_path=path,
            body=body,
        )
        if "id" not in created:
            # See configure_interface()'s equivalent check: a 2xx response
            # missing "id" means cdFMC did not actually create the VTI, not
            # just a trimmed response body - don't mask it as success.
            raise RuntimeError(
                f"POST to {path} succeeded but the response did not contain "
                f"the created VTI's 'id' - the write was likely not applied. "
                f"Response body: {created!r}"
            )
        return True, FtdVirtualTunnelInterface(
            id=created["id"],
            name=created.get("name", ifname),
            ifname=created.get("ifname", ifname),
            tunnel_id=created.get("tunnelId", tunnel_id),
            enabled=created.get("enabled", enabled),
            raw=created,
        )
