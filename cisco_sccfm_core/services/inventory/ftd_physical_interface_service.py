# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from scc_firewall_manager_sdk import ApiClient

from cisco_sccfm_core import ApiClientFactory
from cisco_sccfm_core.services.inventory.cdfmc_raw_request import cdfmc_raw_request
from cisco_sccfm_core.types import ConfigLike

_DEVICE_RECORDS_PATH = "/v1/cdfmc/api/fmc_config/v1/domain/{domain_uid}/devices/devicerecords"
_PHYSICAL_INTERFACES_PATH = (
    "/v1/cdfmc/api/fmc_config/v1/domain/{domain_uid}"
    "/devices/devicerecords/{device_id}/physicalinterfaces"
)
_PHYSICAL_INTERFACE_PATH = (
    "/v1/cdfmc/api/fmc_config/v1/domain/{domain_uid}"
    "/devices/devicerecords/{device_id}/physicalinterfaces/{interface_id}"
)
_DEVICE_LOOKUP_LIMIT = 1000
_INTERFACE_PAGE_SIZE = 100


def _normalize_netmask(mask: str | None) -> str | None:
    """Reduce a netmask to its prefix length so dotted-decimal and
    prefix-length forms (e.g. "255.255.255.0" and "24") compare equal.
    """
    if mask is None:
        return None
    try:
        return str(ipaddress.IPv4Network(f"0.0.0.0/{mask}", strict=False).prefixlen)
    except ValueError:
        return mask


@dataclass
class FtdPhysicalInterface:
    id: str
    name: str
    ifname: str
    enabled: bool
    raw: dict[str, Any] = field(repr=False, default_factory=dict)


@dataclass
class Ipv4Config:
    address: str
    netmask: str


class FtdPhysicalInterfaceService:
    def __init__(self, config: ConfigLike) -> None:
        self._api_client: ApiClient = ApiClientFactory().build(config)

    def get_fmc_device_id(self, *, domain_uid: str, device_name: str) -> str:
        path = _DEVICE_RECORDS_PATH.format(domain_uid=domain_uid)
        # cdFMC's "filter" match is not necessarily an exact name match, so a
        # single generous page is fetched and then filtered for the exact
        # name below rather than trusting the filter (or the first result)
        # alone.
        data = cdfmc_raw_request(
            self._api_client,
            method="GET",
            resource_path=path,
            query_params={"filter": f"name:{device_name}", "limit": _DEVICE_LOOKUP_LIMIT},
        )
        matches = [item for item in data.get("items", []) if item["name"] == device_name]
        if not matches:
            raise ValueError(f"Device '{device_name}' not found in cdFMC domain '{domain_uid}'")
        if len(matches) > 1:
            raise ValueError(
                f"Multiple devices named '{device_name}' found in cdFMC domain '{domain_uid}'"
            )
        return str(matches[0]["id"])

    def list_interfaces(
        self,
        *,
        domain_uid: str,
        device_id: str,
        limit: int = 50,
        offset: int = 0,
        query: str | None = None,
    ) -> list[FtdPhysicalInterface]:
        path = _PHYSICAL_INTERFACES_PATH.format(domain_uid=domain_uid, device_id=device_id)
        # expanded=true returns full objects (including "mode") instead of
        # trimmed collection entries.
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
            FtdPhysicalInterface(
                id=item["id"],
                name=item["name"],
                ifname=item.get("ifname", ""),
                enabled=item.get("enabled", False),
                raw=item,
            )
            for item in data.get("items", [])
        ]

    def _resolve_interface(
        self, domain_uid: str, device_id: str, interface_name: str
    ) -> FtdPhysicalInterface:
        offset = 0
        seen: list[str] = []
        while True:
            page = self.list_interfaces(
                domain_uid=domain_uid,
                device_id=device_id,
                limit=_INTERFACE_PAGE_SIZE,
                offset=offset,
            )
            match = next((i for i in page if i.name == interface_name), None)
            if match is not None:
                return match
            seen.extend(i.name for i in page)
            if len(page) < _INTERFACE_PAGE_SIZE:
                break
            offset += _INTERFACE_PAGE_SIZE
        raise ValueError(f"Interface '{interface_name}' not found on device. Available: {seen}")

    def diff_interface(
        self,
        domain_uid: str,
        device_id: str,
        interface_name: str,
        *,
        nameif: str,
        ipv4: Ipv4Config | None = None,
        enabled: bool = True,
        security_zone_uid: str | None = None,
        mode: str | None = None,
    ) -> tuple[bool, FtdPhysicalInterface]:
        """Read-only: resolve the interface and determine if configure_interface()
        with these same parameters would need to write anything.

        Returns (needs_update, match) where match is the interface's current
        state (unchanged). Used both internally by configure_interface() to
        decide whether to skip the PUT, and by the configure_ftd_interface
        Ansible module's check_mode branch to report real drift without
        writing.
        """
        match = self._resolve_interface(domain_uid, device_id, interface_name)
        desired_mode = mode if mode is not None else match.raw.get("mode", "NONE")
        current_ipv4 = (match.raw.get("ipv4") or {}).get("static") or {}
        current_security_zone_uid = (match.raw.get("securityZone") or {}).get("id")

        needs_update = (
            match.ifname != nameif
            or match.enabled != enabled
            or match.raw.get("mode", "NONE") != desired_mode
            or (
                ipv4 is not None
                and (
                    current_ipv4.get("address") != ipv4.address
                    or _normalize_netmask(current_ipv4.get("netmask"))
                    != _normalize_netmask(ipv4.netmask)
                )
            )
            or (security_zone_uid is not None and current_security_zone_uid != security_zone_uid)
        )
        return needs_update, match

    def configure_interface(
        self,
        domain_uid: str,
        device_id: str,
        interface_name: str,
        *,
        nameif: str,
        ipv4: Ipv4Config | None = None,
        enabled: bool = True,
        security_zone_uid: str | None = None,
        mode: str | None = None,
    ) -> tuple[bool, FtdPhysicalInterface]:
        """Configure a physical interface, idempotently.

        Returns (changed, interface). If the interface already matches the
        requested nameif/enabled/mode/ipv4/security_zone_uid, no PUT is
        issued and (False, <current state>) is returned.
        """
        needs_update, match = self.diff_interface(
            domain_uid,
            device_id,
            interface_name,
            nameif=nameif,
            ipv4=ipv4,
            enabled=enabled,
            security_zone_uid=security_zone_uid,
            mode=mode,
        )
        if not needs_update:
            return False, match

        # "metadata" and "links" are server-generated response envelope
        # fields (timestamps, domain, committed state, self-link) - they are
        # not part of the interface's writable schema. cdFMC rejects a PUT
        # that echoes "metadata" back with a 422: "Invalid value '...' for
        # field 'metadata'".
        writable_raw = {k: v for k, v in match.raw.items() if k not in ("metadata", "links")}
        body: dict[str, Any] = {
            **writable_raw,
            "ifname": nameif,
            "enabled": enabled,
        }
        # cdFMC requires "mode" on every PUT. Prefer an explicit override if
        # given, otherwise preserve the interface's current value (mode is
        # populated since list_interfaces() requests expanded=true), falling
        # back to "NONE" (a standard L3 routed interface) only if neither is
        # available. Distinct from the security zone's own interfaceMode
        # field.
        body["mode"] = mode if mode is not None else match.raw.get("mode", "NONE")
        if ipv4 is not None:
            body["ipv4"] = {
                "static": {
                    "address": ipv4.address,
                    "netmask": ipv4.netmask,
                }
            }
        if security_zone_uid is not None:
            body["securityZone"] = {"id": security_zone_uid, "type": "SecurityZone"}

        path = _PHYSICAL_INTERFACE_PATH.format(
            domain_uid=domain_uid, device_id=device_id, interface_id=match.id
        )
        data = cdfmc_raw_request(
            self._api_client,
            method="PUT",
            resource_path=path,
            body=body,
        )
        if "id" not in data:
            # A 2xx response without the resource's "id" means the write was
            # not actually applied by cdFMC (confirmed: devices stay off the
            # "pending changes" list and the FTD CLI shows the interface
            # unconfigured after this call returns). Surface the raw response
            # instead of silently treating this as success.
            raise RuntimeError(
                f"PUT to {path} succeeded but the response did not contain the "
                f"updated interface's 'id' - the write was likely not applied. "
                f"Response body: {data!r}"
            )
        return True, FtdPhysicalInterface(
            id=data["id"],
            name=data.get("name", match.name),
            ifname=data.get("ifname", nameif),
            enabled=data.get("enabled", enabled),
            raw=data,
        )
