# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from scc_firewall_manager_sdk import ApiClient

from cisco_sccfm_core import ApiClientFactory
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
        params = self._api_client.param_serialize(
            method="GET",
            resource_path=path,
            path_params=None,
            query_params={"filter": f"name:{device_name}", "limit": 1},
            header_params={"Accept": "application/json"},
            body=None,
            post_params=None,
            files=None,
            auth_settings=["bearerAuth"],
            collection_formats=None,
        )
        response = self._api_client.call_api(*params)
        read_response: Callable[[], object] = response.read
        read_response()
        data = json.loads(response.data)
        items = data.get("items", [])
        if not items:
            raise ValueError(f"Device '{device_name}' not found in cdFMC domain '{domain_uid}'")
        return str(items[0]["id"])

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
        # expanded=true is required to get full objects (including "mode")
        # back from this list endpoint - without it FMC returns trimmed
        # collection entries, which is why match.raw previously never
        # carried "mode" at all.
        query_params: dict[str, Any] = {"expanded": "true", "limit": limit, "offset": offset}
        if query is not None:
            query_params["filter"] = query
        params = self._api_client.param_serialize(
            method="GET",
            resource_path=path,
            path_params=None,
            query_params=query_params,
            header_params={"Accept": "application/json"},
            body=None,
            post_params=None,
            files=None,
            auth_settings=["bearerAuth"],
            collection_formats=None,
        )
        response = self._api_client.call_api(*params)
        read_response: Callable[[], object] = response.read
        read_response()
        data = json.loads(response.data)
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
        interfaces = self.list_interfaces(domain_uid=domain_uid, device_id=device_id)
        match = next((i for i in interfaces if i.name == interface_name), None)
        if match is None:
            available = [i.name for i in interfaces]
            raise ValueError(
                f"Interface '{interface_name}' not found on device. " f"Available: {available}"
            )
        return match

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
                    or current_ipv4.get("netmask") != ipv4.netmask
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
        # not part of the interface's writable schema. Echoing them back
        # verbatim on PUT (as the old {**match.raw, ...} spread did) causes
        # cdFMC to reject the whole request with a 422 on "metadata"
        # specifically, since its deserializer can't map that polymorphic
        # response-only shape back from client input. Confirmed live:
        # "Invalid value '...' for field 'metadata'".
        writable_raw = {k: v for k, v in match.raw.items() if k not in ("metadata", "links")}
        body: dict[str, Any] = {
            **writable_raw,
            "ifname": nameif,
            "enabled": enabled,
        }
        # cdFMC requires "mode" on every PUT. Prefer an explicit override if
        # the caller gave one, otherwise preserve the interface's own current
        # value from match.raw (now populated since list_interfaces() fetches
        # expanded objects) - falling back to "NONE" (a standard L3 routed
        # interface, confirmed from a live cdFMC payload) only if neither is
        # available. Distinct from the security zone's own ROUTED
        # interfaceMode, which is a separate field entirely.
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
        params = self._api_client.param_serialize(
            method="PUT",
            resource_path=path,
            path_params=None,
            query_params=None,
            header_params={
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            body=body,
            post_params=None,
            files=None,
            auth_settings=["bearerAuth"],
            collection_formats=None,
        )
        response = self._api_client.call_api(*params)
        read_response: Callable[[], object] = response.read
        read_response()
        updated: dict[str, Any] = json.loads(response.data) if response.data else {}
        if "id" not in updated:
            # A 2xx response without the resource's "id" means the write was
            # not actually applied by cdFMC (confirmed: devices stay off the
            # "pending changes" list and the FTD CLI shows the interface
            # unconfigured after this call returns). Surface the raw response
            # instead of silently treating this as success.
            raise RuntimeError(
                f"PUT to {path} returned HTTP {response.status} but the "
                f"response did not contain the updated interface's 'id' - "
                f"the write was likely not applied. Response body: {updated!r}"
            )
        return True, FtdPhysicalInterface(
            id=updated["id"],
            name=updated.get("name", match.name),
            ifname=updated.get("ifname", nameif),
            enabled=updated.get("enabled", enabled),
            raw=updated,
        )
