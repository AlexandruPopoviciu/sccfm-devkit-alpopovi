# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Shared cdFMC device-id-by-name lookup.

Every service that resolves a device name to its cdFMC devicerecords id used
to duplicate this lookup, several copies trusting a single "filter"-matched
result (or ``limit: 1``) without checking the name matched exactly - a
partial or case-insensitive server-side match could then target the wrong
device. This is the one implementation every such service delegates to.
"""

from __future__ import annotations

from scc_firewall_manager_sdk import ApiClient

from cisco_sccfm_core.services.inventory.cdfmc_raw_request import cdfmc_raw_request

_DEVICE_RECORDS_PATH = "/v1/cdfmc/api/fmc_config/v1/domain/{domain_uid}/devices/devicerecords"
_DEVICE_LOOKUP_LIMIT = 1000


def get_fmc_device_id(api_client: ApiClient, *, domain_uid: str, device_name: str) -> str:
    """Resolve a device name to its cdFMC devicerecords id, by exact name match.

    cdFMC's "filter" match is not necessarily an exact name match, so a
    single generous page is fetched and then filtered for the exact name
    below rather than trusting the filter (or the first result) alone.
    """
    path = _DEVICE_RECORDS_PATH.format(domain_uid=domain_uid)
    data = cdfmc_raw_request(
        api_client,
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
