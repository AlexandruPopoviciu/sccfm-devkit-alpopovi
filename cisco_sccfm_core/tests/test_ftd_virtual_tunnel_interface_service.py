# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from cisco_sccfm_core.services.inventory.ftd_virtual_tunnel_interface_service import (
    FtdVirtualTunnelInterfaceService,
    Ipv4Config,
)


def _make_service() -> FtdVirtualTunnelInterfaceService:
    service = FtdVirtualTunnelInterfaceService.__new__(FtdVirtualTunnelInterfaceService)
    service._api_client = MagicMock()
    return service


def _mock_response(service: FtdVirtualTunnelInterfaceService, data: object) -> None:
    response = MagicMock()
    response.status = 200
    response.data = json.dumps(data).encode()
    service._api_client.param_serialize.return_value = (
        "GET",
        "/path",
        {},
        {},
        {},
        None,
        None,
        None,
        [],
        None,
    )
    service._api_client.call_api.return_value = response


def test_get_fmc_device_id_returns_id() -> None:
    service = _make_service()
    _mock_response(service, {"items": [{"id": "device-1", "name": "vftd-a"}]})

    result = service.get_fmc_device_id(domain_uid="domain-uid", device_name="vftd-a")

    assert result == "device-1"


def test_get_fmc_device_id_raises_when_not_found() -> None:
    service = _make_service()
    _mock_response(service, {"items": []})

    with pytest.raises(ValueError, match="missing-device"):
        service.get_fmc_device_id(domain_uid="domain-uid", device_name="missing-device")


def test_list_vti_interfaces_returns_interfaces() -> None:
    service = _make_service()
    _mock_response(
        service,
        {
            "items": [
                {"id": "vti-1", "name": "Tunnel5", "ifname": "tunnel-5", "tunnelId": 5},
                {"id": "vti-2", "name": "Tunnel6", "ifname": "tunnel-6", "tunnelId": 6},
            ]
        },
    )

    result = service.list_vti_interfaces(domain_uid="domain-uid", device_id="device-1")

    assert len(result) == 2
    assert result[0].tunnel_id == 5
    assert result[1].ifname == "tunnel-6"


def test_create_vti_interface_creates_new_tunnel() -> None:
    service = _make_service()
    responses = [
        {"items": []},
        {
            "id": "vti-1",
            "name": "Tunnel5",
            "ifname": "tunnel-5",
            "tunnelId": 5,
            "enabled": True,
        },
    ]
    idx = 0

    def side_effect(*_args: object, **_kwargs: object) -> MagicMock:
        nonlocal idx
        response = MagicMock()
        response.status = 200
        response.data = json.dumps(responses[idx]).encode()
        idx += 1
        return response

    service._api_client.param_serialize.return_value = (
        "GET",
        "/path",
        {},
        {},
        {},
        None,
        None,
        None,
        [],
        None,
    )
    service._api_client.call_api.side_effect = side_effect

    changed, result = service.create_vti_interface(
        "domain-uid",
        "device-1",
        tunnel_id=5,
        tunnel_source_interface_id="iface-1",
        tunnel_source_interface_name="GigabitEthernet0/1",
        ifname="tunnel-5",
        ipv4=Ipv4Config(address="169.254.100.1", netmask="255.255.255.252"),
    )

    assert changed is True
    assert result.id == "vti-1"
    assert result.tunnel_id == 5


def test_create_vti_interface_is_idempotent_by_tunnel_id() -> None:
    service = _make_service()
    _mock_response(
        service,
        {
            "items": [
                {"id": "vti-1", "name": "Tunnel5", "ifname": "tunnel-5", "tunnelId": 5},
            ]
        },
    )

    changed, result = service.create_vti_interface(
        "domain-uid",
        "device-1",
        tunnel_id=5,
        tunnel_source_interface_id="iface-1",
        tunnel_source_interface_name="GigabitEthernet0/1",
        ifname="tunnel-5",
    )

    assert changed is False
    assert result.id == "vti-1"
    # Only the lookup GET should have been issued - no POST.
    assert service._api_client.call_api.call_count == 1


def test_create_vti_interface_raises_when_write_not_applied() -> None:
    service = _make_service()
    responses: list[object] = [
        {"items": []},
        {},  # POST "succeeded" (2xx) but body has no id - must be treated as a failure
    ]
    idx = 0

    def side_effect(*_args: object, **_kwargs: object) -> MagicMock:
        nonlocal idx
        response = MagicMock()
        response.status = 200
        response.data = json.dumps(responses[idx]).encode()
        idx += 1
        return response

    service._api_client.param_serialize.return_value = (
        "GET",
        "/path",
        {},
        {},
        {},
        None,
        None,
        None,
        [],
        None,
    )
    service._api_client.call_api.side_effect = side_effect

    with pytest.raises(RuntimeError, match="did not contain the created VTI's 'id'"):
        service.create_vti_interface(
            "domain-uid",
            "device-1",
            tunnel_id=5,
            tunnel_source_interface_id="iface-1",
            tunnel_source_interface_name="GigabitEthernet0/1",
            ifname="tunnel-5",
        )
