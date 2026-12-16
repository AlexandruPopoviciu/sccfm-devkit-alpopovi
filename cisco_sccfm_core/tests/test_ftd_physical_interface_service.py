# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from unittest.mock import MagicMock

from cisco_sccfm_core.services.inventory.ftd_physical_interface_service import (
    FtdPhysicalInterfaceService,
    Ipv4Config,
)


def _make_service() -> FtdPhysicalInterfaceService:
    service = FtdPhysicalInterfaceService.__new__(FtdPhysicalInterfaceService)
    service._api_client = MagicMock()
    return service


def _mock_response(service: FtdPhysicalInterfaceService, data: object) -> None:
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
    _mock_response(service, {"items": [{"id": "fmc-device-123", "name": "vftd-a"}]})

    result = service.get_fmc_device_id(domain_uid="domain-uid", device_name="vftd-a")

    assert result == "fmc-device-123"


def test_get_fmc_device_id_raises_when_not_found() -> None:
    service = _make_service()
    _mock_response(service, {"items": []})

    try:
        service.get_fmc_device_id(domain_uid="domain-uid", device_name="missing-device")
        assert False, "Expected ValueError"
    except ValueError as e:
        assert "missing-device" in str(e)


def test_get_fmc_device_id_raises_when_multiple_matches() -> None:
    service = _make_service()
    _mock_response(
        service,
        {
            "items": [
                {"id": "fmc-device-1", "name": "vftd-a"},
                {"id": "fmc-device-2", "name": "vftd-a"},
            ]
        },
    )

    try:
        service.get_fmc_device_id(domain_uid="domain-uid", device_name="vftd-a")
        assert False, "Expected ValueError"
    except ValueError as e:
        assert "Multiple devices" in str(e)


def test_list_interfaces_returns_interfaces() -> None:
    service = _make_service()
    _mock_response(
        service,
        {
            "items": [
                {"id": "iface-1", "name": "GigabitEthernet0/0", "ifname": "", "enabled": False},
                {
                    "id": "iface-2",
                    "name": "GigabitEthernet0/1",
                    "ifname": "inside",
                    "enabled": True,
                },
            ]
        },
    )

    result = service.list_interfaces(domain_uid="domain-uid", device_id="device-id")

    assert len(result) == 2
    assert result[1].ifname == "inside"


def test_configure_interface_updates_nameif_and_ip() -> None:
    service = _make_service()

    existing_raw = {
        "id": "iface-2",
        "name": "GigabitEthernet0/1",
        "ifname": "",
        "enabled": False,
        "type": "PhysicalInterface",
        # metadata/links present on the GET response, as a real cdFMC
        # payload would include - must NOT be echoed back on the PUT body.
        "metadata": {"timestamp": 12345, "domain": {"id": "domain-uid"}},
        "links": {"self": "https://fmc.example/.../iface-2"},
    }
    updated_raw = {
        **existing_raw,
        "ifname": "inside",
        "enabled": True,
        "ipv4": {"static": {"address": "11.11.11.10", "netmask": "255.255.255.0"}},
    }

    responses = [
        {"items": [existing_raw]},
        updated_raw,
    ]
    idx = 0

    def side_effect(*_args: object, **_kwargs: object) -> MagicMock:
        nonlocal idx
        response = MagicMock()
        response.data = json.dumps(responses[idx]).encode()
        response.status = 200
        idx += 1
        return response

    service._api_client.param_serialize.return_value = (
        "PUT",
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

    changed, result = service.configure_interface(
        "domain-uid",
        "device-id",
        "GigabitEthernet0/1",
        nameif="inside",
        ipv4=Ipv4Config(address="11.11.11.10", netmask="255.255.255.0"),
        enabled=True,
    )

    assert changed is True
    assert result.ifname == "inside"
    assert result.enabled is True
    # The PUT body is the second param_serialize call's "body" kwarg -
    # confirm metadata/links were stripped before sending.
    put_call = service._api_client.param_serialize.call_args_list[-1]
    sent_body = put_call.kwargs["body"]
    assert "metadata" not in sent_body
    assert "links" not in sent_body


def test_configure_interface_is_idempotent_when_already_matching() -> None:
    service = _make_service()

    existing_raw = {
        "id": "iface-2",
        "name": "GigabitEthernet0/1",
        "ifname": "inside",
        "enabled": True,
        "mode": "NONE",
        "type": "PhysicalInterface",
        "ipv4": {"static": {"address": "11.11.11.10", "netmask": "255.255.255.0"}},
    }
    _mock_response(service, {"items": [existing_raw]})

    changed, result = service.configure_interface(
        "domain-uid",
        "device-id",
        "GigabitEthernet0/1",
        nameif="inside",
        ipv4=Ipv4Config(address="11.11.11.10", netmask="255.255.255.0"),
        enabled=True,
    )

    assert changed is False
    assert result.ifname == "inside"
    # Only the initial GET should have been issued - no PUT.
    assert service._api_client.call_api.call_count == 1


def test_configure_interface_raises_when_write_not_applied() -> None:
    service = _make_service()

    existing_raw = {
        "id": "iface-2",
        "name": "GigabitEthernet0/1",
        "ifname": "",
        "enabled": False,
        "type": "PhysicalInterface",
    }
    responses = [
        {"items": [existing_raw]},
        {},  # PUT "succeeded" (2xx) but body has no id - must be treated as a failure
    ]
    idx = 0

    def side_effect(*_args: object, **_kwargs: object) -> MagicMock:
        nonlocal idx
        response = MagicMock()
        response.data = json.dumps(responses[idx]).encode()
        response.status = 200
        idx += 1
        return response

    service._api_client.param_serialize.return_value = (
        "PUT",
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

    try:
        service.configure_interface(
            "domain-uid", "device-id", "GigabitEthernet0/1", nameif="inside"
        )
        assert False, "Expected RuntimeError"
    except RuntimeError as e:
        assert "did not contain the updated interface's 'id'" in str(e)


def test_resolve_interface_walks_every_page() -> None:
    service = _make_service()
    full_page = {
        "items": [
            {"id": f"iface-{i}", "name": f"GigabitEthernet0/{i}", "ifname": "", "enabled": False}
            for i in range(100)
        ]
    }
    last_page = {
        "items": [
            {
                "id": "iface-last",
                "name": "GigabitEthernet0/200",
                "ifname": "inside",
                "enabled": True,
                "mode": "NONE",
            }
        ]
    }
    responses = [full_page, last_page]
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

    needs_update, match = service.diff_interface(
        "domain-uid", "device-id", "GigabitEthernet0/200", nameif="inside", enabled=True
    )

    assert match.id == "iface-last"
    assert needs_update is False
    assert service._api_client.call_api.call_count == 2


def test_diff_interface_treats_equivalent_netmask_forms_as_no_change() -> None:
    service = _make_service()
    existing_raw = {
        "id": "iface-2",
        "name": "GigabitEthernet0/1",
        "ifname": "inside",
        "enabled": True,
        "mode": "NONE",
        "ipv4": {"static": {"address": "11.11.11.10", "netmask": "24"}},
    }
    _mock_response(service, {"items": [existing_raw]})

    needs_update, _ = service.diff_interface(
        "domain-uid",
        "device-id",
        "GigabitEthernet0/1",
        nameif="inside",
        ipv4=Ipv4Config(address="11.11.11.10", netmask="255.255.255.0"),
        enabled=True,
    )

    assert needs_update is False


def test_configure_interface_raises_when_interface_not_found() -> None:
    service = _make_service()
    _mock_response(
        service,
        {
            "items": [
                {"id": "iface-1", "name": "GigabitEthernet0/0", "ifname": "", "enabled": False}
            ]
        },
    )

    try:
        service.configure_interface("domain-uid", "device-id", "GigabitEthernet0/99", nameif="dmz")
        assert False, "Expected ValueError"
    except ValueError as e:
        assert "GigabitEthernet0/99" in str(e)
