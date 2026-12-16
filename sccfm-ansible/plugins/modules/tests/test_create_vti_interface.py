# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from plugins.modules import create_vti_interface as module_under_test

from ._module_contract_smoke import assert_module_contract


def test_module_contract() -> None:
    assert_module_contract("create_vti_interface")


@pytest.fixture
def base_module_params() -> dict[str, Any]:
    return {
        "domain_uid": "domain-1",
        "device_name": "vftd-a",
        "tunnel_id": 5,
        "tunnel_source_interface_id": "iface-1",
        "tunnel_source_interface_name": "GigabitEthernet0/1",
        "ifname": "tunnel-5",
        "tunnel_type": "STATIC",
        "ipsec_mode": "ipv4",
        "ip_address": "169.254.100.1",
        "netmask": "255.255.255.252",
        "enabled": True,
        "security_zone_uid": "zone-1",
        "profile": "default",
    }


@pytest.fixture
def mock_module_instance(base_module_params: dict[str, Any]) -> MagicMock:
    mock_module = MagicMock()
    mock_module.params = base_module_params.copy()
    mock_module.check_mode = False
    mock_module.exit_json.side_effect = SystemExit(0)
    mock_module.fail_json.side_effect = SystemExit(1)
    return mock_module


def _mock_vti(vti_id: str, ifname: str, tunnel_id: int) -> MagicMock:
    vti = MagicMock()
    vti.id = vti_id
    vti.name = f"Tunnel{tunnel_id}"
    vti.ifname = ifname
    vti.tunnel_id = tunnel_id
    vti.enabled = True
    return vti


@patch("plugins.modules.create_vti_interface.FtdVirtualTunnelInterfaceService")
@patch("plugins.modules.create_vti_interface.AnsibleModule")
def test_creates_vti_when_it_does_not_exist(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.get_fmc_device_id.return_value = "device-1"
    mock_service.find_vti_by_tunnel_id.return_value = None
    mock_service.create_vti_interface.return_value = (True, _mock_vti("vti-1", "tunnel-5", 5))
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.get_fmc_device_id.assert_called_once_with(
        domain_uid="domain-1", device_name="vftd-a"
    )
    mock_service.find_vti_by_tunnel_id.assert_called_once_with(
        domain_uid="domain-1", device_id="device-1", tunnel_id=5
    )
    mock_service.create_vti_interface.assert_called_once_with(
        "domain-1",
        "device-1",
        tunnel_id=5,
        tunnel_source_interface_id="iface-1",
        tunnel_source_interface_name="GigabitEthernet0/1",
        ifname="tunnel-5",
        tunnel_type="STATIC",
        ipsec_mode="ipv4",
        ipv4=module_under_test.Ipv4Config(address="169.254.100.1", netmask="255.255.255.252"),
        enabled=True,
        security_zone_uid="zone-1",
    )
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is True
    assert call_kwargs["virtual_tunnel_interface"]["id"] == "vti-1"


@patch("plugins.modules.create_vti_interface.FtdVirtualTunnelInterfaceService")
@patch("plugins.modules.create_vti_interface.AnsibleModule")
def test_is_idempotent_when_vti_already_exists(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.get_fmc_device_id.return_value = "device-1"
    mock_service.find_vti_by_tunnel_id.return_value = _mock_vti("vti-1", "tunnel-5", 5)
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.create_vti_interface.assert_not_called()
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is False
    assert call_kwargs["virtual_tunnel_interface"]["id"] == "vti-1"


@patch("plugins.modules.create_vti_interface.FtdVirtualTunnelInterfaceService")
@patch("plugins.modules.create_vti_interface.AnsibleModule")
def test_check_mode_does_not_create(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_module_instance.check_mode = True
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.get_fmc_device_id.return_value = "device-1"
    mock_service.find_vti_by_tunnel_id.return_value = None
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.create_vti_interface.assert_not_called()
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is True


@patch("plugins.modules.create_vti_interface.FtdVirtualTunnelInterfaceService")
@patch("plugins.modules.create_vti_interface.AnsibleModule")
def test_check_mode_reports_no_change_when_vti_already_exists(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_module_instance.check_mode = True
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.get_fmc_device_id.return_value = "device-1"
    mock_service.find_vti_by_tunnel_id.return_value = _mock_vti("vti-1", "tunnel-5", 5)
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.create_vti_interface.assert_not_called()
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is False
    assert call_kwargs["virtual_tunnel_interface"]["id"] == "vti-1"


@patch("plugins.modules.create_vti_interface.FtdVirtualTunnelInterfaceService")
@patch("plugins.modules.create_vti_interface.AnsibleModule")
def test_fails_cleanly_when_device_not_found(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.get_fmc_device_id.side_effect = ValueError("Device 'vftd-a' not found")
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    call_kwargs = mock_module_instance.fail_json.call_args[1]
    assert "not found" in call_kwargs["msg"]


@patch("plugins.modules.create_vti_interface.FtdVirtualTunnelInterfaceService")
@patch("plugins.modules.create_vti_interface.AnsibleModule")
def test_fails_when_ip_address_missing_for_ipv4_mode(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_module_instance.params["ip_address"] = None
    mock_module_instance.params["netmask"] = None
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.get_fmc_device_id.assert_not_called()
    call_kwargs = mock_module_instance.fail_json.call_args[1]
    assert "ip_address and netmask are required" in call_kwargs["msg"]


def test_build_argument_spec() -> None:
    spec = module_under_test.build_argument_spec()
    assert "domain_uid" in spec
    assert "device_name" in spec
    assert "tunnel_id" in spec
    assert "tunnel_source_interface_id" in spec
    assert "tunnel_source_interface_name" in spec
    assert "ifname" in spec
    assert "profile" in spec
    assert "config_path" in spec
