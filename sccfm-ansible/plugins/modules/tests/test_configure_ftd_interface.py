# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from plugins.modules import configure_ftd_interface as module_under_test

from ._module_contract_smoke import assert_module_contract


def test_module_contract() -> None:
    assert_module_contract("configure_ftd_interface")


@pytest.fixture
def base_module_params() -> dict[str, Any]:
    return {
        "domain_uid": "domain-1",
        "device_name": "vftd-a",
        "interface_name": "GigabitEthernet0/1",
        "nameif": "inside",
        "ip_address": "11.11.11.10",
        "netmask": "255.255.255.0",
        "enabled": True,
        "security_zone_uid": None,
        "mode": None,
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


def _mock_interface(iface_id: str, ifname: str, enabled: bool = True) -> MagicMock:
    iface = MagicMock()
    iface.id = iface_id
    iface.name = "GigabitEthernet0/1"
    iface.ifname = ifname
    iface.enabled = enabled
    return iface


@patch("plugins.modules.configure_ftd_interface.FtdPhysicalInterfaceService")
@patch("plugins.modules.configure_ftd_interface.AnsibleModule")
def test_configures_interface_when_it_differs(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.get_fmc_device_id.return_value = "device-1"
    mock_service.configure_interface.return_value = (
        True,
        _mock_interface("iface-1", "inside"),
    )
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.configure_interface.assert_called_once()
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is True
    assert call_kwargs["interface"]["ifname"] == "inside"


@patch("plugins.modules.configure_ftd_interface.FtdPhysicalInterfaceService")
@patch("plugins.modules.configure_ftd_interface.AnsibleModule")
def test_is_idempotent_when_interface_already_matches(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.get_fmc_device_id.return_value = "device-1"
    mock_service.configure_interface.return_value = (
        False,
        _mock_interface("iface-1", "inside"),
    )
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is False


@patch("plugins.modules.configure_ftd_interface.FtdPhysicalInterfaceService")
@patch("plugins.modules.configure_ftd_interface.AnsibleModule")
def test_check_mode_does_not_write_and_reports_needed_change(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_module_instance.check_mode = True
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.get_fmc_device_id.return_value = "device-1"
    mock_service.diff_interface.return_value = (True, _mock_interface("iface-1", ""))
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.configure_interface.assert_not_called()
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is True


@patch("plugins.modules.configure_ftd_interface.FtdPhysicalInterfaceService")
@patch("plugins.modules.configure_ftd_interface.AnsibleModule")
def test_check_mode_reports_no_change_when_already_matches(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    """Regression test for the check-mode-before-state-check ordering bug:
    --check against an interface that already matches must not report
    changed=True."""
    mock_module_instance.check_mode = True
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.get_fmc_device_id.return_value = "device-1"
    mock_service.diff_interface.return_value = (
        False,
        _mock_interface("iface-1", "inside"),
    )
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.configure_interface.assert_not_called()
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is False


def test_mode_has_no_default_so_current_mode_is_preserved() -> None:
    """Regression test: 'mode' used to default to the literal string "NONE",
    which meant every run silently forced the interface's mode back to NONE
    even if it was already configured as PASSIVE/INLINE/ERSPAN/TAP. It must
    have no default so an omitted 'mode' passes through as None and the
    service's own preserve-current-mode fallback can apply."""
    spec = module_under_test.build_argument_spec()
    assert "default" not in spec["mode"]


def test_build_argument_spec() -> None:
    spec = module_under_test.build_argument_spec()
    assert "domain_uid" in spec
    assert "device_name" in spec
    assert "interface_name" in spec
    assert "nameif" in spec
    assert "profile" in spec
    assert "config_path" in spec
