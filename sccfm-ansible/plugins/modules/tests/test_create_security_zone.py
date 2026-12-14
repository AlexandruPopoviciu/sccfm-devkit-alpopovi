# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from plugins.modules import create_security_zone as module_under_test

from ._module_contract_smoke import assert_module_contract


def test_module_contract() -> None:
    assert_module_contract("create_security_zone")


@pytest.fixture
def base_module_params() -> dict[str, Any]:
    return {
        "domain_uid": "domain-1",
        "name": "inside-zone",
        "interface_mode": "ROUTED",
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


def _mock_zone(zone_id: str, name: str, interface_mode: str = "ROUTED") -> MagicMock:
    zone = MagicMock()
    zone.id = zone_id
    zone.name = name
    zone.interface_mode = interface_mode
    return zone


@patch("plugins.modules.create_security_zone.FtdSecurityZoneService")
@patch("plugins.modules.create_security_zone.AnsibleModule")
def test_creates_zone_when_it_does_not_exist(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.find_security_zone_by_name.return_value = None
    mock_service.create_security_zone.return_value = _mock_zone("zone-1", "inside-zone")
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.find_security_zone_by_name.assert_called_once_with("domain-1", "inside-zone")
    mock_service.create_security_zone.assert_called_once_with("domain-1", "inside-zone", "ROUTED")
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is True
    assert call_kwargs["security_zone"]["id"] == "zone-1"


@patch("plugins.modules.create_security_zone.FtdSecurityZoneService")
@patch("plugins.modules.create_security_zone.AnsibleModule")
def test_is_idempotent_when_zone_already_exists(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.find_security_zone_by_name.return_value = _mock_zone("zone-1", "inside-zone")
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.create_security_zone.assert_not_called()
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is False


@patch("plugins.modules.create_security_zone.FtdSecurityZoneService")
@patch("plugins.modules.create_security_zone.AnsibleModule")
def test_check_mode_does_not_create(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_module_instance.check_mode = True
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.find_security_zone_by_name.return_value = None
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.create_security_zone.assert_not_called()
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is True


@patch("plugins.modules.create_security_zone.FtdSecurityZoneService")
@patch("plugins.modules.create_security_zone.AnsibleModule")
def test_check_mode_reports_no_change_when_already_exists(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_module_instance.check_mode = True
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.find_security_zone_by_name.return_value = _mock_zone("zone-1", "inside-zone")
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.create_security_zone.assert_not_called()
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is False


def test_build_argument_spec() -> None:
    spec = module_under_test.build_argument_spec()
    assert "domain_uid" in spec
    assert "name" in spec
    assert "interface_mode" in spec
    assert "profile" in spec
    assert "config_path" in spec
