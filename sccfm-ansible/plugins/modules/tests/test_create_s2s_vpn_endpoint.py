# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from plugins.modules import create_s2s_vpn_endpoint as module_under_test

from ._module_contract_smoke import assert_module_contract


def test_module_contract() -> None:
    assert_module_contract("create_s2s_vpn_endpoint")


@pytest.fixture
def ftd_module_params() -> dict[str, Any]:
    return {
        "endpoints_path": "/endpoints",
        "domain_uid": "domain-1",
        "device_name": "vftd-a",
        "interface_uid": "vti-1",
        "connection_type": "BIDIRECTIONAL",
        "peer_name": None,
        "peer_ip_address": None,
        "is_dynamic_ip": False,
        "profile": "default",
    }


@pytest.fixture
def extranet_module_params() -> dict[str, Any]:
    return {
        "endpoints_path": "/endpoints",
        "domain_uid": None,
        "device_name": None,
        "interface_uid": None,
        "connection_type": "BIDIRECTIONAL",
        "peer_name": None,
        "peer_ip_address": "203.0.113.50",
        "is_dynamic_ip": False,
        "profile": "default",
    }


def _mock_module_instance(params: dict[str, Any]) -> MagicMock:
    mock_module = MagicMock()
    mock_module.params = params.copy()
    mock_module.check_mode = False
    mock_module.exit_json.side_effect = SystemExit(0)
    mock_module.fail_json.side_effect = SystemExit(1)
    return mock_module


def _mock_endpoint(endpoint_id: str, name: str) -> MagicMock:
    endpoint = MagicMock()
    endpoint.id = endpoint_id
    endpoint.name = name
    return endpoint


@patch("plugins.modules.create_s2s_vpn_endpoint.FtdS2SVpnService")
@patch("plugins.modules.create_s2s_vpn_endpoint.AnsibleModule")
def test_creates_ftd_endpoint(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    ftd_module_params: dict[str, Any],
) -> None:
    mock_module_instance = _mock_module_instance(ftd_module_params)
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.create_endpoint_ftd.return_value = (True, _mock_endpoint("endpoint-1", "vftd-a"))
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.create_endpoint_ftd.assert_called_once_with(
        "/endpoints",
        domain_uid="domain-1",
        device_name="vftd-a",
        interface_uid="vti-1",
        connection_type="BIDIRECTIONAL",
    )
    mock_service.create_endpoint_extranet.assert_not_called()
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is True
    assert call_kwargs["endpoint"]["id"] == "endpoint-1"


@patch("plugins.modules.create_s2s_vpn_endpoint.FtdS2SVpnService")
@patch("plugins.modules.create_s2s_vpn_endpoint.AnsibleModule")
def test_creates_extranet_endpoint(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    extranet_module_params: dict[str, Any],
) -> None:
    mock_module_instance = _mock_module_instance(extranet_module_params)
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.create_endpoint_extranet.return_value = (
        True,
        _mock_endpoint("endpoint-2", "203.0.113.50"),
    )
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.create_endpoint_extranet.assert_called_once_with(
        "/endpoints",
        peer_name="203.0.113.50",
        peer_ip_address="203.0.113.50",
        is_dynamic_ip=False,
    )
    mock_service.create_endpoint_ftd.assert_not_called()
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is True


@patch("plugins.modules.create_s2s_vpn_endpoint.FtdS2SVpnService")
@patch("plugins.modules.create_s2s_vpn_endpoint.AnsibleModule")
def test_check_mode_does_not_create(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    ftd_module_params: dict[str, Any],
) -> None:
    mock_module_instance = _mock_module_instance(ftd_module_params)
    mock_module_instance.check_mode = True
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.find_endpoint_ftd_by_device_name.return_value = None
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.create_endpoint_ftd.assert_not_called()
    mock_service.create_endpoint_extranet.assert_not_called()
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is True


@patch("plugins.modules.create_s2s_vpn_endpoint.FtdS2SVpnService")
@patch("plugins.modules.create_s2s_vpn_endpoint.AnsibleModule")
def test_check_mode_reports_no_change_when_endpoint_already_exists(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    ftd_module_params: dict[str, Any],
) -> None:
    """Check mode must do a real lookup, not unconditionally report changed=True -
    an endpoint that already exists must report changed=False even under --check."""
    mock_module_instance = _mock_module_instance(ftd_module_params)
    mock_module_instance.check_mode = True
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.find_endpoint_ftd_by_device_name.return_value = {
        "id": "endpoint-1",
        "device": {"name": "vftd-a"},
    }
    mock_service.create_endpoint_ftd.return_value = (False, _mock_endpoint("endpoint-1", "vftd-a"))
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is False


def test_build_argument_spec() -> None:
    spec = module_under_test.build_argument_spec()
    assert "endpoints_path" in spec
    assert "domain_uid" in spec
    assert "device_name" in spec
    assert "interface_uid" in spec
    assert "peer_ip_address" in spec
    assert "profile" in spec
    assert "config_path" in spec
