# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from plugins.modules import create_s2s_vpn_tunnel as module_under_test

from ._module_contract_smoke import assert_module_contract


def test_module_contract() -> None:
    assert_module_contract("create_s2s_vpn_tunnel")


@pytest.fixture
def base_module_params() -> dict[str, Any]:
    return {
        "domain_uid": "domain-1",
        "name": "vftd-a-to-vftd-b",
        "ikev1_enabled": False,
        "ikev1_psk": None,
        "ikev1_policy_uids": None,
        "ikev1_ipsec_proposal_uids": None,
        "ikev2_enabled": True,
        "ikev2_psk": "secret",
        "ikev2_policy_uids": ["policy-1"],
        "ikev2_ipsec_proposal_uids": ["proposal-1"],
        "pfs_enabled": False,
        "pfs_modulus_group": None,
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


def _mock_tunnel(tunnel_id: str, name: str, endpoints_path: str = "/endpoints") -> MagicMock:
    tunnel = MagicMock()
    tunnel.id = tunnel_id
    tunnel.name = name
    tunnel.endpoints_path = endpoints_path
    return tunnel


@patch("plugins.modules.create_s2s_vpn_tunnel.FtdS2SVpnService")
@patch("plugins.modules.create_s2s_vpn_tunnel.AnsibleModule")
def test_creates_tunnel_when_it_does_not_exist(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.create_tunnel.return_value = (True, _mock_tunnel("tunnel-1", "vftd-a-to-vftd-b"))
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is True
    assert call_kwargs["tunnel"]["id"] == "tunnel-1"
    assert call_kwargs["tunnel"]["endpoints_path"] == "/endpoints"


@patch("plugins.modules.create_s2s_vpn_tunnel.FtdS2SVpnService")
@patch("plugins.modules.create_s2s_vpn_tunnel.AnsibleModule")
def test_is_idempotent_when_tunnel_already_exists(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.create_tunnel.return_value = (
        False,
        _mock_tunnel("tunnel-1", "vftd-a-to-vftd-b"),
    )
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is False


@patch("plugins.modules.create_s2s_vpn_tunnel.FtdS2SVpnService")
@patch("plugins.modules.create_s2s_vpn_tunnel.AnsibleModule")
def test_check_mode_does_not_create(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_module_instance.check_mode = True
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.find_tunnel_by_name.return_value = None
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    mock_service.create_tunnel.assert_not_called()
    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is True


@patch("plugins.modules.create_s2s_vpn_tunnel.FtdS2SVpnService")
@patch("plugins.modules.create_s2s_vpn_tunnel.AnsibleModule")
def test_check_mode_reports_no_change_when_tunnel_already_exists(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    """Check mode must do a real lookup, not unconditionally report changed=True -
    a tunnel that already exists must report changed=False even under --check."""
    mock_module_instance.check_mode = True
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.find_tunnel_by_name.return_value = {"id": "tunnel-1", "name": "vftd-a-to-vftd-b"}
    mock_service.create_tunnel.return_value = (
        False,
        _mock_tunnel("tunnel-1", "vftd-a-to-vftd-b"),
    )
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    call_kwargs = mock_module_instance.exit_json.call_args[1]
    assert call_kwargs["changed"] is False


@patch("plugins.modules.create_s2s_vpn_tunnel.FtdS2SVpnService")
@patch("plugins.modules.create_s2s_vpn_tunnel.AnsibleModule")
def test_fails_cleanly_on_service_error(
    mock_ansible_module_class: MagicMock,
    mock_service_class: MagicMock,
    mock_module_instance: MagicMock,
) -> None:
    mock_ansible_module_class.return_value = mock_module_instance

    mock_service = MagicMock()
    mock_service.create_tunnel.side_effect = RuntimeError("write was likely not applied")
    mock_service_class.return_value = mock_service

    with pytest.raises(SystemExit):
        module_under_test.run_module()

    call_kwargs = mock_module_instance.fail_json.call_args[1]
    assert "write was likely not applied" in call_kwargs["msg"]


def test_build_argument_spec() -> None:
    spec = module_under_test.build_argument_spec()
    assert "domain_uid" in spec
    assert "name" in spec
    assert "ikev1_enabled" in spec
    assert "ikev2_enabled" in spec
    assert "pfs_enabled" in spec
    assert "profile" in spec
    assert "config_path" in spec
