# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from cisco_sccfm_core.services.inventory.ftd_s2s_vpn_service import FtdS2SVpnService


def _make_service() -> FtdS2SVpnService:
    service = FtdS2SVpnService.__new__(FtdS2SVpnService)
    service._api_client = MagicMock()
    return service


def _queue_responses(service: FtdS2SVpnService, *payloads: object) -> None:
    responses = list(payloads)

    def side_effect(*_args: object, **_kwargs: object) -> MagicMock:
        response = MagicMock()
        response.status = 200
        data = responses.pop(0)
        response.data = json.dumps(data).encode()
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


def test_get_fmc_device_id_returns_id() -> None:
    service = _make_service()
    _queue_responses(service, {"items": [{"id": "device-1", "name": "vftd-a"}]})

    result = service.get_fmc_device_id(domain_uid="domain-uid", device_name="vftd-a")

    assert result == "device-1"


def test_get_fmc_device_id_raises_when_not_found() -> None:
    service = _make_service()
    _queue_responses(service, {"items": []})

    with pytest.raises(ValueError, match="missing-device"):
        service.get_fmc_device_id(domain_uid="domain-uid", device_name="missing-device")


def test_list_tunnels_returns_items() -> None:
    service = _make_service()
    _queue_responses(service, {"items": [{"id": "tunnel-1", "name": "vftd-a-to-vftd-b"}]})

    result = service.list_tunnels(domain_uid="domain-uid")

    assert result == [{"id": "tunnel-1", "name": "vftd-a-to-vftd-b"}]


def test_create_tunnel_creates_new_topology_with_ike_and_ipsec_settings() -> None:
    service = _make_service()
    _queue_responses(
        service,
        # list_tunnels() - no existing match
        {"items": []},
        # POST bare topology
        {
            "id": "tunnel-1",
            "name": "vftd-a-to-vftd-b",
            "ikeSettings": {"links": {"self": "https://fmc.example/api/fmc_config/v1/ike/1"}},
            "ipsecSettings": {"links": {"self": "https://fmc.example/api/fmc_config/v1/ipsec/1"}},
            "endpoints": {"links": {"self": "https://fmc.example/api/fmc_config/v1/endpoints/1"}},
        },
        # PUT ikeSettings
        {"id": "ike-1"},
        # PUT ipsecSettings
        {"id": "ipsec-1"},
    )

    changed, tunnel = service.create_tunnel(
        "domain-uid",
        name="vftd-a-to-vftd-b",
        ikev2_enabled=True,
        ikev2_psk="secret",
        ikev2_policy_uids=["policy-1"],
        ikev2_ipsec_proposal_uids=["proposal-1"],
    )

    assert changed is True
    assert tunnel.id == "tunnel-1"
    assert tunnel.endpoints_path == "/v1/cdfmc/api/fmc_config/v1/endpoints/1"
    assert service._api_client.call_api.call_count == 4


def test_create_tunnel_is_idempotent_by_name() -> None:
    service = _make_service()
    _queue_responses(
        service,
        {
            "items": [
                {
                    "id": "tunnel-1",
                    "name": "vftd-a-to-vftd-b",
                    "endpoints": {
                        "links": {"self": "https://fmc.example/api/fmc_config/v1/endpoints/1"}
                    },
                }
            ]
        },
    )

    changed, tunnel = service.create_tunnel("domain-uid", name="vftd-a-to-vftd-b")

    assert changed is False
    assert tunnel.id == "tunnel-1"
    assert tunnel.endpoints_path == "/v1/cdfmc/api/fmc_config/v1/endpoints/1"
    assert service._api_client.call_api.call_count == 1


def test_list_endpoints_returns_items() -> None:
    service = _make_service()
    _queue_responses(service, {"items": [{"id": "endpoint-1", "device": {"name": "vftd-a"}}]})

    result = service.list_endpoints(endpoints_path="/endpoints")

    assert result == [{"id": "endpoint-1", "device": {"name": "vftd-a"}}]


def test_create_endpoint_ftd_creates_new_endpoint() -> None:
    service = _make_service()
    _queue_responses(
        service,
        # get_fmc_device_id()
        {"items": [{"id": "device-1", "name": "vftd-a"}]},
        # list_endpoints() - no existing match
        {"items": []},
        # POST endpoint
        {"id": "endpoint-1", "name": "vftd-a"},
    )

    changed, endpoint = service.create_endpoint_ftd(
        "/endpoints",
        domain_uid="domain-uid",
        device_name="vftd-a",
        interface_uid="vti-1",
    )

    assert changed is True
    assert endpoint.id == "endpoint-1"


def test_create_endpoint_ftd_is_idempotent_by_device_name() -> None:
    service = _make_service()
    _queue_responses(
        service,
        {"items": [{"id": "device-1", "name": "vftd-a"}]},
        {
            "items": [
                {"id": "endpoint-1", "name": "vftd-a", "device": {"name": "vftd-a"}},
            ]
        },
    )

    changed, endpoint = service.create_endpoint_ftd(
        "/endpoints",
        domain_uid="domain-uid",
        device_name="vftd-a",
        interface_uid="vti-1",
    )

    assert changed is False
    assert endpoint.id == "endpoint-1"


def test_create_endpoint_extranet_creates_new_endpoint() -> None:
    service = _make_service()
    _queue_responses(
        service,
        {"items": []},
        {"id": "endpoint-2", "name": "203.0.113.50"},
    )

    changed, endpoint = service.create_endpoint_extranet(
        "/endpoints",
        peer_name="203.0.113.50",
        peer_ip_address="203.0.113.50",
    )

    assert changed is True
    assert endpoint.id == "endpoint-2"


def test_create_endpoint_extranet_is_idempotent_by_peer_ip() -> None:
    service = _make_service()
    _queue_responses(
        service,
        {
            "items": [
                {
                    "id": "endpoint-2",
                    "name": "203.0.113.50",
                    "extranet": True,
                    "extranetInfo": {"ipAddress": "203.0.113.50"},
                },
            ]
        },
    )

    changed, endpoint = service.create_endpoint_extranet(
        "/endpoints",
        peer_name="203.0.113.50",
        peer_ip_address="203.0.113.50",
    )

    assert changed is False
    assert endpoint.id == "endpoint-2"
