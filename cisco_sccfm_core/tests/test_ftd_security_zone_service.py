# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from unittest.mock import MagicMock

from cisco_sccfm_core.services.inventory.ftd_security_zone_service import (
    FtdSecurityZoneService,
)


def _make_service() -> FtdSecurityZoneService:
    service = FtdSecurityZoneService.__new__(FtdSecurityZoneService)
    service._api_client = MagicMock()
    return service


def _mock_response(service: FtdSecurityZoneService, data: object) -> None:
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


def test_list_security_zones_returns_zones() -> None:
    service = _make_service()
    _mock_response(
        service,
        {
            "items": [
                {"id": "zone-1", "name": "inside-zone", "interfaceMode": "ROUTED"},
                {"id": "zone-2", "name": "outside-zone", "interfaceMode": "ROUTED"},
            ]
        },
    )

    result = service.list_security_zones(domain_uid="domain-uid")

    assert len(result) == 2
    assert result[0].name == "inside-zone"
    assert result[0].id == "zone-1"


def test_create_security_zone_returns_new_zone() -> None:
    service = _make_service()
    _mock_response(service, {"id": "zone-3", "name": "dmz-zone", "interfaceMode": "ROUTED"})

    result = service.create_security_zone("domain-uid", "dmz-zone")

    assert result.id == "zone-3"
    assert result.name == "dmz-zone"
    assert result.interface_mode == "ROUTED"


def _paged_response_side_effect(pages: list[object]) -> object:
    idx = 0

    def side_effect(*_args: object, **_kwargs: object) -> MagicMock:
        nonlocal idx
        response = MagicMock()
        response.status = 200
        response.data = json.dumps(pages[idx]).encode()
        idx += 1
        return response

    return side_effect


def test_find_security_zone_by_name_returns_match_on_first_page() -> None:
    service = _make_service()
    page = {"items": [{"id": "zone-1", "name": "inside-zone", "interfaceMode": "ROUTED"}]}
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
    service._api_client.call_api.side_effect = _paged_response_side_effect([page])

    result = service.find_security_zone_by_name("domain-uid", "inside-zone")

    assert result is not None
    assert result.id == "zone-1"
    assert service._api_client.call_api.call_count == 1


def test_find_security_zone_by_name_walks_every_page() -> None:
    service = _make_service()
    full_page = {
        "items": [
            {"id": f"zone-{i}", "name": f"zone-{i}", "interfaceMode": "ROUTED"} for i in range(100)
        ]
    }
    last_page = {"items": [{"id": "zone-last", "name": "target-zone", "interfaceMode": "ROUTED"}]}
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
    service._api_client.call_api.side_effect = _paged_response_side_effect([full_page, last_page])

    result = service.find_security_zone_by_name("domain-uid", "target-zone")

    assert result is not None
    assert result.id == "zone-last"
    assert service._api_client.call_api.call_count == 2


def test_find_security_zone_by_name_returns_none_when_not_found() -> None:
    service = _make_service()
    _mock_response(service, {"items": []})

    result = service.find_security_zone_by_name("domain-uid", "missing-zone")

    assert result is None
