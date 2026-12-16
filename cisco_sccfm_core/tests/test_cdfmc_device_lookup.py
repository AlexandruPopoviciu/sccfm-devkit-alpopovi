# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from unittest.mock import MagicMock

from cisco_sccfm_core.services.inventory.cdfmc_device_lookup import get_fmc_device_id


def _mock_api_client(data: object) -> MagicMock:
    api_client = MagicMock()
    response = MagicMock()
    response.status = 200
    response.data = json.dumps(data).encode()
    api_client.param_serialize.return_value = (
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
    api_client.call_api.return_value = response
    return api_client


def test_get_fmc_device_id_returns_id_on_exact_match() -> None:
    api_client = _mock_api_client({"items": [{"id": "fmc-device-123", "name": "vftd-a"}]})

    result = get_fmc_device_id(api_client, domain_uid="domain-uid", device_name="vftd-a")

    assert result == "fmc-device-123"


def test_get_fmc_device_id_ignores_non_exact_matches() -> None:
    # cdFMC's "filter" match is not necessarily an exact name match, so a
    # partial match for a different device must not be returned.
    api_client = _mock_api_client({"items": [{"id": "fmc-device-1", "name": "vftd-a-standby"}]})

    try:
        get_fmc_device_id(api_client, domain_uid="domain-uid", device_name="vftd-a")
        assert False, "Expected ValueError"
    except ValueError as e:
        assert "vftd-a" in str(e)


def test_get_fmc_device_id_raises_when_not_found() -> None:
    api_client = _mock_api_client({"items": []})

    try:
        get_fmc_device_id(api_client, domain_uid="domain-uid", device_name="missing-device")
        assert False, "Expected ValueError"
    except ValueError as e:
        assert "missing-device" in str(e)


def test_get_fmc_device_id_raises_when_multiple_exact_matches() -> None:
    api_client = _mock_api_client(
        {
            "items": [
                {"id": "fmc-device-1", "name": "vftd-a"},
                {"id": "fmc-device-2", "name": "vftd-a"},
            ]
        }
    )

    try:
        get_fmc_device_id(api_client, domain_uid="domain-uid", device_name="vftd-a")
        assert False, "Expected ValueError"
    except ValueError as e:
        assert "Multiple devices" in str(e)


def test_get_fmc_device_id_sends_name_filter_and_domain_uid() -> None:
    api_client = _mock_api_client({"items": [{"id": "fmc-device-123", "name": "vftd-a"}]})

    get_fmc_device_id(api_client, domain_uid="domain-uid", device_name="vftd-a")

    params = api_client.param_serialize.call_args
    assert params.kwargs["resource_path"] == (
        "/v1/cdfmc/api/fmc_config/v1/domain/domain-uid/devices/devicerecords"
    )
    assert params.kwargs["query_params"]["filter"] == "name:vftd-a"
