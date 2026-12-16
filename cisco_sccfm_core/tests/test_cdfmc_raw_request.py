# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest
from scc_firewall_manager_sdk.exceptions import ApiException

from cisco_sccfm_core.services.inventory.cdfmc_raw_request import cdfmc_raw_request


def _mock_api_client(status: int, body: object) -> MagicMock:
    api_client = MagicMock()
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
    response = MagicMock()
    response.status = status
    response.data = json.dumps(body).encode() if body is not None else b""
    api_client.call_api.return_value = response
    return api_client


def test_returns_parsed_json_on_success() -> None:
    api_client = _mock_api_client(200, {"id": "zone-1", "name": "inside-zone"})

    result = cdfmc_raw_request(
        api_client, method="GET", resource_path="/path", query_params={"limit": 50}
    )

    assert result == {"id": "zone-1", "name": "inside-zone"}


def test_returns_empty_dict_for_empty_body() -> None:
    api_client = _mock_api_client(200, None)

    result = cdfmc_raw_request(api_client, method="PUT", resource_path="/path", body={"a": 1})

    assert result == {}


def test_raises_api_exception_on_error_status() -> None:
    api_client = _mock_api_client(404, {"error": "not found"})

    with pytest.raises(ApiException) as exc_info:
        cdfmc_raw_request(api_client, method="GET", resource_path="/path")

    assert exc_info.value.status == 404
    assert "not found" in str(exc_info.value.body)


def test_sends_content_type_only_when_body_given() -> None:
    api_client = _mock_api_client(200, {"id": "1"})

    cdfmc_raw_request(api_client, method="GET", resource_path="/path")
    get_headers = api_client.param_serialize.call_args.kwargs["header_params"]
    assert "Content-Type" not in get_headers

    cdfmc_raw_request(api_client, method="POST", resource_path="/path", body={"a": 1})
    post_headers = api_client.param_serialize.call_args.kwargs["header_params"]
    assert post_headers["Content-Type"] == "application/json"
