# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Shared helper for raw cdFMC passthrough requests.

cdFMC's fmc_config/v1/domain/... proxy endpoints aren't modeled by the SDK's
typed, generated API classes, so callers build the request directly via
ApiClient.param_serialize()/call_api(). Unlike the SDK's own generated API
methods, call_api() does not raise on a 4xx/5xx response - only
response_deserialize() does, which this path skips - so a failed request
would otherwise look like an empty or malformed success. This helper checks
the status itself and raises ApiException on failure.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from scc_firewall_manager_sdk import ApiClient
from scc_firewall_manager_sdk.exceptions import ApiException


def cdfmc_raw_request(
    api_client: ApiClient,
    *,
    method: str,
    resource_path: str,
    query_params: dict[str, Any] | None = None,
    body: dict[str, Any] | None = None,
    request_timeout_sec: float | None = None,
) -> dict[str, Any]:
    """Issue a raw cdFMC request and return the parsed JSON body.

    Raises ApiException if the response status is not 2xx. ``request_timeout_sec``
    is forwarded to ApiClient.call_api() so a stalled read can't run past a
    caller's own polling deadline.
    """
    header_params = {"Accept": "application/json"}
    if body is not None:
        header_params["Content-Type"] = "application/json"
    params = api_client.param_serialize(
        method=method,
        resource_path=resource_path,
        path_params=None,
        query_params=query_params,
        header_params=header_params,
        body=body,
        post_params=None,
        files=None,
        auth_settings=["bearerAuth"],
        collection_formats=None,
    )
    response = api_client.call_api(*params, _request_timeout=request_timeout_sec)
    read_response: Callable[[], object] = response.read
    read_response()
    raw_body = response.data.decode("utf-8") if response.data else ""
    if not 200 <= response.status < 300:
        raise ApiException(status=response.status, body=raw_body)
    return dict(json.loads(raw_body)) if raw_body else {}
