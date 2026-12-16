# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from typing import cast
from unittest.mock import Mock

from scc_firewall_manager_sdk import (
    ApiException,
    CdoTransaction,
    ConnectivityState,
    Device,
    FtdRegistrationInput,
)

import cisco_sccfm_core.services.inventory.ftd_register_service as svc_module
from cisco_sccfm_core.constants import ONBOARD_POLLING_INTERVAL_SEC
from cisco_sccfm_core.services.inventory.ftd_register_service import FtdRegisterService


def test_register_ftd_waits_for_transaction_and_polls_until_online(monkeypatch: object) -> None:
    service = FtdRegisterService.__new__(FtdRegisterService)
    service.inventory_api = Mock()
    service.transaction_service = Mock()

    pending_device = Device(uid="device-1", name="ftd-1", deviceType="CDFMC_MANAGED_FTD")
    online_device = Device(
        uid="device-1",
        name="ftd-1",
        deviceType="CDFMC_MANAGED_FTD",
        connectivityState=ConnectivityState.ONLINE,
    )
    service.inventory_api.finish_onboarding_ftd_device.return_value = CdoTransaction(
        transactionUid="txn-1"
    )
    service.transaction_service.wait_for_transaction_to_finish.return_value = CdoTransaction(
        transactionUid="txn-1",
        cdoTransactionStatus="DONE",
        entityUid="device-1",
    )
    service.inventory_api.get_device.side_effect = [pending_device, online_device]

    # _wait_for_online() sleeps between polls on the real module's time.sleep -
    # patch that, not a nonexistent module, or this test would actually sleep.
    monkeypatch.setattr(svc_module.time, "sleep", lambda _: None)

    result = service.register_ftd(ftd_uid="device-1")

    assert result is online_device
    assert service.inventory_api.get_device.call_count == 2
    service.inventory_api.finish_onboarding_ftd_device.assert_called_once_with(
        ftd_registration_input=cast(
            FtdRegistrationInput,
            service.inventory_api.finish_onboarding_ftd_device.call_args[1][
                "ftd_registration_input"
            ],
        )
    )
    service.transaction_service.wait_for_transaction_to_finish.assert_called_once_with(
        transaction_uid="txn-1",
        polling_interval_sec=ONBOARD_POLLING_INTERVAL_SEC,
    )
    # Called twice (pending, then online) - assert_called_once_with would
    # contradict the call_count==2 assertion above, so check the args of
    # every call instead. _request_timeout varies run to run (it's the
    # remaining time until the deadline), so only its presence is checked.
    for call in service.inventory_api.get_device.call_args_list:
        assert call.kwargs["device_uid"] == "device-1"
        assert call.kwargs["_request_timeout"] > 0


def test_register_ftd_raises_timeout_if_device_never_comes_online(
    monkeypatch: object,
) -> None:
    service = FtdRegisterService.__new__(FtdRegisterService)
    service.inventory_api = Mock()
    service.transaction_service = Mock()

    pending_device = Device(uid="device-2", name="ftd-2", deviceType="CDFMC_MANAGED_FTD")
    service.inventory_api.finish_onboarding_ftd_device.return_value = CdoTransaction(
        transactionUid="txn-3"
    )
    service.transaction_service.wait_for_transaction_to_finish.return_value = CdoTransaction(
        transactionUid="txn-3",
        cdoTransactionStatus="DONE",
        entityUid="device-2",
    )
    service.inventory_api.get_device.return_value = pending_device

    monkeypatch.setattr(svc_module.time, "sleep", lambda _: None)
    # Force the deadline check in _wait_for_online to fail on the very first
    # iteration instead of actually waiting up to _ONLINE_TIMEOUT_SEC.
    monotonic_values = iter([0, 10_000])
    monkeypatch.setattr(svc_module.time, "monotonic", lambda: next(monotonic_values))

    try:
        service.register_ftd(ftd_uid="device-2")
        assert False, "Expected TimeoutError was not raised"
    except TimeoutError as e:
        assert "device-2" in str(e)


def test_register_ftd_raises_immediately_on_terminal_failure_state(
    monkeypatch: object,
) -> None:
    service = FtdRegisterService.__new__(FtdRegisterService)
    service.inventory_api = Mock()
    service.transaction_service = Mock()

    bad_cred_device = Device(
        uid="device-3",
        name="ftd-3",
        deviceType="CDFMC_MANAGED_FTD",
        connectivityState=ConnectivityState.BAD_CREDENTIALS,
    )
    service.inventory_api.finish_onboarding_ftd_device.return_value = CdoTransaction(
        transactionUid="txn-4"
    )
    service.transaction_service.wait_for_transaction_to_finish.return_value = CdoTransaction(
        transactionUid="txn-4",
        cdoTransactionStatus="DONE",
        entityUid="device-3",
    )
    service.inventory_api.get_device.return_value = bad_cred_device

    monkeypatch.setattr(svc_module.time, "sleep", lambda _: None)

    try:
        service.register_ftd(ftd_uid="device-3")
        assert False, "Expected RuntimeError was not raised"
    except RuntimeError as e:
        assert "BAD_CREDENTIALS" in str(e)
    # Must not have kept polling after the terminal state was observed.
    assert service.inventory_api.get_device.call_count == 1


def test_register_ftd_tolerates_transient_api_exception(monkeypatch: object) -> None:
    service = FtdRegisterService.__new__(FtdRegisterService)
    service.inventory_api = Mock()
    service.transaction_service = Mock()

    online_device = Device(
        uid="device-4",
        name="ftd-4",
        deviceType="CDFMC_MANAGED_FTD",
        connectivityState=ConnectivityState.ONLINE,
    )
    service.inventory_api.finish_onboarding_ftd_device.return_value = CdoTransaction(
        transactionUid="txn-5"
    )
    service.transaction_service.wait_for_transaction_to_finish.return_value = CdoTransaction(
        transactionUid="txn-5",
        cdoTransactionStatus="DONE",
        entityUid="device-4",
    )
    service.inventory_api.get_device.side_effect = [
        ApiException(status=503, body="transient"),
        online_device,
    ]

    monkeypatch.setattr(svc_module.time, "sleep", lambda _: None)

    result = service.register_ftd(ftd_uid="device-4")

    assert result is online_device
    assert service.inventory_api.get_device.call_count == 2


def test_register_ftd_reraises_immediately_on_permanent_api_exception(
    monkeypatch: object,
) -> None:
    service = FtdRegisterService.__new__(FtdRegisterService)
    service.inventory_api = Mock()
    service.transaction_service = Mock()

    service.inventory_api.finish_onboarding_ftd_device.return_value = CdoTransaction(
        transactionUid="txn-6"
    )
    service.transaction_service.wait_for_transaction_to_finish.return_value = CdoTransaction(
        transactionUid="txn-6",
        cdoTransactionStatus="DONE",
        entityUid="device-5",
    )
    service.inventory_api.get_device.side_effect = ApiException(status=404, body="not found")

    monkeypatch.setattr(svc_module.time, "sleep", lambda _: None)

    try:
        service.register_ftd(ftd_uid="device-5")
        assert False, "Expected ApiException was not raised"
    except ApiException as e:
        assert e.status == 404
    # A permanent client error must not be retried.
    assert service.inventory_api.get_device.call_count == 1


def test_register_ftd_tolerates_transient_unreachable_state(monkeypatch: object) -> None:
    service = FtdRegisterService.__new__(FtdRegisterService)
    service.inventory_api = Mock()
    service.transaction_service = Mock()

    unreachable_device = Device(
        uid="device-6",
        name="ftd-6",
        deviceType="CDFMC_MANAGED_FTD",
        connectivityState=ConnectivityState.UNREACHABLE,
    )
    online_device = Device(
        uid="device-6",
        name="ftd-6",
        deviceType="CDFMC_MANAGED_FTD",
        connectivityState=ConnectivityState.ONLINE,
    )
    service.inventory_api.finish_onboarding_ftd_device.return_value = CdoTransaction(
        transactionUid="txn-7"
    )
    service.transaction_service.wait_for_transaction_to_finish.return_value = CdoTransaction(
        transactionUid="txn-7",
        cdoTransactionStatus="DONE",
        entityUid="device-6",
    )
    service.inventory_api.get_device.side_effect = [unreachable_device, online_device]

    monkeypatch.setattr(svc_module.time, "sleep", lambda _: None)

    result = service.register_ftd(ftd_uid="device-6")

    assert result is online_device
    assert service.inventory_api.get_device.call_count == 2


def test_register_ftd_raises_on_failed_transaction() -> None:
    service = FtdRegisterService.__new__(FtdRegisterService)
    service.inventory_api = Mock()
    service.transaction_service = Mock()

    service.inventory_api.finish_onboarding_ftd_device.return_value = CdoTransaction(
        transactionUid="txn-2"
    )
    service.transaction_service.wait_for_transaction_to_finish.return_value = CdoTransaction(
        transactionUid="txn-2",
        cdoTransactionStatus="ERROR",
        entityUid="device-2",
    )

    try:
        service.register_ftd(ftd_uid="device-2")
        assert False, "Expected exception was not raised"
    except Exception as e:
        assert "ERROR" in str(e)
