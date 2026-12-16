# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Tests for FtdRaVpnService.

NOTE: these tests mock the HTTP layer entirely (same convention as
test_ftd_cli_service.py), so they confirm this service's own logic
(lookup/idempotency/request-building) is internally consistent, NOT that
the request bodies are actually accepted by a live cdFMC tenant - see the
PROVISIONAL warnings in ftd_ravpn_service.py's module docstring. Only the
read-only lookup paths (group policy, security zone, existing RA VPN
policies) have been confirmed live as of 2026-12-07.
"""

from __future__ import annotations

import base64
import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives.serialization import pkcs12 as pkcs12_mod
from scc_firewall_manager_sdk import DevicePage, EntityType

from cisco_sccfm_core.services.inventory.ftd_ravpn_service import (
    DEFAULT_GROUP_POLICY_NAME,
    FtdRaVpnNotFoundError,
    FtdRaVpnService,
    _extract_error_detail,
    _object_ref,
)

DOMAIN_UID = "e276abec-e0f2-11e3-8169-6d9ed49b625f"

SAMPLE_GROUP_POLICY = {
    "id": "0EBE69BD-C76B-0ed3-0000-000000010001",
    "name": DEFAULT_GROUP_POLICY_NAME,
    "type": "GroupPolicy",
}

SAMPLE_SECURITY_ZONE = {
    "id": "00505681-B560-0ed3-0000-008589934567",
    "name": "Outside-Zone",
    "type": "SecurityZone",
}

SAMPLE_CERT_ENROLLMENT = {
    "id": "00505681-B560-0ed3-0000-012884903333",
    "name": "RAVPN-SelfSigned-Cert",
    "type": "CertEnrollment",
}

SAMPLE_LOCAL_REALM = {
    "id": "00505681-B560-0ed3-0000-012884904444",
    "name": "test-realm",
    "type": "Realm",
}

SAMPLE_ANYCONNECT_IMAGE = {
    "id": "00505681-B560-0ed3-0000-012884905555",
    "name": "AnyConnect-Windows-4.10.7",
    "type": "AnyConnectPackage",
}

SAMPLE_RAVPN_POLICY = {
    "id": "00505681-B560-0ed3-0000-008589934728",
    "name": "RAVPN-Policy",
    "type": "RAVpn",
}

SAMPLE_CONNECTION_PROFILE = {
    "id": "00505681-B560-0ed3-0000-008589934853",
    "name": "RAVPN-ConnectionProfile",
    "type": "RaVpnConnectionProfile",
}


def _make_cdfmc_manager(domain_uid: str = DOMAIN_UID) -> MagicMock:
    manager = MagicMock()
    manager.device_type = EntityType.CDFMC
    manager.fmc_domain_uid = domain_uid
    return manager


@pytest.fixture
def mock_deps(monkeypatch: pytest.MonkeyPatch) -> dict[str, MagicMock]:
    monkeypatch.setattr(
        "cisco_sccfm_core.services.inventory.ftd_ravpn_service.ApiClientFactory",
        MagicMock(),
    )
    mock_inv_svc = MagicMock()
    monkeypatch.setattr(
        "cisco_sccfm_core.services.inventory.ftd_ravpn_service.InventoryService",
        lambda config: mock_inv_svc,
    )
    return {"inventory_service": mock_inv_svc}


@pytest.fixture
def config() -> MagicMock:
    cfg = MagicMock()
    cfg.region = "us"
    cfg.api_token = "test-token"
    return cfg


@pytest.fixture
def service(mock_deps: dict[str, MagicMock], config: MagicMock) -> FtdRaVpnService:
    return FtdRaVpnService(config=config)


def _with_domain(service: FtdRaVpnService, mock_deps: dict[str, MagicMock]) -> None:
    manager = _make_cdfmc_manager()
    mock_deps["inventory_service"].get_managers.return_value = DevicePage(
        count=1, limit=1, offset=0, items=[manager]
    )


# ------------------------------------------------------------------
# Pure function tests
# ------------------------------------------------------------------


class TestObjectRef:
    def test_reduces_to_id_name_type(self) -> None:
        full_item = {**SAMPLE_GROUP_POLICY, "generalSettings": {}, "links": {}}
        assert _object_ref(full_item) == {
            "id": SAMPLE_GROUP_POLICY["id"],
            "name": SAMPLE_GROUP_POLICY["name"],
            "type": SAMPLE_GROUP_POLICY["type"],
        }


class TestExtractErrorDetail:
    def test_extracts_first_message(self) -> None:
        body = '{"error": {"messages": [{"description": "Name already exists"}]}}'
        assert _extract_error_detail(body) == "Name already exists"

    def test_falls_back_to_raw_body(self) -> None:
        assert _extract_error_detail("not json") == "not json"

    def test_handles_empty_body(self) -> None:
        assert _extract_error_detail("") == "No details available"


# ------------------------------------------------------------------
# Domain resolution
# ------------------------------------------------------------------


class TestGetCdfmcDomainUid:
    def test_returns_domain_from_manager(
        self, service: FtdRaVpnService, mock_deps: dict[str, MagicMock]
    ) -> None:
        _with_domain(service, mock_deps)
        assert service.get_cdfmc_domain_uid() == DOMAIN_UID

    def test_raises_when_no_managers(
        self, service: FtdRaVpnService, mock_deps: dict[str, MagicMock]
    ) -> None:
        mock_deps["inventory_service"].get_managers.return_value = DevicePage(
            count=0, limit=1, offset=0, items=[]
        )
        with pytest.raises(ValueError, match="No cdFMC manager"):
            service.get_cdfmc_domain_uid()


# ------------------------------------------------------------------
# Lookups (mocked HTTP layer)
# ------------------------------------------------------------------


def _stub_http(responses: list[dict[str, Any]]) -> Any:
    call_idx = {"i": 0}

    def fake_http(self_inner: Any, *, url: str, **kwargs: Any) -> dict[str, Any]:
        idx = call_idx["i"]
        call_idx["i"] += 1
        return responses[idx]

    return fake_http


class TestFindGroupPolicy:
    def test_finds_by_name(self, service: FtdRaVpnService) -> None:
        with patch.object(
            FtdRaVpnService,
            "_http_request",
            _stub_http([{"items": [SAMPLE_GROUP_POLICY]}]),
        ):
            result = service.find_group_policy(DOMAIN_UID, DEFAULT_GROUP_POLICY_NAME)
        assert result == _object_ref(SAMPLE_GROUP_POLICY)

    def test_raises_when_not_found(self, service: FtdRaVpnService) -> None:
        with patch.object(FtdRaVpnService, "_http_request", _stub_http([{"items": []}])):
            with pytest.raises(FtdRaVpnNotFoundError, match="not found"):
                service.find_group_policy(DOMAIN_UID, "NoSuchPolicy")


class TestFindSecurityZone:
    def test_finds_by_name(self, service: FtdRaVpnService) -> None:
        with patch.object(
            FtdRaVpnService,
            "_http_request",
            _stub_http([{"items": [SAMPLE_SECURITY_ZONE]}]),
        ):
            result = service.find_security_zone(DOMAIN_UID, "Outside-Zone")
        assert result == _object_ref(SAMPLE_SECURITY_ZONE)

    def test_raises_when_not_found(self, service: FtdRaVpnService) -> None:
        with patch.object(FtdRaVpnService, "_http_request", _stub_http([{"items": []}])):
            with pytest.raises(FtdRaVpnNotFoundError, match="not found"):
                service.find_security_zone(DOMAIN_UID, "NoSuchZone")


class TestFindCertEnrollment:
    def test_finds_existing(self, service: FtdRaVpnService) -> None:
        with patch.object(
            FtdRaVpnService,
            "_http_request",
            _stub_http([{"items": [SAMPLE_CERT_ENROLLMENT]}]),
        ):
            result = service.find_cert_enrollment(DOMAIN_UID, "RAVPN-SelfSigned-Cert")
        assert result == _object_ref(SAMPLE_CERT_ENROLLMENT)

    def test_returns_none_when_missing(self, service: FtdRaVpnService) -> None:
        with patch.object(FtdRaVpnService, "_http_request", _stub_http([{"items": []}])):
            assert service.find_cert_enrollment(DOMAIN_UID, "NoSuchCert") is None


class TestFindLocalRealm:
    def test_finds_existing(self, service: FtdRaVpnService) -> None:
        with patch.object(
            FtdRaVpnService,
            "_http_request",
            _stub_http([{"items": [SAMPLE_LOCAL_REALM]}]),
        ):
            result = service.find_local_realm(DOMAIN_UID, "test-realm")
        assert result == _object_ref(SAMPLE_LOCAL_REALM)

    def test_returns_none_when_missing(self, service: FtdRaVpnService) -> None:
        with patch.object(FtdRaVpnService, "_http_request", _stub_http([{"items": []}])):
            assert service.find_local_realm(DOMAIN_UID, "NoSuchRealm") is None


class TestFindAnyconnectImage:
    def test_returns_first_when_name_omitted(self, service: FtdRaVpnService) -> None:
        with patch.object(
            FtdRaVpnService,
            "_http_request",
            _stub_http([{"items": [SAMPLE_ANYCONNECT_IMAGE]}]),
        ):
            result = service.find_anyconnect_image(DOMAIN_UID)
        assert result == _object_ref(SAMPLE_ANYCONNECT_IMAGE)

    def test_raises_when_none_registered(self, service: FtdRaVpnService) -> None:
        with patch.object(FtdRaVpnService, "_http_request", _stub_http([{"items": []}])):
            with pytest.raises(FtdRaVpnNotFoundError, match="No AnyConnect package"):
                service.find_anyconnect_image(DOMAIN_UID)

    def test_raises_when_named_image_not_found(self, service: FtdRaVpnService) -> None:
        with patch.object(
            FtdRaVpnService,
            "_http_request",
            _stub_http([{"items": [SAMPLE_ANYCONNECT_IMAGE]}]),
        ):
            with pytest.raises(FtdRaVpnNotFoundError, match="not found"):
                service.find_anyconnect_image(DOMAIN_UID, name="Nonexistent-Package")


class TestFindRaVpnPolicy:
    def test_finds_existing(self, service: FtdRaVpnService) -> None:
        with patch.object(
            FtdRaVpnService,
            "_http_request",
            _stub_http([{"items": [SAMPLE_RAVPN_POLICY]}]),
        ):
            result = service.find_ra_vpn_policy(DOMAIN_UID, "RAVPN-Policy")
        assert result == SAMPLE_RAVPN_POLICY

    def test_returns_none_when_missing(self, service: FtdRaVpnService) -> None:
        with patch.object(FtdRaVpnService, "_http_request", _stub_http([{"items": []}])):
            assert service.find_ra_vpn_policy(DOMAIN_UID, "NoSuchPolicy") is None


class TestFindConnectionProfile:
    def test_finds_existing(self, service: FtdRaVpnService) -> None:
        with patch.object(
            FtdRaVpnService,
            "_http_request",
            _stub_http([{"items": [SAMPLE_CONNECTION_PROFILE]}]),
        ):
            result = service.find_connection_profile(
                DOMAIN_UID, SAMPLE_RAVPN_POLICY["id"], "RAVPN-ConnectionProfile"
            )
        assert result == SAMPLE_CONNECTION_PROFILE


# ------------------------------------------------------------------
# Writes (request-body construction, mocked HTTP layer)
# ------------------------------------------------------------------


class TestCreateRaVpnPolicy:
    def test_builds_ssl_only_body(self, service: FtdRaVpnService) -> None:
        captured: dict[str, Any] = {}

        def fake_http(
            self_inner: Any, *, url: str, method: str = "GET", data: Any = None
        ) -> dict[str, Any]:
            if method == "POST":
                import json

                captured["body"] = json.loads(data)
                return SAMPLE_RAVPN_POLICY
            return {"items": []}

        with patch.object(FtdRaVpnService, "_http_request", fake_http):
            result = service.create_ra_vpn_policy(
                DOMAIN_UID,
                name="RAVPN-Policy",
                outside_security_zone=_object_ref(SAMPLE_SECURITY_ZONE),
                ssl_cert=_object_ref(SAMPLE_CERT_ENROLLMENT),
                group_policies=[_object_ref(SAMPLE_GROUP_POLICY)],
            )

        assert result == SAMPLE_RAVPN_POLICY
        body = captured["body"]
        assert body["type"] == "RAVpn"
        assert body["configureSSL"] is True
        assert body["configureIpsec"] is False
        assert body["accessInterfaceSettings"]["sslIdCertificate"] == _object_ref(
            SAMPLE_CERT_ENROLLMENT
        )
        interface_setting = body["accessInterfaceSettings"]["interfaceSettings"][0]
        assert interface_setting["enableSSL"] is True
        assert interface_setting["enableIPSecIkev2"] is False
        assert body["groupPolicies"] == [_object_ref(SAMPLE_GROUP_POLICY)]
        assert "anyConnectClientImages" not in body

    def test_includes_anyconnect_images_when_given(self, service: FtdRaVpnService) -> None:
        captured: dict[str, Any] = {}

        def fake_http(
            self_inner: Any, *, url: str, method: str = "GET", data: Any = None
        ) -> dict[str, Any]:
            if method == "POST":
                import json

                captured["body"] = json.loads(data)
                return SAMPLE_RAVPN_POLICY
            return {"items": []}

        with patch.object(FtdRaVpnService, "_http_request", fake_http):
            service.create_ra_vpn_policy(
                DOMAIN_UID,
                name="RAVPN-Policy",
                outside_security_zone=_object_ref(SAMPLE_SECURITY_ZONE),
                ssl_cert=_object_ref(SAMPLE_CERT_ENROLLMENT),
                group_policies=[_object_ref(SAMPLE_GROUP_POLICY)],
                anyconnect_images=[_object_ref(SAMPLE_ANYCONNECT_IMAGE)],
            )

        assert captured["body"]["anyConnectClientImages"] == [
            {"anyconnectImage": _object_ref(SAMPLE_ANYCONNECT_IMAGE), "operatingSystem": "ANY"}
        ]


def _fake_http_capturing_post(captured: dict[str, Any], response: dict[str, Any]) -> Any:
    def fake_http(
        self_inner: Any, *, url: str, method: str = "GET", data: Any = None
    ) -> dict[str, Any]:
        if method == "POST":
            captured["body"] = json.loads(data)
            return response
        return {"items": []}

    return fake_http


class TestCreatePkcs12CertEnrollment:
    def test_builds_pkcs12_body(self, service: FtdRaVpnService) -> None:
        captured: dict[str, Any] = {}

        with patch.object(
            FtdRaVpnService,
            "_http_request",
            _fake_http_capturing_post(captured, SAMPLE_CERT_ENROLLMENT),
        ):
            result = service.create_pkcs12_cert_enrollment(DOMAIN_UID, "RAVPN-PKCS12-Cert")

        assert result == _object_ref(SAMPLE_CERT_ENROLLMENT)
        body = captured["body"]
        assert body["type"] == "CertEnrollment"
        assert body["enrollmentType"] == "PKCS12"
        assert body["validationUsage"] == {
            "ipsecClient": False,
            "sslClient": False,
            "sslServer": True,
        }
        pkcs12_content = body["pkcs12Content"]
        pkcs12_passphrase = body["pkcs12Passphrase"]
        assert isinstance(pkcs12_content, str) and pkcs12_content
        assert isinstance(pkcs12_passphrase, str) and pkcs12_passphrase
        # Content must be valid base64-encoded PKCS12 bytes, decryptable with
        # the passphrase sent alongside it in the same request body.
        decoded = base64.b64decode(pkcs12_content)
        key, cert, _ = pkcs12_mod.load_key_and_certificates(
            decoded, pkcs12_passphrase.encode("utf-8")
        )
        assert key is not None
        assert cert is not None


class TestCreateConnectionProfile:
    def test_defaults_to_local_authentication(self, service: FtdRaVpnService) -> None:
        captured: dict[str, Any] = {}

        with patch.object(
            FtdRaVpnService,
            "_http_request",
            _fake_http_capturing_post(captured, SAMPLE_CONNECTION_PROFILE),
        ):
            result = service.create_connection_profile(
                DOMAIN_UID,
                SAMPLE_RAVPN_POLICY["id"],
                name="RAVPN-ConnectionProfile",
                group_policy=_object_ref(SAMPLE_GROUP_POLICY),
                group_alias="Employee-Tunnel",
            )

        assert result == SAMPLE_CONNECTION_PROFILE
        body = captured["body"]
        assert body["type"] == "RaVpnConnectionProfile"
        assert body["authenticationMethod"] == "AAA_ONLY"
        assert body["useLocalAsPrimaryAuthServer"] is True
        assert body["groupPolicy"] == _object_ref(SAMPLE_GROUP_POLICY)
        assert body["groupAlias"] == [{"aliasName": "Employee-Tunnel", "enabled": True}]
        assert "primaryAuthenticationServer" not in body

    def test_uses_explicit_authentication_server_when_given(self, service: FtdRaVpnService) -> None:
        captured: dict[str, Any] = {}
        radius_server = {"id": "radius-1", "name": "Corp-RADIUS", "type": "IdentityRealm"}

        with patch.object(
            FtdRaVpnService,
            "_http_request",
            _fake_http_capturing_post(captured, SAMPLE_CONNECTION_PROFILE),
        ):
            service.create_connection_profile(
                DOMAIN_UID,
                SAMPLE_RAVPN_POLICY["id"],
                name="RAVPN-ConnectionProfile",
                group_policy=_object_ref(SAMPLE_GROUP_POLICY),
                primary_authentication_server=radius_server,
            )

        body = captured["body"]
        assert body["authenticationMethod"] == "AAA_ONLY"
        assert body["primaryAuthenticationServer"] == radius_server
        assert "useLocalAsPrimaryAuthServer" not in body


# ------------------------------------------------------------------
# Device-level prerequisites (trustpoint enrollment, Secure Client license)
# ------------------------------------------------------------------

DEVICE_ID = "00505681-B560-0ed3-0000-021474840000"

SAMPLE_DEVICE_CERTIFICATE = {
    "id": "00505681-B560-0ed3-0000-021474841111",
    "type": "Certificate",
    "certEnrollment": _object_ref(SAMPLE_CERT_ENROLLMENT),
}


class TestFindDeviceCertificate:
    def test_finds_existing_by_cert_enrollment_id(self, service: FtdRaVpnService) -> None:
        with patch.object(
            FtdRaVpnService,
            "_http_request",
            _stub_http([{"items": [SAMPLE_DEVICE_CERTIFICATE]}]),
        ):
            result = service.find_device_certificate(
                DOMAIN_UID, DEVICE_ID, SAMPLE_CERT_ENROLLMENT["id"]
            )
        assert result == SAMPLE_DEVICE_CERTIFICATE

    def test_returns_none_when_not_enrolled(self, service: FtdRaVpnService) -> None:
        with patch.object(FtdRaVpnService, "_http_request", _stub_http([{"items": []}])):
            result = service.find_device_certificate(
                DOMAIN_UID, DEVICE_ID, SAMPLE_CERT_ENROLLMENT["id"]
            )
        assert result is None


class TestEnrollCertificateOnDevice:
    def test_noops_when_already_enrolled(self, service: FtdRaVpnService) -> None:
        with patch.object(
            FtdRaVpnService,
            "_http_request",
            _stub_http([{"items": [SAMPLE_DEVICE_CERTIFICATE]}]),
        ):
            result = service.enroll_certificate_on_device(
                DOMAIN_UID, DEVICE_ID, _object_ref(SAMPLE_CERT_ENROLLMENT)
            )
        assert result == SAMPLE_DEVICE_CERTIFICATE

    def test_posts_enrollment_when_missing(self, service: FtdRaVpnService) -> None:
        captured: dict[str, Any] = {}

        def fake_http(
            self_inner: Any, *, url: str, method: str = "GET", data: Any = None
        ) -> dict[str, Any]:
            if method == "POST":
                captured["body"] = json.loads(data)
                return SAMPLE_DEVICE_CERTIFICATE
            return {"items": []}

        with patch.object(FtdRaVpnService, "_http_request", fake_http):
            result = service.enroll_certificate_on_device(
                DOMAIN_UID, DEVICE_ID, _object_ref(SAMPLE_CERT_ENROLLMENT)
            )

        assert result == SAMPLE_DEVICE_CERTIFICATE
        assert captured["body"]["certEnrollment"] == _object_ref(SAMPLE_CERT_ENROLLMENT)


class TestAssignSecureClientLicense:
    def test_noops_when_cap_already_present(self, service: FtdRaVpnService) -> None:
        device_record = {"id": DEVICE_ID, "name": "ftd-ravpn", "license_caps": ["BASE", "VPNOnly"]}
        with patch.object(FtdRaVpnService, "_http_request", _stub_http([device_record])):
            result = service.assign_secure_client_license(DOMAIN_UID, DEVICE_ID)
        assert result == device_record

    def test_adds_cap_when_missing(self, service: FtdRaVpnService) -> None:
        device_record = {
            "id": DEVICE_ID,
            "name": "ftd-ravpn",
            "license_caps": ["BASE"],
            "metadata": {"timestamp": 123},
            "links": {"self": "https://example"},
        }
        captured: dict[str, Any] = {}

        def fake_http(
            self_inner: Any, *, url: str, method: str = "GET", data: Any = None
        ) -> dict[str, Any]:
            if method == "PUT":
                captured["body"] = json.loads(data)
                return {**device_record, "license_caps": ["BASE", "VPNOnly"]}
            return device_record

        with patch.object(FtdRaVpnService, "_http_request", fake_http):
            result = service.assign_secure_client_license(DOMAIN_UID, DEVICE_ID)

        assert result["license_caps"] == ["BASE", "VPNOnly"]
        assert captured["body"]["license_caps"] == ["BASE", "VPNOnly"]
        assert "metadata" not in captured["body"]
        assert "links" not in captured["body"]
