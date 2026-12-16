# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Configure FTD Remote Access VPN (RA VPN) objects on cdFMC-managed devices.

Background (2026-12-07 investigation, see project memory
[[project_vftd_ravpn_automation]] for the full history): there is no
aegis-internal REST API and no generated scc_firewall_manager_sdk binding
for any of FMC's RA VPN policy objects. What DOES exist is CDO's generic
cdFMC REST proxy - ``/v1/cdfmc/api/fmc_config/v1/domain/{domainUid}/...`` -
the same proxy FtdCommandLineService already uses for CLI show commands.
That service restricts itself to one CLI-specific sub-path, but the proxy
prefix itself is generic: a live GET against
``policy/ravpns`` through this exact proxy returned a normal FMC-shaped
empty-paging response (not a gateway block), confirming non-CLI
``fmc_config`` paths are reachable too. This service calls those paths
directly with raw urllib requests, mirroring FtdCommandLineService's HTTP
helper pattern instead of going through the SDK - there is nothing to wrap,
since nothing was generated for these endpoints.

Confirmed LIVE against a real tenant during this investigation (2026-12-07):
  - GET object/grouppolicies   -> real "DfltGrpPolicy" object returned.
  - GET policy/ravpns          -> valid empty-paging response.

Taken from FMC's own REST API documentation examples, NOT yet confirmed
with a live write - treat exact required/optional fields as provisional
until a real POST has been exercised against a live device and this
docstring is updated:
  - POST policy/ravpns
  - POST policy/ravpns/{containerUUID}/connectionprofiles
  - object/certenrollments (self-signed path confirmed reachable for a
    DIFFERENT feature, UniversalZTNA, in aegis - not yet proven for RAVPN)
  - object/anyconnectpackages (confirmed to exist in aegis for the
    on-prem/fmce module only - not yet confirmed reachable via this proxy)
  - object/securityzones (standard FMC path - not yet queried live)

How to express "LOCAL" authentication (the manual RAVPN runbook's
instruction for FTD connection profiles) went through three theories -
see create_connection_profile's docstring for the full history. As of
2026-12-16 the live-confirmed shape is authenticationMethod="AAA_ONLY" +
useLocalAsPrimaryAuthServer=true, with NO explicit realm/authentication-
server field anywhere on the connection profile itself - pulled straight
from a real connection profile ("manual-test") created end-to-end through
the FMC wizard UI, not guessed. That is the SAME shape an earlier,
RETRACTED attempt already used and which failed live deploy with
"Authentication Server is not configured" - the working theory for why
THIS attempt might succeed where that one didn't is that the wizard's
required "Local Realm" selection is a domain-level prerequisite (a Realm
object of type LOCAL has to exist somewhere in the domain) rather than a
per-connection-profile field - see find_local_realm. This is still NOT
reconfirmed against a live deploy - next Jenkins run must settle it.

This module also does NOT yet handle assigning the RA VPN policy to a
target device or triggering deploy - those are believed to be separate
calls (policy assignment is a distinct step for other FMC policy types,
e.g. access control policies) that haven't been investigated yet. The
existing deploy_cdfmc_ftd Ansible module may or may not be sufficient on
its own; don't assume it is without checking.
"""

from __future__ import annotations

import base64
import datetime
import json
import secrets
import ssl
import urllib.error
import urllib.request
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization.pkcs12 import (
    serialize_key_and_certificates,
)
from cryptography.x509.oid import NameOID

from cisco_sccfm_core.factories import ApiClientFactory
from cisco_sccfm_core.services.inventory.inventory_service import InventoryService
from cisco_sccfm_core.types import ConfigLike

_CDFMC_PROXY_PREFIX = "/v1/cdfmc/api/fmc_config/v1/domain"

_GROUP_POLICIES_PATH = "object/grouppolicies"
_SECURITY_ZONES_PATH = "object/securityzones"
_CERT_ENROLLMENTS_PATH = "object/certenrollments"
_ANYCONNECT_PACKAGES_PATH = "object/anyconnectpackages"
_REALMS_PATH = "object/realms"
_RAVPN_POLICIES_PATH = "policy/ravpns"
_DEVICE_RECORDS_PATH = "devices/devicerecords"
#: Generic FMC policy-to-device assignment collection - PROVISIONAL for RA VPN
#: specifically (never exercised live for this policy type as of 2026-12-10),
#: but this exact endpoint is already confirmed live elsewhere in this
#: collection for FTDPlatformSettings policy assignment
#: (cdfmc_platform_settings_policy_service.py), and aegis's own FMC client
#: (CreateFmcPlatformSettingsPolicyAssignmentsAction /
#: FmcGetPolicyAssignmentsPayload) confirms the SAME generic
#: assignment/policyassignments endpoint is used across multiple FMC policy
#: types (ACP, NAT, QoS, health, platform settings) - RA VPN is a reasonable
#: bet to follow the same contract, not a blind guess, but still needs a
#: live verification pass the same way every other provisional call in this
#: service did before being trusted.
_POLICY_ASSIGNMENTS_PATH = "assignment/policyassignments"

#: Confirmed live (2026-12-07) to exist on a real tenant - FMC's built-in
#: default group policy, present on every domain. Used as the default
#: group policy reference so this service doesn't need to create a custom
#: one, matching the manual runbook's "doesn't matter" guidance for group
#: policy details on a basic RAVPN setup.
DEFAULT_GROUP_POLICY_NAME = "DfltGrpPolicy"

#: PROVISIONAL (2026-12-15) - guessed value for FMC devicerecord.license_caps
#: that maps to the "Secure Client" smart-license entitlement referenced by
#: the deploy-time "Device does not have Secure Client License" error
#: (System -> Licenses -> Smart Licenses in the FMC UI). Not yet confirmed
#: against a live tenant - if deploy still complains after this is applied,
#: GET a real devicerecord that already has Secure Client licensed through
#: the UI and compare its license_caps value against this guess.
_SECURE_CLIENT_LICENSE_CAP = "VPNOnly"

#: PROVISIONAL (2026-12-16) - field names for enrollmentType=PKCS12. Only
#: "pkcs12Content" is grounded in prior investigation (see
#: create_self_signed_cert_enrollment's docstring: a real PKCS12 POST
#: example was seen once in the API Explorer, just never used because this
#: service went the self-signed route first). "pkcs12Passphrase" is a new,
#: unconfirmed guess following that same naming convention - CONFIRM both
#: via a manual POST through the cdFMC API Explorer before trusting this
#: against a live tenant, same discipline as every other guess in this
#: file.
_PKCS12_CONTENT_FIELD = "pkcs12Content"
_PKCS12_PASSPHRASE_FIELD = "pkcs12Passphrase"

#: CONFIRMED to exist (2026-12-16, reported directly, not derived from a UI
#: label) - a real FMC resource for triggering certificate operations on a
#: device, distinct from the two guessed-and-wrong paths tried before it:
#: devices/devicerecords/{id}/certificates (never existed) and
#: devices/devicerecords/{id}/certenrollments (certenrollments only exists
#: under object/, confirmed by a live GET showing CertEnrollment objects
#: carry no device-association field at all). This is a top-level
#: "operational action" resource under devices/, not a per-device nested
#: collection - same category FMC uses for things like triggering
#: device-level upgrades, rather than a CRUD sub-resource.
#: The request body shape is also CONFIRMED (2026-12-16, reported
#: directly): an {"action": "ENROLL", "deviceCertificates": [...]} body,
#: not the targets: [{id, name, type}] shape this file's other
#: "attach an object to a device" calls use (e.g.
#: assign_ra_vpn_policy_to_device) - an earlier guess modeled on that
#: pattern sent "targets" and was rejected live with HTTP 422
#: "Unrecognized Field 'targets' in request payload". Response shape
#: (synchronous result vs. an async CdoTransaction/task like deploy) is
#: still unconfirmed - see enroll_certificate_on_device's docstring.
_MANAGE_CERTIFICATES_PATH = "devices/operational/managecertificates"


class FtdRaVpnNotFoundError(LookupError):
    """Raised when a referenced FMC object (group policy, security zone,
    AnyConnect image, etc.) cannot be found by name."""


class FtdRaVpnService:
    """Create RA VPN policy objects (policy container, connection profile,
    group-policy/certificate/AnyConnect-image references) on a
    cdFMC-managed FTD, via CDO's generic cdFMC REST proxy.

    Unlike AsaSecureClientService/AsaUpgradeService (which wrap a typed
    scc_firewall_manager_sdk client), there is no generated SDK binding for
    any of these FMC RA VPN paths - everything here is a raw urllib call
    through the same proxy FtdCommandLineService uses for CLI commands,
    just pointed at different fmc_config sub-paths.
    """

    def __init__(self, config: ConfigLike) -> None:
        self._config = config
        api_client = ApiClientFactory().build(config=config)
        self._base_url: str = api_client.configuration.host
        self._token: str = api_client.configuration.access_token or config.api_token
        self._ssl_ctx = ssl.create_default_context()
        self._inventory_service = InventoryService(config=config)

    # ------------------------------------------------------------------
    # cdFMC domain resolution (same approach as FtdCommandLineService)
    # ------------------------------------------------------------------

    def get_cdfmc_domain_uid(self) -> str:
        """Retrieve the cdFMC domain UUID via the device-managers API.

        NOTE: like FtdCommandLineService, this assumes a single cdFMC
        manager per tenant (limit=1) - untested against a multi-domain
        tenant.
        """
        page = self._inventory_service.get_managers(limit=1, offset=0, query="deviceType:CDFMC")
        managers = page.items or []
        if not managers:
            raise ValueError("No cdFMC manager found in this tenant.")
        domain_uid = managers[0].fmc_domain_uid
        if not isinstance(domain_uid, str) or not domain_uid:
            raise ValueError("cdFMC manager has no domain UID.")
        return domain_uid

    def get_fmc_device_id(self, domain_uid: str, device_name: str) -> str:
        """Resolve a cdFMC domain-scoped devicerecords UUID from
        *device_name* - same pattern (copy-pasted, matching this
        collection's existing convention rather than introducing a shared
        helper) as FtdPhysicalInterfaceService/FtdVirtualTunnelInterfaceService/
        FtdS2SVpnService/CdfmcPlatformSettingsPolicyService's own
        get_fmc_device_id. Deliberately NOT device_uid_map (the CDO/SCCFM
        inventory-level device.uid built in the ftd_onboard Ansible role) -
        that's a different id namespace entirely, and conflating the two
        was the actual root cause of the "Internal Error" bug documented at
        length in ftd_s2s_vpn/tasks/main.yml (builds #22/#29/#34/#35).
        Raises ValueError if no device with this name exists in the domain.
        """
        items = self._list(
            domain_uid,
            f"{_DEVICE_RECORDS_PATH}?filter=name:{device_name}&limit=1",
        )
        if not items:
            raise ValueError(
                f"No cdFMC device record named '{device_name}' found in domain {domain_uid}."
            )
        return str(items[0]["id"])

    # ------------------------------------------------------------------
    # Lookups - existing reusable objects referenced by {id, name, type}
    # ------------------------------------------------------------------

    def find_group_policy(
        self, domain_uid: str, name: str = DEFAULT_GROUP_POLICY_NAME
    ) -> dict[str, Any]:
        """Return an {id, name, type} reference to an existing FMC group
        policy object by name.

        Raises FtdRaVpnNotFoundError if not found - this service does not
        yet support creating a custom group policy, only referencing an
        existing one (e.g. the built-in DEFAULT_GROUP_POLICY_NAME).
        """
        for item in self._list(domain_uid, _GROUP_POLICIES_PATH):
            if item.get("name") == name:
                return _object_ref(item)
        raise FtdRaVpnNotFoundError(f"Group policy '{name}' not found on this FTD's FMC domain.")

    def find_security_zone(self, domain_uid: str, name: str) -> dict[str, Any]:
        """Return an {id, name, type} reference to an existing security
        zone (e.g. the outside-facing zone) by name."""
        for item in self._list(domain_uid, _SECURITY_ZONES_PATH):
            if item.get("name") == name:
                return _object_ref(item)
        raise FtdRaVpnNotFoundError(f"Security zone '{name}' not found on this FTD's FMC domain.")

    def find_cert_enrollment(self, domain_uid: str, name: str) -> dict[str, Any] | None:
        """Return an {id, name, type} reference to an existing certificate
        enrollment object named *name*, or None if it doesn't exist yet."""
        for item in self._list(domain_uid, _CERT_ENROLLMENTS_PATH):
            if item.get("name") == name:
                return _object_ref(item)
        return None

    def find_local_realm(self, domain_uid: str, name: str) -> dict[str, Any] | None:
        """Return an {id, name, type} reference to an existing Realm object
        named *name*, or None if it doesn't exist yet.

        PROVISIONAL (2026-12-16): a real connection profile ("manual-test")
        created end-to-end through the FMC wizard UI with "Authentication
        Server: LOCAL" + "Local Realm: test-realm" selected shows NO
        explicit realm reference anywhere on the connection profile object
        itself - see create_connection_profile's docstring. The working
        theory is that the wizard's "Local Realm" requirement is really a
        domain-level prerequisite (a Realm object has to exist in the
        domain before authenticationMethod=AAA_ONLY +
        useLocalAsPrimaryAuthServer=true will deploy), not a field this
        service needs to send anywhere. This lookup exists so that theory
        can be checked/surfaced, NOT because any write path currently
        references its result - not yet wired into create_connection_profile
        or the Ansible module pending live deploy confirmation.
        """
        for item in self._list(domain_uid, _REALMS_PATH):
            if item.get("name") == name:
                return _object_ref(item)
        return None

    def find_anyconnect_image(self, domain_uid: str, name: str | None = None) -> dict[str, Any]:
        """Return an {id, name, type} reference to an AnyConnect/Secure
        Client package object already registered on this FMC domain.

        If *name* is omitted, returns the first available package -
        callers wanting a specific platform/version should pass *name*
        explicitly. Raises FtdRaVpnNotFoundError if none exist/match.
        """
        items = self._list(domain_uid, _ANYCONNECT_PACKAGES_PATH)
        if not items:
            raise FtdRaVpnNotFoundError(
                "No AnyConnect package objects registered on this FTD's FMC domain - "
                "register one in FMC first."
            )
        if name is None:
            return _object_ref(items[0])
        for item in items:
            if item.get("name") == name:
                return _object_ref(item)
        raise FtdRaVpnNotFoundError(
            f"AnyConnect package '{name}' not found on this FTD's FMC domain."
        )

    # ------------------------------------------------------------------
    # Idempotency lookups
    # ------------------------------------------------------------------

    def find_ra_vpn_policy(self, domain_uid: str, name: str) -> dict[str, Any] | None:
        """Return the existing RA VPN policy container with *name*, or
        None if it doesn't exist yet."""
        for item in self._list(domain_uid, _RAVPN_POLICIES_PATH):
            if item.get("name") == name:
                return item
        return None

    def find_connection_profile(
        self, domain_uid: str, container_id: str, name: str
    ) -> dict[str, Any] | None:
        """Return the existing connection profile with *name* under
        *container_id*, or None if it doesn't exist yet."""
        path = f"{_RAVPN_POLICIES_PATH}/{container_id}/connectionprofiles"
        for item in self._list(domain_uid, path):
            if item.get("name") == name:
                return item
        return None

    # ------------------------------------------------------------------
    # Writes
    # ------------------------------------------------------------------

    def create_self_signed_cert_enrollment(self, domain_uid: str, name: str) -> dict[str, Any]:
        """Create a self-signed certificate-enrollment object named *name*.

        enrollmentType="SELF_SIGNED_CERTFICATE" - CONFIRMED live 2026-12-08
        via a GET against a real tenant's object/certenrollments (through
        the CDO API Explorer): the full real enum returned by FMC is EST,
        MANUAL, PKCS12, SCEP, SELF_SIGNED_CERTFICATE, ACME - note the typo
        is FMC's own, not a mistake here: it's missing the "I" in
        "CERTIFICATE" (CERTFICATE, not CERTIFICATE). Do NOT "fix" this
        spelling - the misspelled form IS the correct value FMC's API
        actually expects. Two earlier guesses were wrong: the
        correctly-spelled "SELF_SIGNED_CERTIFICATE" (got a clean HTTP 422
        naming that exact value as invalid for this field), and "SELF"
        (an aegis-ASA-convention-based guess made before this live
        confirmation, never itself tested).

        Body fields beyond name/type/enrollmentType are PROVISIONAL again -
        the only real POST example available in the API Explorer at the time
        of writing was for enrollmentType=PKCS12, not self-signed, so there
        was no self-signed-specific example to copy directly. Added the
        fields from that PKCS12 example that read as general CertEnrollment
        settings rather than PKCS12-credential-specific (everything except
        "pkcs12Content" itself, which is clearly tied to uploading an
        existing cert bundle and has no self-signed equivalent):
        "overridable"/"skipCaFlagCheck"/"validationUsage" copied as-is from
        that example's values, "revocation" deliberately NOT copied as-is -
        set to ignoreRevocation=true instead of configuring CRL/OCSP
        checking, since a self-signed cert has no issuing CA to check
        revocation against (the PKCS12 example's CRL/OCSP block only makes
        sense when there's a real CA chain behind the cert).

        revocation.evaluationPriority="NONE" - CONFIRMED live 2026-12-08 via
        a manual POST through the CDO API Explorer (same body, minus this
        fix): evaluationPriority="CRL" (copied from the PKCS12 example)
        produced a clean HTTP 400 "Evaluation priority should be NONE
        because the certificate revocation list and the online certificate
        status protocol are not enabled." - i.e. evaluationPriority must
        agree with whatever revocation checking is actually turned on
        (none, here), not just be any enum value. Fixed to "NONE" to match.

        certificateParameters.commonName - CONFIRMED REQUIRED live
        2026-12-08: without it, POST failed with "Enter a common name for
        object: <name> because common names are mandatory for
        SelfSignedCertficate enrollment type objects." The field PATH
        itself ("certificateParameters.commonName", not some other nesting)
        was a guess with no schema/example to confirm it against - grounded
        in FMC's own UI wizard calling this step "Certificate Parameters" -
        and that guess was confirmed correct on the first try: a manual POST
        through the CDO API Explorer with this exact body (commonName set
        to the same value as the enrollment's own name) succeeded. Using
        the enrollment *name* as the default commonName here too, matching
        that confirmed-working manual test - a caller wanting a different
        CN (e.g. the FTD's real hostname/FQDN) can't do so yet, since this
        method has no separate parameter for it; revisit if that's ever
        actually needed for a real device rather than this lab's basic
        single-cert-per-device setup.

        This body (enrollmentType + certificateParameters.commonName +
        overridable + skipCaFlagCheck + validationUsage + revocation) is now
        CONFIRMED to successfully create a real self-signed CertEnrollment
        object end-to-end via manual POST - not yet re-run through the
        actual Ansible role/Jenkins pipeline, but the only previously-open
        question (whether a self-signed-specific sub-object is needed at
        all, and if so what it's called) is resolved.
        """
        body = {
            "name": name,
            "type": "CertEnrollment",
            "enrollmentType": "SELF_SIGNED_CERTFICATE",
            "certificateParameters": {
                "commonName": name,
            },
            "overridable": True,
            "skipCaFlagCheck": False,
            "validationUsage": {
                "ipsecClient": True,
                "sslClient": True,
                "sslServer": True,
            },
            "revocation": {
                "ignoreRevocation": True,
                "evaluationPriority": "NONE",
            },
        }
        created = self._post(domain_uid, _CERT_ENROLLMENTS_PATH, body)
        return _object_ref(created)

    def create_pkcs12_cert_enrollment(self, domain_uid: str, name: str) -> dict[str, Any]:
        """Create a PKCS12-type certificate-enrollment object named *name*,
        generating a throwaway self-signed RSA key/cert pair locally and
        uploading it as the PKCS12 bundle.

        PROVISIONAL (2026-12-16) - added because the manual RAVPN runbook's
        documented working certificate path for the "Access and
        Certificate" wizard step is explicitly PKCS12 file upload ("choose
        the + icon to add a new certificate and choose PKCS12 file as the
        type. Select SSL Server for validation usage"), NOT self-signed -
        create_self_signed_cert_enrollment follows a different,
        undocumented path that may require FMC to generate/sign the key
        pair on the device itself as a separate step this service doesn't
        trigger (still unconfirmed - see that method's docstring). PKCS12
        sidesteps that question entirely: the complete key+cert bundle is
        generated here and uploaded as-is, no device-side generation
        needed.

        Field names are guessed - see _PKCS12_CONTENT_FIELD/
        _PKCS12_PASSPHRASE_FIELD's module-level comment. Only
        "pkcs12Content" traces back to a real (if second-hand) API Explorer
        example; "pkcs12Passphrase" is a fresh guess. certificateParameters
        .commonName is deliberately omitted here (unlike the self-signed
        path) since the uploaded cert already carries its own CN and the
        self-signed path's "commonName is mandatory" error explicitly
        named "SelfSignedCertficate enrollment type objects" as the
        reason - whether PKCS12 has the same requirement is unconfirmed.
        CONFIRM this whole body via a manual POST through the cdFMC API
        Explorer before trusting it against a live tenant.
        """
        passphrase = secrets.token_urlsafe(16)
        pkcs12_bytes = _generate_self_signed_pkcs12(common_name=name, passphrase=passphrase)
        body = {
            "name": name,
            "type": "CertEnrollment",
            "enrollmentType": "PKCS12",
            _PKCS12_CONTENT_FIELD: base64.b64encode(pkcs12_bytes).decode("ascii"),
            _PKCS12_PASSPHRASE_FIELD: passphrase,
            "validationUsage": {
                "ipsecClient": False,
                "sslClient": False,
                "sslServer": True,
            },
        }
        created = self._post(domain_uid, _CERT_ENROLLMENTS_PATH, body)
        return _object_ref(created)

    def create_ra_vpn_policy(
        self,
        domain_uid: str,
        *,
        name: str,
        outside_security_zone: dict[str, Any],
        ssl_cert: dict[str, Any],
        group_policies: list[dict[str, Any]],
        anyconnect_images: list[dict[str, Any]] | None = None,
        enable_dtls: bool = True,
    ) -> dict[str, Any]:
        """Create the top-level RA VPN policy container.

        SSL only - IKEv2/IPsec deliberately left unconfigured, matching
        the manual RAVPN runbook's "SSL is all we'll be using" instruction
        for the FTD policy-assignment step.

        PROVISIONAL (see module docstring) - field names/shape taken from
        FMC's documented POST example for policy/ravpns, never confirmed
        with a live POST.
        """
        interface_setting: dict[str, Any] = {
            "accessInterface": outside_security_zone,
            "enableSSL": True,
            "enableIPSecIkev2": False,
            "enableDTLS": enable_dtls,
            "configureInterfaceIDCertificate": False,
        }
        body: dict[str, Any] = {
            "name": name,
            "type": "RAVpn",
            "configureSSL": True,
            "configureIpsec": False,
            "accessInterfaceSettings": {
                "allowConnectionProfileSelection": True,
                "interfaceSettings": [interface_setting],
                "sslIdCertificate": ssl_cert,
            },
            "groupPolicies": group_policies,
        }
        if anyconnect_images:
            body["anyConnectClientImages"] = [
                {
                    "anyconnectImage": image,
                    "operatingSystem": image.get("operatingSystem", "ANY"),
                }
                for image in anyconnect_images
            ]
        return self._post(domain_uid, _RAVPN_POLICIES_PATH, body)

    def create_connection_profile(
        self,
        domain_uid: str,
        container_id: str,
        *,
        name: str,
        group_policy: dict[str, Any],
        authentication_method: str = "AAA_ONLY",
        primary_authentication_server: dict[str, Any] | None = None,
        group_alias: str | None = None,
    ) -> dict[str, Any]:
        """Create a connection profile under an existing RA VPN policy
        container.

        CONFIRMED LIVE 2026-12-09 end-to-end through the real
        ftd_ravpn_configure Ansible role (Jenkins build #55 against
        ftd-ravpn-basic.json): the first live run got past cert enrollment
        and RA VPN policy container creation (both now confirmed working)
        and failed here with "cdFMC API error (HTTP 400) ... Primary
        Authentication Server cannot be null" - authenticationMethod=
        AAA_ONLY always requires SOME authentication source to be
        specified, there is no way to just omit it.

        RETRACTED 2026-12-15: the fix that followed from here (sending
        authenticationMethod="AAA_ONLY" plus useLocalAsPrimaryAuthServer=
        true, with no primaryAuthenticationServer) was marked RESOLVED
        based on a manual POST through the CDO API Explorer returning a
        clean 2xx. That was the wrong signal - a successful *write* isn't
        the same as a valid *deploy* config. Deploying RAVPN-ConnectionProfile
        built this way (via deploy_cdfmc_ftd) failed FMC's deploy-time
        validation with: "Authentication Server is not configured under
        Authentication in Connection Profile (RAVPN-ConnectionProfile) ...
        RA VPN is configured without Authentication Server." FMC's deploy
        compiler does not treat the useLocalAsPrimaryAuthServer flag alone
        as a configured authentication source for authenticationMethod=
        AAA_ONLY - the reference point used to "confirm" the flag
        (DefaultWEBVPNGroup, FMC's auto-created placeholder connection
        profile) was misleading: that profile is never itself deployed, so
        it was never run through this same validation.

        RETRACTED 2026-12-15 (second attempt, "LOCAL" sentinel theory):
        grounded in the FTD/ASA CLI's reserved C(authentication-server-group
        LOCAL) keyword, authenticationMethod was forced to the literal
        string "LOCAL" (no useLocalAsPrimaryAuthServer/
        primaryAuthenticationServer at all) whenever
        primary_authentication_server was omitted. Superseded below before
        ever being run through a live deploy - the FMC wizard UI itself
        settled the question instead.

        RESOLVED 2026-12-16 (grounded in a real wizard-created object, not
        a guess): walked the actual FMC "Remote Access VPN" wizard UI
        end-to-end for a manual-test connection profile with
        "Authentication Method: AAA Only", "Authentication Server: LOCAL",
        "Local Realm: test-realm" selected, then pulled the resulting
        connection profile back out via
        GET policy/ravpns/{id}/connectionprofiles through the cdFMC API
        Explorer. Its real body:
            "authenticationMethod": "AAA_ONLY",
            "useLocalAsPrimaryAuthServer": true,
            "groupPolicy": {...},
        with NO "localRealm"/"authenticationServer"/realm-reference field
        anywhere on the object, despite the wizard requiring "Local Realm"
        to be selected before letting you proceed past that page. So:
        authenticationMethod="AAA_ONLY" + useLocalAsPrimaryAuthServer=true
        is restored below as the no-primary-authentication-server shape -
        this is the EXACT same shape the 2026-12-15 RETRACTED (first)
        attempt already tried and which failed live deploy with
        "Authentication Server is not configured".

        The working theory for why this attempt might succeed where that
        one didn't: the wizard's "Local Realm" requirement is a domain-
        level prerequisite (some Realm object has to exist in the domain,
        regardless of whether anything references it directly from the
        connection profile) rather than a connection-profile field - see
        find_local_realm. NOT YET reconfirmed against a live deploy - if
        the next Jenkins run against ftd-ravpn-basic.json still fails with
        the same "Authentication Server is not configured" error, that
        theory is wrong and this shape needs to be abandoned for something
        else entirely (e.g. primary_authentication_server may need to be
        mandatory, pointing at a Realm object, contradicting the wizard's
        own UI output above - don't assume this docstring's theory is
        correct just because it's the most recent one tried).

        When a caller DOES pass primary_authentication_server (e.g. an
        external RADIUS/LDAP IdentityRealm reference - confirmed as a
        valid field shape via FMC's own documented example, type
        "IdentityRealm" - note that same doc example's "groupPolicy.type"
        was "ASA_Group_Policy", which does NOT match the live FTD-side
        "GroupPolicy" type seen on this tenant's real objects, so that doc
        example is likely a stale/generic/cross-platform snapshot - trust
        live tenant data over it wherever they disagree), *authentication_method*
        is sent as given (default "AAA_ONLY") together with the explicit
        reference - this path is unaffected by either RETRACTED note above,
        since it was never the one that failed deploy.
        """
        path = f"{_RAVPN_POLICIES_PATH}/{container_id}/connectionprofiles"
        body: dict[str, Any] = {
            "name": name,
            "type": "RaVpnConnectionProfile",
            "authenticationMethod": authentication_method,
            "groupPolicy": group_policy,
        }
        if primary_authentication_server is None:
            body["useLocalAsPrimaryAuthServer"] = True
        else:
            body["primaryAuthenticationServer"] = primary_authentication_server
        if group_alias:
            body["groupAlias"] = [{"aliasName": group_alias, "enabled": True}]
        return self._post(domain_uid, path, body)

    # ------------------------------------------------------------------
    # Device-level prerequisites, PROVISIONAL (2026-12-15/16) - added in
    # response to deploy-time validation errors seen on a real Jenkins
    # deploy run, not yet re-verified against a live deploy themselves:
    #   - "Trustpoint not enrolled": creating the CertEnrollment object
    #     (object/certenrollments) and referencing it on the RA VPN policy
    #     (accessInterfaceSettings.sslIdCertificate) does not, by itself,
    #     generate/install an actual trustpoint on any device - that needs
    #     its own explicit action, see enroll_certificate_on_device.
    #   - "Device does not have Secure Client License": unrelated to the RA
    #     VPN policy objects entirely, a device-level smart-license
    #     entitlement that has to be present before RAVPN can deploy.
    #
    # The endpoint for the first one went through two wrong guesses before
    # landing here: devices/devicerecords/{id}/certificates (never
    # existed) and devices/devicerecords/{id}/certenrollments
    # (certenrollments only exists under object/ - confirmed by a live GET
    # showing CertEnrollment objects carry no device-association field at
    # all). devices/operational/managecertificates is the real resource.
    # ------------------------------------------------------------------

    def get_device_record(self, domain_uid: str, device_id: str) -> dict[str, Any]:
        """Return the full devicerecord body for *device_id*."""
        return self._get(domain_uid, f"{_DEVICE_RECORDS_PATH}/{device_id}")

    def enroll_certificate_on_device(
        self, domain_uid: str, device_id: str, cert_ref: dict[str, Any]
    ) -> dict[str, Any]:
        """Enroll *cert_ref* (an existing CertEnrollment object reference)
        on *device_id*, via the devices/operational/managecertificates
        action resource.

        CONFIRMED (2026-12-16, reported directly) - both the path and this
        request body shape. The body is keyed by an "action" discriminator
        ("ENROLL") plus a deviceCertificates list, one entry per device,
        each carrying its own certificates list of {certificate: {id,
        type}} references - a different, stricter shape from this file's
        other "attach an object to a device" calls (e.g.
        assign_ra_vpn_policy_to_device's {id, name, type} targets), so it
        wasn't guessable from that pattern alone: the confirmed example
        only carries id/type on the nested certificate object, no "name",
        so that field is dropped here rather than forwarding cert_ref
        as-is. Response shape (synchronous vs. an async
        CdoTransaction/task like deploy_cdfmc_ftd) is still unconfirmed -
        this assumes synchronous for now.

        Not idempotent against repeat calls - there is no known GET for
        this resource to check existing enrollment state first (unlike
        every other find_*/create_* pair in this service), so callers
        should only invoke this once per device/cert pair (e.g. only when
        first creating the RA VPN policy, not on every module run).
        """
        body = {
            "action": "ENROLL",
            "deviceCertificates": [
                {
                    "deviceId": device_id,
                    "certificates": [
                        {"certificate": {"id": cert_ref.get("id"), "type": cert_ref.get("type")}}
                    ],
                }
            ],
        }
        return self._post(domain_uid, _MANAGE_CERTIFICATES_PATH, body)

    def assign_secure_client_license(self, domain_uid: str, device_id: str) -> dict[str, Any]:
        """Add the Secure Client smart-license entitlement to *device_id*'s
        devicerecord - idempotent: no-ops (returns the devicerecord
        unchanged) if the cap is already present.

        RA VPN deploy requires this cap regardless of how the RA VPN
        policy/connection-profile objects themselves are configured - it's
        a device-level license assignment, not an RA VPN policy setting.
        """
        device = self.get_device_record(domain_uid, device_id)
        caps = list(device.get("license_caps") or [])
        if _SECURE_CLIENT_LICENSE_CAP in caps:
            return device
        writable = {k: v for k, v in device.items() if k not in ("metadata", "links")}
        writable["license_caps"] = caps + [_SECURE_CLIENT_LICENSE_CAP]
        return self._put(domain_uid, f"{_DEVICE_RECORDS_PATH}/{device_id}", writable)

    # ------------------------------------------------------------------
    # Device assignment - PROVISIONAL for RA VPN (see _POLICY_ASSIGNMENTS_PATH
    # comment above), never exercised live as of 2026-12-10. Creating the
    # policy/connection-profile objects above does NOT make RAVPN live on a
    # device by itself - this assignment step is required too, then a
    # deploy_cdfmc_ftd call (reuse the existing Ansible module, same as
    # ftd_onboard/ftd_s2s_vpn's own deploy tasks) to actually push it.
    # ------------------------------------------------------------------

    def find_policy_assignment(self, domain_uid: str, policy_id: str) -> dict[str, Any] | None:
        """Return the existing PolicyAssignment object for *policy_id*, or
        None if this policy has never been assigned to any device yet.

        FMC's assignment/policyassignments collection does not reliably
        support server-side filtering by policy id (same caveat already
        documented in cdfmc_platform_settings_policy_service.py for the
        platform-settings case) - filter client-side instead.
        """
        for item in self._list(domain_uid, _POLICY_ASSIGNMENTS_PATH):
            if item.get("policy", {}).get("id") == policy_id:
                return item
        return None

    def assign_ra_vpn_policy_to_device(
        self, domain_uid: str, policy_ref: dict[str, Any], device_id: str, device_name: str
    ) -> dict[str, Any]:
        """Assign an RA VPN policy container to a device via FMC's generic
        policy-assignment contract - idempotent: creates a new
        PolicyAssignment if this policy has never been assigned anywhere,
        appends *device_id* to the existing assignment's targets if the
        policy is already assigned elsewhere but not to this device, or
        no-ops (returns the existing assignment as-is) if this device is
        already a target.

        *policy_ref* must have at least {id, type} - type is expected to be
        "RAVpn" (the real type value FMC returns on the policy container
        itself, confirmed live via create_ra_vpn_policy's own response -
        not a guess, unlike the rest of this method's shape).

        Two iterations needed live before this worked (2026-12-11):
        1. First attempt sent no top-level "name" on the PolicyAssignment
           body itself - got HTTP 400 "Node name is empty, too long, or too
           short: n.a." ("n.a." is FMC's own placeholder for a missing
           value). Added a top-level "name" (derived from policy_ref) -
           did NOT fix it, same exact error came back.
        2. That ruled out the assignment object's own name as the cause -
           the real problem was the "targets" entry: every other FMC object
           reference in this service (policy, sslIdCertificate,
           groupPolicies) is a {id, name, type} triple, but targets only
           had {id, type} - missing "name" for the device itself. Added
           device_name here to match. NOT YET RECONFIRMED live after this
           second fix - if "Node name" still complains, the top-level name
           may ALSO still be needed (both fixes stacked), not an
           either/or - don't assume removing the top-level name again
           is safe without checking.
        """
        existing = self.find_policy_assignment(domain_uid, policy_ref["id"])
        if existing is None:
            body = {
                "name": f"{policy_ref.get('name', 'RAVPN')}-DeviceAssignment",
                "type": "PolicyAssignment",
                "policy": {"id": policy_ref["id"], "type": policy_ref.get("type", "RAVpn")},
                "targets": [{"id": device_id, "name": device_name, "type": "Device"}],
            }
            return self._post(domain_uid, _POLICY_ASSIGNMENTS_PATH, body)

        targets = existing.get("targets", [])
        if any(t.get("id") == device_id for t in targets):
            return existing

        updated = dict(existing)
        updated.pop("metadata", None)
        updated.pop("links", None)
        updated["targets"] = targets + [{"id": device_id, "name": device_name, "type": "Device"}]
        assignment_id = updated["id"]
        return self._put(domain_uid, f"{_POLICY_ASSIGNMENTS_PATH}/{assignment_id}", updated)

    # ------------------------------------------------------------------
    # HTTP helpers (raw urllib - no SDK wrapper for these endpoints,
    # same approach as FtdCommandLineService)
    # ------------------------------------------------------------------

    def _list(self, domain_uid: str, path: str) -> list[dict[str, Any]]:
        body = self._get(domain_uid, path)
        return list(body.get("items") or [])

    def _get(self, domain_uid: str, path: str) -> dict[str, Any]:
        url = self._build_url(domain_uid, path)
        return self._http_request(url=url, method="GET")

    def _post(self, domain_uid: str, path: str, body: dict[str, Any]) -> dict[str, Any]:
        url = self._build_url(domain_uid, path)
        return self._http_request(url=url, method="POST", data=json.dumps(body).encode())

    def _put(self, domain_uid: str, path: str, body: dict[str, Any]) -> dict[str, Any]:
        url = self._build_url(domain_uid, path)
        return self._http_request(url=url, method="PUT", data=json.dumps(body).encode())

    def _build_url(self, domain_uid: str, path: str) -> str:
        return f"{self._base_url}{_CDFMC_PROXY_PREFIX}/{domain_uid}/{path}"

    def _http_request(
        self,
        *,
        url: str,
        method: str = "GET",
        data: bytes | None = None,
    ) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, context=self._ssl_ctx, timeout=60) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            error_body = exc.read().decode(errors="replace")
            detail = _extract_error_detail(error_body)
            raise RuntimeError(
                f"cdFMC API error (HTTP {exc.code}) on {method} {url}: {detail}"
            ) from exc
        if not raw:
            return {}
        return dict(json.loads(raw))


def _generate_self_signed_pkcs12(*, common_name: str, passphrase: str) -> bytes:
    """Generate a throwaway self-signed RSA key/cert pair and bundle it as
    PKCS12 bytes, for uploading as a CertEnrollment's PKCS12 content.

    Local generation only - this does not need to match anything FMC
    already has, since both the bundle and *passphrase* are uploaded
    together in the same request (see create_pkcs12_cert_enrollment).
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=825))
        .sign(key, hashes.SHA256())
    )
    return serialize_key_and_certificates(
        name=common_name.encode("utf-8"),
        key=key,
        cert=cert,
        cas=None,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    )


def _object_ref(item: dict[str, Any]) -> dict[str, Any]:
    """Reduce a full FMC object body to the {id, name, type} reference
    shape other FMC objects expect when pointing at it."""
    return {"id": item.get("id"), "name": item.get("name"), "type": item.get("type")}


def _extract_error_detail(body: str) -> str:
    """Pull a human-readable message from a cdFMC JSON error response."""
    try:
        data = json.loads(body)
        messages = data.get("error", {}).get("messages", [])
        if messages:
            return str(messages[0].get("description", body))
    except (json.JSONDecodeError, AttributeError, IndexError):
        pass
    return body[:500] if body else "No details available"
