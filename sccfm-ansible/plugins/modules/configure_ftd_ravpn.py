# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

DOCUMENTATION = r"""
---
module: configure_ftd_ravpn
short_description: Configure an RA VPN policy and connection profile on a cdFMC-managed FTD
description:
  - Creates (idempotently) an RA VPN policy container and a connection
    profile on a cdFMC-managed FTD's FMC domain, via CDO's generic cdFMC
    REST proxy - there is no dedicated SCC Firewall Manager SDK binding
    for these FMC objects, so this module calls the proxy's native FMC
    paths directly (same proxy C(cisco.sccfm.execute_ftd_cli) uses for
    CLI commands).
  - SSL only - IKEv2/IPsec are deliberately left unconfigured, matching
    the "SSL is all we'll be using" guidance in the manual RAVPN
    onboarding runbook for FTD.
  - If C(cert_name) does not already exist as a certificate enrollment
    object, a new one is created automatically as a PKCS12 upload (a
    throwaway self-signed RSA key/cert pair generated locally and bundled
    as PKCS12) - matching the manual RAVPN onboarding runbook's documented
    certificate step, which uses PKCS12 file upload rather than FMC's own
    self-signed enrollment type.
  - If C(group_policy_name) is omitted, FMC's built-in C(DfltGrpPolicy) is
    referenced - this module does not create custom group policies.
  - Also enrolls C(cert_name)'s trustpoint on C(device_name) and assigns
    the C(VPNOnly) Secure Client smart-license capability to it, both
    idempotently - a real deploy failed with "Trustpoint not enrolled" and
    "Device does not have Secure Client License" even though the policy
    objects themselves were created successfully, since defining an object
    in FMC is not the same as attaching it to a device.
  - Also assigns the RA VPN policy container to C(device_name) via FMC's
    generic policy-assignment contract, idempotently (safe to re-run; a
    device already assigned is left alone). Does NOT deploy the change -
    call C(cisco.sccfm.deploy_cdfmc_ftd) afterward (same module
    C(ftd_onboard)/C(ftd_s2s_vpn) already use) to actually push it to the
    device.
  - B(Provisional) - the exact request bodies for the write operations
    (creating the policy container, the connection profile, the
    self-signed certificate, the device assignment, the device
    certificate-enrollment association, and the Secure Client license
    capability) were derived from FMC's own REST API documentation,
    sibling-feature conventions, and (for the connection profile's
    authentication method and the two device-level prerequisites) a real
    deploy-time error report - none of those three have been re-verified
    against a live deploy yet. See
    cisco_sccfm_core.services.inventory.ftd_ravpn_service docstrings for
    the full confirmed/provisional history.
options:
  name:
    description: Name of the RA VPN policy container.
    required: true
    type: str
  device_name:
    description: Name of the already-onboarded cdFMC-managed FTD to assign this RA VPN policy to.
    required: true
    type: str
  connection_profile_name:
    description: Name of the connection profile to create under the policy.
    required: true
    type: str
  outside_security_zone:
    description:
      - Name of the existing FMC security zone the RA VPN policy should
        terminate on (e.g. the outside-facing zone).
    required: true
    type: str
  cert_name:
    description:
      - Name of the certificate-enrollment object to use as the RA VPN's
        SSL server identity certificate.
      - Created automatically as a PKCS12-uploaded certificate (a
        locally-generated self-signed key/cert pair) if an enrollment
        object with this name doesn't already exist.
    required: true
    type: str
  group_policy_name:
    description:
      - Name of an existing FMC group policy object to reference.
      - Not created by this module - must already exist. FMC's built-in
        default is used if omitted.
    required: false
    type: str
    default: DfltGrpPolicy
  anyconnect_image_name:
    description:
      - Name of an existing AnyConnect/Secure Client package object to
        attach to the RA VPN policy.
      - If omitted, the first available package object on the FMC domain
        is used. Fails if none exist.
    required: false
    type: str
  authentication_method:
    description:
      - FMC C(authenticationMethod) value for the connection profile.
      - This module does not yet expose a way to reference an external
        AAA server, so the connection profile is always created with
        C(useLocalAsPrimaryAuthServer) set instead of a primary
        authentication server - kept for forward compatibility once an
        AAA-server option is added.
    required: false
    type: str
    default: AAA_ONLY
  group_alias:
    description:
      - Group alias name presented to connecting clients for this
        connection profile.
    required: false
    type: str
  enable_dtls:
    description: Whether to enable DTLS on the outside interface binding.
    required: false
    type: bool
    default: true
  profile:
    description: Named SCCFM profile configured by C(sccfm-cli configure).
    required: false
    type: str
    default: default
  config_path:
    description: Optional path to the canonical SCCFM profile configuration file.
    required: false
    type: path
author:
  - Cisco SCCFM Team (@CiscoDevNet)
"""

EXAMPLES = r"""
# Example 1: Minimal RAVPN setup using the default group policy
- name: Configure RA VPN on the lab FTD
  cisco.sccfm.configure_ftd_ravpn:
    name: "RAVPN-Policy"
    connection_profile_name: "RAVPN-ConnectionProfile"
    outside_security_zone: "Outside-Zone"
    cert_name: "RAVPN-SelfSigned-Cert"
    device_name: "ftd-ravpn"
    profile: default

# Example 2: Pin a specific AnyConnect package and group alias
- name: Configure RA VPN with an explicit package
  cisco.sccfm.configure_ftd_ravpn:
    name: "RAVPN-Policy"
    connection_profile_name: "RAVPN-ConnectionProfile"
    outside_security_zone: "Outside-Zone"
    cert_name: "RAVPN-SelfSigned-Cert"
    anyconnect_image_name: "AnyConnect-Linux64-5.1.16.194"
    group_alias: "Employee-Tunnel"

# Example 3: Using module_defaults (recommended)
- name: Configure RA VPN
  hosts: localhost
  gather_facts: false
  module_defaults:
    group/cisco.sccfm.all:
      profile: default
  tasks:
    - name: Configure RA VPN on the lab FTD
      cisco.sccfm.configure_ftd_ravpn:
        name: "RAVPN-Policy"
        connection_profile_name: "RAVPN-ConnectionProfile"
        outside_security_zone: "Outside-Zone"
        cert_name: "RAVPN-SelfSigned-Cert"
"""

RETURN = r"""
domain_uid:
  description: The cdFMC domain UUID the policy was created in.
  returned: success
  type: str
ra_vpn_policy:
  description: The RA VPN policy container object (created or pre-existing).
  returned: success
  type: dict
connection_profile:
  description: The connection profile object (created or pre-existing).
  returned: success
  type: dict
policy_assignment:
  description: The PolicyAssignment object linking the RA VPN policy to device_name
    (created or pre-existing).
  returned: success
  type: dict
certificate_enrolled:
  description: Whether cert_name's trustpoint was (already, or newly) enrolled on device_name.
  returned: success
  type: bool
secure_client_license_assigned:
  description: Whether device_name (already, or newly) has the Secure Client license capability.
  returned: success
  type: bool
"""


from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ..module_utils.dependencies import record_import_error

try:
    from scc_firewall_manager_sdk import ApiException

    from cisco_sccfm_core import SccApiError
    from cisco_sccfm_core.services.inventory.ftd_ravpn_service import (
        DEFAULT_GROUP_POLICY_NAME,
        FtdRaVpnNotFoundError,
        FtdRaVpnService,
    )
except ImportError as exc:
    record_import_error(exc)
    ApiException = RuntimeError
    FtdRaVpnNotFoundError = LookupError
    DEFAULT_GROUP_POLICY_NAME = "DfltGrpPolicy"


from ..module_utils.config import Config, base_argument_spec, create_config


def build_argument_spec() -> dict[str, dict[str, Any]]:
    return {
        "name": {"type": "str", "required": True},
        "connection_profile_name": {"type": "str", "required": True},
        "outside_security_zone": {"type": "str", "required": True},
        "cert_name": {"type": "str", "required": True},
        "device_name": {"type": "str", "required": True},
        "group_policy_name": {
            "type": "str",
            "required": False,
            "default": DEFAULT_GROUP_POLICY_NAME,
        },
        "anyconnect_image_name": {"type": "str", "required": False},
        "authentication_method": {"type": "str", "required": False, "default": "AAA_ONLY"},
        "group_alias": {"type": "str", "required": False},
        "enable_dtls": {"type": "bool", "required": False, "default": True},
        **base_argument_spec(),
    }


def run_module() -> None:
    module = AnsibleModule(argument_spec=build_argument_spec(), supports_check_mode=True)
    config: Config = create_config(module)

    policy_name: str = module.params["name"]
    connection_profile_name: str = module.params["connection_profile_name"]
    outside_security_zone: str = module.params["outside_security_zone"]
    cert_name: str = module.params["cert_name"]
    device_name: str = module.params["device_name"]
    group_policy_name: str = module.params["group_policy_name"]
    anyconnect_image_name: str | None = module.params.get("anyconnect_image_name")
    authentication_method: str = module.params["authentication_method"]
    group_alias: str | None = module.params.get("group_alias")
    enable_dtls: bool = module.params["enable_dtls"]

    stage = "resolving cdFMC domain"
    try:
        service = FtdRaVpnService(config=config)
        domain_uid = service.get_cdfmc_domain_uid()
        changed = False

        stage = "resolving the target device id"
        device_id = service.get_fmc_device_id(domain_uid, device_name)

        stage = "checking the Secure Client license on the device"
        device_record = service.get_device_record(domain_uid, device_id)
        license_already_assigned = "VPNOnly" in (device_record.get("license_caps") or [])
        if not license_already_assigned:
            if module.check_mode:
                module.exit_json(
                    changed=True,
                    msg=f"Would assign the Secure Client license to device '{device_name}'.",
                    domain_uid=domain_uid,
                    ra_vpn_policy={},
                    connection_profile={},
                    policy_assignment={},
                    certificate_enrolled=False,
                    secure_client_license_assigned=False,
                )
            stage = "assigning the Secure Client license to the device"
            service.assign_secure_client_license(domain_uid, device_id)
            changed = True

        stage = "looking up the RA VPN policy container"
        policy = service.find_ra_vpn_policy(domain_uid, policy_name)

        if policy is None:
            stage = "resolving referenced FMC objects (group policy, security zone, certificate)"
            group_policy_ref = service.find_group_policy(domain_uid, group_policy_name)
            security_zone_ref = service.find_security_zone(domain_uid, outside_security_zone)
            cert_ref = service.find_cert_enrollment(domain_uid, cert_name)
            anyconnect_image_ref = None
            if anyconnect_image_name:
                anyconnect_image_ref = service.find_anyconnect_image(
                    domain_uid, anyconnect_image_name
                )

            if module.check_mode:
                module.exit_json(
                    changed=True,
                    msg=(
                        f"Would create RA VPN policy '{policy_name}' and connection "
                        f"profile '{connection_profile_name}'."
                    ),
                    domain_uid=domain_uid,
                    ra_vpn_policy={},
                    connection_profile={},
                    policy_assignment={},
                    certificate_enrolled=False,
                    secure_client_license_assigned=True,
                )

            if cert_ref is None:
                stage = "creating PKCS12 certificate enrollment"
                cert_ref = service.create_pkcs12_cert_enrollment(domain_uid, cert_name)

            stage = "creating the RA VPN policy container"
            policy = service.create_ra_vpn_policy(
                domain_uid,
                name=policy_name,
                outside_security_zone=security_zone_ref,
                ssl_cert=cert_ref,
                group_policies=[group_policy_ref],
                anyconnect_images=[anyconnect_image_ref] if anyconnect_image_ref else None,
                enable_dtls=enable_dtls,
            )
            changed = True
        else:
            stage = "resolving the group policy reference"
            group_policy_ref = service.find_group_policy(domain_uid, group_policy_name)
            stage = "resolving the certificate enrollment reference"
            cert_ref = service.find_cert_enrollment(domain_uid, cert_name)
            if cert_ref is None:
                raise FtdRaVpnNotFoundError(
                    f"Certificate enrollment '{cert_name}' referenced by existing RA VPN "
                    f"policy '{policy_name}' no longer exists."
                )

        stage = "checking whether the trustpoint is enrolled on the device"
        cert_already_enrolled = (
            service.find_device_certificate(domain_uid, device_id, cert_ref["id"]) is not None
        )
        if not cert_already_enrolled:
            if module.check_mode:
                module.exit_json(
                    changed=True,
                    msg=f"Would enroll trustpoint '{cert_name}' on device '{device_name}'.",
                    domain_uid=domain_uid,
                    ra_vpn_policy=policy,
                    connection_profile={},
                    policy_assignment={},
                    certificate_enrolled=False,
                    secure_client_license_assigned=True,
                )
            stage = "enrolling the trustpoint certificate on the device"
            service.enroll_certificate_on_device(domain_uid, device_id, cert_ref)
            changed = True

        stage = "looking up the connection profile"
        profile = service.find_connection_profile(domain_uid, policy["id"], connection_profile_name)

        if profile is None:
            if module.check_mode:
                module.exit_json(
                    changed=True,
                    msg=f"Would create connection profile '{connection_profile_name}'.",
                    domain_uid=domain_uid,
                    ra_vpn_policy=policy,
                    connection_profile={},
                    policy_assignment={},
                    certificate_enrolled=True,
                    secure_client_license_assigned=True,
                )
            stage = "creating the connection profile"
            profile = service.create_connection_profile(
                domain_uid,
                policy["id"],
                name=connection_profile_name,
                group_policy=group_policy_ref,
                authentication_method=authentication_method,
                group_alias=group_alias,
            )
            changed = True

        stage = "checking the existing policy assignment"
        existing_assignment = service.find_policy_assignment(domain_uid, policy["id"])
        already_assigned = existing_assignment is not None and any(
            t.get("id") == device_id for t in existing_assignment.get("targets", [])
        )

        if module.check_mode and not already_assigned:
            module.exit_json(
                changed=True,
                msg=f"Would assign RA VPN policy '{policy_name}' to device '{device_name}'.",
                domain_uid=domain_uid,
                ra_vpn_policy=policy,
                connection_profile=profile,
                policy_assignment={},
                certificate_enrolled=True,
                secure_client_license_assigned=True,
            )

        stage = "assigning the RA VPN policy to the device"
        assignment = service.assign_ra_vpn_policy_to_device(
            domain_uid, policy, device_id, device_name
        )
        if not already_assigned:
            changed = True

        module.exit_json(
            changed=changed,
            msg=(
                f"RA VPN policy '{policy_name}', connection profile "
                f"'{connection_profile_name}', and device assignment to "
                f"'{device_name}' are configured."
            ),
            domain_uid=domain_uid,
            ra_vpn_policy=policy,
            connection_profile=profile,
            policy_assignment=assignment,
            certificate_enrolled=True,
            secure_client_license_assigned=True,
        )

    except FtdRaVpnNotFoundError as e:
        module.fail_json(msg=f"[while {stage}] {e}")
    except ApiException as e:
        error = SccApiError.from_exception(e)
        error_dict = error.to_dict()
        error_dict["msg"] = f"[while {stage}] {error_dict.get('msg', '')}"
        module.fail_json(**error_dict)
    except (ValueError, RuntimeError) as e:
        module.fail_json(msg=f"[while {stage}] {e}")
    except Exception as e:
        module.fail_json(msg=f"[while {stage}] Unexpected error: {e}")


def main() -> None:
    run_module()


if __name__ == "__main__":
    main()
