# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

DOCUMENTATION = r"""
---
module: create_security_zone
short_description: Create a security zone on a cdFMC domain
description:
  - Create a security zone object on cloud-delivered FMC.
  - Idempotent — if a zone with the same name already exists it is returned unchanged.
options:
  domain_uid:
    description: >-
      cdFMC domain UID. Obtain this from C(fmc_domain_uid) returned by C(list_managers).
    required: true
    type: str
  name:
    description: Name of the security zone.
    required: true
    type: str
  interface_mode:
    description: Interface mode for the zone.
    required: false
    type: str
    default: ROUTED
    choices: [ROUTED, INLINE, PASSIVE, TAP, ERSPAN]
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
- name: Create inside security zone
  cisco.sccfm.create_security_zone:
    domain_uid: "{{ cdfmc_domain_uid }}"
    name: "inside-zone"
    interface_mode: ROUTED
    profile: default
  register: inside_zone_result

- name: Use the zone UID when configuring an interface
  cisco.sccfm.configure_ftd_interface:
    domain_uid: "{{ cdfmc_domain_uid }}"
    device_name: "vftd-a"
    interface_name: "GigabitEthernet0/1"
    nameif: "inside"
    ip_address: "11.11.11.10"
    netmask: "255.255.255.0"
    security_zone_uid: "{{ inside_zone_result.security_zone.id }}"

- name: Create security zone using shared authentication defaults
  hosts: localhost
  gather_facts: false
  module_defaults:
    group/cisco.sccfm.all:
      profile: default
  tasks:
    - name: Create the zone
      cisco.sccfm.create_security_zone:
        domain_uid: "{{ cdfmc_domain_uid }}"
        name: "inside-zone"
        interface_mode: ROUTED
"""

RETURN = r"""
security_zone:
  description: The created or existing security zone.
  returned: success
  type: dict
  contains:
    id:
      description: Unique identifier of the security zone in cdFMC.
      type: str
    name:
      description: Name of the security zone.
      type: str
    interface_mode:
      description: Interface mode of the zone.
      type: str
changed:
  description: True if the zone was newly created, False if it already existed.
  returned: always
  type: bool
"""

from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ..module_utils.dependencies import record_import_error

try:
    from scc_firewall_manager_sdk import ApiException

    from cisco_sccfm_core.errors import SccApiError
    from cisco_sccfm_core.services.inventory.ftd_security_zone_service import (
        FtdSecurityZoneService,
    )
except ImportError as exc:
    record_import_error(exc)
    ApiException = RuntimeError

from ..module_utils.config import base_argument_spec, create_config


def build_argument_spec() -> dict[str, dict[str, Any]]:
    return {
        "domain_uid": {"type": "str", "required": True},
        "name": {"type": "str", "required": True},
        "interface_mode": {
            "type": "str",
            "required": False,
            "default": "ROUTED",
            "choices": ["ROUTED", "INLINE", "PASSIVE", "TAP", "ERSPAN"],
        },
        **base_argument_spec(),
    }


def run_module() -> None:
    module = AnsibleModule(
        argument_spec=build_argument_spec(),
        supports_check_mode=True,
    )

    config = create_config(module)
    domain_uid: str = module.params["domain_uid"]
    name: str = module.params["name"]
    interface_mode: str = module.params["interface_mode"]

    try:
        service = FtdSecurityZoneService(config=config)
        existing = service.find_security_zone_by_name(domain_uid, name)

        if existing is not None:
            if existing.interface_mode != interface_mode:
                module.fail_json(
                    msg=(
                        f"Security zone '{name}' already exists with interface_mode "
                        f"'{existing.interface_mode}', which does not match the requested "
                        f"'{interface_mode}'. This module does not change an existing "
                        f"zone's interface_mode."
                    )
                )
                return
            module.exit_json(
                changed=False,
                msg=f"Security zone '{name}' already exists",
                security_zone={
                    "id": existing.id,
                    "name": existing.name,
                    "interface_mode": existing.interface_mode,
                },
            )
            return

        if module.check_mode:
            module.exit_json(
                changed=True,
                msg=f"Would create security zone '{name}'",
                security_zone={"id": None, "name": name, "interface_mode": interface_mode},
            )
            return

        zone = service.create_security_zone(  # type: ignore[arg-type]
            domain_uid, name, interface_mode
        )
        module.exit_json(
            changed=True,
            msg=f"Successfully created security zone '{name}'",
            security_zone={"id": zone.id, "name": zone.name, "interface_mode": zone.interface_mode},
        )
    except ApiException as e:
        module.fail_json(**SccApiError.from_exception(e).to_dict())
    except Exception as e:
        module.fail_json(msg=f"Failed to create security zone: {str(e)}")


def main() -> None:
    run_module()


if __name__ == "__main__":
    main()
