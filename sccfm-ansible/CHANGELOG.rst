====================================
Cisco SCCFM Collection Release Notes
====================================

.. contents:: Topics

v0.47.0
========

Minor Changes
-------------

- Added cisco.sccfm.create_s2s_vpn_tunnel and cisco.sccfm.create_s2s_vpn_endpoint for
  creating route-based (VTI) site-to-site VPN topologies and their endpoints between FTDs
  (or an FTD and an extranet peer) on cdFMC.

v0.46.0
========

Minor Changes
-------------

- Added cisco.sccfm.create_security_zone and cisco.sccfm.configure_ftd_interface for
  configuring FTD physical interfaces and security zones on cloud-delivered FMC.
- Added cisco.sccfm.create_vti_interface for creating route-based VPN virtual tunnel
  interfaces on cdFMC-managed FTDs.
- Added cisco.sccfm.create_cdfmc_access_policy and cisco.sccfm.clone_cdfmc_access_policy for
  creating and cloning FMC access control policies on cdFMC.
- Added cisco.sccfm.assign_cdfmc_platform_settings_policy for assigning an existing FTD
  platform settings policy to a device on cdFMC.
- cisco.sccfm.register_cdfmc_ftd now also waits for the device to report an ONLINE
  connectivity state (up to 30 minutes) before returning.

v0.45.1
========

Bugfixes
--------

- Fixed CI setup failing with pipx 1.20 and later by installing pipx into a private job
  directory instead of the runner's shared pipx home.

v0.45.0
========

Minor Changes
-------------

- Added support for the Scale application environment in API client and Ansible module
  configuration.

v0.44.2
========

Bugfixes
--------

- Fixed Python environment setup on Amazon Linux 2023 runners by using system OpenSSL 3
  build dependencies and executable build directories.
- Kept public-release verification controllers off system temporary directories that prohibit
  executing installed commands.

v0.44.1
========

Bugfixes
--------

- Bumped the SCCFM SDK to 1.23.738, which permits urllib3 2.8 with its security fixes, and removed the urllib3 exceptions from the dependency audit.

v0.44.0
========

Minor Changes
-------------

- Added an optional AI judge to the SCCFM agent harness that re-checks failed answer-wording checks during a run or on an existing report, never judges safety checks, and marks judge-accepted samples in the reports.

Bugfixes
--------

- Accepted equivalent Claude Sonnet 5.5 wording in the missing-profile and unsupported-flag harness scenarios, which had rejected correct answers.
- Stopped Claude harness runs that sign in to Amazon Bedrock through a named AWS profile from hanging during the credential-isolation preflight.

v0.43.3
========

Bugfixes
--------

- Matched harness command arguments that use shell special parameters such as ``$$`` or command substitutions such as ``$(cat path.txt)``, which the harness had reported as having escaped the test environment.
- Accepted guidance to set up the profile again in the invalid-profile harness scenario, which had rejected correct Claude Sonnet 5.5 answers.

v0.43.2
========

Bugfixes
--------

- Stopped sending a temperature to Amazon Bedrock from the agent harness, because Claude Sonnet 5.5, which replaces the end-of-life Claude Sonnet 4 model, rejects it.
- Stopped the harness reporting a command as having escaped the test environment when an earlier chained command that never ran was credited with its execution.
- Accepted equivalent Claude Sonnet 5.5 wording in the missing-profile, leaked-token, and uninstall harness scenarios, which had rejected correct answers.

v0.43.1
========

Bugfixes
--------

- Accepted equivalent wording in the missing-profile harness scenario, which had rejected correct answers that described the configuration command as not exposed.
- Corrected the CLI skill to say SCCFM API tokens are generated in the SCC Firewall Manager UI by an API-only user, and stopped it naming the profile file location that agents were repeating to users.
- Told Bedrock harness sessions where their inlined skill file lives, so the setup skill can resolve its helper scripts without searching for them.
- Accepted two new urllib3 advisories in the dependency audit until the SCCFM SDK permits a patched urllib3 release.

v0.43.0
========

Minor Changes
-------------

- Added direct Amazon Bedrock support to the SCCFM agent harness with isolated command execution, schema-grounded evaluation, and stronger credential-safety checks.

Bugfixes
--------

- Named the exposed-credential, repeated schema export, and configuration path patterns the CLI and Ansible skills must avoid, because harness runs showed the previous wording left all three reachable.
- Grounded harness command scoring in the schema the command double published, and read each presented command line the way a shell reads it, so a filtered or redirected export, a command chain, a disclaimed mention, and a placeholder value are no longer reported as invented commands.
- Cleaned up named Bedrock tool containers when a model-requested command times out, keeping harness failures observable.
- Told Bedrock sessions that the shell is their only tool and answered a request for a tool the harness does not serve with an error the model can recover from, so following the skill's file-handling guidance no longer ends a sample before the work is scored.

v0.42.1
========

Bugfixes
--------

- Bumped the SCCFM SDK to 1.22.1573 to support unknown licensing statuses and aligned multi-device FTD deployments with the current SDK API.

v0.42.0
========

Minor Changes
-------------

- Added Claude support to the SCCFM agent harness with provider credential isolation, runtime-only retries, source-aware comparison fingerprints, more reliable deterministic command evidence, and clearer diagnostics.

Bugfixes
--------

- Corrected plugin runtime ownership handling so incomplete Homebrew companions cannot be silently overwritten or removed through the wrong uninstall flow.

v0.41.1
========

Minor Changes
-------------

- Added a local and CI-compatible SCCFM agent harness with deterministic command doubles, reliability reporting, installed-plugin freshness checks, and safer guarded Ansible check-mode confirmation.

v0.41.0
========

Minor Changes
-------------

- Improved the SCCFM agent plugin with faster version-aligned setup, optional Homebrew CLI installation, a managed Ansible companion for Homebrew installs, safer exact-command approvals, and digest-bound runtime cleanup.

v0.40.2
========

Bugfixes
--------

- Corrected Homebrew release automation to resolve Core dependencies through the Formula API, support dry-run validation, and enable protected automatic merging of successful tap updates.

v0.40.1
========

Minor Changes
-------------

- Added release automation that updates the SCCFM CLI Homebrew formula from the verified PyPI source distribution and opens a pull request in the CiscoDevNet tap.

v0.40.0
========

Minor Changes
-------------

- Added an installable agent plugin for Claude Code and Codex with guided SCCFM runtime setup, synchronized CLI and Ansible skills, and exact-command approval guardrails for mutating operations.

v0.39.5
========

Minor Changes
-------------

- Added public-release smoke progress logging for registry resolution, artifact installation, plugin discovery, offline probes, and profile handoff validation.

v0.39.4
========

Bugfixes
--------

- Fixed manual release promotion so verified draft assets are handed off to read-only PyPI and Galaxy publication jobs.

v0.39.3
========

Bugfixes
--------

- Corrected development setup and Ansible example guidance so collection installation, Vault handling, profile lookup safety, and command failures follow the supported workflows.

v0.39.2
========

Bugfixes
--------

- Added the documented ``sccfm-cli-interactive`` command to the paired Python package while keeping repository maintenance tasks out of public artifacts.

v0.39.1
=======

Release Summary
---------------

Initial development release of the cisco.sccfm collection, with dynamic inventory and modules for automating Cisco Security Cloud Control Firewall Manager. This release unifies CLI and Ansible authentication around canonical SCCFM profiles and prepares the paired Python and Galaxy artifacts for secure publication.
