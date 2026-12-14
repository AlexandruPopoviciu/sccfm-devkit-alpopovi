# How to Contribute

Thanks for your interest in contributing to `sccfm-devkit`! Here are a few general guidelines on contributing and
reporting bugs that we ask you to review. Following these guidelines helps to communicate that you respect the time of
the contributors managing and developing this open source project. In return, they should reciprocate that respect in
addressing your issue, assessing changes, and helping you finalize your pull requests. In that spirit of mutual respect,
we endeavor to review incoming issues and pull requests within 10 days, and will close any lingering issues or pull
requests after 60 days of inactivity.

Please note that all of your interactions in the project are subject to our [Code of Conduct](https://github.com/CiscoDevNet/sccfm-devkit/blob/main/CODE_OF_CONDUCT.md). This
includes creation of issues or pull requests, commenting on issues or pull requests, and extends to all interactions in
any real-time space e.g., Slack, Discord, etc.

## Table Of Contents

- [Reporting Issues](#reporting-issues)
- [Sending Pull Requests](#sending-pull-requests)
  - [Pull Request Checks](#pull-request-checks)
- [Development Setup](#development-setup)
- [Committing Changes](#committing-changes)
- [Other Ways to Contribute](#other-ways-to-contribute)

## Reporting Issues

Before reporting a new issue, please ensure that the issue was not already reported or fixed by searching through our
[issues list](https://github.com/CiscoDevNet/sccfm-devkit/issues)

When creating a new issue, please be sure to include a **title and clear description**, as much relevant information as
possible, and, if possible, a test case.

**If you discover a security bug, please do not report it through GitHub. Instead, please see security procedures in
[SECURITY.md](https://github.com/CiscoDevNet/sccfm-devkit/blob/main/SECURITY.md).**

## Sending Pull Requests

We accept contributions as pull requests from forks. You don't need write access to the repository.

Before sending a new pull request, take a look at existing pull requests and issues to see if the proposed change or fix
has been discussed in the past, or if the change was already implemented but not yet released. For larger changes, open
an issue first so we can agree on the approach.

1. [Fork the repository](https://github.com/CiscoDevNet/sccfm-devkit/fork) and clone your fork:

   ```bash
   git clone https://github.com/<your-user>/sccfm-devkit.git
   cd sccfm-devkit
   git remote add upstream https://github.com/CiscoDevNet/sccfm-devkit.git
   ```

2. Create a branch from the latest `main`:

   ```bash
   git fetch upstream
   git switch -c <short-description> upstream/main
   ```

3. Follow [Development Setup](#development-setup), make your change, and add tests for any behavior you change.

4. Run the checks locally before pushing:

   ```bash
   pre-commit run --all-files
   pytest
   ```

5. Commit using [Conventional Commits](#committing-changes), push the branch to your fork, and open a pull request
   against `main` in `CiscoDevNet/sccfm-devkit`. Leave **Allow edits by maintainers** enabled.

As we follow semantic versioning, we may reserve breaking changes until the next major version release.

### Pull Request Checks

To protect the project's release credentials, workflows on pull requests from forks wait for a maintainer to approve
them. Until then your pull request shows "Workflows awaiting approval". Once approved, CI runs:

- **lint-and-test**: workflow lint, dependency audit, license headers, `black`, `isort`, `mypy`, unit tests, Ansible
  sanity, and building the Python package and Ansible collection.
- **Rehearse release preparation**: a dry run of the release version bump. It publishes nothing.
- **build-docs**: the documentation site build.
- **PR Consistency Check**: consistency between the CLI, the core library, and the Ansible plugins. It runs only when
  you change Python code.

A pull request can be merged once the required checks pass and a code owner approves it.

Tests that need a live SCCFM tenant don't run on pull requests. If your change needs them, a maintainer runs them
against a sandbox before merging.

Changes under `.github/workflows/`, or to the scripts that CI runs, get a stricter review. Change them only when your
contribution needs it, and explain why in the pull request.

## Development Setup

1. Run `cisco_sccfm_scripts/setup_environment.sh` to install dependencies and create the
   virtualenv. Poetry is kept in an isolated tooling environment so its dependencies do not
   conflict with the project runtime. If an older setup reports that Poetry is installed in
   `.venv/`, remove `.venv/` once and rerun the script.

2. Install [direnv](https://direnv.net/) for automatic environment activation:

   ```bash
   brew install direnv
   echo 'eval "$(direnv hook zsh)"' >> ~/.zshrc
   source ~/.zshrc
   direnv allow
   ```

3. Set up your SCCFM profile:

   ```bash
   sccfm-cli configure --region us  # securely prompts for the token
   ```

   The default profile store uses owner-only POSIX permissions. On Windows, keep it under your
   user profile and rely on the filesystem's per-user access controls.

Now whenever you `cd` into the project, the virtualenv activates automatically.

## Committing Changes

We enforce conventional commits via Commitizen. Please:

- Ensure the virtualenv is active (happens automatically with direnv, or run `source .venv/bin/activate`).
- Install the `pre-commit` hooks (`pre-commit install && pre-commit install --hook-type commit-msg`).
- Use `./cisco_sccfm_scripts/cz.sh commit` (runs `pre-commit` visibly, then Commitizen) or `poetry run cz commit` to create commits, or ensure your commit messages
  follow the Conventional Commits spec (e.g., `feat: add inventory manager list pagination`).
- CI will fail if commit messages do not comply.

Project maintainers perform releases manually by following the
[release guide](https://github.com/CiscoDevNet/sccfm-devkit/blob/main/RELEASING.md).

## Other Ways to Contribute

We welcome anyone that wants to contribute to this CLI tool to triage and reply to open issues to help troubleshoot
and fix existing bugs. Here is what you can do:

- Help ensure that existing issues follows the recommendations from the _[Reporting Issues](#reporting-issues)_ section,
  providing feedback to the issue's author on what might be missing.
- Review existing pull requests, and testing patches against real infrastructure.
- Write a test, or add a missing test case to an existing test.

Thanks again for your interest on contributing to this CLI!

:heart:
