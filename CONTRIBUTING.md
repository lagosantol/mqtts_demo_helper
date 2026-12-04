# Contributing

This guide covers development from a source checkout. For installation from
PyPI and usage examples, see the [README](README.md).

## Set up a checkout

Clone the repository and create an environment with Python 3.12 or newer.
Python's OpenSSL must support MLKEM768 (OpenSSL 3.5 or newer) to run the PQC
tests.

Windows PowerShell:

```powershell
git clone https://github.com/lagosantol/mqtts_demo_helper.git
cd mqtts_demo_helper
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
```

Linux/macOS:

```bash
git clone https://github.com/lagosantol/mqtts_demo_helper.git
cd mqtts_demo_helper
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
```

The editable install makes the source package available to both the test
runner and its subprocesses. Run commands from the repository root.

## Repository layout

- `src/mqtts_demo_helper/`: broker, authorization, PKI, TLS, and topic code.
- `mqtts_demo_broker.py`: broker command-line entry point.
- `examples/`: certificate creation and device simulator entry points.
- `tests/`: PKI, TLS, authorization, echo, and load tests.
- `.vscode/launch.json`: broker and test-client debug configurations.
- `pyproject.toml`: package metadata and command-line entry points.

## Run tests

Tests use temporary PKI directories and localhost. They cover certificate
generation, TLS handshakes, mTLS authentication, topic authorization,
echoes, and simultaneous devices. Run each TLS policy in a separate process;
the PQC suite requires OpenSSL 3.5+ with MLKEM768 support.

Windows PowerShell:

```powershell
Remove-Item Env:MQTT_DEMO_TLS_PROFILE -ErrorAction SilentlyContinue
$env:OPENSSL_CONF = (Resolve-Path .\src\mqtts_demo_helper\openssl-classical.cnf).Path
python -m pytest -v -m "not pqc"
$env:OPENSSL_CONF = (Resolve-Path .\src\mqtts_demo_helper\openssl-pqc.cnf).Path
python -m pytest -v -m pqc
Remove-Item Env:OPENSSL_CONF
```

Linux/macOS:

```bash
unset MQTT_DEMO_TLS_PROFILE
OPENSSL_CONF="$PWD/src/mqtts_demo_helper/openssl-classical.cnf" python -m pytest -v -m "not pqc"
OPENSSL_CONF="$PWD/src/mqtts_demo_helper/openssl-pqc.cnf" python -m pytest -v -m pqc
```

Do not set the strict PQC `OPENSSL_CONF` while installing dependencies:
it can prevent connections to PyPI. The GitHub Actions workflow applies it
only to the relevant test step and tests Linux and Windows.

## Debug in VS Code

Select the `.venv` interpreter, open **Run and Debug**, and start each broker
profile in its own terminal:

- `MQTT Broker (RSA, TLS 1.2)` on port `8883`.
- `MQTT Broker (ECDSA, TLS 1.2)` on port `18883`.
- `MQTT Broker (ML-DSA-87 + MLKEM768)` on port `28883`.

The workspace also provides a generic RSA test-client configuration. The
debug configurations set the appropriate OpenSSL policy for each process.

## Propose a change

Create a branch, include tests and documentation for the change where
appropriate, run the relevant tests, and open a pull request. CI runs
classical tests on Python 3.12 and 3.14 and PQC tests on Python 3.14, on both
Linux and Windows.

## Build and publish (maintainers)

To build and check distributions:

```bash
python -m pip install build twine
python -m build
python -m twine check dist/*
```

Build from a clean checkout: stale files in an existing `build/` or `dist/`
directory can affect the distribution or its checks.

GitHub Actions runs tests and builds distributions before publishing. A
published GitHub Release triggers a PyPI upload; pushes and pull requests do
not publish. Before publishing, update the version in `pyproject.toml` to one
not already on PyPI and push the release commit.

The PyPI Trusted Publisher must be configured for owner `lagosantol`,
repository `mqtts_demo_helper`, workflow `workflow.yml`, and environment
`pypi`. Create the corresponding GitHub environment and configure any desired
protection rules. Publishing uses GitHub's OIDC identity, not a stored PyPI
API token. See the [PyPI Trusted Publishers documentation](https://docs.pypi.org/trusted-publishers/).
