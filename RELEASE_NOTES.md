# Release notes

## Unreleased

### Changed

- **Breaking:** RSA and ECDSA profiles default to TLS 1.2 for MCU compatibility;
  select `RSA:TLS1.3` or `ECDSA:TLS1.3` explicitly when TLS 1.3 is required.
- Supervised broker output is prefixed by its full TLS profile; startup shows
  the SNI without repeating the profile. Standalone startup still shows both.
- The broker, device simulator and certificate creation commands accept `-D`
  or `--debug` to show diagnostic messages; broker supervisors pass the option
  to each child.
- Operator startup and shutdown output is logged as `INFO`; ordinary
  informational diagnostics are logged as `DEBUG`. Broker startup omits
  redundant port, TLS version and certificate details.
- Newly generated broker and client CA subjects use `MQTTS Demo Broker Root CA`
  and `MQTTS Demo Client Root CA`. Existing CA certificates are retained and
  remain usable without replacing their trust chains.
- `mqtts-demo-broker` now starts RSA-2048, ECDSA `secp256r1`, and ML-DSA-87
  brokers on ports `8883`, `18883`, and `28883` when run without arguments;
  `client-ca/` is the default client trust directory.
- **Breaking:** `--tls-profile` accepts per-instance TLS versions, RSA key
  sizes, ECDSA curves, and ports, and can be repeated to supervise independent
  brokers with combined output and an optional `--log-file`. When profiles
  are explicitly selected, their default ports depend on the selected set;
  duplicate ports are rejected. Its syntax is
  `<algo>[-<curve-or-size>][:TLS<version>][:<port>]`; `ML-DSA` and
  `ML-DSA-87` are accepted profile names.
- Remove `--rsa-key-size` and `--ecdsa-curve` from broker and device commands;
  select key parameters with `--tls-profile` instead.
- Remove the broker `--host` and `--port` options; choose listener ports in
  `--tls-profile`. The client now accepts `--broker HOST[:PORT]` instead of
  a separate `--port` option.
- Broker PKI now uses flat filenames such as `broker-rsa-2048.crt` and
  `ca-broker-rsa-2048.crt`; previous profile subdirectories are not migrated,
  so clients must trust the newly generated broker CA certificates.
- Device PKI now stores client certificates by identity and key parameters,
  for example `client-device001-rsa-2048.crt`, alongside profile CAs such as
  `ca-client-rsa-2048.crt`. Earlier files are not migrated.
- **Breaking:** device certificate creation no longer accepts `--client-ca`
  or installs a client CA automatically. Copy the public CA certificate to
  the broker trust directory separately.
- Device certificate creation accepts repeated `--tls-profile` options to
  create multiple certificates for the same identity in one command.
- **Breaking:** the device simulator selects TLS version and optional port in
  `--tls-profile`. The `--tls-version` option is
  removed; conflicting explicit ports in the profile and broker address are
  rejected. Broker startup displays the full effective TLS profile.
- Rename the installed `demo-mqtt-broker` command to `mqtts-demo-broker`.
- Rename `demo-mqtt-test-client` to `mqtts-demo-test-client`.
- Rename `demo-mqtt-create-device-certificate` to
  `mqtts-demo-create-device-certificate`.
- **Breaking:** move the Python package to `src/mqtts_demo_helper/` and
  rename its import from `mqtt_demo` to `mqtts_demo_helper`.

## 1.1.1

### Fixed

- Limit the OpenSSL TLS policy to the test steps in GitHub Actions, so
  dependency installation can connect to PyPI using the runner's default TLS
  settings while the classical and PQC tests retain their respective policies.

## 1.1.0

### Added

- Run separate RSA, ECDSA, and ML-DSA-87 broker processes on ports `8883`,
  `18883`, and `28883`, respectively, each with an isolated TLS policy.
- Generate a separate CA and broker certificate/key for each identity.
- Default broker keys to RSA 2048, ECDSA `secp256r1`, and ML-DSA-87.
- Allow the RSA key size (`2048`, `3072`, or `4096`) and ECDSA curve
  (`secp256r1` or `secp384r1`) to be selected.
- Create device credentials and run the test simulator with the RSA, ECDSA,
  or PQC profile.
- Add certificate and TLS integration tests for the per-profile protocol and
  key-exchange policies.
- Add automated test and PyPI Trusted Publisher workflows.

### Requirements and compatibility

- Python 3.12 or newer. OpenSSL 3.5 or newer and `cryptography` 44.0 or newer
  are required for the ML-KEM-768 / ML-DSA-87 profile.
- RSA uses TLS 1.2 only on port `8883`; ECDSA uses TLS 1.2 only on port
  `18883`. Both use classical key-exchange groups and do not offer ML-KEM.
- The ML-DSA-87 profile uses TLS 1.3 only on port `28883`, with the sole
  `MLKEM768` key-exchange group. It is a standalone post-quantum KEM, not the
  hybrid `X25519MLKEM768` group. If either peer lacks MLKEM768, the handshake
  fails instead of falling back.
- Run one broker process per profile because OpenSSL's group policy is
  process-wide. The broker CLI selects the bundled policy before initializing
  TLS and rejects a conflicting `OPENSSL_CONF` or a profile-policy mismatch.
  External Python clients must set `OPENSSL_CONF` before startup to the
  matching OpenSSL policy file in the installed package (named `mqtt_demo`
  in this release).
- Existing broker PKI files are not moved or replaced. The new profile-based
  layout is under `broker-pki/rsa/`, `broker-pki/ecdsa/`, and `broker-pki/pqc/`.
  Use the matching profile CA with each client.
- ML-DSA-87 is used for PQC certificate signatures and device authentication.

## 1.0.0

### Initial release

- Provide an offline MQTT-over-TLS demo broker with mutual TLS and locally
  generated, persistent broker and device certificates.
- Derive device identity from its X.509 certificate and authorize each device
  to publish to its own D2C topic and subscribe to its own C2D topic.
- Support Generic, AWS-style shadow, and Azure-style topic conventions.
- Echo accepted D2C messages to the corresponding C2D topic after a
  configurable delay.
- Include a device simulator, local tests, and Windows/Linux setup
  instructions.
