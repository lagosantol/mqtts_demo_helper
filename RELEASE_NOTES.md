# Release notes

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
  matching `mqtt_demo/openssl-classical.cnf` or `mqtt_demo/openssl-pqc.cnf`.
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
