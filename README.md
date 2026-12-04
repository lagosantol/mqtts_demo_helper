# mqtts_demo_helper

Offline Mutual-TLS MQTT Broker Demo

Copyright 2026 Avnet, Inc. Licensed under the Apache License, Version 2.0.
See [LICENSE](https://github.com/lagosantol/mqtts_demo_helper/blob/main/LICENSE)
and [NOTICE](https://github.com/lagosantol/mqtts_demo_helper/blob/main/NOTICE).

Authors: Avnet; Laurent Lagosanto <laurent.lagosanto@avnet.eu>.

This project is primarily a local MQTT-over-TLS (MQTTS) demonstration/test broker.
It shows X.509 client-certificate authentication, identity-based authorization,
and topic mappings that resemble Generic MQTT, AWS IoT Core, and Azure IoT Hub.
The optional device simulator is a convenient test client; the broker is the
main application.

The broker runs on one PC without Docker, cloud services, or a database. After
installing the Python dependencies, all communication and tests are local.

> This is a learning/demo broker, not a production replacement for AWS IoT
> Core, Azure IoT Hub, or an internet-facing MQTT service.

## What the broker demonstrates

- TLS with a broker certificate and required client certificates (mTLS)
- Device identity extracted from the client certificate, not the MQTT username
- Per-identity authorization: publish only to that device's D2C topic and
  subscribe only to its C2D topic
- Generic, AWS-style shadow, and Azure-style topic names
- Delayed echo of accepted D2C messages to the matching C2D topic
- Broker-owned CA and server certificates persisted under `broker-pki/`

Run one broker or supervise multiple isolated broker processes. With no
`--tls-profile` option, the command starts all three default profiles:

| Profile | Default port | TLS policy |
|---|---:|---|
| RSA 2048 | `8883` | TLS 1.2 by default; TLS 1.3 optional; classical groups |
| ECDSA `secp256r1` | `18883` | TLS 1.2 by default; TLS 1.3 optional; classical groups |
| ML-DSA (ML-DSA-87) | `28883` | TLS 1.3 only; `MLKEM768` only |

Each process binds `0.0.0.0` by default. Broker PKI is generated on first start
and reused on subsequent starts. The default client CA directory is
`client-ca/`.

## Requirements and installation

- Python 3.12 or newer
- Free local TCP ports for the requested brokers; assign distinct ports when
  running multiple profiles.
- OpenSSL 3.5+ and `cryptography` 44.0+ for the ML-KEM-768 / ML-DSA-87 profile;
  RSA and ECDSA use TLS 1.2 or TLS 1.3 with classical groups

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install mqtts_demo_helper
```

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install mqtts_demo_helper
```

Activate the same virtual environment in each terminal before running the
commands below. Run the broker, certificate creation, and simulator from the
same working directory so that their relative PKI paths refer to the same files.

The commands are `mqtts-demo-broker`, `mqtts-demo-test-client`, and
`mqtts-demo-create-device-certificate`. For example, start an RSA broker and
create and run a simulated device from the same working directory:

```powershell
mqtts-demo-broker --mode generic --client-ca client-ca --tls-profile rsa
```

In another terminal with the same virtual environment activated:

```powershell
mqtts-demo-create-device-certificate --identity device-001 --tls-profile rsa --device-pki device-pki
Copy-Item device-pki\ca-client-rsa-2048.crt client-ca\
mqtts-demo-test-client --identity device-001 --tls-profile rsa --device-pki device-pki --broker-pki broker-pki --broker localhost
```

On Linux/macOS, replace the `Copy-Item` line with
`cp device-pki/ca-client-rsa-2048.crt client-ca/`.

The Python package is imported as `mqtts_demo_helper`. For other profiles and
TLS requirements, see below.

## Start the brokers, then add a client CA

Each broker process creates the shared `client-ca/` folder if it does not
already exist. The brokers can start with an empty trust folder; client
connections will be accepted only after a trusted client CA is added.

To start and supervise the three default profiles with one command:

```powershell
mqtts-demo-broker
```

The launcher prefixes each broker's output with its complete TLS profile, for
example `[RSA-2048:TLS1.2:8883]`, `[ECDSA-secp256r1:TLS1.2:18883]`, and
`[ML-DSA-87:TLS1.3:28883]`. Supervised brokers display their SNI separately;
a standalone broker displays both the profile and SNI in its startup message.
Optionally add `--log-file broker.log` to append the same output to a file.
Startup and shutdown messages use `[INFO]`; diagnostic messages previously
shown as `[INFO]` are logged at `DEBUG`. The default threshold is `INFO`.
Add `-D` or `--debug` to any of the three commands to display debug messages.
For multiple brokers, this also enables debug output in every child process
and in the combined log file, if configured.
Use Ctrl+C to stop the brokers together. If any broker exits unexpectedly,
the launcher stops the others and reports an error. The launcher selects each
child's OpenSSL configuration independently of an inherited `OPENSSL_CONF` or
`MQTT_DEMO_TLS_PROFILE`.
All selected profiles must be supported by the Python/OpenSSL environment,
including the ML-DSA requirements listed above when that profile is selected.

The three profiles remain **independent MQTT brokers**: messages and
subscriptions are not shared across ports. Common options such as `--mode`
and `--broker-pki` apply to all children. Multiple profiles cannot use the
same port.

Repeat a profile to run more than one instance, for example:

```powershell
mqtts-demo-broker --client-ca client-ca --tls-profile RSA:TLS1.3:8883 --tls-profile RSA:TLS1.2:18883
```

Each instance remains an independent broker. The profile specification uses
one consistent form: `<algo>[-<curve-or-size>][:TLS<version>][:<port>]`.
RSA sizes and ECDSA curves follow the algorithm after a hyphen; TLS version and
port are colon-separated.

| Specification | Key size/curve | TLS version | Port |
|---|---:|---:|---:|
| `RSA` | 2048 | 1.2 | 8883 |
| `RSA-2048` | 2048 | 1.2 | 8883 |
| `RSA:TLS1.2` | 2048 | 1.2 | 8883 |
| `RSA:8883` | 2048 | 1.2 | 8883 |
| `RSA:TLS1.3` | 2048 | 1.3 | 8883 |
| `RSA-4096:TLS1.2:18883` | 4096 | 1.2 | 18883 |
| `ECDSA` | `secp256r1` | 1.2 | 8883 |
| `ECDSA-secp256r1` | `secp256r1` | 1.2 | 8883 |
| `ECDSA:TLS1.2` | `secp256r1` | 1.2 | 8883 |
| `ECDSA:8883` | `secp256r1` | 1.2 | 8883 |
| `ECDSA:TLS1.3` | `secp256r1` | 1.3 | 8883 |
| `ECDSA-secp384r1:TLS1.2:18883` | `secp384r1` | 1.2 | 18883 |
| `ML-DSA` | ML-DSA-87 | 1.3 | 8883 |
| `ML-DSA-87` | ML-DSA-87 | 1.3 | 8883 |

Profile names are case-insensitive. When profiles are explicitly selected,
RSA defaults to `8883`, ECDSA defaults to `18883` when RSA is also selected
and otherwise to `8883`, and ML-DSA defaults to `28883` when combined with
another profile and otherwise to `8883`. Explicit ports override these
defaults; duplicate ports are rejected. ML-DSA accepts only TLS 1.3.
`ML-DSA` is an alias for `ML-DSA-87`.

Alternatively, open three terminals and start one profile in each:

```powershell
mqtts-demo-broker --mode generic --client-ca client-ca --tls-profile rsa
mqtts-demo-broker --mode generic --client-ca client-ca --tls-profile ecdsa:18883
mqtts-demo-broker --mode generic --client-ca client-ca --tls-profile ML-DSA:28883
```

The CLI selects the matching bundled OpenSSL policy before TLS is initialized.
When launching profiles separately, specify ports explicitly to avoid
collisions; in isolation each profile defaults to `8883`. Specify a different
port using the profile suffix, for example `ECDSA:18883`.
These policies cannot be combined in one process: the OpenSSL group policy is
process-wide. The broker fails closed if
an incompatible `OPENSSL_CONF` is set or TLS was initialized too early.

Each parameter set uses its own CA and server identity, stored directly in
`broker-pki/`. Newly created broker CAs have the subject common name
`MQTTS Demo Broker Root CA`. For example, RSA 4096 uses `broker-rsa-4096.crt` and
`broker-rsa-4096.key`, with CA files `ca-broker-rsa-4096.crt` and
`ca-broker-rsa-4096.key`. ECDSA uses the same convention, for example
`broker-ecdsa-secp256r1.crt` and `ca-broker-ecdsa-secp256r1.crt`, as does
ML-DSA-87 with `broker-ml-dsa-87.crt` and `ca-broker-ml-dsa-87.crt`.
Clients must trust the matching CA certificate. Private keys remain local;
do not share them.

Choose the RSA key size and ECDSA curve in each profile specification. This
allows multiple parameter sets to run at once:

```powershell
mqtts-demo-broker --tls-profile RSA-4096:TLS1.3:8883 --tls-profile ECDSA-secp384r1:TLS1.3:18883
```

RSA supports `2048`, `3072`, or `4096` bits; ECDSA supports `secp256r1` or
`secp384r1`. Each identity's CA and server leaf use the
corresponding algorithm. Existing key material is reused only when it matches
the selected parameters.

Keep the broker running and create device certificates for each TLS algorithm.
The same identity, `device-001`, can have separate RSA and ECDSA certificates,
each signed by its profile's CA. Repeat `--tls-profile` to create multiple
certificates in one command:

```powershell
mqtts-demo-create-device-certificate --identity device-001 --tls-profile rsa --tls-profile ecdsa --device-pki device-pki
mqtts-demo-create-device-certificate --identity device-002 --tls-profile ML-DSA --device-pki device-pki
```

You can also repeat the same algorithm with different sizes or curves, or
combine RSA, ECDSA, and ML-DSA in one invocation. With no `--tls-profile`,
certificate creation defaults to RSA-2048. CA key options, if supplied, apply
to every selected profile. Profiles are processed in order; if one fails,
files created for earlier profiles remain in place.

All device credentials are stored directly in `device-pki/`. For example,
identity `device-001` and profile `RSA-4096` use `client-device-001-rsa-4096.crt`
and `client-device-001-rsa-4096.key`; their shared CA is
`ca-client-rsa-4096.crt` and `ca-client-rsa-4096.key`. ECDSA and ML-DSA-87
use the same naming convention, for example
`client-device-001-ecdsa-secp256r1.crt` and `client-device-002-ml-dsa-87.crt`.
Devices with the same profile share a CA. Newly created client CAs have the
subject common name `MQTTS Demo Client Root CA`. Certificate creation does not add
the CA to the broker's trust folder. Copy each public CA certificate there
explicitly, after verifying that it is the CA you intend to trust.

Windows PowerShell:

```powershell
Copy-Item device-pki\ca-client-rsa-2048.crt client-ca\
Copy-Item device-pki\ca-client-ecdsa-secp256r1.crt client-ca\
Copy-Item device-pki\ca-client-ml-dsa-87.crt client-ca\
```

Linux/macOS:

```bash
cp device-pki/ca-client-rsa-2048.crt client-ca/
cp device-pki/ca-client-ecdsa-secp256r1.crt client-ca/
cp device-pki/ca-client-ml-dsa-87.crt client-ca/
```

The broker creates `client-ca/` on startup and reloads its contents for new
connections, so a restart is not needed. Never copy a CA's private `.key`
file. If a different CA with the same filename is already trusted, choose a
distinct destination filename rather than overwriting it. If the broker runs on
another machine, transfer the public certificate to its trust folder securely.

The certificate-creation and simulator commands also accept profiles such as
`RSA-4096` and `ECDSA-secp384r1` to choose their key parameters. Use the same
profile parameters on the simulator to select the corresponding broker CA.

Run the three test clients in separate terminals. Each simulator sends the
matching SNI; specify the listener port in the TLS profile when needed:

```powershell
mqtts-demo-test-client --identity device-001 --tls-profile rsa --device-pki device-pki --broker-pki broker-pki --broker localhost
mqtts-demo-test-client --identity device-001 --tls-profile ecdsa:18883 --device-pki device-pki --broker-pki broker-pki --broker localhost
mqtts-demo-test-client --identity device-002 --tls-profile ML-DSA --device-pki device-pki --broker-pki broker-pki --broker localhost
```

The client profile uses the same syntax as the broker:
`<algo>[-<curve-or-size>][:TLS<version>][:<port>]`. RSA and ECDSA default to
TLS 1.2, while ML-DSA defaults to TLS 1.3. To select TLS 1.3 with RSA, for
example, use `--tls-profile RSA:TLS1.3:18883`.
Without a port, the client uses `8883` for RSA or ECDSA and `28883` for
ML-DSA. Specify the actual listener port when it differs.

The client also accepts `--broker <hostname>[:<port>]`, including IPv4
addresses. For IPv6, use brackets, for example `--broker [::1]:8883`. A port
in the broker address overrides the profile's default port; if both the
address and the profile explicitly specify different ports, the command
rejects the conflict.

RSA and ECDSA connections use TLS 1.2 or TLS 1.3 with classical key-exchange groups;
they do not offer or use ML-KEM. The ML-DSA broker uses TLS 1.3 and the sole
`MLKEM768` group, so a full handshake requires ML-KEM-768 and cannot fall back
to a classical or hybrid group. The broker and device certificates use
ML-DSA-87. OpenSSL 3.5+ on both peers must support `MLKEM768`; otherwise
the handshake fails. Each client must trust the broker CA for its profile and
present a client certificate from a CA in `client-ca/`.

The simulator selects the bundled OpenSSL configuration from `--tls-profile`
before TLS starts. Other Python clients must set `OPENSSL_CONF` before starting
Python: use `openssl-classical.cnf` for RSA/ECDSA or `openssl-pqc.cnf` for
ML-KEM-768 from the installed `mqtts_demo_helper` package directory.

Each client subscribes to its C2D topic and publishes sinusoidal telemetry
every five seconds. The broker echoes accepted messages to the matching C2D
topic after the configured delay. Use Ctrl+C in each client terminal to stop
that client.

### Broker modes and topic access

Select one mode when starting the broker. Every client must use that same mode.

| Mode | Device publishes (D2C) | Device subscribes (C2D) |
|---|---|---|
| `generic` | `device/<identity>/d2c` | `device/<identity>/c2d` |
| `aws` | `$aws/things/<identity>/shadow/update` | `$aws/things/<identity>/shadow/update/delta` |
| `azure` | `devices/<identity>/messages/events/` | `devices/<identity>/messages/devicebound/` |

For example, start AWS-style topic behavior with:

```powershell
mqtts-demo-broker --mode aws --client-ca client-ca --tls-profile rsa
mqtts-demo-broker --mode aws --client-ca client-ca --tls-profile ecdsa:18883
mqtts-demo-broker --mode aws --client-ca client-ca --tls-profile ML-DSA:28883
```

An identity may publish only to its own D2C topic and subscribe only to its own
C2D topic. The broker derives the identity from the client X.509 certificate
(URI SAN, DNS SAN, then Common Name). Unauthorized topic access is denied and
logged.

### Broker options

```text
--mode {generic,aws,azure}   Topic convention (default: generic)
--client-ca PATH            PEM CA file/chain, or folder of PEM CA files (default: client-ca)
--echo-delay SECONDS        Delay before echoing D2C messages (default: 3)
--broker-pki PATH           Broker certificate directory (default: broker-pki)
--tls-profile ALGO[-SIZE_OR_CURVE][:TLSVERSION][:PORT] Repeat for multiple brokers (default: all three profiles)
--log-file PATH             Append combined output to PATH (multiple profiles only)
-D, --debug                 Show debug messages
```

The device simulator also accepts `--tls-profile`, `--device-pki`,
and `--broker-pki`. Its TLS profile pins RSA and ECDSA to TLS 1.2 by default;
either can explicitly select TLS 1.3.
ML-DSA requires TLS 1.3.

## Contributing

For source installation, development, tests, and package publication, see the
[contributing guide](https://github.com/lagosantol/mqtts_demo_helper/blob/main/CONTRIBUTING.md).
