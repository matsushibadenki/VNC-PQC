# VNC PQC

VNC PQC is a supervised remote desktop for a macOS host and a browser or native desktop viewer. The host approves each session in its local terminal. Choose **View** to see the primary display or **Control** to send pointer and keyboard events. Changed regions are sent as lossless tiles over an authenticated TLS 1.3 connection with mandatory hybrid post-quantum key exchange.

Internet mode uses WebRTC, authenticated TURN when a relay is required, and SFrame encryption for desktop frames. A local Rust process runs the browser viewer’s transport and cryptography. The Tauri 2 viewer shares the same interface and renders frames in a native wgpu window. Both interfaces support English, Japanese, and Simplified Chinese.

![Browser viewer displaying a synthetic desktop over a protected WebRTC session](docs/images/internet-session.jpg)

## Requirements

- Rust 1.99 or later and native build tools, including CMake.
- OpenSSL 3 or later on the machine that generates the host identity.
- macOS 14 or later and the Xcode command-line tools for live screen capture. Grant Screen Recording to the host. Control sessions also require permission to post events under Accessibility.
- A modern browser for the browser viewer. The native viewer has been built for macOS in this workspace.

## Build

```sh
cargo build --locked
cargo build --locked -p vnc-desktop
```

These commands produce `vnc-host`, `vnc-pqc`, and `vnc-desktop` in `target/debug`. For a local test without capture or keyboard permissions, use the synthetic host below.

## Pair the devices

Run these commands on the respective machines from the project directory. Each identity directory must be new.

```sh
# Host machine
mkdir -p .vnc-pqc
target/debug/vnc-pqc init host .vnc-pqc/host

# Viewer machine
mkdir -p .vnc-pqc
target/debug/vnc-pqc init viewer .vnc-pqc/viewer
```

Exchange only the public files over a trusted channel. Copy the viewer's `identity.pub` to `.vnc-pqc/viewer.pub` on the host. Copy the host's `identity.pub` and `tls.pem` to `.vnc-pqc/host.pub` and `.vnc-pqc/host.pem` on the viewer. Keep `identity.key` and `tls.key` on the device that created them. Rotating the host certificate or either identity requires re-pairing.

## LAN usage

### Start the host

Use a foreground terminal on the host. Substitute its actual private LAN IP address for `192.168.1.20`.

```sh
target/debug/vnc-host permissions
target/debug/vnc-host .vnc-pqc/host .vnc-pqc/viewer.pub 192.168.1.20:8561
```

Grant the permissions needed for the intended session type and relaunch the host if macOS requests it. Enter the displayed `allow N` or `deny N` command when a paired viewer requests access. Enter `stop` to end sharing or press **Ctrl+C** to exit. The host binds to loopback when the address is omitted.

### Open a viewer

**Browser**

```sh
target/debug/vnc-pqc browser .vnc-pqc/viewer .vnc-pqc/host.pem .vnc-pqc/host.pub
```

Open the printed launch URL on the viewer machine. Enter the host IP address and port and choose **View** or **Control**. In Control mode, click the display to give it keyboard focus. Press **Escape** to leave it.

**Desktop**

```sh
target/debug/vnc-desktop .vnc-pqc/viewer .vnc-pqc/host.pem .vnc-pqc/host.pub
```

The remote display opens in a native window after host approval. In Control mode, expand **Controls** and click the pointer and keyboard surface. It maps its area to the remote display. Use the panel icon to float or dock the controls.

**Local demonstration**

Create both identities on the same machine using the pairing commands. Use this host and connect to `127.0.0.1:8561` in either viewer. Accept the request at the host terminal.

```sh
target/debug/vnc-host .vnc-pqc/host .vnc-pqc/viewer/identity.pub 127.0.0.1:8561 --synthetic
target/debug/vnc-pqc browser .vnc-pqc/viewer .vnc-pqc/host/tls.pem .vnc-pqc/host/identity.pub
```

Run the commands in separate terminals. The synthetic host publishes a moving test pattern and does not generate operating-system input.

## Connect over the internet

Deploy the signaling service behind HTTPS and configure an authenticated TURN server. Pair the same host and viewer as above and start both with `--internet CONFIG`. See [Internet deployment](docs/INTERNET.md) for the service commands, endpoint configuration, and a relay-only verification procedure.

## Design and verification

- [Architecture](docs/ARCHITECTURE.md)
- [Internet deployment](docs/INTERNET.md)
- [Roadmap](docs/ROADMAP.md)
- [Vendored PQC Kit](vendor/pqc-kit/UPSTREAM.md)

```sh
cargo test --locked
cargo test --locked -p vnc-rtc -p pqc-kit
cargo check --locked -p vnc-desktop
```

The integration tests use ephemeral loopback TCP and UDP ports. They exercise direct and relay-only WebRTC using an authenticated TURN test server, along with hybrid device authentication and SFrame validation. The hybrid TLS test generates a temporary certificate with OpenSSL.
