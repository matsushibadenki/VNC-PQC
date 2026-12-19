# VNC PQC architecture

VNC PQC implements a supervised remote desktop over a direct network connection. The system follows the proposed split between the host capture and input, a Rust session engine, and browser and native user interfaces. The initial release uses a LAN-oriented transport and a local browser bridge. The WebRTC deployment is described in the [roadmap](ROADMAP.md).

```mermaid
flowchart LR
    OS["macOS primary display and input"]
    Host["Rust host and local approval"]
    Bridge["Rust browser bridge"]
    Browser["Browser canvas"]
    Desktop["Rust session and wgpu renderer"]
    UI["Tauri WebView"]

    OS <-->|ScreenCaptureKit and Core Graphics| Host
    Host <-->|Hybrid TLS 1.3| Bridge
    Host <-->|Hybrid TLS 1.3| Desktop
    Bridge <-->|Loopback WebSocket| Browser
    Desktop <-->|Commands and status| UI
```

## Components

| Component | Responsibility |
| --- | --- |
| `core` | Loads identities, negotiates sessions, frames messages, and assembles or encodes a framebuffer. |
| `host` | Authenticates the configured viewer, presents local approval, captures the primary display, and applies authorized input. |
| `cli` | Creates identities and serves the browser viewer and its loopback bridge. |
| `desktop` | Runs the Tauri commands, owns session state and the document, and presents the framebuffer in a native wgpu surface. |
| `web` | Provides the shared connection and input UI and the browser canvas. |
| `vendor/pqc-kit` | Supplies the copied Rust identity and hybrid signatures. |

The host handles one paired device and one request or active session at a time. Live capture requires a foreground terminal. After authentication, the console displays the viewer's address, requested permission and an approval number. Approval is specific to the request and expires after 30 seconds. During sharing, the terminal displays the approved mode and the stop command. Each approved session has a one-hour limit. Closing the viewer, timing out, stopping locally, or quitting the host releases tracked keys and pointer buttons.

The browser bridge binds an ephemeral IPv4 loopback port and serves only embedded assets and the session WebSocket. A random launch token is passed in the launch URL fragment and then in the WebSocket subprotocol. The bridge checks the full Host and Origin, requires the token, and admits one WebSocket session at a time. The browser and bridge run on the same device and share its local trust boundary. The bridge connects to the address entered by the user and authenticates it against that bridge's configured host credentials.

The Tauri main window holds connection and status controls. Controls can dock in the sidebar or float in a separate WebView. Both surfaces query the same Rust state. Tauri commands pass only settings, input, and status. The decoded document and rendered GPU texture stay in Rust, and the native display is a separate Tauri window with a wgpu surface. The control surface maps normalized pointer coordinates to the full display. It accepts physical keyboard codes while focused.

## Session security

The operator exchanges the host's certificate plus the public keys of both devices through an authenticated channel. The host uses its local TLS certificate and both endpoints load their private signing seeds from private identity directories. Public keys are consumed from files rather than accepted from a connecting peer. The host certificate presently has a one-year lifetime.

- Both endpoints configure rustls with TLS 1.3, the AWS-LC provider, only the `X25519MLKEM768` group, and only `TLS_AES_256_GCM_SHA384`. The viewer uses the paired certificate as its sole trust anchor, verifies the expected server name, and checks the presented certificate bytes. Tickets, resumption, and early data are disabled. [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), [rustls key exchange groups](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/kx_group/index.html), [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
- Before the approval prompt, the viewer signs a TLS exporter value with PQC Kit Profile 1. The host verifies it against the paired key, then signs the exporter for the host role. The viewer verifies that signature against its paired host key. The exporter label is versioned and its context binds the endpoint role and requested mode. The copied profile requires both Ed25519 and ML-DSA-65 signatures. TLS handles key derivation and application record encryption. [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5), [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
- Application traffic starts after approval. Control is opt-in, and the host terminates a view-only session if it receives an input packet. The host validates packet lengths, input coordinates, event shape, and event rate. The transport has bounded reads, a handshake deadline, and a viewer heartbeat. Pairing files and launch URLs should be handled as documented in the [README](../README.md).
- Clipboard, file transfer, audio, and unattended operation are outside the initial protocol. Default binding is loopback. The LAN listener is intended for private networks and the current host pairing supports a single viewer.

## Protocol and frame flow

Each TLS record stream carries application packets prefixed by a four-byte unsigned big-endian length. The ALPN identifier is `vnc-pqc/1`. The viewer sends the one-byte mode (1 for view, 2 for control), followed by its detached signature; the host returns its own detached signature. The approval packet is `[1, mode]`; denial is `[17]`. Active viewer packets are `[2]` for closure, `[4]` for a heartbeat, or `[3, JSON bytes]` for input. EOF also ends the session. Viewer packets are capped at 1 KiB and frame packets at 20 MiB.

A frame packet begins with type 16, two big-endian 16-bit dimensions, a reset byte, and a big-endian 16-bit tile count. The rest is row-major tile data. Each tile starts with big-endian 16-bit x and y coordinates and a big-endian 32-bit PNG length. Tiles are 128 × 128 pixels, with smaller tiles at the right or bottom edge. A reset contains the complete grid and is sent initially and when dimensions change. Later packets contain only changed tiles, and an unchanged capture produces no frame packet. Because the stream is ordered and reliable, a lost connection starts a new session with a fresh reset. The Rust viewer checks bounds and format while decoding, and the browser validates tile geometry and PNG dimensions before drawing.

The macOS host takes snapshots with ScreenCaptureKit at a target cadence of five captures per second, with the longest side capped at 2,048 pixels. Rust compares tiles and encodes PNG on a blocking worker. The browser applies tiles to its canvas. The native viewer uploads the assembled RGBA image to wgpu and fits its aspect ratio to the surface. Pointer coordinates are normalized to the display; physical key mapping currently covers common macOS ANSI positions. The synthetic host follows the same session and frame path without capture permissions. [Apple ScreenCaptureKit](https://developer.apple.com/documentation/screencapturekit/scscreenshotmanager), [Apple Core Graphics Events](https://developer.apple.com/documentation/coregraphics/cgevent).

## Planned internet deployment

The next transport phase uses WebRTC ICE for direct connections and TURN when required. A self-hostable Axum service handles signaling, device registration, and policy. Endpoints retain session secrets. Media protection is planned with SFrame, alongside separately authenticated control and lossless refresh channels. The browser-only build needs an interoperable browser or WebAssembly cryptographic provider and validation before it can replace the local bridge. Passkeys are planned for account authentication and would complement device pairing. [RFC 9605](https://www.rfc-editor.org/rfc/rfc9605.html).

The host capture adapters are intended to remain platform-specific. Moving regions can use low-latency hardware video, starting with VideoToolbox on macOS, followed by Media Foundation on Windows and VA-API on Linux. The host can refresh idle regions with lossless tiles and can send cursor motion separately. The native viewer is intended to keep its current Rust document and renderer ownership model as panels and monitors expand.

For hosted operation, the proposed XServer VPS Cloud App VPS runs the app and signaling plane. Managed PostgreSQL holds account and device state; NFS serves shared application artifacts when needed. A separate regular VPS can run TURN and independent workers. Workers should use an authenticated HTTPS API or job queue for communication with the cloud app. The media path may traverse TURN, which has no access to decoded endpoint content under the planned media protection.
