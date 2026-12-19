# VNC PQC architecture

VNC PQC implements a supervised remote desktop over a direct network connection. The system follows the proposed split between the host capture and input, a Rust session engine, and browser and native user interfaces. The LAN profile uses direct TCP. The internet profile uses WebRTC with ICE and TURN and applies SFrame to encoded desktop updates. Both use the same Rust browser bridge or native viewer. See [Internet deployment](INTERNET.md) for provisioning and operation.

```mermaid
flowchart LR
    OS["macOS primary display and input"]
    Host["Rust host and local approval"]
    Signal["Axum signaling via WSS"]
    Turn["TURN relay"]
    Bridge["Rust browser bridge"]
    Browser["Browser canvas"]
    Desktop["Rust session and wgpu renderer"]
    UI["Tauri WebView"]

    OS <-->|ScreenCaptureKit and Core Graphics| Host
    Host <-->|Hybrid TLS over TCP or WebRTC| Bridge
    Host <-->|Hybrid TLS over TCP or WebRTC| Desktop
    Host <-.-> Signal
    Bridge <-.-> Signal
    Desktop <-.-> Signal
    Host <-.-> Turn
    Bridge <-.-> Turn
    Desktop <-.-> Turn
    Bridge <-->|Loopback WebSocket| Browser
    Desktop <-->|Commands and status| UI
```

## Components

| Component | Responsibility |
| --- | --- |
| `core` | Loads identities, negotiates sessions, frames messages, and assembles or encodes a framebuffer. |
| `host` | Authenticates the configured viewer, presents local approval, captures the primary display, and applies authorized input. |
| `cli` | Creates identities and signaling credentials, runs the signaling service, and serves the browser viewer and its loopback bridge. |
| `rtc` | Exchanges SDP, gathers ICE candidates and adapts the ordered WebRTC data channel to a bounded byte stream. |
| `desktop` | Runs the Tauri commands, owns session state and the document, and presents the framebuffer in a native wgpu surface. |
| `web` | Provides the shared connection and input UI and the browser canvas. |
| `vendor/pqc-kit` | Supplies the copied Rust identity and hybrid signatures. |

The host handles one paired device and one request or active session at a time. Live capture requires a foreground terminal. After authentication, the console displays the viewer's address, requested permission and an approval number. Approval is specific to the request and expires after 30 seconds. During sharing, the terminal displays the approved mode and the stop command. Each approved session has a one-hour limit. Closing the viewer, timing out, stopping locally, or quitting the host releases tracked keys and pointer buttons.

The browser bridge binds an ephemeral IPv4 loopback port and serves only embedded assets and the session WebSocket. A random launch token is passed in the launch URL fragment and then in the WebSocket subprotocol. The bridge checks the full Host and Origin, requires the token, and admits one WebSocket session at a time. The browser and bridge run on the same device and share its local trust boundary. The bridge connects to the address entered by the user in LAN mode. In internet mode it uses the provisioned signaling endpoint and shows whether the selected path uses TURN. Both modes authenticate the host against the bridge’s paired credentials.

The Tauri main window holds connection and status controls. Controls can dock in the sidebar or float in a separate WebView. Both surfaces query the same Rust state. Tauri commands pass only settings, input, and status. The decoded document and rendered GPU texture stay in Rust, and the native display is a separate Tauri window with a wgpu surface. The control surface maps normalized pointer coordinates to the full display. It accepts physical keyboard codes while focused.

## Session security

The operator exchanges the host's certificate plus the public keys of both devices through an authenticated channel. The host uses its local TLS certificate and both endpoints load their private signing seeds from private identity directories. Public keys are consumed from files rather than accepted from a connecting peer. The host certificate presently has a one-year lifetime.

- Both endpoints configure rustls with TLS 1.3, the AWS-LC provider, only the `X25519MLKEM768` group, and only `TLS_AES_256_GCM_SHA384`. The viewer uses the paired certificate as its sole trust anchor, verifies the expected server name, and checks the presented certificate bytes. Tickets, resumption, and early data are disabled. [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), [rustls key exchange groups](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/kx_group/index.html), [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
- Before the approval prompt, the viewer signs a TLS exporter value with PQC Kit Profile 1. The host verifies it against the paired key, then signs the exporter for the host role. The viewer verifies that signature against its paired host key. The exporter label is versioned and its context binds the endpoint role and requested mode. The copied profile requires both Ed25519 and ML-DSA-65 signatures. TLS handles key derivation and application record encryption. [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5), [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
- Application traffic starts after approval. Control is opt-in, and the host terminates a view-only session if it receives an input packet. The host validates packet lengths, input coordinates, event shape, and event rate. The transport has bounded reads, a handshake deadline, and bidirectional heartbeats. Pairing files and launch URLs should be handled as documented in the [README](../README.md).
- Clipboard, file transfer, audio, and unattended operation are outside the initial protocol. Default binding is loopback. The LAN listener is intended for private networks and the current host pairing supports a single viewer.

## Protocol and frame flow

Each TLS record stream carries application packets prefixed by a four-byte unsigned big-endian length. The ALPN identifier is `vnc-pqc/1` on LAN and `vnc-pqc-webrtc/1` on WebRTC. The viewer sends the one-byte mode (1 for view, 2 for control), followed by its detached signature; the host returns its own detached signature. The approval packet is `[1, mode]`; denial is `[17]`. After approval, either endpoint can send `[4]` as a heartbeat. The viewer can also send `[2]` to close or `[3, JSON bytes]` for input. EOF also ends the session. Viewer packets are capped at 1 KiB and decoded frame packets at 20 MiB. The wire limit permits a further 40 bytes for the SFrame wrapper. LAN frames carry type 16 directly; WebRTC frames carry type 18 followed by an RFC 9605 header, ciphertext, and authentication tag.

A frame packet begins with type 16, two big-endian 16-bit dimensions, a reset byte, and a big-endian 16-bit tile count. The rest is row-major tile data. Each tile starts with big-endian 16-bit x and y coordinates and a big-endian 32-bit PNG length. Tiles are 128 × 128 pixels, with smaller tiles at the right or bottom edge. A reset contains the complete grid and is sent initially and when dimensions change. Later packets contain only changed tiles, and an unchanged capture produces no frame packet. Because the stream is ordered and reliable, a lost connection starts a new session with a fresh reset. The Rust viewer checks bounds and format while decoding, and the browser validates tile geometry and PNG dimensions before drawing.

The macOS host takes snapshots with ScreenCaptureKit at a target cadence of five captures per second, with the longest side capped at 2,048 pixels. Rust compares tiles and encodes PNG on a blocking worker. The browser applies tiles to its canvas. The native viewer uploads the assembled RGBA image to wgpu and fits its aspect ratio to the surface. Pointer coordinates are normalized to the display; physical key mapping currently covers common macOS ANSI positions. The synthetic host follows the same session and frame path without capture permissions. [Apple ScreenCaptureKit](https://developer.apple.com/documentation/screencapturekit/scscreenshotmanager), [Apple Core Graphics Events](https://developer.apple.com/documentation/coregraphics/cgevent).

## Internet session setup

The host opens an authenticated signaling WebSocket and waits for a viewer. The viewer creates an ordered and reliable WebRTC data channel, gathers ICE candidates, and submits its SDP offer. Axum forwards one offer to the registered host and the answer back to that viewer. Each role has a separate random bearer token. The service binds to loopback for a TLS reverse proxy and holds no device private keys. SDP includes ICE metadata, so operate the signaling service as part of the deployment’s trust boundary. It does not carry screen or control data.

ICE selects a viable direct route or a relayed route using configured STUN and authenticated TURN servers. A relay-only policy supports validation on restricted networks. The data channel runs SCTP over DTLS and carries a bounded byte stream with messages capped at 16 KiB. VNC PQC establishes its existing mandatory hybrid TLS exchange and device proofs inside that channel. Session approval occurs after the host verifies the paired viewer. Internet mode requires its own ALPN and does not fall back to LAN TCP. [ICE (RFC 8445)](https://www.rfc-editor.org/rfc/rfc8445.html), [TURN (RFC 8656)](https://www.rfc-editor.org/rfc/rfc8656.html), [WebRTC data channels (RFC 8831)](https://www.rfc-editor.org/rfc/rfc8831.html).

Once approved, the host encrypts each complete encoded desktop update using the RFC 9605 AES-256-GCM/SHA-512 suite. The SFrame library derives its media key from a dedicated 64-byte TLS exporter with an application label for the host sender and the approved mode as context. The key is unique to the full TLS handshake; the host uses one SFrame key identifier and a fresh monotonically increasing counter per session. The receiver expects contiguous counters on the ordered stream and verifies each frame before passing its tiles to the document. A plain frame is rejected in internet mode. Control packets use hybrid TLS, and frames carry SFrame inside the same TLS stream. This version carries lossless desktop updates over a data channel; an RTP video track and browser encoded transforms are future work. [SFrame (RFC 9605)](https://www.rfc-editor.org/rfc/rfc9605.html).

The signaling service handles one paired deployment and exchanges complete offers and answers. Reconnecting after an ICE failure starts a new ICE negotiation, TLS handshake, host approval, and framebuffer reset. The browser viewer still needs the Rust bridge. A browser-only client requires interoperable browser or WebAssembly cryptography and transport validation. Passkeys are planned for account authentication.

## VNC server interoperability

The planned VNC server is an opt-in RFB 3.8 listener on the host. It lets standard VNC clients view or control the desktop through the same Rust capture and input services used by the existing PQC viewer. The RFB listener will own per-client encoding and update state. The host will retain ownership of capture, display geometry, session approval, input permission and disconnect. [RFB (RFC 6143)](https://www.rfc-editor.org/rfc/rfc6143.html).

- Start with Raw framebuffer rectangles, common true-color pixel formats, full and incremental framebuffer requests, and keyboard and pointer events. Honor the client's advertised encodings and add a compressed encoding only after cross-client testing.
- Bind the RFB listener to loopback by default. Any remote RFB access must use an explicitly configured, authenticated tunnel. The tunnel determines whether that access has PQC protection. Apply the host's view/control approval to each session and release pressed keys and buttons on disconnect. Show the legacy connection separately from the native PQC session in host status.
- Keep the RFB listener on a separately configured endpoint. Standard VNC clients receive RFB on that endpoint. Native and browser viewers use the approved PQC profiles described above. The host will never switch a PQC session to RFB automatically.

## Low-latency remote control

The performance goal is to minimize input-to-photon latency under a fixed image-quality target. The first candidate is a versioned PQC application profile over the current WebRTC/ICE/TURN foundation. It separates input and control from screen updates. The native client can also evaluate QUIC on a direct UDP route. Compare both against the current lossless-only profile before selecting defaults. [WebRTC data channels (RFC 8831)](https://www.rfc-editor.org/rfc/rfc8831.html), [QUIC TLS (RFC 9001)](https://www.rfc-editor.org/rfc/rfc9001.html), [QUIC datagrams (RFC 9221)](https://www.rfc-editor.org/rfc/rfc9221.html).

### Transport and scheduling

| Traffic | Delivery and scheduling |
| --- | --- |
| Approval, key and button transitions, input reset, and display geometry | Small, reliable ordered messages on a dedicated control stream. Dispatch approved input ahead of screen work. Include click coordinates with button transitions and retain the host's release-on-disconnect behavior. |
| Pointer motion | Coalesce to the latest absolute position before sending. When an authenticated datagram path is available, use sequence numbers and the current display generation to discard stale positions. Reliable button transitions mark ordering boundaries so delayed motion cannot overwrite the coordinates associated with a click. |
| Moving screen regions | Carry hardware-encoded video on a paced WebRTC RTP track using SFrame. Skip expired work and request a fresh keyframe whenever decoding can no longer continue from its current reference frames. Reduce bitrate, resolution, or capture rate when the network queue grows. |
| Static text and desktop corrections | Send lossless regions on a separate reliable, lower-priority channel. Tag corrections with the display generation and the frame revision they apply to. Drop superseded corrections so old tiles cannot overwrite newer video. |

WebRTC retains TURN for networks where direct ICE connectivity fails. The QUIC candidate uses reliable streams for control and lossless refresh, with datagrams for motion and time-sensitive media when the measured path supports them. When UDP is blocked, keep the existing WebRTC profile available via TURN over TCP or TLS where deployed and verified. Require the same hybrid key exchange, paired-device proofs and host approval on all PQC paths. Keep screen payloads SFrame-protected in the internet profile and require authenticated, replay-checked protection for input sent outside the reliable control stream. Until that datagram protection is available, coalesce pointer events on the protected reliable stream. [RTP (RFC 3550)](https://www.rfc-editor.org/rfc/rfc3550.html), [SFrame (RFC 9605)](https://www.rfc-editor.org/rfc/rfc9605.html), [Hybrid TLS key agreement (RFC 10024)](https://www.rfc-editor.org/rfc/rfc10024.html).

### Capture and presentation

On macOS, start with continuous ScreenCaptureKit capture and VideoToolbox H.264 in real-time mode with frame reordering disabled. Hand the newest capture to the encoder through a bounded queue and discard obsolete captures before encoding. Use hardware decode where available and present through the Rust-owned wgpu surface on the native client. Keep frame buffers in native memory or GPU resources wherever the operating system supports it. Keep the Tauri WebView on the command and status path. [ScreenCaptureKit stream](https://developer.apple.com/documentation/screencapturekit/scstream), [VideoToolbox real-time option](https://developer.apple.com/documentation/videotoolbox/kvtcompressionpropertykey_realtime), [VideoToolbox frame reordering](https://developer.apple.com/documentation/videotoolbox/kvtcompressionpropertykey_allowframereordering).

Begin with a video stream for motion and apply lossless corrections after motion stops. Benchmark a tile-only path for text-heavy content. Add per-region video selection only if measurements show that the extra processing improves responsiveness or bandwidth at equivalent visual quality. Use bounded queues and one congestion budget so video congestion reduces video quality before it delays control messages. Cap correction chunks and verify that a large refresh can interleave with small WebRTC control messages under packet loss.

### Performance validation

- Measure from physical input to the corresponding visible change on the viewer with a high-speed camera or a shared hardware timer. Use monotonic per-device traces for capture, encode, transport, decode and presentation to attribute delays. Report p50, p95 and p99 latency alongside frame pacing, bandwidth, and CPU/GPU usage.
- Compare the existing lossless transport, the WebRTC candidate and the native QUIC candidate on matched hardware and display refresh rates. Exercise clicks, drags, scrolling, and text-heavy screens across wired LAN, Wi-Fi and forced TURN. Record RTT, jitter, loss, and bandwidth in each run.
- Use 50 ms p50 and 85 ms p95 on a 1080p60 LAN as the initial acceptance targets, with lossless text recovery within 300 ms after motion stops. Set a native LAN stretch target of 35 ms p50 and 60 ms p95 on wired paths with RTT at or below 2 ms. Treat these figures as goals before measurement. Promote a new default only if it improves tail latency at comparable visual quality and maintains reliable clicks, key releases, and reconnects.

## Platform and hosting roadmap

Keep capture and encoding adapters platform-specific. After validating the macOS pipeline, evaluate Media Foundation hardware encoding on Windows and VA-API on Linux. The native viewer retains the Rust document and renderer ownership model as panels and monitors expand.

For hosted operation, the proposed XServer VPS Cloud App VPS runs the app and signaling plane. Managed PostgreSQL holds account and device state; NFS serves shared application artifacts when needed. A separate regular VPS can run TURN and independent workers. Workers should use an authenticated HTTPS API or job queue for communication with the cloud app. The media path may traverse TURN, which cannot decode the endpoint payload under the implemented TLS and SFrame transport.
