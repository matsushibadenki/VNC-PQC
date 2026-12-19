# Roadmap

| Status | Work |
| --- | --- |
| 🟢 [Done] | Copy PQC Kit's Rust implementation and use its hybrid device proofs over a mandatory hybrid TLS 1.3 transport. |
| 🟢 [Done] | Pair one viewer and host, approve view and control separately, and stop sharing from the host console. |
| 🟢 [Done] | Implement macOS primary-display capture, pointer and keyboard input, and lossless changed-tile transfer. |
| 🟢 [Done] | Add a loopback browser viewer, a Tauri 2 viewer with a native wgpu display, and dockable controls. |
| 🟢 [Done] | Localize the shared UI in English, Japanese, and Simplified Chinese. |
| 🟢 [Done] | Add authenticated Axum signaling and WebRTC data channels with ICE and TURN for the Rust endpoints. |
| 🟢 [Done] | Require SFrame for lossless desktop updates in internet mode, with keys derived from the authenticated hybrid TLS session. |
| 🟠 [Next] | Implement an opt-in [RFB 3.8 VNC server](ARCHITECTURE.md#vnc-server-interoperability) backed by the existing Rust host. Verify full and incremental updates, view/control approval, input, and disconnect with two independent VNC clients. |
| 🟠 [Next] | Establish an input-to-photon baseline for the current lossless profile, separating capture and encode time, transport time, and viewer presentation time. |
| 🟠 [Next] | Build the [low-latency WebRTC profile](ARCHITECTURE.md#low-latency-remote-control) with continuous macOS capture, hardware-encoded SFrame video, separate reliable control and lossless correction channels, and coalesced pointer motion. Validate under LAN, Wi-Fi, and relayed conditions. |
| 🟠 [Next] | Build a PQC-capable browser-only client and validate interoperability. |
| 🔴 [Later] | Benchmark a native QUIC streams/datagrams profile against WebRTC with matched image quality and the same PQC and device-approval requirements. Use the results to choose the native default. |
| 🔴 [Later] | Add provisioned device identities, passkeys, and operating-system credential storage. |
| 🔴 [Later] | Add Windows and Linux host adapters, multi-monitor sessions, and separately approved clipboard or file transfer. |
| 🔴 [Later] | Add commercial administration and policy-managed unattended sessions. |
| ⭕️ [Pending] | Verify live Screen Recording and Accessibility permissions and input behavior on a separately paired macOS desktop. |
| ⭕️ [Pending] | Run a public WSS/coturn deployment test from two independent networks and measure relay performance. |

At 1080p60, the initial LAN targets are 50 ms p50 and 85 ms p95 input-to-photon latency and lossless refresh within 300 ms after motion stops. The native wired-LAN stretch targets are 35 ms p50 and 60 ms p95 at RTT at or below 2 ms. These figures are acceptance targets awaiting measurement. See [performance validation](ARCHITECTURE.md#performance-validation) for the test conditions.
