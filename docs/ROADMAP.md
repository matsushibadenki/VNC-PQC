# Roadmap

| Status | Work |
| --- | --- |
| 🟢 [Done] | Copy PQC Kit's Rust implementation and use its hybrid device proofs over a mandatory hybrid TLS 1.3 transport. |
| 🟢 [Done] | Pair one viewer and host, approve view and control separately, and stop sharing from the host console. |
| 🟢 [Done] | Implement macOS primary-display capture, pointer and keyboard input, and lossless changed-tile transfer. |
| 🟢 [Done] | Add a loopback browser viewer, a Tauri 2 viewer with a native wgpu display, and dockable controls. |
| 🟢 [Done] | Localize the shared UI in English, Japanese, and Simplified Chinese. |
| ⭕️ [Pending] | Verify live Screen Recording and Accessibility permissions and input behavior on a separately paired macOS desktop. |
| 🟠 [Next] | Move to continuous capture, measure end-to-end latency, and add a low-latency hardware video path with lossless refresh and a separate cursor channel. |
| 🟢 [Done] | Add authenticated Axum signaling and WebRTC data channels with ICE and TURN for the Rust endpoints. |
| 🟢 [Done] | Require SFrame for lossless desktop updates in internet mode, with keys derived from the authenticated hybrid TLS session. |
| ⭕️ [Pending] | Run a public WSS/coturn deployment test from two independent networks and measure relay performance. |
| 🟠 [Next] | Build a PQC-capable browser-only client and validate interoperability. |
| 🔴 [Later] | Add provisioned device identities, passkeys, and operating-system credential storage. |
| 🔴 [Later] | Add Windows and Linux host adapters, multi-monitor sessions, and separately approved clipboard or file transfer. |
| 🔴 [Later] | Add a separately configured RFB interoperability gateway, commercial administration, and policy-managed unattended sessions. |

The performance goals from the proposal are 50 ms median and 85 ms p95 LAN input-to-photon latency, up to 60 fps at 1080p, and lossless refresh within 300 ms after motion stops. These are targets for the video pipeline and require measurements on representative devices and networks. The initial lossless-only path targets five capture attempts per second.
