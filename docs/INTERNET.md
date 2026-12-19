# Internet deployment

Internet mode uses the same device pairing and foreground host approval as LAN mode. It carries hybrid TLS and SFrame-protected frames over a WebRTC data channel. ICE can use a direct path or an authenticated TURN relay. Neither endpoint needs an inbound VNC port.

## 1. Pair the host and viewer

Follow [Pair the devices](../README.md#pair-the-devices) to exchange the device public keys and host certificate. Keep the local identity directories in place. Internet mode uses the same files and has its own signaling credentials.

## 2. Deploy signaling and TURN

On the signaling machine, run:

```sh
mkdir -p .vnc-pqc
vnc-pqc signal-init .vnc-pqc/signal
vnc-pqc signal .vnc-pqc/signal 127.0.0.1:8562
```

Run this process behind a reverse proxy with a publicly trusted TLS certificate and WebSocket forwarding. The listener accepts only loopback addresses. This Caddyfile publishes the signaling service on a dedicated hostname:

```caddyfile
signal.example.com {
    reverse_proxy 127.0.0.1:8562
}
```

Copy `host.token` to the host and `viewer.token` to the viewer using a trusted channel. Keep the source token files at the signaling service. Each token authenticates one role for one pair. Rotate both files with `signal-init` and restart the signaling service when re-provisioning the pair. Avoid logging the `Authorization` header or WebSocket payloads at the reverse proxy. [Caddy reverse proxy configuration](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy).

Deploy an authenticated [coturn server](https://github.com/coturn/coturn/blob/master/examples/etc/turnserver.conf) or use a managed TURN service. For coturn, enable long-term credentials, set a realm, and provision separate host and viewer users with strong passwords. Give the endpoints the public TURN hostname. Publish the TURN listener port and the configured UDP relay port range. If the TURN server sits behind NAT, configure its external-to-local address mapping and forward that same relay range. For `turns:` over TCP, configure coturn with a publicly trusted certificate for the TURN hostname and publish its TLS listener. TURN over UDP is the path exercised in the automated relay test. [TURN protocol](https://www.rfc-editor.org/rfc/rfc8656.html).

## 3. Configure both endpoints

Save a JSON file on each endpoint. This is the host example. For the viewer, use its own signaling token file, TURN username, and TURN password file. File paths are relative to the JSON file unless absolute.

```json
{
  "signaling": "wss://signal.example.com/",
  "token_file": "host.token",
  "ice": [
    {
      "urls": ["stun:turn.example.com:3478"]
    },
    {
      "urls": ["turn:turn.example.com:3478?transport=udp"],
      "username": "vnc-host",
      "password_file": "host.turn-password"
    }
  ],
  "relay_only": false
}
```

Use a signaling base URL ending in `/`. To require TURN for a connectivity test, start both endpoints with `relay_only` set to `true`. To test locally without a reverse proxy, the client permits `ws://127.0.0.1:8562/`. Public signaling URLs require `wss:`. Keep the token and TURN password files private.

## 4. Connect

Run the host on one network:

```sh
vnc-host .vnc-pqc/host .vnc-pqc/viewer.pub --internet .vnc-pqc/host-internet.json
```

On the viewer's network, start the browser bridge or native viewer:

```sh
vnc-pqc browser .vnc-pqc/viewer .vnc-pqc/host.pem .vnc-pqc/host.pub --internet .vnc-pqc/viewer-internet.json

vnc-desktop .vnc-pqc/viewer .vnc-pqc/host.pem .vnc-pqc/host.pub --internet .vnc-pqc/viewer-internet.json
```

For the browser, open the launch link printed by the bridge. Choose **View** or **Control**, select **Connect**, and enter the displayed `allow N` at the host console. The viewer shows **WebRTC** on a direct session and **TURN** when the selected ICE path includes a relay. Select **Disconnect** or type `stop` at the host to close the session.

To validate deployment without sharing your real screen, append `--synthetic` to the host command. Test from a separate network, then repeat with relay-only policy enabled. Confirm a moving test image, the TURN status in the forced path, both permission modes, and disconnect from each end.

If the viewer reports that connection failed, check the host console and the browser bridge or native viewer terminal. An unavailable host indicates that it has not registered, is already sharing, or is renewing its signaling slot. An ICE timeout indicates that the offered paths could not establish a data channel. For relay-only failures, check the TURN address, credentials, and relay firewall configuration before debugging device pairing.
