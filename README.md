# AirDropX

Grab it. Throw it. Share it.

AirDropX is a local-network file-sharing prototype. It discovers other running AirDropX instances over UDP and browser devices connected to the same AirDropX host. A receiver must approve each file before it is uploaded over HTTP or HTTPS. The responsive browser UI works on desktop and mobile browsers.

## Run it

1. Install Python 3.10 or newer.
2. In this folder, run `python -m pip install -r requirements.txt`.
3. Run `python app.py`.
4. Open `http://localhost:8765` on the host computer. For Android camera access, use the HTTPS setup below, then open `https://<computer-LAN-IP>:8765` on every device. Browser devices using this same host can send to and receive from one another; browser-to-browser file contents are relayed through the host.

Allow inbound TCP port `8765` and UDP port `39876` in the host firewall. Network discovery may be blocked by guest Wi-Fi isolation, VPNs, or router settings. Browser devices appear automatically after opening the same AirDropX host; discovery of other AirDropX servers requires broadcast traffic to pass between them.

## Gestures

Choose a file, enable gesture control, pinch your thumb and index finger to grab, then open your hand while pointing at a device card to send. Hand landmarks are detected in the browser with MediaPipe Tasks Vision; the model and library are loaded from their public CDNs when gesture control is enabled. Browsers block camera access from plain HTTP LAN addresses. `localhost` works on the computer running AirDropX; phones and other computers must use a trusted HTTPS address. File sending by button does not require the camera.

### Enable HTTPS for LAN camera access

Use a locally trusted certificate so the browser accepts HTTPS without a certificate warning. The following Windows example uses [mkcert](https://github.com/FiloSottile/mkcert):

1. Install mkcert (for example, `winget install FiloSottile.mkcert`) and open a new PowerShell window.
2. Run `mkcert -install` on the computer hosting AirDropX.
3. Find that computer's LAN IPv4 address with `ipconfig` (for example, `192.168.1.9`).
4. Create a certificate for that address:

   ```powershell
   New-Item -ItemType Directory -Force instance | Out-Null
   mkcert -cert-file instance\airdropx.pem -key-file instance\airdropx-key.pem localhost 127.0.0.1 192.168.1.9
   ```

5. Configure and start AirDropX in the same PowerShell window:

   ```powershell
   $env:AIRDROPX_CERT_FILE = "$PWD\instance\airdropx.pem"
   $env:AIRDROPX_KEY_FILE = "$PWD\instance\airdropx-key.pem"
   python app.py
   ```

6. On Android, install and trust the mkcert root certificate from the host computer. Run `mkcert -CAROOT` on the host to locate `rootCA.pem`, transfer that file privately to the phone, then use Android Settings > Security > Encryption & credentials > Install a certificate > CA certificate. Menu names vary by Android version. Only install a root certificate you created and control.
7. Open `https://<computer-LAN-IP>:8765` on the phone and allow camera access. Use HTTPS on all AirDropX hosts you want to send to from an HTTPS page; otherwise the browser may block the transfer as mixed content. If the LAN IP changes, generate a new certificate for the new IP.

Without a trusted certificate, browsers may still block camera access even if you click through a certificate warning. The HTTP file-transfer workflow remains available without camera gestures.

Android phones use their mobile browser rather than a separate native app. Devices that open different AirDropX hosts are not part of one shared browser-device list; use the same host URL when sharing between browser clients. The 3D-style visual treatment is CSS-based.

## Security and limits

- Every incoming request must be accepted on the receiving device before its contents are uploaded.
- The upload endpoint requires a per-offer token and checks the offered file size and name.
- Transfers are limited to 100 MiB by default and stored in `instance/received`.
- This prototype is intended for trusted local networks. It does not provide end-to-end encryption, user accounts, or protections against a malicious device on the same network. Do not expose it directly to the public internet.
- The camera model is optional; the normal file-picker and device-button workflow remains available if camera access or the CDN is unavailable.
