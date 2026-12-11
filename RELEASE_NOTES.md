# v0.1.1 — Security fixes

**Read this first.** OctoShield was submitted to the official OctoPrint Plugin Repository and
[rejected](https://github.com/OctoPrint/plugins.octoprint.org/pull/1532): the reviewer considered it unsafe and
advised against installing it. This release fixes the security problems and false claims found in a
full review afterwards, but it has **not been independently reviewed** and has **not been tested on real
firewall hardware**. It is published as the stable release so that everyone on 0.1.0 is offered
these fixes through OctoPrint's update check. A firewall belongs on a dedicated router or gateway; if you use
OctoShield, use it with UniFi or the Manual provider, start in Monitor Mode, and read the
[recovery guide](https://github.com/maxhayim/OctoPrint-OctoShield/blob/main/docs/recovery.md).

**If you installed the nftables root helper, reinstall it** after updating (Settings → OctoShield →
Diagnostics shows the command). The helper fix below only takes effect in the reinstalled copy.

## Security fixes
- **Root helper:** the installed helper now ignores
  `OCTOSHIELD_NFT` / `OCTOSHIELD_STATE_DIR` and runs `nft`, `conntrack` and `journalctl` from fixed system
  directories only. Before, a sudo setup that kept the caller's environment would let the OctoPrint user
  make root run any program.
- **Stored keys:** a stored secret (UniFi API key, SMTP/MQTT password, webhook secret) is no longer reused
  when its URL or host changes, so it cannot be redirected to another host. After changing a URL, enter
  the key again.
- **SMTP alerts:** verify the server certificate and refuse to send a password without TLS.

## Corrected claims
- nftables verification no longer counts traffic from the printer to the Pi itself as proof that its
  internet traffic crosses the firewall. A printer routed through another router could previously show
  as verified.
- Status labels now read "Blocking — Verified / Unverified" and "Partially Blocking". "Verified" does not
  rule out other ways out (another network, spoofed addresses, DNS tunnelling); the README explains this.
- The syslog receiver is documented as unauthenticated and never counts towards Verified.

## Other changes
- Repository follows the OctoPrint plugin cookiecutter template.
- UniFi or your own router (Manual) are the recommended setups; nftables is marked advanced.
- Dead code and an unused setting removed.

Full list: [CHANGELOG](https://github.com/maxhayim/OctoPrint-OctoShield/blob/main/CHANGELOG.md).

## Install
Plugin Manager → Get More → from URL:
`https://github.com/maxhayim/OctoPrint-OctoShield/releases/download/v0.1.1/octoprint_octoshield-0.1.1-py3-none-any.whl`

Verify downloads against `SHA256SUMS.txt`.

## Tested
Unit tests on Python 3.9, 3.11, 3.12 and 3.13; end-to-end tests against OctoPrint 2.0.2 with the virtual
printer; nftables enforcement in Linux network namespaces (GitHub Actions). Runs on a Raspberry Pi 4
(OctoPrint 2.0.2) with no firewall provider. Not tested on real firewall hardware.
