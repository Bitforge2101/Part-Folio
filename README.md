# Part Folio

Part Folio is available as a standalone browser app and a LAN-hosted team app.

## Downloads

- Standalone: open `standalone/Part-Folio.html` in a browser.
- LAN server: follow `lan/READ_ME_FIRST.txt`.

## LAN data privacy

The LAN server stores inventory, BOMs, user accounts, TLS certificates, and password recovery keys in `lan/server_data/` on the host computer. Keep this folder on the host and out of GitHub. The repository ignore rules exclude it and related credentials.

## Releases

A version tag such as `v1.0.0` triggers the release workflow. The workflow attaches a standalone HTML file and a LAN ZIP to the GitHub Release. The current in-app “Check for updates” control is still a placeholder. Users can download a release manually until an in-app release checker is implemented.
