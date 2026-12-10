PART FOLIO LAN

1. Extract the entire ZIP to a permanent folder on the host computer. Install Python 3.10 or newer on the host. On Windows run Start_Windows.cmd; on Linux/macOS run sh Start_Linux_Mac.sh. First launch requires internet to install the cryptography dependency into .venv. Subsequent starts can run offline.

2. At first launch, create the first Admin in the server console (display name, username and password). Open the printed Host URL and sign in. The password prompt hides typed characters. The LAN workspace starts empty. Upload BOMs with Project actions. Your standalone installation is separate.

3. From the logo menu choose Manage accounts. Create an Engineer or a Manager as the Admin, or an Engineer as a Manager and give that person the Team URL and their own credentials. Users sign in using a browser on the same LAN. Host and clients must be reachable on TCP port 8443; on Windows allow incoming connections on the Private network. Guest Wi-Fi client isolation can prevent connections.

4. The host generates a self-signed HTTPS certificate. Before entering credentials on a new device, compare the certificate's SHA-256 fingerprint in the browser certificate viewer against the one shown on the host console. You can distribute and trust the verified public server_data/server.crt through your IT process. Keep the host IP stable. If it changes or the certificate expires, stop the host, archive server.crt and tls.key outside the folder, then restart to generate and verify a new certificate. Do not move the engineer-password.key when renewing TLS.

5. The original Admin can create and remove Managers and Engineers and change them between those roles. Managers can create and remove Engineers. Engineers use the inventory features. Role changes and removal invalidate the affected account's sessions.

6. In Manage accounts, the Admin can view Manager and Engineer passwords. Managers can view Engineer passwords. Enter your own password to reveal one. Use passwords dedicated to this app. Protect the database and its password recovery key together.

Reset in the logo menu opens a scope selector and confirmation. Personal reset restores this browser account's theme, column and export preferences and filters. Complete reset is available to the Admin and Managers. It clears shared BOMs, builds, categories, thresholds and stock while retaining accounts.

Upgrade: stop the server and back up server_data. Replace the application files in the existing installation, retain server_data and restart. The earliest existing Admin remains Admin. Additional existing Admins become Managers; those Managers must sign in once before their passwords can be revealed.

7. Saved changes are committed to the host SQLite database. Other open workspaces check for changes about every 2.5 seconds. Updates pause while a dialog is open or the planned-boards field is focused. If another person saved first, the server rejects the stale edit. Close the editor, refresh and reapply it. After a dropped connection, refresh and check the saved stock/build count before retrying. Clients require the host for reads and writes. Personal display theme and splash preferences are kept in the browser. Explicit exports save files on the user's device.

8. Keep the console running. Ctrl+C stops the host. To back up, stop the host and copy the complete server_data directory to a protected location. To restore, stop the host and restore that directory to the same path. To update the application, retain server_data. Never share the host folder as a network drive or distribute server_data to engineers. Distribute the Team URL instead.
