NEXUS + RpiConnect V2
=====================

FILES
- nexus_public.py : authenticated web gateway, Cloudflare Quick Tunnel supervisor,
                    interactive PTY terminal and filesystem API
- NEXUS.html      : NEXUS dashboard with the new RpiConnect V2 tab

INSTALL ON THE RASPBERRY PI
1. Put nexus_public.py and NEXUS.html together in ~/nexus/.
2. From Raspberry Pi Connect Remote Shell, run:

   cd ~/nexus
   python3 nexus_public.py install

3. On a first install, set a unique NEXUS password of at least 12 characters.
   An existing NEXUS password configuration is preserved on upgrades.
4. Check the service:

   sudo systemctl status nexus-public
   sudo journalctl -u nexus-public -f

5. Open the https://....trycloudflare.com URL printed in the log. Sign in, then
   select RpiConnect V2 in the dashboard sidebar (or the mobile More menu).

RPI CONNECT V2 FEATURES
- Interactive login shell over a PTY / WebSocket. Supports normal shell commands,
  terminal input, terminal resizing and interactive sudo prompts when the Pi account
  is allowed to use sudo.
- File manager: browse directories, create folders and files, upload, download,
  drag-and-drop upload, drag-and-drop move, copy, cut, paste, rename and delete.
- Basic UTF-8 text editor for files up to 2 MB.
- Multi-select, search/filter, breadcrumbs and keyboard shortcuts Ctrl+C, Ctrl+X,
  Ctrl+V and Delete.

PERMISSIONS AND LIMITS
- NEXUS runs as the normal Linux account that executes the installer. Terminal and
  file-manager operations use that account's permissions. It is not automatically
  root; use sudo in the terminal for privileged tasks if that account is permitted.
- The file browser can access files that the NEXUS account can access. The kernel
  pseudo-filesystems /proc, /sys and /dev are excluded from the file manager.
- The file manager refuses to recursively delete /, /home, the account's home
  directory, or ~/nexus. The operating system still enforces all other permissions.
- Uploads are limited to 100 MB per request. The in-browser text editor is limited
  to 2 MB; larger files can be downloaded and edited elsewhere.
- The browser terminal loads xterm.js and its fit addon from version-pinned jsDelivr
  URLs, so the browser needs internet access to load those assets.

SECURITY
- The gateway binds to 127.0.0.1 only. Cloudflared is the only intended network path.
- Dashboard, API and WebSocket terminal require the signed NEXUS session cookie.
- Login attempts are rate-limited; state-changing browser API calls require a
  same-origin Origin header; cookies are HttpOnly, Secure and SameSite=Strict.
- This gives the authenticated user remote command execution and file access as the
  Linux account running NEXUS. Treat the URL and password like remote-shell access:
  use a unique password and do not share them with untrusted people.
- If the legacy NEXUS Core service is present, its API must listen only on
  127.0.0.1:8000. The installer checks for a wildcard listener on port 8000.
- Cloudflare Quick Tunnel URLs are temporary and can change after a restart.

DISCORD WEBHOOK
The previous uploaded Python file contained a Discord webhook URL. That credential
was removed from the updated script. Rotate/revoke that webhook in Discord because
it was shared in the uploaded source. To configure a replacement, add this property
to ~/nexus/data/public_gateway.json (keep the file private):

   "discord_webhook": "https://discord.com/api/webhooks/..."

The config file is chmod 600 by the installer. Leave it empty to disable notifications.

UPDATING
Upload the new nexus_public.py and NEXUS.html to the same folder, then run:

   cd ~/nexus
   python3 nexus_public.py install

The existing dashboard password is preserved, the service unit is updated, and
nexus-public is restarted.

TROUBLESHOOTING
- Service status: sudo systemctl status nexus-public
- Gateway logs:   sudo journalctl -u nexus-public -f
- Restart:        sudo systemctl restart nexus-public
- Stop:           sudo systemctl stop nexus-public
- If live overview metrics show unavailable, check the legacy NEXUS Core service:
  sudo systemctl status nexus
  curl http://127.0.0.1:8000/api/health
