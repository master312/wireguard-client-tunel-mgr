# Lab Tunnel Manager: TODO

## Later: desktop app for COSMIC

**Status:** not started. Start after the backend works and its API is stable.

**What:** a desktop app that does the same as the web page (VPN status, switching, leak checks,
interfaces) by talking to the Lab Tunnel Manager backend over its HTTP API. It's only another client:
no logic of its own, nothing new runs on the VM.

**Target:** COSMIC desktop first. It should also work elsewhere ("universal"), so it shouldn't
depend on COSMIC to run.

**Nice to have:**
- Tray / panel indicator coloured by status (protected, leak, no VPN), visible without opening the window.
- Desktop notification when a leak is detected or cleared.
- Quick VPN switch from the indicator menu.
- Backend URL and password in a small settings screen (same password as the web page).

**Open questions (decide when we get here):**
- Native COSMIC app (Rust + libcosmic, like COSMIC's own apps) or something lighter that wraps the
  existing web page?
- What "universal" means here: a Flatpak that runs on any distro, or just "works on other desktops too"?
- COSMIC panel applet, a normal window app, or both?
- How it's installed on NixOS.
