# AuraTV Fire TV Remote & Launcher Studio

Apple tvOS-inspired responsive dark-glass remote control and AuraTV launcher studio for **Fire TV Stick 4K Max**, hosted at `https://prashkr24.github.io/pkmsi-firetv/`.

## Features
- **Authenticated Access Gate:** Client-side salted PBKDF2-HMAC-SHA256 verification (210,000 iterations via Web Crypto API with a pure-JS fallback for HTTP LAN origins), zero persisted passwords or hashes, plus ephemeral server-issued Bearer session tokens against the local ADB bridge or AuraTV LAN API.
- **Siri-Style TV Remote:** Circular tactile D-pad, Back, Home, Fire OS Settings, AuraTV Control Center, media transport, volume/mute, sleep, full PC keyboard shortcuts, text input sender, live TV screenshot preview (manual or 2s auto-refresh), and 1-click **60 FPS scrcpy** launcher.
- **Apps Launcher:** Curated 1-click tiles for Jellyfin, Plex, Netflix, Apple TV, Prime Video, YouTube, JioHotstar, SonyLIV, ZEE5, Discovery+, Crunchyroll, VLC, Fire Settings, AuraTV, and Projectivy, plus dynamic installed package search.
- **AuraTV Launcher Studio:** Live theme switching (`Dark Glass`, `OLED`, `Aerial`), Top Shelf mode toggle (`Media`, `Ambient`), Jellyfin/Plex server configuration push, custom 1080p Aerial wallpaper upload, Home Override switcher (`AuraTV` / `Projectivy` / `Stock Fire TV`), and live Fire TV diagnostics & logcat viewer.

## Local Windows ADB Bridge
Start the companion local ADB bridge on your Windows PC:

```powershell
python firetv_bridge.py
```

The web app works both locally at `http://localhost:8765/` and from GitHub Pages at `https://prashkr24.github.io/pkmsi-firetv/` (connecting to `http://127.0.0.1:8765`). When away from home, the hosted app runs cleanly in Demo / Offline Preview mode.
