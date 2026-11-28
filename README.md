# Gateway Server

Handles invite-based login, Discord-protected admin invite issuing, VPN server registration, server selection, peer registration, and persisted state.

## Requirements

- Node.js
- TypeScript
- Fastify

## Setup

1. Run `npm install`
2. Copy `.env.example` to `.env`
3. Set the following values:

- `AUTH_SECRET`
- `GATEWAY_SHARED_SECRET`
- `HTTP_PORT`
- `PUBLIC_BASE_URL`
- `DISCORD_CLIENT_ID`
- `DISCORD_CLIENT_SECRET`
- `DISCORD_REDIRECT_URI`
- `DISCORD_USER_REDIRECT_URI`
- `DISCORD_ADMIN_USER_IDS`
- `USER_SESSION_TTL_HOURS`
- `CLIENT_PROTOCOL_SCHEME`
- `INVITE_LINK_BASE_URL` if invite links should point somewhere other than `/invite/:code`
- `GATEWAY_STATE_FILE` if you want a custom state path
- `CLIENT_ALLOWED_IPS` controls the routes installed on Windows clients. The default `10.10.0.0/24` keeps normal internet traffic outside the VPN. Use `0.0.0.0/0,::/0` only after VPN server NAT/routing is confirmed.

### User login page

Open `/` or `/login` for the user-facing web login. First-time users enter an invite code and sign in with Discord. The gateway stores that invite on the Discord account, then the browser opens the Windows client with a `gsm-vpn://login` deep link. Returning users can sign in with Discord without entering the invite code again.

The deep link carries a short-lived one-time login code, not the VPN session token. The Windows client exchanges that code through `/auth/app/exchange` and stores the issued VPN session locally.

For Discord OAuth, add both redirect URLs to the Discord application:

- admin: `DISCORD_REDIRECT_URI`
- user: `DISCORD_USER_REDIRECT_URI`

Admin `/admin` includes a Users section. Admins can see Discord-authenticated users, disconnect a user's active VPN peer, or disable/enable the user. Disabled users are rejected even if their Windows client still has a saved token.

### Discord admin login

Create a Discord application, add the redirect URI from `DISCORD_REDIRECT_URI`, and set `DISCORD_CLIENT_ID` / `DISCORD_CLIENT_SECRET`.

Set `DISCORD_ADMIN_USER_IDS` to a comma-separated list of Discord user IDs that can access `/admin`.

Open `/admin`, log in with Discord, and issue invite links from the admin page. The issue form lets admins choose the expiration date/time from a calendar-time picker and choose one-time or n-use invites. One-time is the default.

The admin page also shows the registered VPN node list, per-node on/off switches, and a global gateway on/off switch. Turning the gateway off blocks client `/login`, `/servers`, and `/connect` requests with HTTP 503, while admin access, invite management, and node registration stay available. Turning a node off keeps it visible in admin but excludes it from new connection selection.

### Invite login

The direct `POST /login` email/invite API is disabled. VPN sessions are issued only through Discord OAuth. Admin-issued invite codes are single-use by default, can be limited to an email address, can have a custom max use count, and expire automatically at the selected date/time. After a code is registered to a Discord account, the account must keep a registered invite code to use VPN APIs.

`INVITE_CODE` is still supported as an optional legacy fallback, but new deployments should issue links from `/admin` instead of using a shared static code.

## Run

```bash
npm run dev
```

## Build

```bash
npm run build
```

## Notes

- Lease state, issued invites, and gateway settings are stored in `.data/gateway-leases.json` by default.
- Registered VPN node data is held in memory and refreshes when VPN servers call `/vpn/register` and connect to `/vpn/info`.
- The gateway no longer uses static `VPN_SERVER_A_URL` / `VPN_SERVER_B_URL` entries. VPN servers register themselves through `/vpn/register`.
