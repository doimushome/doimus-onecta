# Doimus — Daikin Onecta

Control Daikin air conditioners through the **Onecta cloud**.

## Setup

1. Install the plugin and open its settings.
2. Enter the **email and password of your Daikin account** — the same ones the Onecta app uses.
3. The plugin signs in and registers every air conditioner on the account.

The password is stored encrypted on the hub, redacted from every API response, and only used to obtain tokens.

## Config

| Field | Type | Default | Description |
|---|---|---|---|
| `email` | string | — | Daikin account email |
| `password` | string | — | Daikin account password |
| `pollInterval` | int | 60 | Poll interval in seconds (min 30) |
| `houseMode` | `all` \| `only` | `all` | Set to `only` to register only the Onecta houses listed in `siteWhitelist` |
| `siteWhitelist` | string[] | `[]` | Onecta house names or IDs to include when `houseMode` is `only` |
| `excludedDevices` | string[] | `[]` | Device, gateway or management-point IDs to ignore (not registered, polled or shown) |

Houses come from the Onecta `GET /v1/sites` endpoint, which maps each gateway to its site (`id`, `name`, `gatewayDevices`). Site info is used only to choose and label devices; it is not stored as device metadata. If that endpoint is unavailable for your account's token, the plugin logs a warning and registers every gateway as before; use `excludedDevices` as the manual fallback. Device IDs never change when filtering by house — only the registered set and the display name (suffixed with the house name in `only` mode) change.

The plugin uses the Daikin Onecta mobile-app sign-in flow and ships with the public mobile-app OAuth client credentials taken from [homebridge-daikin-cloud](https://github.com/mp-consulting/homebridge-daikin-cloud) (`src/api/daikin-types.ts`), so no extra hub configuration is required. If needed, you can override them with hub environment variables: `ONECTA_API_KEY`, `ONECTA_CLIENT_ID`, `ONECTA_CLIENT_SECRET` (also accepts `DAIKIN_API_KEY`, `DAIKIN_CLIENT_ID`, `DAIKIN_CLIENT_SECRET`), and optionally `ONECTA_REDIRECT_URI`, `ONECTA_GIGYA_BASE`, `ONECTA_IDP_TOKEN_URL` / `ONECTA_SCOPE`.

## Devices

| Device | Type | Capabilities |
|---|---|---|
| Air conditioner | `air_conditioner` | `on`, `target_temp`, `temperature`, `mode`, modes (Heat, Cool, Auto, Fan, Dry) |

Units that can both cool and heat use the dedicated `air_conditioner` device
class, so the app shows the active mode (heating vs cooling) instead of a
heat-only thermostat card.

## License

Released under the [Apache License 2.0](LICENSE.md).
The Doimus name and logo are trademarks and are not licensed under this license.
