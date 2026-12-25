"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const auth = require("./auth");

function sessionFile() {
  const dir = process.env.DOIMUS_DATA || path.join(os.homedir(), ".doimus");
  return path.join(dir, "doimus-onecta-session.json");
}

function loadStoredTokens() {
  try {
    const raw = JSON.parse(fs.readFileSync(sessionFile(), "utf8"));
    return raw && raw.access_token && raw.refresh_token ? raw : null;
  } catch (_) {
    return null;
  }
}

function storeTokens(t) {
  if (!t || !t.access_token || !t.refresh_token) return;
  try {
    const file = sessionFile();
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(t), { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (err) {
    if (log) log("warn", `Could not cache Onecta session: ${err.message}`);
  }
}

// Tests point this at a local mock; deployments use the real base.
const API_BASE = process.env.ONECTA_API_BASE || "https://api.onecta.daikineurope.com";

// Refresh a little before expiry so a poll never races the deadline.
const EXPIRY_MARGIN_SECONDS = 60;

let savedApi = null;
let log = null;
let pollTimer = null;
let pollInFlight = false;
let tokens = null;
let authInFlight = null;
let restartTimer = null;
let currentConfig = null;

function scheduleRestart() {
  if (!currentConfig || !savedApi) return;
  if (restartTimer) clearTimeout(restartTimer);
  restartTimer = setTimeout(() => {
    restartTimer = null;
    module.exports.stop();
    module.exports.start(currentConfig, savedApi).catch((e) =>
      log && log("error", `Onecta restart after sign-in failed: ${e.message}`),
    );
  }, 500);
  restartTimer.unref();
}
// deviceId -> { gatewayId, embeddedId }
const known = new Map();

// The hub's config, or an empty object when the hub is not attached yet.
function apiConfig() {
  return (savedApi && savedApi.getConfig && savedApi.getConfig()) || {};
}

function excludedSet() {
  const raw = apiConfig().excludedDevices;
  const list = Array.isArray(raw) ? raw : [];
  return new Set(list.map((v) => String(v).trim()).filter(Boolean));
}

function isExcluded(excluded, gatewayId, embeddedId, deviceId) {
  return (
    excluded.has(deviceId) ||
    excluded.has(String(gatewayId)) ||
    excluded.has(String(embeddedId))
  );
}

function houseConfig() {
  const cfg = apiConfig();
  const list = Array.isArray(cfg.siteWhitelist) ? cfg.siteWhitelist : [];
  return {
    mode: cfg.houseMode === "only" ? "only" : "all",
    whitelist: new Set(list.map((v) => String(v).trim()).filter(Boolean)),
  };
}

// GET /v1/sites maps each gateway id to the Onecta "house" (site) that owns it.
// A failure is a warning, never a startup error: registration must still work
// for accounts whose token cannot read /sites.
async function fetchSitesByGateway() {
  const byGateway = new Map();
  try {
    const sites = await apiRequest("GET", "/v1/sites");
    if (!Array.isArray(sites)) throw new Error("unexpected response");
    for (const site of sites) {
      const info = { id: String(site.id || ""), name: String(site.name || "") };
      for (const gatewayId of site.gatewayDevices || []) {
        byGateway.set(String(gatewayId), info);
      }
    }
  } catch (err) {
    log("warn", `Could not read Onecta sites (${err.message}); house filtering is disabled.`);
  }
  return byGateway;
}

function siteIsAllowed(site, house) {
  if (house.mode !== "only" || house.whitelist.size === 0) return true;
  return house.whitelist.has(site.id) || house.whitelist.has(site.name);
}

// The hub's climate mode codes use numbers, while Onecta names its
// operating modes. Fan/Dry carry no heating direction at all. This is the one
// list of them: the hub's number, the Onecta name and the label the app shows.
const MODES = [
  { num: 1, name: "fanOnly", label: "Fan" },
  { num: 2, name: "heating", label: "Heat" },
  { num: 3, name: "cooling", label: "Cool" },
  { num: 6, name: "auto", label: "Auto" },
  { num: 7, name: "dry", label: "Dry" },
];

// Declarative UI descriptor — rendered generically by the mobile app. The
// built-in climate hero cannot reach Fan/Dry/Auto, so they are named here.
// The temperature bounds come from the unit's own setpoint when it reports
// them, so the stepper cannot offer a value the AC would reject.
function descriptorFor(setpoint) {
  const min = typeof setpoint?.minValue === "number" ? setpoint.minValue : 16;
  const max = typeof setpoint?.maxValue === "number" ? setpoint.maxValue : 32;
  const step = typeof setpoint?.stepValue === "number" && setpoint.stepValue > 0 ? setpoint.stepValue : 1;
  return {
    sections: [
      {
        title: "Air conditioner",
        rows: [
          { type: "toggle", key: "on", label: "On/Off" },
          {
            type: "segment",
            key: "mode",
            label: "Mode",
            options: MODES.map((m) => ({ value: m.num, label: m.label })),
          },
          {
            type: "stepper",
            key: "target_temp",
            label: "Target temperature",
            min,
            max,
            step,
            unit: "celsius",
          },
          { type: "value", key: "temperature", label: "Room temperature", unit: "celsius" },
        ],
      },
    ],
  };
}

function credentials() {
  const cfg = apiConfig();
  return { email: cfg.email, password: cfg.password };
}

// One sign-in at a time: startup, a poll and a command can all need a token at
// the same moment, and Gigya treats repeated logins as suspicious.
async function ensureToken() {
  const now = Math.floor(Date.now() / 1000);
  const valid =
    tokens &&
    tokens.access_token &&
    tokens.expires_at &&
    tokens.expires_at - EXPIRY_MARGIN_SECONDS > now;
  if (valid) return tokens.access_token;
  if (authInFlight) return authInFlight;

  authInFlight = (async () => {
    if (!tokens) tokens = loadStoredTokens();
    if (tokens && tokens.refresh_token) {
      try {
        const next = await auth.refresh(tokens.refresh_token);
        tokens = { ...tokens, ...next, refresh_token: next.refresh_token || tokens.refresh_token };
        storeTokens(tokens);
        return tokens.access_token;
      } catch (err) {
        log("warn", `Token refresh failed (${err.message}); signing in again.`);
        tokens = null;
      }
    }
    const { email, password } = credentials();
    if (!email || !password) {
      throw new Error("Not signed in — use Sign in with Daikin above.");
    }
    tokens = await auth.login(email, password);
    storeTokens(tokens);
    return tokens.access_token;
  })();

  try {
    return await authInFlight;
  } finally {
    authInFlight = null;
  }
}

async function apiRequest(method, path, body) {
  const token = await ensureToken();

  const resp = await fetch(`${API_BASE}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  if (resp.status === 401 || resp.status === 403) {
    // Drop the token so the next call signs in again rather than replaying a
    // credential the server has already rejected.
    tokens = null;
    throw new Error("Daikin Onecta rejected the access token.");
  }
  if (resp.status === 429) {
    throw new Error("Daikin Onecta rate limit reached; waiting for the next poll.");
  }
  if (!resp.ok) {
    const detail = await resp.text().catch(() => "");
    throw new Error(`Daikin Onecta HTTP ${resp.status}${detail ? `: ${detail.slice(0, 200)}` : ""}`);
  }
  if (resp.status === 204) return null;
  return resp.json();
}

// Onecta wraps every value in a characteristic envelope: { value, settable, ... }.
function valueOf(characteristic) {
  return characteristic && characteristic.value !== undefined
    ? characteristic.value
    : undefined;
}

function setpointFor(temperatureControl, operationMode) {
  const modes = (temperatureControl && temperatureControl.operationModes) || {};
  const forMode = modes[operationMode];
  if (!forMode || !forMode.setpoints) return null;
  return forMode.setpoints.roomTemperature || forMode.setpoints[Object.keys(forMode.setpoints)[0]] || null;
}

// Hub climate codes for the heating direction: heating_mode carries 1 heat,
// 2 cool and 3 auto, while heating_state knows only heat and cool.
const HEATING_MODE = new Map([["heating", 1], ["cooling", 2], ["auto", 3]]);
const HEATING_STATE = new Map([["heating", 1], ["cooling", 2]]);

function stateFromPoint(point, setpoint = setpointFor(valueOf(point.temperatureControl), valueOf(point.operationMode))) {
  const isOn = valueOf(point.onOffMode) === "on";
  const operationMode = valueOf(point.operationMode);
  const sensory = valueOf(point.sensoryData) || {};
  const roomTemp = valueOf(sensory.roomTemperature);

  const heating_mode = isOn ? HEATING_MODE.get(operationMode) || 0 : 0;
  const heating_state = isOn ? HEATING_STATE.get(operationMode) || 0 : 0;

  return {
    on: isOn,
    mode: MODES.find((m) => m.name === operationMode)?.num || 3,
    // Room temperature is absent on units without a sensor; report 0 rather
    // than inventing a reading.
    temperature: typeof roomTemp === "number" ? roomTemp : 0,
    target_temp: setpoint && typeof setpoint.value === "number" ? setpoint.value : 22,
    heating_mode,
    heating_state,
  };
}

async function fetchGatewayDevices() {
  const data = await apiRequest("GET", "/v1/gateway-devices");
  if (!Array.isArray(data)) throw new Error("Unexpected response from Daikin Onecta");
  return data;
}

function climatePoints(gateway) {
  return (gateway.managementPoints || []).filter(
    (point) => point.managementPointType === "climateControl",
  );
}

function eachClimatePoint(gateways, fn) {
  for (const gateway of gateways) {
    const online = valueOf(gateway.isCloudConnectionUp) !== false;
    for (const point of climatePoints(gateway)) {
      fn(gateway, point, online);
    }
  }
}

async function registerDevices(api) {
  const gateways = await fetchGatewayDevices();
  const excluded = excludedSet();
  const house = houseConfig();
  const sites = await fetchSitesByGateway();
  let registered = 0;

  eachClimatePoint(gateways, (gateway, point, online) => {
    const embeddedId = point.embeddedId;
    if (!embeddedId) return;

    const gatewayId = String(gateway.id);
    const site = sites.get(gatewayId);
    if (!siteIsAllowed(site || { id: "", name: "" }, house)) {
      log("info", `Skipping ${gatewayId} because it belongs to Onecta site ${site.name}.`);
      return;
    }

    const deviceId = `onecta-${gateway.id}-${embeddedId}`;
    if (isExcluded(excluded, gateway.id, embeddedId, deviceId)) return;

    let name =
      valueOf(point.name) ||
      `${gateway.deviceModel || "Daikin"} ${embeddedId}`;
    if (house.mode === "only" && site && site.name) name = `${name} (${site.name})`;

    known.set(deviceId, { gatewayId: gateway.id, embeddedId });

    const setpoint = setpointFor(
      valueOf(point.temperatureControl),
      valueOf(point.operationMode),
    );

    api.registerDevice({
      id: deviceId,
      name,
      type: "air_conditioner",
      capabilities: ["on", "temperature", "target_temp", "heating_mode", "heating_state", "mode"],
      state: { ...stateFromPoint(point, setpoint), online },
      metadata: { ui: descriptorFor(setpoint) },
    });
    registered += 1;
  });

  if (registered === 0) {
    log("warn", "The Daikin account exposes no air conditioners.");
  } else {
    log("info", `Registered ${registered} air conditioner(s)`);
  }
  return registered;
}

async function poll(api) {
  const gateways = await fetchGatewayDevices();

  eachClimatePoint(gateways, (gateway, point, online) => {
    const deviceId = `onecta-${gateway.id}-${point.embeddedId}`;
    if (!known.has(deviceId)) return;
    api.updateDeviceState(deviceId, { ...stateFromPoint(point), online });
  });
}

// The PATCH body carries the value; for nested values it also carries the JSON
// pointer to the leaf being written.
function patchPoint(entry, value, path) {
  const body = { value };
  if (path) body.path = path;
  return apiRequest(
    "PATCH",
    `/v1/gateway-devices/${entry.gatewayId}/management-points/${entry.embeddedId}`,
    body,
  );
}

async function testConfig() {
  try {
    const gateways = await fetchGatewayDevices();
    const count = gateways.reduce((sum, g) => sum + climatePoints(g).length, 0);
    return {
      ok: true,
      message: `Signed in to Daikin Onecta — ${count} air conditioner(s) on this account.`,
    };
  } catch (err) {
    return { ok: false, message: `${err.message}` };
  }
}

module.exports = {
  async start(config, api) {
    savedApi = api;
    currentConfig = config;
    log = (level, msg) => api.log(level, `[Onecta] ${msg}`);

    api.onAction(async (action, params = {}) => {
      if (action === "onecta.status") {
        if (known.size > 0) return { state: "linked", deviceCount: known.size };
        return { state: "waiting" };
      }
      if (action === "onecta.login") {
        const email = String(params.email || "").trim();
        const password = String(params.password || "");
        if (!email || !password) {
          return { ok: false, message: "Enter your Daikin account email and password, then tap Sign in." };
        }
        try {
          tokens = await auth.login(email, password);
          storeTokens(tokens);
          scheduleRestart();
          return { ok: true, message: "Signed in — Daikin devices are connecting." };
        } catch (err) {
          tokens = null;
          return { ok: false, message: `Daikin sign-in failed: ${err.message || err}` };
        }
      }
      if (action === "testConfig") return testConfig();
      throw new Error(`unknown action: ${action}`);
    });

    if (!tokens && !loadStoredTokens()) {
      const { email, password } = credentials();
      if (!email || !password) {
        log("error", "Not signed in — use Sign in with Daikin above.");
        return;
      }
    }

    try {
      await ensureToken();
    } catch (err) {
      log("error", `Could not sign in to Daikin Onecta: ${err.message}`);
      return;
    }

    try {
      const count = await registerDevices(api);
      if (count === 0) return;
    } catch (err) {
      log("error", `Could not load air conditioners: ${err.message}`);
      return;
    }

    api.onCommand(async (deviceId, key, value) => {
      const entry = known.get(deviceId);
      if (!entry) return;

      try {
        if (key === "on") {
          await patchPoint(entry, value ? "on" : "off");
        } else if (key === "mode" || key === "heating_mode") {
          if (key === "heating_mode" && Number(value) === 0) {
            await patchPoint(entry, "off");
          } else {
            const target =
              key === "mode"
                ? MODES.find((m) => m.num === Number(value))?.name
                : value === 1
                  ? "heating"
                  : value === 2
                    ? "cooling"
                    : value === 3
                      ? "auto"
                      : null;
            if (!target) return;
            await patchPoint(entry, target);
            // A mode change on a unit that is off should switch it on, which is
            // what the local-API plugin does too.
            await patchPoint(entry, "on");
          }
        } else if (key === "target_temp") {
          const gateways = await fetchGatewayDevices();
          const gateway = gateways.find((g) => g.id === entry.gatewayId);
          const point = gateway && climatePoints(gateway).find((p) => p.embeddedId === entry.embeddedId);
          if (!point) throw new Error("The air conditioner is no longer reported by Daikin Onecta.");
          const operationMode = valueOf(point.operationMode) || "cooling";
          await patchPoint(
            entry,
            Number(value),
            `/operationModes/${operationMode}/setpoints/roomTemperature`,
          );
        } else {
          return;
        }

        await poll(api);
      } catch (err) {
        log("error", `Command ${key} failed: ${err.message}`);
      }
    });

    const cfg = api.getConfig() || config || {};
    const interval = Math.max(30, Number(cfg.pollInterval) || 60) * 1000;
    pollTimer = setInterval(async () => {
      if (pollInFlight) return;
      pollInFlight = true;
      try {
        await poll(api);
      } catch (err) {
        log("debug", `Poll error: ${err.message}`);
      } finally {
        pollInFlight = false;
      }
    }, interval);
    pollTimer.unref();

    log("info", "Daikin Onecta plugin started");
  },

  async setConfig(cfg) {
    this.stop();
    await this.start(cfg || {}, savedApi);
  },

  stop() {
    if (restartTimer) {
      clearTimeout(restartTimer);
      restartTimer = null;
    }
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    pollInFlight = false;
    tokens = null;
    authInFlight = null;
    known.clear();
  },
};
