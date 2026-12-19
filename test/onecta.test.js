"use strict";

// End-to-end check of the Onecta plugin against a local mock of both the
// sign-in chain (Gigya + OIDC) and the cloud API. Verifies login, registration,
// state mapping and the PATCH payloads commands produce.

const http = require("http");
const os = require("os");
const path = require("path");
const fs = require("fs");

// Isolated session dir: persisted sessions must not leak between runs.
process.env.DOIMUS_DATA = fs.mkdtempSync(path.join(os.tmpdir(), "onecta-test-"));

const API_KEY = "test-key";
const patches = [];
const logins = [];
const tokenCalls = [];
let tokenExpiresIn = 3600;

let deviceState = {
  id: "gw-1",
  deviceModel: "BRP069C4",
  isCloudConnectionUp: { value: true },
  managementPoints: [
    {
      embeddedId: "climate-1",
      managementPointType: "climateControl",
      name: { value: "Clima" },
      onOffMode: { value: "on", settable: true },
      operationMode: { value: "cooling", values: ["heating", "cooling", "auto", "fanOnly", "dry"] },
      sensoryData: { value: { roomTemperature: { value: 24.5 } } },
      temperatureControl: {
        value: {
          operationModes: {
            cooling: { setpoints: { roomTemperature: { value: 22, minValue: 16, maxValue: 32, stepValue: 1 } } },
            heating: { setpoints: { roomTemperature: { value: 21, minValue: 16, maxValue: 32, stepValue: 1 } } },
          },
        },
      },
    },
  ],
};

let secondGateway = null;
let siteState = [{ id: "site-1", name: "Home", gatewayDevices: ["gw-1"] }];

function json(res, status, body, headers) {
  res.writeHead(status, { "Content-Type": "application/json", ...headers });
  res.end(JSON.stringify(body));
}

const server = http.createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    const url = req.url.split("?")[0];

    // --- sign-in chain ---------------------------------------------------
    if (url === `/oidc/op/v1.0/${API_KEY}/authorize`) {
      res.writeHead(302, { Location: `https://cdc.example/proxy.html?context=CTX123&x=1` });
      res.end();
      return;
    }
    if (url === "/accounts.webSdkBootstrap") {
      res.writeHead(200, { "Content-Type": "application/json", "Set-Cookie": ["gig_tid=abc; Path=/"] });
      res.end("{}");
      return;
    }
    if (url === "/accounts.login") {
      logins.push(new URLSearchParams(body));
      json(res, 200, { errorCode: 0, sessionInfo: { login_token: "LOGINTOKEN" } });
      return;
    }
    if (url === `/oidc/op/v1.0/${API_KEY}/authorize/continue`) {
      res.writeHead(302, { Location: "daikinunified://cdc/?code=AUTHCODE&state=s" });
      res.end();
      return;
    }
    if (url === "/v1/oidc/token") {
      tokenCalls.push(new URLSearchParams(body));
      json(res, 200, { access_token: "ACCESS", refresh_token: "REFRESH", expires_in: tokenExpiresIn });
      return;
    }

    // --- cloud API -------------------------------------------------------
    const patchMatch = req.url.match(/^\/v1\/gateway-devices\/([^/]+)\/management-points\/([^/]+)$/);
    if (req.method === "GET" && req.url === "/v1/gateway-devices") {
      if (req.headers.authorization !== "Bearer ACCESS") {
        json(res, 401, { error: "unauthorized" });
        return;
      }
      json(res, 200, [deviceState, ...(secondGateway ? [secondGateway] : [])]);
      return;
    }
    if (req.method === "GET" && req.url === "/v1/sites") {
      if (req.headers.authorization !== "Bearer ACCESS") {
        json(res, 401, { error: "unauthorized" });
        return;
      }
      json(res, 200, siteState);
      return;
    }
    if (req.method === "PATCH" && patchMatch) {
      const payload = JSON.parse(body);
      patches.push({ gateway: patchMatch[1], point: patchMatch[2], ...payload });
      applyPatch(payload);
      res.writeHead(204);
      res.end();
      return;
    }
    json(res, 404, {});
  });
});

function applyPatch(payload) {
  const point = deviceState.managementPoints[0];
  if (payload.path) {
    const mode = payload.path.match(/\/operationModes\/([^/]+)\//)[1];
    point.temperatureControl.value.operationModes[mode].setpoints.roomTemperature.value = payload.value;
    return;
  }
  if (payload.value === "on" || payload.value === "off") {
    point.onOffMode.value = payload.value;
  }
  if (["heating", "cooling", "auto", "fanOnly", "dry"].includes(payload.value)) {
    point.operationMode.value = payload.value;
  }
}

function assert(cond, label) {
  if (!cond) {
    console.error("FAIL:", label);
    process.exitCode = 1;
  } else {
    console.log("ok  :", label);
  }
}

server.listen(0, "127.0.0.1", async () => {
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;
  process.env.ONECTA_API_BASE = base;
  process.env.ONECTA_GIGYA_BASE = base;
  process.env.ONECTA_IDP_TOKEN_URL = `${base}/v1/oidc/token`;
  process.env.ONECTA_API_KEY = API_KEY;
  process.env.ONECTA_CLIENT_ID = "test-client-id";
  process.env.ONECTA_CLIENT_SECRET = "test-client-secret";

  const devices = [];
  const updates = [];
  let commandHandler = null;
  const cfg = { email: "user@example.com", password: "secret", pollInterval: 3600 };

  const api = {
    log: () => {},
    getConfig: () => cfg,
    onAction: () => {},
    onCommand: (fn) => {
      commandHandler = fn;
    },
    registerDevice: (d) => devices.push(d),
    updateDeviceState: (id, state) => updates.push({ id, state }),
  };

  const plugin = require(path.join(__dirname, "..", "index.js"));
  await plugin.start({}, api);

  // --- sign-in -----------------------------------------------------------
  assert(logins.length === 1, "signed in once with the account email and password");
  assert(logins[0].get("loginID") === "user@example.com", "login sends the email");
  assert(logins[0].get("password") === "secret", "login sends the password");
  assert(tokenCalls.length === 1, "exchanged the authorization code for tokens");
  assert(tokenCalls[0].get("grant_type") === "authorization_code", "authorization_code grant");
  assert(tokenCalls[0].get("code") === "AUTHCODE", "code comes from the redirect Location");
  assert(tokenCalls[0].get("redirect_uri") === "daikinunified://cdc/", "mobile redirect URI");
  assert(!!tokenCalls[0].get("code_verifier"), "PKCE verifier is sent");

  // --- devices -----------------------------------------------------------
  assert(devices.length === 1, "one air conditioner registered");
  const d = devices[0];
  assert(d.id === "onecta-gw-1-climate-1", `stable device id (${d.id})`);
  assert(d.name === "Clima", "name comes from the management point");
  assert(d.type === "air_conditioner", "registered as an air conditioner");
  assert(d.state.on === true, "on state");
  assert(d.state.mode === 3, "cooling maps to mode 3");
  assert(d.state.temperature === 24.5, "room temperature");
  assert(d.state.target_temp === 22, "target temperature from the setpoint");
  assert(d.state.heating_mode === 2 && d.state.heating_state === 2, "cooling direction");
  assert(d.metadata && d.metadata.ui, "UI descriptor attached");
  const stepper = d.metadata.ui.sections[0].rows.find((r) => r.key === "target_temp");
  assert(stepper.min === 16 && stepper.max === 32, "stepper bounds come from the unit's setpoint");

  // --- commands ----------------------------------------------------------
  await commandHandler(d.id, "on", false);
  assert(patches.at(-1).value === "off", "on/off command patches onOffMode");

  await commandHandler(d.id, "target_temp", 25);
  const tempPatch = patches.at(-1);
  assert(tempPatch.value === 25, "target temperature value");
  assert(
    tempPatch.path === "/operationModes/cooling/setpoints/roomTemperature",
    "target temperature path uses the current operation mode",
  );

  await commandHandler(d.id, "mode", 2);
  assert(patches.at(-2).value === "heating", "mode command patches operationMode");
  assert(patches.at(-1).value === "on", "mode command switches the unit on");

  await commandHandler(d.id, "heating_mode", 0);
  assert(patches.at(-1).value === "off", "heating_mode 0 turns the unit off");

  assert(updates.length >= 3, "state refreshed after each command");
  assert(logins.length === 1, "no redundant sign-in while the token is valid");

  // --- refresh -----------------------------------------------------------
  // A token that is already stale (expires_in: 0) must be exchanged with the
  // refresh_token grant, not by signing in again.
  plugin.stop();
  tokenExpiresIn = 0;
  const loginsBefore = logins.length;
  await plugin.start({}, api);
  // The session is persisted now: a restart restores it and refreshes the
  // stale token instead of signing in from scratch.
  assert(logins.length === loginsBefore, "no fresh sign-in after a restart with a stored session");
  assert(
    tokenCalls.some((c) => c.get("grant_type") === "refresh_token"),
    "stale token is refreshed with the refresh_token grant",
  );
  assert(logins.length === loginsBefore, "the refresh did not trigger another sign-in");

  // --- house filtering ---------------------------------------------------
  plugin.stop();
  tokenExpiresIn = 3600;
  secondGateway = {
    ...deviceState,
    id: "gw-2",
    managementPoints: [
      { ...deviceState.managementPoints[0], embeddedId: "climate-2", name: { value: "Clima" } },
    ],
  };
  siteState = [
    { id: "site-1", name: "Home", gatewayDevices: ["gw-1"] },
    { id: "site-2", name: "Holiday", gatewayDevices: ["gw-2"] },
  ];
  const houseDevices = [];
  const houseCfg = {
    email: "user@example.com",
    password: "secret",
    pollInterval: 3600,
    houseMode: "only",
    siteWhitelist: ["Holiday"],
  };
  const messages = [];
  const houseApi = {
    log: (level, message) => messages.push(`${level}: ${message}`),
    getConfig: () => houseCfg,
    onAction: () => {},
    onCommand: () => {},
    registerDevice: (d) => houseDevices.push(d),
    updateDeviceState: () => {},
  };
  await plugin.start({}, houseApi);
  assert(houseDevices.length === 1, "only the selected Onecta house is registered");
  assert(houseDevices[0].id === "onecta-gw-2-climate-2", "the whitelisted gateway is the one registered");
  assert(houseDevices[0].name === "Clima (Holiday)", "site name disambiguates identical unit names");
  assert(
    messages.some((m) => m.includes("Skipping gw-1") && m.includes("Home")),
    "skipped gateways are named in the log",
  );

  plugin.stop();
  server.close();
  console.log(process.exitCode ? "FAILURES" : "ALL PASSED");
});
