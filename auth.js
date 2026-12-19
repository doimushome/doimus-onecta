"use strict";
// SPDX-License-Identifier: Apache-2.0
//
// Ported from homebridge-daikin-cloud (Apache-2.0) — https://github.com/mp-consulting/homebridge-daikin-cloud
// Copyright 2022 Jeroen Van den Berghe
// Modified for Doimus: the PKCE/Gigya sign-in flow was adapted to the Doimus plugin lifecycle.
// The mobile-app OAuth client credentials (public client, same as the upstream project) are taken
// from homebridge-daikin-cloud as defaults; hub environment variables can override them.
//
// Full attribution and the upstream licence text: see NOTICE.


// Daikin Onecta sign-in using the mobile app's flow (Gigya + OIDC PKCE).
//
// The developer-portal OAuth flow needs a redirect URI registered with Daikin
// and is capped at ~200 calls/day. The mobile app's flow needs only the
// account's email and password, never visits its redirect URI (the code is
// read out of the 302's Location header), and carries ~3000 calls/day. This is
// the same mechanism homebridge-daikin-cloud uses.

const crypto = require("node:crypto");

// Platform fetch. Responses are the native Response objects: headers are a
// Headers instance, so callers read values via resp.headers.get(name) and
// cookies via resp.headers.getSetCookie().

// Mobile-app OAuth client and endpoints. Defaults are the public mobile-app
// client credentials used by homebridge-daikin-cloud (taken from
// https://github.com/mp-consulting/homebridge-daikin-cloud, src/api/daikin-types.ts).
// Environment variables override them if needed.
const MOBILE = {
  apiKey:
    process.env.ONECTA_API_KEY ||
    process.env.DAIKIN_API_KEY ||
    "3_xRB3jaQ62bVjqXU1omaEsPDVYC0Twi1zfq1zHPu_5HFT0zWkDvZJS97Yw1loJnTm",
  clientId:
    process.env.ONECTA_CLIENT_ID ||
    process.env.DAIKIN_CLIENT_ID ||
    "FjS6T5oZHvzpZENIDybFRdtK",
  clientSecret:
    process.env.ONECTA_CLIENT_SECRET ||
    process.env.DAIKIN_CLIENT_SECRET ||
    "_yWGLBGUnQFrN-u7uIOAZhSBsJOfcnBs0IS87wTgUvUmnLnEOs4NQmaKagqZBpQpG0XYl07KeCx8XHHKxAn24w",
  redirectUri:
    process.env.ONECTA_REDIRECT_URI ||
    process.env.DAIKIN_REDIRECT_URI ||
    "daikinunified://cdc/",
  gigyaBaseUrl:
    process.env.ONECTA_GIGYA_BASE ||
    process.env.DAIKIN_GIGYA_BASE_URL ||
    "https://cdc.daikin.eu",
  tokenUrl:
    process.env.ONECTA_IDP_TOKEN_URL ||
    process.env.DAIKIN_IDP_TOKEN_ENDPOINT ||
    "https://idp.onecta.daikineurope.com/v1/oidc/token",
  scope:
    process.env.ONECTA_SCOPE ||
    process.env.DAIKIN_SCOPE ||
    "openid onecta:onecta.application offline_access",
};


function pkcePair() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

function basicAuth() {
  return Buffer.from(`${MOBILE.clientId}:${MOBILE.clientSecret}`).toString("base64");
}

function json(resp, context) {
  return resp
    .json()
    .catch(() => {
      throw new Error(`${context}: the sign-in server returned an unexpected response (HTTP ${resp.status})`);
    });
}

// Gigya scores login attempts; the shape below is what the official app sends.
function riskContext() {
  const now = new Date();
  const time = `${now.getHours()}:${String(now.getMinutes()).padStart(2, "0")}:${String(now.getSeconds()).padStart(2, "0")}`;
  return JSON.stringify({
    b0: 14063,
    b1: [0, 2, 2, 0],
    b2: 4,
    b3: [],
    b4: 2,
    b5: 1,
    b6: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko)",
    b7: [],
    b8: time,
    b9: 0,
    b10: { state: "denied" },
    b11: false,
    b12: null,
    b13: [5, "402|874|24", false, true],
  });
}

function sdkParams() {
  return {
    targetEnv: "jssdk",
    include: "profile,data,emails,subscriptions,preferences,",
    APIKey: MOBILE.apiKey,
    source: "showScreenSet",
    sdk: "js_latest",
    authMode: "cookie",
    pageURL:
      "https://id.daikin.eu/cdc/onecta/oidc/registration-login.html?gig_client_id=" + MOBILE.clientId,
    sdkBuild: "18305",
    format: "json",
  };
}

function locationParam(location, name) {
  const match = String(location).match(new RegExp(`[?&]${name}=([^&]+)`));
  return match ? decodeURIComponent(match[1]) : null;
}

async function oidcContext(pkce) {
  const params = new URLSearchParams({
    client_id: MOBILE.clientId,
    redirect_uri: MOBILE.redirectUri,
    response_type: "code",
    scope: MOBILE.scope,
    code_challenge: pkce.challenge,
    code_challenge_method: "S256",
    state: crypto.randomBytes(16).toString("hex"),
  });
  const url = `${MOBILE.gigyaBaseUrl}/oidc/op/v1.0/${MOBILE.apiKey}/authorize?${params}`;
  const resp = await fetch(url, { method: "GET", redirect: "manual" });
  const context = locationParam(resp.headers.get("location"), "context");
  if (!context) throw new Error("Daikin sign-in failed: no OIDC context in the authorize response");
  return context;
}

async function bootstrapCookies(context) {
  const proxyUrl =
    "https://id.daikin.eu/cdc/onecta/oidc/proxy.html?context=" +
    encodeURIComponent(context) +
    "&client_id=" +
    MOBILE.clientId +
    "&mode=login&scope=" +
    encodeURIComponent(MOBILE.scope) +
    "&gig_skipConsent=true";
  const params = new URLSearchParams({
    apiKey: MOBILE.apiKey,
    pageURL: proxyUrl,
    sdk: "js_latest",
    sdkBuild: "18305",
    format: "json",
  });
  const resp = await fetch(`${MOBILE.gigyaBaseUrl}/accounts.webSdkBootstrap?${params}`, {
    method: "GET",
    headers: { Accept: "*/*", Origin: "https://id.daikin.eu", Referer: "https://id.daikin.eu/" },
  });

  const cookies = [];
  for (const cookie of resp.headers.getSetCookie()) {
    const match = cookie.match(/^([^=]+=[^;]+)/);
    if (match) cookies.push(match[1]);
  }
  cookies.push(`gig_bootstrap_${MOBILE.apiKey}=cdc_ver4`);
  return cookies.join("; ");
}

function gigyaHeaders(cookies) {
  return {
    "Content-Type": "application/x-www-form-urlencoded",
    Origin: "https://id.daikin.eu",
    Referer: "https://id.daikin.eu/",
    Cookie: cookies,
  };
}

function loginTokenFrom(result, context) {
  if (result.errorCode !== 0) {
    throw new Error(
      `${context} (${result.errorCode})${result.errorMessage ? `: ${result.errorMessage}` : ""}`,
    );
  }
  const token = result.sessionInfo && result.sessionInfo.login_token;
  if (!token) throw new Error(`${context}: no login token in the response`);
  return token;
}

// Daikin leaves accounts that were created but never finished in a
// "pending registration" state (Gigya 206001). Completing it here avoids a
// dead end that looks like a wrong password.
async function completeRegistration(regToken, email, password, cookies) {
  const local = String(email).split("@")[0] || "User";
  const parts = local.split(/[._-]/).filter(Boolean);
  const cap = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : "");
  const firstName = cap(parts[0]) || "User";
  const lastName = parts.length > 1 ? cap(parts[parts.length - 1]) : "Account";
  const params = new URLSearchParams({
    ...sdkParams(),
    regToken,
    email,
    password,
    profile: JSON.stringify({ firstName, lastName }),
    data: JSON.stringify({ profile: { countryResidence: "IT", communicationLanguage: "en" } }),
    preferences: JSON.stringify({ "privacy.PrivacyNotice.onecta": { isConsentGranted: true } }),
    finalizeRegistration: "true",
  });
  const resp = await fetch(`${MOBILE.gigyaBaseUrl}/accounts.register`, {
    method: "POST",
    headers: gigyaHeaders(cookies),
    body: params.toString(),
  });
  const result = await json(resp, "Daikin registration failed");
  return loginTokenFrom(result, "Daikin registration failed");
}

async function login(email, password) {
  if (!email || !password) {
    throw new Error("Enter your Daikin account email and password in the plugin settings.");
  }

  const pkce = pkcePair();
  const context = await oidcContext(pkce);
  const cookies = await bootstrapCookies(context);

  const loginParams = new URLSearchParams({
    ...sdkParams(),
    loginID: email,
    password,
    sessionExpiration: "31536000",
    includeUserInfo: "true",
    loginMode: "standard",
    lang: "en",
    riskContext: riskContext(),
  });
  const loginResp = await fetch(`${MOBILE.gigyaBaseUrl}/accounts.login`, {
    method: "POST",
    headers: gigyaHeaders(cookies),
    body: loginParams.toString(),
  });
  const loginResult = await json(loginResp, "Daikin sign-in failed");

  let loginToken;
  if (loginResult.errorCode === 206001) {
    if (loginResult.sessionInfo && loginResult.sessionInfo.login_token) {
      loginToken = loginResult.sessionInfo.login_token;
    } else if (loginResult.regToken) {
      loginToken = await completeRegistration(loginResult.regToken, email, password, cookies);
    } else {
      throw new Error("Daikin sign-in failed: the account needs to be completed in the Onecta app first.");
    }
  } else {
    loginToken = loginTokenFrom(loginResult, "Daikin sign-in failed");
  }

  const continueParams = new URLSearchParams({ context, login_token: loginToken });
  const continueResp = await fetch(
    `${MOBILE.gigyaBaseUrl}/oidc/op/v1.0/${MOBILE.apiKey}/authorize/continue?${continueParams}`,
    {
      method: "GET",
      redirect: "manual",
      headers: { Cookie: `${cookies}; glt_${MOBILE.apiKey}=${loginToken}`, Referer: "https://id.daikin.eu/" },
    },
  );

  const location = continueResp.headers.get("location");
  const code = locationParam(location, "code");
  if (!code) {
    const error = locationParam(location, "error");
    const description = locationParam(location, "error_description");
    throw new Error(
      `Daikin sign-in failed: ${description || error || "no authorization code was returned"}`,
    );
  }

  return tokenRequest({
    grant_type: "authorization_code",
    code,
    redirect_uri: MOBILE.redirectUri,
    code_verifier: pkce.verifier,
  });
}

async function refresh(refreshToken) {
  if (!refreshToken) throw new Error("No refresh token available");
  return tokenRequest({ grant_type: "refresh_token", refresh_token: refreshToken });
}

async function tokenRequest(params) {
  const resp = await fetch(MOBILE.tokenUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: `Basic ${basicAuth()}`,
    },
    body: new URLSearchParams(params).toString(),
  });
  const body = await json(resp, "Daikin token request failed");

  if (body.error) {
    throw new Error(
      `Daikin token request failed: ${body.error}${body.error_description ? ` - ${body.error_description}` : ""}`,
    );
  }
  if (!body.access_token) {
    throw new Error("Daikin token request failed: no access token in the response");
  }
  return {
    access_token: body.access_token,
    refresh_token: body.refresh_token,
    // Always carry an expiry: an absent lifetime must not read as "valid
    // forever", and 0 must not be mistaken for "absent".
    expires_at:
      Math.floor(Date.now() / 1000) +
      (typeof body.expires_in === "number" ? body.expires_in : 3600),
  };
}

module.exports = { login, refresh };
