import assert from "node:assert/strict";
import { after, before, test } from "node:test";

process.env.DB_PASSWORD = "unit-test-only";
process.env.SESSION_SECRET = "unit-test-session-secret-0123456789";

const [{ createApp }, { config }, {
  calculateAmount,
  parseDate,
  parsePrice,
  parseWeight,
  RequestError,
}] = await Promise.all([
  import("../src/app.js"),
  import("../src/config.js"),
  import("../src/validation.js"),
]);

const clerkToken = "test-clerk-token";
const inserted = [];
const profileUpdates = [];
const portalQueries = [];
let currentMode = "normal";
let farmerAccount;
let server;
let baseUrl;

const databasePool = {
  async query(sql, params = []) {
    const statement = sql.replace(/\s+/g, " ").trim().toLowerCase();

    if (statement === "select 1") {
      return [{ ok: 1 }];
    }
    if (statement.includes("from farmers where id = ?")) {
      return farmerAccount?.id === params[0] ? [farmerAccount] : [];
    }
    if (statement.includes("from farmers where member_no")) {
      if (statement.includes("password_hash")) {
        return farmerAccount?.member_no === params[0] ? [farmerAccount] : [];
      }
      return [{ id: 7, full_name: "Test Farmer", active: 1 }];
    }
    if (
      statement.includes("from daily_prices") &&
      statement.includes("where crop in")
    ) {
      portalQueries.push({ statement, params });
      return currentMode === "portal-data"
        ? [{
            id: 11,
            crop: "Irish potato",
            price_per_kg: "350.00",
            effective_date: "2026-12-04",
            set_by: "CoopTrack setup",
            notes: "Opening daily price",
          }]
        : [];
    }
    if (
      statement.includes("from audit_log") &&
      statement.includes("entity_type = 'daily_price'")
    ) {
      portalQueries.push({ statement, params });
      return currentMode === "portal-data"
        ? [{
            changed_at: "2026-12-04 12:00:00",
            crop: "Irish potato",
            price_per_kg: "350.00",
            effective_date: "2026-12-04",
          }]
        : [];
    }
    if (statement.includes("from audit_log")) {
      return [];
    }
    if (
      statement.includes("count(*) as loads") &&
      statement.includes("from deliveries")
    ) {
      return [{ loads: 0, total_kg: "0.00", total_rwf: "0.00" }];
    }
    if (statement.includes("from daily_prices") && statement.includes("where crop =")) {
      if (currentMode === "missing-price") {
        return [];
      }
      return [{ id: 11, price_per_kg: "350.00" }];
    }
    if (statement.startsWith("update farmers set active")) {
      farmerAccount = {
        ...farmerAccount,
        active: 1,
        approval_status: "approved",
      };
      return { affectedRows: 1 };
    }
    if (statement.startsWith("update farmers set full_name =")) {
      const [fullName, phone, sector, village, farmerId] = params;
      profileUpdates.push({ farmerId, fields: [fullName, phone, sector, village] });
      farmerAccount = {
        ...farmerAccount,
        full_name: fullName,
        phone,
        sector,
        village,
      };
      return { affectedRows: 1 };
    }
    if (statement.startsWith("update farmers set password_salt")) {
      farmerAccount = {
        ...farmerAccount,
        password_salt: params[0],
        password_hash: params[1],
      };
      return { affectedRows: 1 };
    }
    if (statement.startsWith("insert into deliveries")) {
      inserted.push(params);
      return { insertId: 13 };
    }
    if (statement.startsWith("insert into daily_prices")) {
      inserted.push(params);
      return { insertId: 17 };
    }
    if (statement.startsWith("insert into farmers")) {
      if (currentMode === "duplicate-farmer") {
        const error = new Error("duplicate key");
        error.code = "ER_DUP_ENTRY";
        throw error;
      }
      inserted.push(params);
      if (statement.includes("approval_status")) {
        farmerAccount = {
          id: 31,
          member_no: params[0],
          full_name: params[1],
          phone: params[2],
          sector: params[3],
          village: params[4],
          password_salt: params[5],
          password_hash: params[6],
          active: 0,
          approval_status: "pending",
        };
        return { insertId: farmerAccount.id };
      }
      return { insertId: 19 };
    }
    return [];
  },
};

const app = createApp({
  databasePool,
  appConfig: {
    ...config,
    clerkToken,
    crops: ["Irish potato", "maize", "coffee"],
    defaultCrop: "Irish potato",
  },
});

function authHeaders() {
  const credentials = Buffer.from(`clerk:${clerkToken}`).toString("base64");
  return { Authorization: `Basic ${credentials}` };
}

before(async () => {
  server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
});

test("liveness endpoint is public", async () => {
  const response = await fetch(`${baseUrl}/health/live`);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { status: "ok" });
});

test("farmer landing page is public and the staff dashboard is protected", async () => {
  const landing = await fetch(`${baseUrl}/`);
  assert.equal(landing.status, 200);
  assert.match(await landing.text(), /Farmer signup/);

  const staffLogin = await fetch(`${baseUrl}/staff/login`);
  assert.equal(staffLogin.status, 200);
  assert.match(await staffLogin.text(), /Sign in to staff dashboard/);

  const denied = await fetch(`${baseUrl}/staff`, { redirect: "manual" });
  assert.equal(denied.status, 302);
  assert.equal(denied.headers.get("location"), "/staff/login");

  const response = await fetch(`${baseUrl}/staff`, { headers: authHeaders() });
  assert.equal(response.status, 200);
  assert.match(await response.text(), /CoopTrack/);
});

test("application routes require clerk credentials", async () => {
  const response = await fetch(`${baseUrl}/api/info`);
  assert.equal(response.status, 401);
  assert.match(response.headers.get("www-authenticate"), /Basic/);

  const audit = await fetch(`${baseUrl}/api/audit`, {
    headers: authHeaders(),
  });
  assert.equal(audit.status, 200);
  assert.deepEqual((await audit.json()).data, []);
});

test("staff web sign-in creates a session and logout clears it", async () => {
  const invalid = await fetch(`${baseUrl}/staff/login`, {
    method: "POST",
    redirect: "manual",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "text/html",
    },
    body: new URLSearchParams({ username: "clerk", password: "wrong-token" }),
  });
  assert.equal(invalid.status, 401);
  assert.match(await invalid.text(), /username or password is incorrect/i);
  assert.equal(invalid.headers.get("set-cookie"), null);

  const login = await fetch(`${baseUrl}/staff/login`, {
    method: "POST",
    redirect: "manual",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "text/html",
    },
    body: new URLSearchParams({ username: "clerk", password: clerkToken }),
  });
  assert.equal(login.status, 302);
  assert.equal(login.headers.get("location"), "/staff");
  const staffCookie = login.headers.get("set-cookie").split(";")[0];
  assert.match(staffCookie, /^cooptrack_staff=/);

  const dashboard = await fetch(`${baseUrl}/staff`, {
    headers: { Cookie: staffCookie },
  });
  assert.equal(dashboard.status, 200);
  assert.match(await dashboard.text(), /action="\/staff\/logout"/);

  const audit = await fetch(`${baseUrl}/api/audit`, {
    headers: { Cookie: staffCookie },
  });
  assert.equal(audit.status, 200);

  const logout = await fetch(`${baseUrl}/staff/logout`, {
    method: "POST",
    redirect: "manual",
    headers: { Cookie: staffCookie, Accept: "text/html" },
  });
  assert.equal(logout.status, 302);
  assert.match(logout.headers.get("location"), /^\/staff\/login/);
  assert.match(logout.headers.get("set-cookie"), /cooptrack_staff=;.*Max-Age=0/);
});

test("farmer signup creates a pending account and blocks delivery access", async () => {
  const signup = await fetch(`${baseUrl}/auth/signup`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      member_no: "MPGC-031",
      full_name: "Pending Farmer",
      phone: "0788001131",
      sector: "Kinigi",
      village: "Kaguhu",
      password: "farmer-test-password",
    }),
  });
  assert.equal(signup.status, 201);
  assert.equal((await signup.json()).status, "pending");
  assert.match(signup.headers.get("set-cookie"), /HttpOnly; SameSite=Lax/);
  assert.equal(farmerAccount.approval_status, "pending");

  const portal = await fetch(`${baseUrl}/portal`, {
    headers: { Cookie: signup.headers.get("set-cookie").split(";")[0] },
  });
  assert.equal(portal.status, 200);
  assert.match(await portal.text(), /awaiting cooperative approval/);

  const farmerCookie = signup.headers.get("set-cookie").split(";")[0];
  const changedCookie = `${farmerCookie.slice(0, -1)}x`;
  const tampered = await fetch(`${baseUrl}/portal`, {
    headers: { Cookie: changedCookie, Accept: "application/json" },
  });
  assert.equal(tampered.status, 401);

  const prices = await fetch(`${baseUrl}/api/farmer/prices`, {
    headers: { Cookie: farmerCookie, Accept: "application/json" },
  });
  assert.equal(prices.status, 200);
  assert.deepEqual((await prices.json()).data, { prices: [], changes: [] });

  const deliveries = await fetch(`${baseUrl}/api/farmer/deliveries`, {
    headers: { Cookie: farmerCookie, Accept: "application/json" },
  });
  assert.equal(deliveries.status, 403);
});

test("farmer login checks the password and staff approval unlocks delivery access", async () => {
  const wrongPassword = await fetch(`${baseUrl}/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      member_no: "MPGC-031",
      password: "incorrect-password",
    }),
  });
  assert.equal(wrongPassword.status, 401);

  const login = await fetch(`${baseUrl}/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      member_no: "MPGC-031",
      password: "farmer-test-password",
    }),
  });
  assert.equal(login.status, 200);
  const farmerCookie = login.headers.get("set-cookie").split(";")[0];

  const approval = await fetch(`${baseUrl}/api/farmers/31/approve`, {
    method: "POST",
    headers: authHeaders(),
  });
  assert.equal(approval.status, 200);
  assert.equal(farmerAccount.approval_status, "approved");

  const deliveries = await fetch(`${baseUrl}/api/farmer/deliveries`, {
    headers: { Cookie: farmerCookie, Accept: "application/json" },
  });
  assert.equal(deliveries.status, 200);
  assert.deepEqual((await deliveries.json()).data, []);

  const portal = await fetch(`${baseUrl}/portal`, {
    headers: { Cookie: farmerCookie },
  });
  assert.equal(portal.status, 200);
  assert.match(await portal.text(), /Total amount owed/);
});

test("farmers can update their profile without changing their membership number", async () => {
  const signup = await fetch(`${baseUrl}/auth/signup`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      member_no: "MPGC-032",
      full_name: "Profile Farmer",
      phone: "0788001132",
      sector: "Kinigi",
      village: "Kaguhu",
      password: "farmer-test-password",
    }),
  });
  assert.equal(signup.status, 201);
  const farmerCookie = signup.headers.get("set-cookie").split(";")[0];
  profileUpdates.length = 0;

  const update = await fetch(`${baseUrl}/portal/profile`, {
    method: "POST",
    redirect: "manual",
    headers: {
      Cookie: farmerCookie,
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "text/html",
    },
    body: new URLSearchParams({
      full_name: "Updated Farmer",
      phone: "0788001133",
      sector: "Muhoza",
      village: "Mpenge",
    }),
  });
  assert.equal(update.status, 302);
  assert.match(update.headers.get("location"), /\/portal\?notice=Profile%20updated/);
  assert.equal(farmerAccount.member_no, "MPGC-032");
  assert.deepEqual(profileUpdates, [{
    farmerId: 31,
    fields: ["Updated Farmer", "0788001133", "Muhoza", "Mpenge"],
  }]);

  const portal = await fetch(`${baseUrl}/portal`, {
    headers: { Cookie: farmerCookie },
  });
  assert.equal(portal.status, 200);
  assert.match(await portal.text(), /Updated Farmer/);
});

test("farmer portal limits price history to delivered crops and omits staff audit columns", async () => {
  currentMode = "portal-data";
  farmerAccount = {
    id: 45,
    member_no: "MPGC-045",
    full_name: "History Farmer",
    phone: "0788001145",
    sector: "Kinigi",
    village: "Kaguhu",
    active: 1,
    approval_status: "approved",
    password_hash: null,
  };
  try {
    const signup = await fetch(`${baseUrl}/auth/signup`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        member_no: farmerAccount.member_no,
        full_name: farmerAccount.full_name,
        phone: farmerAccount.phone,
        sector: farmerAccount.sector,
        village: farmerAccount.village,
        password: "farmer-test-password",
      }),
    });
    assert.equal(signup.status, 201);
    portalQueries.length = 0;

    const portal = await fetch(`${baseUrl}/portal`, {
      headers: { Cookie: signup.headers.get("set-cookie").split(";")[0] },
    });
    assert.equal(portal.status, 200);
    const html = await portal.text();
    assert.match(html, /My profile/);
    assert.match(html, /Price change history for your crops/);
    assert.match(html, /Irish potato/);
    assert.doesNotMatch(html, /<th>Action<\/th>/i);
    assert.doesNotMatch(html, /Database actor/i);

    const cropPrices = portalQueries.find((query) =>
      query.statement.includes("from daily_prices"),
    );
    const priceAudit = portalQueries.find((query) =>
      query.statement.includes("from audit_log"),
    );
    assert.deepEqual(cropPrices.params, [45]);
    assert.deepEqual(priceAudit.params, [45, 45]);
    assert.doesNotMatch(priceAudit.statement, /changed_by|entity_id|action/);
  } finally {
    currentMode = "normal";
  }
});

test("farmer registration stores normalized member number", async () => {
  currentMode = "normal";
  inserted.length = 0;
  const response = await fetch(`${baseUrl}/api/farmers`, {
    method: "POST",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({
      member_no: "mpgc-021",
      full_name: "Test Farmer",
      phone: "0788001122",
      sector: "Kinigi",
      village: "Kaguhu",
    }),
  });
  assert.equal(response.status, 201);
  assert.equal((await response.json()).id, 19);
  assert.equal(inserted[0][0], "MPGC-021");
});

test("duplicate membership numbers return conflict", async () => {
  currentMode = "duplicate-farmer";
  const response = await fetch(`${baseUrl}/api/farmers`, {
    method: "POST",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({
      member_no: "MPGC-021",
      full_name: "Test Farmer",
      phone: "0788001122",
      sector: "Kinigi",
      village: "Kaguhu",
    }),
  });
  assert.equal(response.status, 409);
  currentMode = "normal";
});

test("existing approved farmer can claim their matching profile", async () => {
  farmerAccount = {
    id: 44,
    member_no: "MPGC-044",
    full_name: "Existing Farmer",
    phone: "0788001144",
    active: 1,
    approval_status: "approved",
    password_hash: null,
  };
  const response = await fetch(`${baseUrl}/auth/signup`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      member_no: "MPGC-044",
      full_name: "Existing Farmer",
      phone: "0788001144",
      sector: "Kinigi",
      village: "Kaguhu",
      password: "farmer-test-password",
    }),
  });
  assert.equal(response.status, 201);
  assert.equal((await response.json()).status, "approved");
  assert.match(farmerAccount.password_hash, /^[a-f0-9]{128}$/);
});

test("delivery amount uses the price for its crop and date", async () => {
  inserted.length = 0;
  const today = parseDate(null, "delivered_on");
  const response = await fetch(`${baseUrl}/api/deliveries`, {
    method: "POST",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({
      crop: "maize",
      member_no: "MPGC-001",
      weight_kg: "12.50",
      delivered_on: today,
      recorded_by: "Test Clerk",
    }),
  });
  assert.equal(response.status, 201);
  assert.equal((await response.json()).amount_rwf, "4375.00");
  assert.equal(inserted[0][4], "4375.00");
});

test("delivery is rejected when no matching daily price exists", async () => {
  currentMode = "missing-price";
  const today = parseDate(null, "delivered_on");
  const response = await fetch(`${baseUrl}/api/deliveries`, {
    method: "POST",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({
      crop: "coffee",
      member_no: "MPGC-001",
      weight_kg: "12.50",
      delivered_on: today,
      recorded_by: "Test Clerk",
    }),
  });
  assert.equal(response.status, 409);
  currentMode = "normal";
});

test("numeric and date validation preserves financial constraints", () => {
  assert.equal(parseWeight("12.345").toFixed(2), "12.35");
  assert.equal(parsePrice("350").toFixed(2), "350.00");
  assert.equal(calculateAmount("12.50", "350.00").toFixed(2), "4375.00");
  assert.throws(() => parseWeight("-1"), RequestError);
  assert.throws(() => parseDate("not-a-date", "effective_date"), RequestError);
});
