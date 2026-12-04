import {
  createHmac,
  randomBytes,
  scrypt,
  timingSafeEqual,
} from "node:crypto";
import express from "express";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

import { config } from "./config.js";
import { pool as defaultPool } from "./db.js";
import {
  calculateAmount,
  formatDate,
  money,
  normalizePhone,
  parseDate,
  parsePrice,
  parseWeight,
  RequestError,
} from "./validation.js";

const scryptAsync = promisify(scrypt);
const farmerCookieName = "cooptrack_farmer";
const farmerSessionSeconds = 8 * 60 * 60;
const staffCookieName = "cooptrack_staff";
const staffSessionSeconds = 8 * 60 * 60;
const dummyPasswordSalt = "cooptrack-login-dummy-salt";
const deliveredCropsSubquery = `
  SELECT DISTINCT p.crop
  FROM deliveries d
  JOIN daily_prices p ON p.id = d.price_id
  WHERE d.farmer_id = ?
`;

function basicCredentials(header) {
  if (typeof header !== "string") {
    return null;
  }
  const match = header.match(/^Basic\s+([A-Za-z0-9+/=]+)$/i);
  if (!match) {
    return null;
  }
  const decoded = Buffer.from(match[1], "base64").toString("utf8");
  const separator = decoded.indexOf(":");
  if (separator < 0) {
    return null;
  }
  return {
    username: decoded.slice(0, separator),
    password: decoded.slice(separator + 1),
  };
}

function matchesSecret(provided, expected) {
  const left = Buffer.from(provided);
  const right = Buffer.from(expected);
  return left.length === right.length && timingSafeEqual(left, right);
}

function createSignedSession(payloadValue, secret) {
  const payload = Buffer.from(
    JSON.stringify(payloadValue),
  ).toString("base64url");
  const signature = createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");
  return `${payload}.${signature}`;
}

function signedSessionFromCookie(request, cookieName, secret) {
  const cookie = request.headers.cookie
    ?.split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${cookieName}=`));
  const token = cookie?.slice(cookieName.length + 1);
  if (!token || token.length > 1024) {
    return null;
  }

  const [payload, signature, extra] = token.split(".");
  if (!payload || !signature || extra) {
    return null;
  }
  const expected = createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");
  if (!matchesSecret(signature, expected)) {
    return null;
  }

  try {
    const session = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8"),
    );
    if (!session || typeof session !== "object" || Array.isArray(session)) {
      return null;
    }
    return session;
  } catch {
    return null;
  }
}

function createFarmerSession(farmerId, secret) {
  return createSignedSession(
    {
      farmerId: Number(farmerId),
      expiresAt: Math.floor(Date.now() / 1000) + farmerSessionSeconds,
    },
    secret,
  );
}

function farmerIdFromSession(request, secret) {
  const session = signedSessionFromCookie(request, farmerCookieName, secret);
  if (
    !Number.isSafeInteger(session?.farmerId) ||
    session.farmerId < 1 ||
    !Number.isSafeInteger(session?.expiresAt) ||
    session.expiresAt <= Math.floor(Date.now() / 1000)
  ) {
    return null;
  }
  return session.farmerId;
}

function hasStaffSession(request, secret) {
  const session = signedSessionFromCookie(request, staffCookieName, secret);
  return (
    session?.role === "clerk" &&
    Number.isSafeInteger(session.expiresAt) &&
    session.expiresAt > Math.floor(Date.now() / 1000)
  );
}

function setFarmerCookie(response, farmerId, appConfig) {
  const secure = appConfig.cookieSecure ? "; Secure" : "";
  response.append(
    "Set-Cookie",
    `${farmerCookieName}=${createFarmerSession(
      farmerId,
      appConfig.sessionSecret,
    )}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${farmerSessionSeconds}${secure}`,
  );
}

function clearFarmerCookie(response, appConfig) {
  const secure = appConfig.cookieSecure ? "; Secure" : "";
  response.append(
    "Set-Cookie",
    `${farmerCookieName}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`,
  );
}

function setStaffCookie(response, appConfig) {
  const secure = appConfig.cookieSecure ? "; Secure" : "";
  const token = createSignedSession(
    {
      role: "clerk",
      expiresAt: Math.floor(Date.now() / 1000) + staffSessionSeconds,
    },
    appConfig.sessionSecret,
  );
  response.append(
    "Set-Cookie",
    `${staffCookieName}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${staffSessionSeconds}${secure}`,
  );
}

function clearStaffCookie(response, appConfig) {
  const secure = appConfig.cookieSecure ? "; Secure" : "";
  response.append(
    "Set-Cookie",
    `${staffCookieName}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`,
  );
}

function validatePassword(raw) {
  if (
    typeof raw !== "string" ||
    Buffer.byteLength(raw, "utf8") < 12 ||
    Buffer.byteLength(raw, "utf8") > 128
  ) {
    throw new RequestError("Password must be 12 to 128 bytes long", 400);
  }
  return raw;
}

async function hashPassword(password) {
  const salt = randomBytes(16).toString("hex");
  const hash = await scryptAsync(password, salt, 64);
  return { salt, hash: hash.toString("hex") };
}

async function verifyPassword(password, salt, storedHash) {
  const validHash =
    typeof storedHash === "string" && /^[a-f0-9]{128}$/i.test(storedHash);
  const actual = await scryptAsync(
    password,
    typeof salt === "string" ? salt : dummyPasswordSalt,
    64,
  );
  const expected = validHash ? Buffer.from(storedHash, "hex") : Buffer.alloc(64);
  return validHash && timingSafeEqual(actual, expected);
}

function jsonResponse(request) {
  return (
    request.path.startsWith("/api/") ||
    request.is("application/json") ||
    request.accepts(["html", "json"]) === "json"
  );
}

function respond(request, response, payload, status = 200, redirectPath = "/") {
  if (jsonResponse(request)) {
    return response.status(status).json(payload);
  }
  const notice = payload.error ?? payload.message ?? "Saved";
  return response.redirect(
    `${redirectPath}?notice=${encodeURIComponent(notice)}`,
  );
}

function requiredText(data, field, maxLength) {
  const value = data?.[field];
  if (typeof value !== "string" || value.trim() === "") {
    throw new RequestError(`${field} is required`, 400);
  }
  const trimmed = value.trim();
  if (trimmed.length > maxLength) {
    throw new RequestError(`${field} must be at most ${maxLength} characters`, 400);
  }
  return trimmed;
}

function requiredNotes(data) {
  const notes = String(data?.notes ?? "").trim();
  if (notes.length > 255) {
    throw new RequestError("notes must be at most 255 characters", 400);
  }
  return notes || null;
}

function selectedCrop(raw, appConfig) {
  const requested = String(raw ?? appConfig.defaultCrop).trim();
  const crop = appConfig.crops.find(
    (item) => item.toLowerCase() === requested.toLowerCase(),
  );
  if (!crop) {
    throw new RequestError(
      `crop must be one of: ${appConfig.crops.join(", ")}`,
      400,
    );
  }
  return crop;
}

function idFromParam(raw) {
  if (!/^[1-9]\d*$/.test(raw)) {
    throw new RequestError("farmer_id must be a positive integer", 400);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value)) {
    throw new RequestError("farmer_id must be a positive integer", 400);
  }
  return value;
}

function farmerJson(farmer) {
  return {
    ...farmer,
    registered_on: formatDate(farmer.registered_on),
    ...(farmer.active === undefined ? {} : { active: Boolean(farmer.active) }),
  };
}

function priceJson(price) {
  return {
    ...price,
    price_per_kg: money(price.price_per_kg),
    effective_date: formatDate(price.effective_date),
  };
}

function deliveryJson(delivery) {
  return {
    ...delivery,
    weight_kg: money(delivery.weight_kg),
    price_per_kg: money(delivery.price_per_kg),
    amount_rwf: money(delivery.amount_rwf),
    delivered_on: formatDate(delivery.delivered_on),
  };
}

function duplicateError(error, message) {
  if (error?.code === "ER_DUP_ENTRY") {
    throw new RequestError(message, 409);
  }
  throw error;
}

export function createApp({
  databasePool = defaultPool,
  appConfig = config,
} = {}) {
  const app = express();
  app.disable("x-powered-by");
  app.set("view engine", "ejs");
  app.set(
    "views",
    fileURLToPath(new URL("../views/", import.meta.url)),
  );
  app.use(express.urlencoded({ extended: false, limit: "64kb" }));
  app.use(express.json({ limit: "64kb" }));

  app.use((request, response, next) => {
    const farmerRoute =
      [
        "/",
        "/portal",
        "/portal/profile",
        "/auth/signup",
        "/auth/login",
        "/auth/logout",
        "/staff/login",
        "/staff/logout",
      ].includes(request.path) ||
      request.path.startsWith("/api/farmer/");
    if (
      ["/health", "/health/live", "/health/ready", "/favicon.ico"].includes(
        request.path,
      ) ||
      farmerRoute
    ) {
      return next();
    }

    if (!appConfig.clerkToken) {
      return next(new Error("Missing required setting CLERK_TOKEN"));
    }

    const credentials = basicCredentials(request.headers.authorization);
    const authorizedByCookie = hasStaffSession(
      request,
      appConfig.sessionSecret,
    );
    const authorizedByBasic =
      credentials?.username === "clerk" &&
      matchesSecret(credentials.password, appConfig.clerkToken);
    if (!authorizedByCookie && !authorizedByBasic) {
      if (request.method === "GET" && request.path === "/staff") {
        return response.redirect("/staff/login");
      }
      response.set("WWW-Authenticate", 'Basic realm="CoopTrack"');
      return response.status(401).send("CoopTrack clerk sign-in required\n");
    }
    return next();
  });

  async function approveFarmer(farmerId) {
    const existing = await databasePool.query(
      `SELECT id, approval_status FROM farmers WHERE id = ?`,
      [farmerId],
    );
    if (!existing[0]) {
      throw new RequestError("Farmer not found", 404);
    }
    if (existing[0].approval_status !== "pending") {
      throw new RequestError("Farmer account is not pending approval", 409);
    }
    const update = await databasePool.query(
      `UPDATE farmers
       SET active = TRUE, approval_status = 'approved'
       WHERE id = ? AND approval_status = 'pending'`,
      [farmerId],
    );
    if (update.affectedRows !== 1) {
      throw new RequestError("Farmer account is no longer pending approval", 409);
    }
    return {
      ok: true,
      message: `Approved farmer ${farmerId}`,
      id: farmerId,
    };
  }

  app.post("/api/farmers/:farmerId/approve", async (request, response) => {
    const farmerId = idFromParam(request.params.farmerId);
    const result = await approveFarmer(farmerId);
    return response.json(result);
  });

  app.use((request, response, next) => {
    response.on("finish", () => {
      console.info(`${request.method} ${request.path} -> ${response.statusCode}`);
    });
    next();
  });

  app.get("/favicon.ico", (_request, response) => response.sendStatus(204));
  app.get("/health/live", (_request, response) => {
    response.status(200).json({ status: "ok" });
  });

  async function databaseHealth(request, response) {
    try {
      await databasePool.query("SELECT 1");
      if (request.path === "/health") {
        return response.status(200).json({
          status: "ok",
          service: "cooptrack-api",
          version: appConfig.appVersion,
          cooperative: appConfig.cooperativeName,
          database: "up",
        });
      }
      return response.status(200).json({ status: "ready", database: "up" });
    } catch (error) {
      console.error("MySQL readiness check failed:", error.code ?? error.message);
      if (request.path === "/health") {
        return response.status(503).json({
          status: "degraded",
          service: "cooptrack-api",
          version: appConfig.appVersion,
          cooperative: appConfig.cooperativeName,
          database: "down",
        });
      }
      return response
        .status(503)
        .json({ status: "unavailable", database: "down" });
    }
  }

  app.get("/health", databaseHealth);
  app.get("/health/ready", databaseHealth);

  app.get("/staff/login", (request, response) => {
    if (hasStaffSession(request, appConfig.sessionSecret)) {
      return response.redirect("/staff");
    }
    const error = appConfig.clerkToken
      ? ""
      : "Staff sign-in is unavailable because CLERK_TOKEN is not configured.";
    return response
      .status(appConfig.clerkToken ? 200 : 503)
      .render("staff-login", {
        error,
        notice: String(request.query.notice ?? ""),
      });
  });

  app.post("/staff/login", (request, response) => {
    if (!appConfig.clerkToken) {
      return response.status(503).render("staff-login", {
        error: "Staff sign-in is unavailable because CLERK_TOKEN is not configured.",
        notice: "",
      });
    }
    const username = request.body?.username;
    const password = request.body?.password;
    if (
      typeof username !== "string" ||
      username.trim() !== "clerk" ||
      typeof password !== "string" ||
      password.length > 1024 ||
      !matchesSecret(password, appConfig.clerkToken)
    ) {
      return response.status(401).render("staff-login", {
        error: "The username or password is incorrect.",
        notice: "",
      });
    }
    setStaffCookie(response, appConfig);
    return response.redirect("/staff");
  });

  app.post("/staff/logout", (_request, response) => {
    clearStaffCookie(response, appConfig);
    return response.redirect("/staff/login?notice=Signed%20out");
  });

  app.get("/", (request, response) => {
    response.render("home", {
      cooperative: appConfig.cooperativeName,
      notice: String(request.query.notice ?? ""),
    });
  });

  async function requireFarmer(request, response, next) {
    const farmerId = farmerIdFromSession(request, appConfig.sessionSecret);
    if (!farmerId) {
      return respond(
        request,
        response,
        { ok: false, error: "Please sign in as a farmer" },
        401,
      );
    }

    const farmers = await databasePool.query(
      `SELECT id, member_no, full_name, phone, sector, village,
              active, approval_status
       FROM farmers WHERE id = ?`,
      [farmerId],
    );
    const farmer = farmers[0];
    if (!farmer || (!farmer.active && farmer.approval_status !== "pending")) {
      clearFarmerCookie(response, appConfig);
      return respond(
        request,
        response,
        { ok: false, error: "This farmer account is not active" },
        403,
      );
    }
    request.farmer = farmer;
    return next();
  }

  app.post("/auth/signup", async (request, response) => {
    const memberNo = requiredText(request.body, "member_no", 16).toUpperCase();
    if (!/^[A-Z0-9][A-Z0-9-]{2,15}$/.test(memberNo)) {
      throw new RequestError("member_no must contain 3 to 16 letters, numbers, or hyphens");
    }
    const fullName = requiredText(request.body, "full_name", 120);
    const phone = normalizePhone(request.body?.phone);
    const sector = requiredText(request.body, "sector", 40);
    const village = requiredText(request.body, "village", 40);
    const password = validatePassword(request.body?.password);
    const { salt, hash } = await hashPassword(password);
    const existing = await databasePool.query(
      `SELECT id, full_name, phone, active, approval_status, password_hash
       FROM farmers WHERE member_no = ?`,
      [memberNo],
    );

    if (existing[0]) {
      const farmer = existing[0];
      if (
        farmer.active &&
        farmer.approval_status === "approved" &&
        farmer.password_hash == null &&
        farmer.full_name.trim().toLowerCase() === fullName.toLowerCase() &&
        farmer.phone === phone
      ) {
        const result = await databasePool.query(
          `UPDATE farmers SET password_salt = ?, password_hash = ?
           WHERE id = ? AND password_hash IS NULL`,
          [salt, hash, farmer.id],
        );
        if (result.affectedRows === 1) {
          setFarmerCookie(response, farmer.id, appConfig);
          return respond(
            request,
            response,
            { ok: true, status: "approved", message: "Your account is ready" },
            201,
            "/portal",
          );
        }
      }
      throw new RequestError(
        "That membership number is already registered or its details do not match",
        409,
      );
    }

    try {
      const result = await databasePool.query(
        `INSERT INTO farmers
           (member_no, full_name, phone, sector, village, password_salt,
            password_hash, registered_on, active, approval_status)
         VALUES (?, ?, ?, ?, ?, ?, ?, CURDATE(), FALSE, 'pending')`,
        [memberNo, fullName, phone, sector, village, salt, hash],
      );
      setFarmerCookie(response, result.insertId, appConfig);
      return respond(
        request,
        response,
        {
          ok: true,
          status: "pending",
          message: "Your account is pending cooperative approval",
        },
        201,
        "/portal",
      );
    } catch (error) {
      duplicateError(error, "That membership number is already registered");
    }
  });

  app.post("/auth/login", async (request, response) => {
    const memberNo = requiredText(request.body, "member_no", 16).toUpperCase();
    const password = validatePassword(request.body?.password);
    const farmers = await databasePool.query(
      `SELECT id, active, approval_status, password_salt, password_hash
       FROM farmers WHERE member_no = ?`,
      [memberNo],
    );
    const farmer = farmers[0];
    const passwordMatches = await verifyPassword(
      password,
      farmer?.password_salt,
      farmer?.password_hash,
    );
    if (
      !farmer ||
      !passwordMatches ||
      (!farmer.active && farmer.approval_status !== "pending")
    ) {
      throw new RequestError("Membership number or password is incorrect", 401);
    }
    setFarmerCookie(response, farmer.id, appConfig);
    return respond(
      request,
      response,
      {
        ok: true,
        status: farmer.active ? "approved" : "pending",
        message: farmer.active
          ? "Signed in successfully"
          : "Signed in; your account is pending cooperative approval",
      },
      200,
      "/portal",
    );
  });

  app.post("/auth/logout", (_request, response) => {
    clearFarmerCookie(response, appConfig);
    return respond(_request, response, {
      ok: true,
      message: "Signed out",
    });
  });

  app.post("/portal/profile", requireFarmer, async (request, response) => {
    const fullName = requiredText(request.body, "full_name", 120);
    const phone = normalizePhone(request.body?.phone);
    const sector = requiredText(request.body, "sector", 40);
    const village = requiredText(request.body, "village", 40);
    await databasePool.query(
      `UPDATE farmers
       SET full_name = ?, phone = ?, sector = ?, village = ?
       WHERE id = ?`,
      [fullName, phone, sector, village, request.farmer.id],
    );
    return respond(
      request,
      response,
      { ok: true, message: "Profile updated" },
      200,
      "/portal",
    );
  });

  app.get("/portal", requireFarmer, async (request, response) => {
    const farmer = request.farmer;
    const prices = await databasePool.query(
      `SELECT id, crop, price_per_kg, effective_date, set_by, notes
       FROM daily_prices
       WHERE crop IN (${deliveredCropsSubquery})
       ORDER BY effective_date DESC, id DESC LIMIT 50`,
      [farmer.id],
    );
    const priceChanges = await databasePool.query(
      `SELECT changed_at,
              JSON_UNQUOTE(JSON_EXTRACT(COALESCE(new_values, old_values), '$.crop')) AS crop,
              JSON_UNQUOTE(JSON_EXTRACT(COALESCE(new_values, old_values), '$.price_per_kg')) AS price_per_kg,
              JSON_UNQUOTE(JSON_EXTRACT(COALESCE(new_values, old_values), '$.effective_date')) AS effective_date
       FROM audit_log
       WHERE entity_type = 'daily_price'
         AND (
           JSON_UNQUOTE(JSON_EXTRACT(new_values, '$.crop')) IN (${deliveredCropsSubquery})
           OR JSON_UNQUOTE(JSON_EXTRACT(old_values, '$.crop')) IN (${deliveredCropsSubquery})
         )
       ORDER BY changed_at DESC, id DESC
       LIMIT 50`,
      [farmer.id, farmer.id],
    );
    let deliveries = [];
    let totals = { loads: 0, total_kg: "0.00", total_rwf: "0.00" };
    if (farmer.active) {
      deliveries = await databasePool.query(
        `SELECT d.id, d.delivered_on, p.crop, d.weight_kg,
                d.price_per_kg, d.amount_rwf, d.recorded_by
         FROM deliveries d
         JOIN daily_prices p ON p.id = d.price_id
         WHERE d.farmer_id = ?
         ORDER BY d.delivered_on DESC, d.id DESC`,
        [farmer.id],
      );
      const totalsRows = await databasePool.query(
        `SELECT COUNT(*) AS loads,
                COALESCE(SUM(weight_kg), 0) AS total_kg,
                COALESCE(SUM(amount_rwf), 0) AS total_rwf
         FROM deliveries WHERE farmer_id = ?`,
        [farmer.id],
      );
      if (totalsRows[0]) {
        totals = {
          loads: Number(totalsRows[0].loads),
          total_kg: money(totalsRows[0].total_kg),
          total_rwf: money(totalsRows[0].total_rwf),
        };
      }
    }
    return response.render("farmer-portal", {
      farmer,
      notice: String(request.query.notice ?? ""),
      deliveries: deliveries.map(deliveryJson),
      prices: prices.map(priceJson),
      priceChanges: priceChanges.map((change) => ({
        ...change,
        price_per_kg: money(change.price_per_kg),
        changed_at: formatDate(change.changed_at),
      })),
      totals,
    });
  });

  app.get("/api/farmer/deliveries", requireFarmer, async (request, response) => {
    if (!request.farmer.active) {
      return response.status(403).json({
        ok: false,
        error: "Delivery history is available after cooperative approval",
      });
    }
    const deliveries = await databasePool.query(
      `SELECT d.id, d.delivered_on, p.crop, d.weight_kg,
              d.price_per_kg, d.amount_rwf, d.recorded_by
       FROM deliveries d
       JOIN daily_prices p ON p.id = d.price_id
       WHERE d.farmer_id = ?
       ORDER BY d.delivered_on DESC, d.id DESC`,
      [request.farmer.id],
    );
    return response.json({ ok: true, data: deliveries.map(deliveryJson) });
  });

  app.get("/api/farmer/prices", requireFarmer, async (request, response) => {
    const prices = await databasePool.query(
      `SELECT id, crop, price_per_kg, effective_date, set_by, notes
       FROM daily_prices
       WHERE crop IN (${deliveredCropsSubquery})
       ORDER BY effective_date DESC, id DESC`,
      [request.farmer.id],
    );
    const changes = await databasePool.query(
      `SELECT changed_at,
              JSON_UNQUOTE(JSON_EXTRACT(COALESCE(new_values, old_values), '$.crop')) AS crop,
              JSON_UNQUOTE(JSON_EXTRACT(COALESCE(new_values, old_values), '$.price_per_kg')) AS price_per_kg,
              JSON_UNQUOTE(JSON_EXTRACT(COALESCE(new_values, old_values), '$.effective_date')) AS effective_date
       FROM audit_log
       WHERE entity_type = 'daily_price'
         AND (
           JSON_UNQUOTE(JSON_EXTRACT(new_values, '$.crop')) IN (${deliveredCropsSubquery})
           OR JSON_UNQUOTE(JSON_EXTRACT(old_values, '$.crop')) IN (${deliveredCropsSubquery})
         )
       ORDER BY changed_at DESC, id DESC LIMIT 50`,
      [request.farmer.id, request.farmer.id],
    );
    return response.json({
      ok: true,
      data: {
        prices: prices.map(priceJson),
        changes: changes.map((change) => ({
          ...change,
          price_per_kg: money(change.price_per_kg),
          changed_at: formatDate(change.changed_at),
        })),
      },
    });
  });

  app.get("/api/info", (_request, response) => {
    response.json({
      service: "cooptrack-api",
      version: appConfig.appVersion,
      cooperative: appConfig.cooperativeName,
      crop: appConfig.defaultCrop,
      crops: appConfig.crops,
      max_weight_kg: appConfig.maxWeightKg,
      rule: "Delivery amounts are weight multiplied by the published daily price.",
    });
  });

  app.get("/api/farmers", async (_request, response) => {
    const farmers = await databasePool.query(
      `SELECT id, member_no, full_name, phone, sector, village,
              registered_on, active, approval_status
       FROM farmers
       ORDER BY member_no`,
    );
    response.json({ ok: true, data: farmers.map(farmerJson) });
  });

  async function saveFarmer(data) {
    const memberNo = requiredText(data, "member_no", 16).toUpperCase();
    const fullName = requiredText(data, "full_name", 120);
    const phone = normalizePhone(data?.phone);
    const sector = requiredText(data, "sector", 40);
    const village = requiredText(data, "village", 40);

    try {
      const result = await databasePool.query(
        `INSERT INTO farmers
           (member_no, full_name, phone, sector, village, registered_on)
         VALUES (?, ?, ?, ?, ?, CURDATE())`,
        [memberNo, fullName, phone, sector, village],
      );
      return [
        { ok: true, message: `Registered ${memberNo}`, id: result.insertId },
        201,
      ];
    } catch (error) {
      duplicateError(error, "That membership number is already registered");
    }
  }

  app.post("/api/farmers", async (request, response) => {
    const [payload, status] = await saveFarmer(request.body);
    response.status(status).json(payload);
  });

  app.get("/api/farmers/:farmerId/statement", async (request, response) => {
    const farmerId = idFromParam(request.params.farmerId);
    const farmers = await databasePool.query(
      `SELECT id, member_no, full_name, phone, sector, village
       FROM farmers WHERE id = ?`,
      [farmerId],
    );
    const farmer = farmers[0];
    if (!farmer) {
      return response.status(404).json({ ok: false, error: "Farmer not found" });
    }

    const deliveries = await databasePool.query(
      `SELECT id, delivered_on, weight_kg, price_per_kg, amount_rwf, recorded_by
       FROM deliveries
       WHERE farmer_id = ?
       ORDER BY delivered_on, id`,
      [farmerId],
    );
    const totalsRows = await databasePool.query(
      `SELECT COUNT(*) AS loads,
              COALESCE(SUM(weight_kg), 0) AS total_kg,
              COALESCE(SUM(amount_rwf), 0) AS total_rwf
       FROM deliveries WHERE farmer_id = ?`,
      [farmerId],
    );
    const totals = totalsRows[0];

    return response.json({
      ok: true,
      data: {
        farmer: farmerJson(farmer),
        deliveries: deliveries.map(deliveryJson),
        totals: {
          loads: Number(totals.loads),
          total_kg: money(totals.total_kg),
          total_rwf: money(totals.total_rwf),
        },
        basis:
          "Each amount is the recorded weight multiplied by the price locked for that date.",
      },
    });
  });

  app.get("/api/farmers/:farmerId", async (request, response) => {
    const farmerId = idFromParam(request.params.farmerId);
    const farmers = await databasePool.query(
      `SELECT id, member_no, full_name, phone, sector, village,
              registered_on, active
       FROM farmers WHERE id = ?`,
      [farmerId],
    );
    if (!farmers[0]) {
      return response.status(404).json({ ok: false, error: "Farmer not found" });
    }
    return response.json({ ok: true, data: farmerJson(farmers[0]) });
  });

  app.get("/api/prices", async (_request, response) => {
    const prices = await databasePool.query(
      `SELECT id, crop, price_per_kg, effective_date, set_by, notes
       FROM daily_prices
       ORDER BY effective_date DESC, id DESC`,
    );
    response.json({ ok: true, data: prices.map(priceJson) });
  });

  async function savePrice(data) {
    const crop = selectedCrop(data?.crop, appConfig);
    const setBy = requiredText(data, "set_by", 80);
    const notes = requiredNotes(data);
    const price = parsePrice(data?.price_per_kg);
    const effectiveDate = parseDate(data?.effective_date, "effective_date");

    try {
      const result = await databasePool.query(
        `INSERT INTO daily_prices
           (crop, price_per_kg, effective_date, set_by, notes)
         VALUES (?, ?, ?, ?, ?)`,
        [crop, price.toFixed(2), effectiveDate, setBy, notes],
      );
      return [
        {
          ok: true,
          message: `Published ${crop} at ${money(price)} RWF/kg for ${effectiveDate}`,
          id: result.insertId,
        },
        201,
      ];
    } catch (error) {
      duplicateError(error, "A price is already published for that crop and date");
    }
  }

  app.post("/api/prices", async (request, response) => {
    const [payload, status] = await savePrice(request.body);
    response.status(status).json(payload);
  });

  app.get("/api/deliveries", async (_request, response) => {
    const deliveries = await databasePool.query(
      `SELECT d.id, f.member_no, f.full_name, p.crop, d.weight_kg,
              d.price_per_kg, d.amount_rwf, d.delivered_on, d.recorded_by
       FROM deliveries d
       JOIN farmers f ON f.id = d.farmer_id
       JOIN daily_prices p ON p.id = d.price_id
       ORDER BY d.delivered_on DESC, d.id DESC`,
    );
    response.json({ ok: true, data: deliveries.map(deliveryJson) });
  });

  async function saveDelivery(data) {
    const crop = selectedCrop(data?.crop, appConfig);
    const weight = parseWeight(data?.weight_kg, appConfig.maxWeightKg);
    const deliveredOn = parseDate(data?.delivered_on, "delivered_on");
    const recordedBy = requiredText(data, "recorded_by", 80);
    const memberNo = requiredText(data, "member_no", 16).toUpperCase();
    const farmers = await databasePool.query(
      "SELECT id, full_name, active FROM farmers WHERE member_no = ?",
      [memberNo],
    );
    const farmer = farmers[0];
    if (!farmer) {
      throw new RequestError("No farmer is registered with that membership number", 404);
    }
    if (!farmer.active) {
      throw new RequestError("This membership is not active", 409);
    }

    const prices = await databasePool.query(
      `SELECT id, price_per_kg FROM daily_prices
       WHERE crop = ? AND effective_date = ?`,
      [crop, deliveredOn],
    );
    const price = prices[0];
    if (!price) {
      throw new RequestError(
        "No published price for this crop and date. The centre cannot accept produce until the daily price is posted.",
        409,
      );
    }

    const amount = calculateAmount(weight, price.price_per_kg);
    const result = await databasePool.query(
      `INSERT INTO deliveries
         (farmer_id, price_id, weight_kg, price_per_kg, amount_rwf,
          delivered_on, recorded_by)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        farmer.id,
        price.id,
        weight.toFixed(2),
        money(price.price_per_kg),
        amount.toFixed(2),
        deliveredOn,
        recordedBy,
      ],
    );

    return [
      {
        ok: true,
        message: `Recorded ${weight.toFixed(2)} kg for ${memberNo}. Amount due ${money(amount)} RWF.`,
        id: result.insertId,
        amount_rwf: money(amount),
        price_per_kg: money(price.price_per_kg),
      },
      201,
    ];
  }

  app.post("/api/deliveries", async (request, response) => {
    const [payload, status] = await saveDelivery(request.body);
    response.status(status).json(payload);
  });

  app.get("/api/summary", async (_request, response) => {
    const farmerCounts = await databasePool.query(
      "SELECT COUNT(*) AS farmers FROM farmers WHERE active = 1",
    );
    const prices = await databasePool.query(
      `SELECT crop, price_per_kg, set_by FROM daily_prices
       WHERE effective_date = CURDATE()`,
    );
    const intakes = await databasePool.query(
      `SELECT COUNT(*) AS loads,
              COALESCE(SUM(weight_kg), 0) AS kg,
              COALESCE(SUM(amount_rwf), 0) AS rwf
       FROM deliveries WHERE delivered_on = CURDATE()`,
    );
    const todayPrices = Object.fromEntries(
      prices.map((price) => [
        price.crop,
        { price_per_kg: money(price.price_per_kg), set_by: price.set_by },
      ]),
    );
    const defaultPrice = todayPrices[appConfig.defaultCrop];
    const intake = intakes[0];

    response.json({
      ok: true,
      data: {
        active_farmers: Number(farmerCounts[0].farmers),
        today_price_per_kg: defaultPrice?.price_per_kg ?? null,
        today_price_set_by: defaultPrice?.set_by ?? null,
        today_prices: todayPrices,
        today_loads: Number(intake.loads),
        today_kg: money(intake.kg),
        today_rwf: money(intake.rwf),
      },
    });
  });

  app.get("/api/integrity", async (_request, response) => {
    const mismatches = await databasePool.query(
      `SELECT id, weight_kg, price_per_kg, amount_rwf
       FROM deliveries
       WHERE ABS(amount_rwf - ROUND(weight_kg * price_per_kg, 2)) >= 0.01`,
    );
    response.json({
      ok: true,
      data: { mismatches, passed: mismatches.length === 0 },
    });
  });

  app.get("/api/audit", async (_request, response) => {
    const events = await databasePool.query(
      `SELECT id, entity_type, entity_id, action, changed_by,
              old_values, new_values, changed_at
       FROM audit_log
       ORDER BY changed_at DESC, id DESC
       LIMIT 200`,
    );
    return response.json({ ok: true, data: events });
  });

  app.post("/ui/farmers", async (request, response) => {
    const [payload, status] = await saveFarmer(request.body);
    return respond(request, response, payload, status, "/staff");
  });
  app.post("/ui/prices", async (request, response) => {
    const [payload, status] = await savePrice(request.body);
    return respond(request, response, payload, status, "/staff");
  });
  app.post("/ui/deliveries", async (request, response) => {
    const [payload, status] = await saveDelivery(request.body);
    return respond(request, response, payload, status, "/staff");
  });
  app.post("/ui/farmers/:farmerId/approve", async (request, response) => {
    const farmerId = idFromParam(request.params.farmerId);
    const result = await approveFarmer(farmerId);
    return respond(request, response, result, 200, "/staff");
  });

  app.get("/staff", async (request, response) => {
    const notice = String(request.query.notice ?? "");
    try {
      const farmers = await databasePool.query(
        `SELECT id, member_no, full_name, phone, sector, village, approval_status
         FROM farmers WHERE active = 1 ORDER BY member_no`,
      );
      const pendingFarmers = await databasePool.query(
        `SELECT id, member_no, full_name, phone, sector, village, registered_on
         FROM farmers
         WHERE approval_status = 'pending'
         ORDER BY registered_on, member_no`,
      );
      const prices = await databasePool.query(
        `SELECT crop, effective_date, price_per_kg, set_by, notes
         FROM daily_prices
         ORDER BY effective_date DESC, id DESC LIMIT 12`,
      );
      const deliveries = await databasePool.query(
        `SELECT d.id, f.member_no, f.full_name, p.crop, d.weight_kg,
                d.price_per_kg, d.amount_rwf, d.delivered_on, d.recorded_by
         FROM deliveries d
         JOIN farmers f ON f.id = d.farmer_id
         JOIN daily_prices p ON p.id = d.price_id
         ORDER BY d.delivered_on DESC, d.id DESC
         LIMIT 12`,
      );
      const todayPrices = await databasePool.query(
        `SELECT crop, price_per_kg FROM daily_prices
         WHERE effective_date = CURDATE()`,
      );
      const priceByCrop = Object.fromEntries(
        todayPrices.map((price) => [price.crop, money(price.price_per_kg)]),
      );

      return response.render("dashboard", {
        cooperative: appConfig.cooperativeName,
        crops: appConfig.crops,
        defaultCrop: appConfig.defaultCrop,
        notice,
        farmers,
        pendingFarmers,
        prices: prices.map(priceJson),
        deliveries: deliveries.map(deliveryJson),
        todayPrices: priceByCrop,
        today: parseDate(null, "today"),
      });
    } catch (error) {
      console.error("Dashboard query failed:", error.code ?? error.message);
      return response.status(503).send("CoopTrack cannot reach the database.\n");
    }
  });

  app.use((request, response) => {
    if (request.path.startsWith("/api/")) {
      return response.status(404).json({ ok: false, error: "Not found" });
    }
    return response.status(404).send("Page not found.");
  });

  app.use((error, request, response, _next) => {
    if (response.headersSent) {
      return;
    }
    if (error instanceof RequestError) {
      return respond(
        request,
        response,
        { ok: false, error: error.message },
        error.status,
      );
    }

    console.error(
      `Unhandled ${request.method} ${request.path}:`,
      error.code ?? error.message,
    );
    const message = "The service could not complete that request";
    if (jsonResponse(request)) {
      return response.status(500).json({ ok: false, error: message });
    }
    return response.status(500).send(`${message}\n`);
  });

  return app;
}
