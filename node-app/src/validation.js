import Decimal from "decimal.js";

export class RequestError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = "RequestError";
    this.status = status;
  }
}

function localDateString(date = new Date()) {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

export function parseDate(raw, field, today = localDateString()) {
  const value = raw == null || String(raw).trim() === ""
    ? today
    : String(raw).trim();

  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    throw new RequestError(`${field} must be a date in YYYY-MM-DD form`);
  }

  const [year, month, day] = value.split("-").map(Number);
  const parsed = new Date(Date.UTC(year, month - 1, day));
  if (
    parsed.getUTCFullYear() !== year ||
    parsed.getUTCMonth() !== month - 1 ||
    parsed.getUTCDate() !== day
  ) {
    throw new RequestError(`${field} must be a date in YYYY-MM-DD form`);
  }
  if (value > today) {
    throw new RequestError(`${field} cannot be in the future`);
  }
  return value;
}

function parseDecimal(raw, field) {
  try {
    if (raw == null || String(raw).trim() === "") {
      throw new Error("empty decimal");
    }
    const value = new Decimal(String(raw).trim());
    if (!value.isFinite()) {
      throw new Error("non-finite decimal");
    }
    return value;
  } catch {
    throw new RequestError(`${field} must be a number`);
  }
}

export function parseWeight(raw, maximum = "5000") {
  const weight = parseDecimal(raw, "weight_kg");
  const limit = parseDecimal(maximum, "MAX_WEIGHT_KG");
  if (weight.lte(0) || weight.gt(limit)) {
    throw new RequestError(
      `weight_kg must be greater than 0 and at most ${limit.toString()} kg`,
    );
  }
  return weight.toDecimalPlaces(2, Decimal.ROUND_HALF_UP);
}

export function parsePrice(raw) {
  const price = parseDecimal(raw, "price_per_kg");
  if (price.lte(0) || price.gt(100000)) {
    throw new RequestError("price_per_kg must be greater than 0");
  }
  return price.toDecimalPlaces(2, Decimal.ROUND_HALF_UP);
}

export function money(value) {
  return new Decimal(value ?? 0)
    .toDecimalPlaces(2, Decimal.ROUND_HALF_UP)
    .toFixed(2);
}

export function normalizePhone(value) {
  const phone = String(value ?? "").trim();
  if (!/^\+?\d+$/.test(phone) || phone.length < 10 || phone.length > 15) {
    throw new RequestError("phone must be 10 to 15 digits");
  }
  return phone;
}

export function calculateAmount(weight, price) {
  return new Decimal(weight)
    .mul(new Decimal(price))
    .toDecimalPlaces(2, Decimal.ROUND_HALF_UP);
}

export function formatDate(value) {
  if (value instanceof Date) {
    return value.toISOString().slice(0, 10);
  }
  return value == null ? null : String(value);
}
