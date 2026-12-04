import dotenv from "dotenv";
import path from "node:path";
import { fileURLToPath } from "node:url";

const currentDirectory = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(currentDirectory, "../..");

dotenv.config({ path: path.join(projectRoot, ".env") });

const password = process.env.DB_PASSWORD ?? process.env.MYSQL_PASSWORD;
const sessionSecret = process.env.SESSION_SECRET;

if (!password) {
  throw new Error(
    "Missing DB_PASSWORD or MYSQL_PASSWORD. Configure the root .env file.",
  );
}

if (!sessionSecret || Buffer.byteLength(sessionSecret) < 32) {
  throw new Error(
    "SESSION_SECRET must contain at least 32 bytes. Configure the root .env file.",
  );
}

const defaultCrop = process.env.CROP_NAME ?? "Irish potato";
const crops = (process.env.CROPS ?? "Irish potato,maize,coffee")
  .split(",")
  .map((crop) => crop.trim())
  .filter(Boolean);

if (!crops.some((crop) => crop.toLowerCase() === defaultCrop.toLowerCase())) {
  crops.unshift(defaultCrop);
}

export const config = {
  host: process.env.HOST ?? "127.0.0.1",
  port: Number.parseInt(process.env.PORT ?? process.env.NODE_PORT ?? "8081", 10),
  clerkToken: process.env.CLERK_TOKEN,
  sessionSecret,
  cookieSecure: process.env.COOKIE_SECURE === "true",
  cooperativeName:
    process.env.COOP_NAME ?? "Musanze Potato Growers Cooperative",
  appVersion: process.env.APP_VERSION ?? "1.0.0",
  defaultCrop,
  crops,
  maxWeightKg: process.env.MAX_WEIGHT_KG ?? "5000",
  database: {
    host: process.env.DB_HOST ?? "127.0.0.1",
    port: Number.parseInt(process.env.DB_PORT ?? "3306", 10),
    database: process.env.DB_NAME ?? "cooptrack",
    user: process.env.DB_USER ?? "cooptrack",
    password,
    connectionLimit: 10,
    waitForConnections: true,
    dateStrings: true,
  },
};
