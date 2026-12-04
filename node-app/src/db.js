import mysql from "mysql";
import { promisify } from "node:util";

import { config } from "./config.js";

const nativePool = mysql.createPool(config.database);
const queryAsync = promisify(nativePool.query).bind(nativePool);
const endAsync = promisify(nativePool.end).bind(nativePool);

export const pool = {
  query(sql, parameters = []) {
    return queryAsync(sql, parameters);
  },
  end() {
    return endAsync();
  },
};
