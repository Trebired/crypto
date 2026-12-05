import { resolveLogger } from "@package/logger-adapter";
import { PACKAGE_NAME } from "./package-metadata.js";

function cryptoLog() {
  return resolveLogger({ fallback: "console", source: PACKAGE_NAME });
}

export { cryptoLog };
