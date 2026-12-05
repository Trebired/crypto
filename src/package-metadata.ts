import { readPackageJsonUrl, toTrimmedString } from "@trebired/utils";

const packageJson = readPackageJsonUrl(new URL("../package.json", import.meta.url));

const PACKAGE_NAME = toTrimmedString(packageJson?.name) || "crypto";

export { PACKAGE_NAME };
