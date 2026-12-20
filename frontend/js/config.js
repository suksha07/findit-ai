/**
 * Runtime frontend configuration for FindIt.AI.
 * Automatically targets the FastAPI origin when served by FastAPI,
 * or falls back to local development server http://127.0.0.1:8000.
 */

export function getBackendOrigin() {
  const { protocol, hostname, port, origin } = window.location;
  const staticDevPorts = new Set(["3000", "4173", "5173", "5500", "5501", "8081"]);
  if (protocol.startsWith("http") && !staticDevPorts.has(port)) {
    return origin;
  }
  if (protocol.startsWith("http") && (hostname === "localhost" || hostname === "127.0.0.1")) {
    return `${protocol}//${hostname}:8000`;
  }
  return "http://127.0.0.1:8000";
}

export const APP_CONFIG = {
  apiBaseUrl: `${getBackendOrigin()}/api/v1`,
  healthEndpoint: `${getBackendOrigin()}/api/v1/health`,
};
