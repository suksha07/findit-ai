/**
 * HTTP client for communicating with the FindIt.AI FastAPI backend.
 * Supports GET, POST, PATCH, DELETE, FormData uploads, HTTP 204 responses,
 * HttpOnly cookie sessions, and X-CSRF-Token headers.
 */

import { APP_CONFIG } from "./config.js";

export class ApiClientError extends Error {
  constructor(message, { status = 0, code = "network_error", details = null, requestId = null } = {}) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.details = details;
    this.requestId = requestId;
  }
}

let unauthorizedHandler = null;

export function setUnauthorizedHandler(handler) {
  unauthorizedHandler = handler;
}

function getCookie(name) {
  const prefix = `${encodeURIComponent(name)}=`;
  const parts = document.cookie ? document.cookie.split(";") : [];
  for (const rawPart of parts) {
    const part = rawPart.trim();
    if (part.startsWith(prefix)) {
      return decodeURIComponent(part.slice(prefix.length));
    }
  }
  return null;
}

function buildUrl(path, params) {
  const base = path.startsWith("http") ? path : `${APP_CONFIG.apiBaseUrl}${path}`;
  if (!params) return base;
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, val]) => {
    if (val !== undefined && val !== null && String(val).trim() !== "") {
      search.set(key, String(val));
    }
  });
  const qs = search.toString();
  return qs ? `${base}?${qs}` : base;
}

async function request(path, options = {}) {
  const url = buildUrl(path, options.params);
  const method = (options.method || "GET").toUpperCase();
  const isMutation = !["GET", "HEAD", "OPTIONS"].includes(method);
  const csrfToken = isMutation ? getCookie("findit_csrf") : null;

  const headers = {
    Accept: "application/json",
    ...(options.body && !(options.body instanceof FormData)
      ? { "Content-Type": "application/json" }
      : {}),
    ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
    ...(options.headers || {}),
  };

  let response;
  try {
    response = await fetch(url, {
      ...options,
      method,
      credentials: "include",
      headers,
    });
  } catch (err) {
    throw new ApiClientError(
      `Unable to reach backend at ${url}. Ensure the FastAPI server is running.`,
      { details: String(err) }
    );
  }

  if (response.status === 204) {
    return null;
  }

  const contentType = response.headers.get("content-type") || "";
  const isJson = contentType.includes("application/json");
  const textBody = await response.text();
  let payload = null;
  if (textBody) {
    payload = isJson ? JSON.parse(textBody) : textBody;
  }

  if (!response.ok) {
    const errorObj = payload && typeof payload === "object" && payload.error ? payload.error : {};
    const detailText = Array.isArray(errorObj.details)
      ? errorObj.details.map((d) => `${(d.loc || []).slice(-1)[0] || "field"}: ${d.msg}`).join("; ")
      : null;
    const message = detailText
      ? `${errorObj.message || "Validation failed."} (${detailText})`
      : errorObj.message || `HTTP ${response.status} error`;

    const apiError = new ApiClientError(message, {
      status: response.status,
      code: errorObj.code || "http_error",
      details: errorObj.details || null,
      requestId: errorObj.request_id || response.headers.get("X-Request-ID"),
    });

    if (response.status === 401 && !options.skipUnauthorizedHook && typeof unauthorizedHandler === "function") {
      unauthorizedHandler(apiError);
    }
    throw apiError;
  }

  return payload;
}

export const apiClient = {
  getHealth() {
    return request("/health", { method: "GET", skipUnauthorizedHook: true });
  },
  getFirebaseConfig() {
    return request("/auth/firebase-config", { method: "GET", skipUnauthorizedHook: true });
  },
  getMe() {
    return request("/auth/me", { method: "GET", skipUnauthorizedHook: true });
  },
  register(payload) {
    return request("/auth/register", { method: "POST", body: JSON.stringify(payload), skipUnauthorizedHook: true });
  },
  login(payload) {
    return request("/auth/login", { method: "POST", body: JSON.stringify(payload), skipUnauthorizedHook: true });
  },
  loginWithGoogle(payload) {
    return request("/auth/google", { method: "POST", body: JSON.stringify(payload), skipUnauthorizedHook: true });
  },
  sendVerificationEmail(idToken = null) {
    return request("/auth/verify-email", {
      method: "POST",
      body: JSON.stringify(idToken ? { id_token: idToken } : {}),
    });
  },
  requestPasswordReset(email) {
    return request("/auth/password-reset", {
      method: "POST",
      body: JSON.stringify({ email }),
      skipUnauthorizedHook: true,
    });
  },
  logout() {
    return request("/auth/logout", { method: "POST", skipUnauthorizedHook: true });
  },
  uploadImage(file, itemScope = "lost") {
    const formData = new FormData();
    formData.append("file", file);
    formData.append("item_scope", itemScope);
    return request("/uploads/image", { method: "POST", body: formData });
  },
  createLostReport(payload) {
    return request("/items/lost", { method: "POST", body: JSON.stringify(payload) });
  },
  createFoundReport(payload) {
    return request("/items/found", { method: "POST", body: JSON.stringify(payload) });
  },
  getMyReports(reportType = "lost", { limit = 20, cursor = null } = {}) {
    return request("/items/mine", {
      method: "GET",
      params: { report_type: reportType, limit, cursor },
    });
  },
  getReportById(reportType, reportId) {
    return request(`/items/${encodeURIComponent(reportType)}/${encodeURIComponent(reportId)}`, {
      method: "GET",
    });
  },
  getReportImageUrl(reportType, reportId) {
    return request(`/items/${encodeURIComponent(reportType)}/${encodeURIComponent(reportId)}/image`, {
      method: "GET",
    });
  },
  updateReport(reportType, reportId, payload) {
    return request(`/items/${encodeURIComponent(reportType)}/${encodeURIComponent(reportId)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },
  updateReportStatus(reportType, reportId, payload) {
    return request(`/items/${encodeURIComponent(reportType)}/${encodeURIComponent(reportId)}/status`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },
  deleteReport(reportType, reportId) {
    return request(`/items/${encodeURIComponent(reportType)}/${encodeURIComponent(reportId)}`, {
      method: "DELETE",
    });
  },
  searchReports(params = {}) {
    return request("/items/search", { method: "GET", params });
  },
  getMatches(params = {}) {
    return request("/matches", { method: "GET", params });
  },
  getMatchById(matchId) {
    return request(`/matches/${encodeURIComponent(matchId)}`, { method: "GET" });
  },
  refreshMatches(payload = {}) {
    return request("/matches/refresh", { method: "POST", body: JSON.stringify(payload) });
  },
  reviewMatch(matchId, payload) {
    return request(`/matches/${encodeURIComponent(matchId)}/review`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  getMyClaims(status = null) {
    return request("/claims/mine", {
      method: "GET",
      params: status && status !== "all" ? { status } : undefined,
    });
  },
  submitClaim(payload) {
    return request("/claims", { method: "POST", body: JSON.stringify(payload) });
  },
  getClaimDetail(claimId) {
    return request(`/claims/${encodeURIComponent(claimId)}`, { method: "GET" });
  },
  getClaimEvidenceImageUrl(claimId) {
    return request(`/claims/${encodeURIComponent(claimId)}/evidence-image`, { method: "GET" });
  },
  updateClaimEvidence(claimId, payload) {
    return request(`/claims/${encodeURIComponent(claimId)}/evidence`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },
  requestClaimInfo(claimId, question) {
    return request(`/claims/${encodeURIComponent(claimId)}/request-information`, {
      method: "POST",
      body: JSON.stringify({ question }),
    });
  },
  reviewClaim(claimId, decision, reason) {
    return request(`/claims/${encodeURIComponent(claimId)}/review`, {
      method: "POST",
      body: JSON.stringify({ decision, reason }),
    });
  },
  withdrawClaim(claimId, reason = null) {
    return request(`/claims/${encodeURIComponent(claimId)}/withdraw`, {
      method: "POST",
      body: JSON.stringify(reason ? { reason } : {}),
    });
  },
  verifyClaim(claimId, answer) {
    return request(`/claims/${encodeURIComponent(claimId)}/verify`, {
      method: "POST",
      body: JSON.stringify({ answer }),
    });
  },
  respondRecovery(claimId, payload) {
    return request(`/recovery/${encodeURIComponent(claimId)}/respond`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  getServicesStatus() {
    return request("/items/services-status", { method: "GET" });
  },
  getMapsConfig() {
    return request("/items/maps-config", { method: "GET" });
  },
  suggestLocations(q) {
    return request("/items/location-suggestions", { method: "GET", params: { q } });
  },
  aiAssistDescription(payload) {
    return request("/items/ai-assist", { method: "POST", body: JSON.stringify(payload) });
  },
  getMyRecoveries() {
    return request("/recovery/mine", { method: "GET" });
  },
  getRecoveryStatus(claimId) {
    return request(`/recovery/${encodeURIComponent(claimId)}`, { method: "GET" });
  },
  scheduleRecovery(claimId, payload) {
    return request(`/recovery/${encodeURIComponent(claimId)}/schedule`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  confirmRecovery(claimId, payload = { action: "confirm_recovered" }) {
    return request(`/recovery/${encodeURIComponent(claimId)}/confirm`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  cancelRecovery(claimId, reason) {
    return request(`/recovery/${encodeURIComponent(claimId)}/cancel`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    });
  },
  disputeRecovery(claimId, reason) {
    return request(`/recovery/${encodeURIComponent(claimId)}/dispute`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    });
  },
  getNotifications(params = {}) {
    return request("/notifications", { method: "GET", params });
  },
  getNotificationsSummary() {
    return request("/notifications/summary", { method: "GET" });
  },
  markNotificationRead(notificationId) {
    return request(`/notifications/${encodeURIComponent(notificationId)}/read`, {
      method: "PATCH",
    });
  },
  markAllNotificationsRead() {
    return request("/notifications/read-all", { method: "POST" });
  },
  adminGetReports() {
    return request("/admin/reports", { method: "GET" });
  },
  adminModerateReport(reportType, reportId, payload) {
    return request(
      `/admin/reports/${encodeURIComponent(reportType)}/${encodeURIComponent(reportId)}/decision`,
      { method: "POST", body: JSON.stringify(payload) }
    );
  },
  adminGetClaims(status = null) {
    return request("/admin/claims", {
      method: "GET",
      params: status && status !== "all" ? { status } : undefined,
    });
  },
  adminDecideClaim(claimId, payload) {
    return request(`/admin/claims/${encodeURIComponent(claimId)}/decision`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  adminGetSecurityAlerts() {
    return request("/admin/security-alerts", { method: "GET" });
  },
  adminResolveSecurityAlert(alertId, reason) {
    return request(`/admin/security-alerts/${encodeURIComponent(alertId)}/resolve`, {
      method: "POST",
      body: JSON.stringify({ decision: "resolve", reason }),
    });
  },
  adminGetUsers() {
    return request("/admin/users", { method: "GET" });
  },
  get(path, params) {
    return request(path, { method: "GET", params });
  },
  post(path, body) {
    const payload = body instanceof FormData ? body : JSON.stringify(body);
    return request(path, { method: "POST", body: payload });
  },
  patch(path, body) {
    return request(path, { method: "PATCH", body: JSON.stringify(body) });
  },
  delete(path) {
    return request(path, { method: "DELETE" });
  },
};
