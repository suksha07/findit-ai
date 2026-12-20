/**
 * Shared UI components: session restoration, RBAC navigation visibility,
 * toast notifications, authorized report image rendering, loading skeletons,
 * password toggles, and magic-byte validated image uploaders.
 */

import { apiClient, setUnauthorizedHandler } from "./api.js";
import { APP_CONFIG } from "./config.js";

const MAX_IMAGE_BYTES = 5 * 1024 * 1024; // 5 MB limit

let cachedSessionUser = undefined;

export async function restoreSession(forceRefresh = false) {
  if (!forceRefresh && cachedSessionUser !== undefined) {
    return cachedSessionUser;
  }
  try {
    cachedSessionUser = await apiClient.getMe();
  } catch {
    cachedSessionUser = null;
  }
  return cachedSessionUser;
}

export function clearCachedSession() {
  cachedSessionUser = null;
}

export function redirectToLogin(reason = "Please sign in to continue.") {
  const current = `${window.location.pathname.split("/").pop() || "dashboard.html"}${window.location.search}`;
  const params = new URLSearchParams({ next: current, reason });
  window.location.href = `login.html?${params.toString()}`;
}

export function installSessionExpirationGuard() {
  setUnauthorizedHandler(() => {
    clearCachedSession();
    const page = document.body.dataset.page;
    const publicPages = new Set(["landing", "login", "register"]);
    if (!publicPages.has(page)) {
      showToast("Session Expired", "Your session expired or was revoked. Redirecting to login...", "error");
      window.setTimeout(() => redirectToLogin("Your session expired. Please sign in again."), 900);
    }
  });
}

function ensureToastRegion() {
  let region = document.getElementById("toast-region");
  if (!region) {
    region = document.createElement("div");
    region.id = "toast-region";
    region.className = "toast-region";
    region.setAttribute("role", "region");
    region.setAttribute("aria-label", "Notifications");
    document.body.appendChild(region);
  }
  let live = document.getElementById("toast-live-announcer");
  if (!live) {
    live = document.createElement("div");
    live.id = "toast-live-announcer";
    live.className = "visually-hidden";
    live.setAttribute("aria-live", "polite");
    document.body.appendChild(live);
  }
  return { region, live };
}

export function showToast(title, message, tone = "info") {
  const { region, live } = ensureToastRegion();
  const toast = document.createElement("div");
  toast.className = "toast-item";
  toast.dataset.tone = tone;
  toast.setAttribute("popover", "manual");

  const header = document.createElement("div");
  header.className = "row-between";

  const strong = document.createElement("strong");
  strong.textContent = title;

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "btn btn-secondary btn-sm";
  closeBtn.textContent = "Close";
  closeBtn.addEventListener("click", () => {
    if (typeof toast.hidePopover === "function" && toast.matches(":popover-open")) {
      toast.hidePopover();
    }
    toast.remove();
  });

  const body = document.createElement("p");
  body.className = "soft";
  body.style.margin = "0.35rem 0 0";
  body.style.fontSize = "0.875rem";
  body.textContent = message;

  header.append(strong, closeBtn);
  toast.append(header, body);
  region.appendChild(toast);

  if (typeof toast.showPopover === "function") {
    toast.showPopover();
  }

  live.textContent = `${title}: ${message}`;

  let timer = window.setTimeout(() => {
    if (!toast.contains(document.activeElement)) {
      if (typeof toast.hidePopover === "function" && toast.matches(":popover-open")) {
        toast.hidePopover();
      }
      toast.remove();
    }
  }, 5500);

  toast.addEventListener("focusin", () => window.clearTimeout(timer));
  toast.addEventListener("focusout", () => {
    timer = window.setTimeout(() => {
      if (!toast.contains(document.activeElement)) {
        if (typeof toast.hidePopover === "function" && toast.matches(":popover-open")) {
          toast.hidePopover();
        }
        toast.remove();
      }
    }, 3000);
  });
}

export function setButtonLoading(button, isLoading, loadingLabel = "Working...") {
  if (!button) return;
  if (isLoading) {
    button.dataset.originalLabel = button.textContent.trim();
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    button.textContent = "";
    const spinner = document.createElement("span");
    spinner.className = "spinner";
    spinner.setAttribute("aria-hidden", "true");
    const text = document.createElement("span");
    text.textContent = loadingLabel;
    button.append(spinner, text);
  } else {
    button.disabled = false;
    button.removeAttribute("aria-busy");
    if (button.dataset.originalLabel) {
      button.textContent = button.dataset.originalLabel;
    }
  }
}

export function renderLoadingSkeletons(container, count = 3) {
  if (!container) return;
  container.textContent = "";
  for (let i = 0; i < count; i += 1) {
    const card = document.createElement("div");
    card.className = "glass-card skeleton-card";
    card.setAttribute("aria-hidden", "true");
    card.innerHTML =
      '<div class="skeleton skeleton-line" style="width: 55%;"></div>' +
      '<div class="skeleton skeleton-line" style="width: 85%;"></div>' +
      '<div class="skeleton skeleton-line" style="width: 70%;"></div>';
    container.appendChild(card);
  }
}

/**
 * Load an authorized report image through the backend signed-URL endpoint,
 * refreshing once if a signed URL expires, or falling back cleanly.
 */
export async function hydrateReportImage(imgElement, reportType, reportId, hasImage) {
  if (!imgElement) return;
  if (!hasImage) {
    imgElement.src = "assets/logo.svg";
    imgElement.alt = "No photograph attached";
    return;
  }

  let retried = false;
  const fetchAndApply = async () => {
    try {
      const data = await apiClient.getReportImageUrl(reportType, reportId);
      imgElement.src = data.signed_url;
    } catch {
      imgElement.onerror = null;
      imgElement.src = "assets/logo.svg";
      imgElement.alt = "Authorized photograph unavailable";
    }
  };

  imgElement.onerror = async () => {
    if (!retried) {
      retried = true;
      await fetchAndApply();
    } else {
      imgElement.onerror = null;
      imgElement.src = "assets/logo.svg";
    }
  };

  await fetchAndApply();
}

export async function hydrateClaimEvidenceImage(imgElement, claimId, hasImage) {
  if (!imgElement) return;
  if (!hasImage) {
    imgElement.hidden = true;
    return;
  }
  imgElement.hidden = false;
  let retried = false;
  const fetchAndApply = async () => {
    try {
      const data = await apiClient.getClaimEvidenceImageUrl(claimId);
      imgElement.src = data.signed_url;
    } catch {
      imgElement.onerror = null;
      imgElement.src = "assets/logo.svg";
      imgElement.alt = "Evidence photograph unavailable";
    }
  };
  imgElement.onerror = async () => {
    if (!retried) {
      retried = true;
      await fetchAndApply();
    } else {
      imgElement.onerror = null;
      imgElement.src = "assets/logo.svg";
    }
  };
  await fetchAndApply();
}

export function applyRoleBasedNav(user) {
  const menu = document.getElementById("site-menu");
  if (!menu) return;

  const isSignedIn = Boolean(user);
  const isAdmin = user?.role === "admin";

  menu.querySelectorAll("li").forEach((li) => {
    const href = li.querySelector("a")?.getAttribute("href") || "";
    if (href === "admin.html") {
      li.hidden = !isAdmin;
    } else if (href === "login.html" || href === "register.html") {
      li.hidden = isSignedIn;
    } else if (
      ["dashboard.html", "report-lost.html", "report-found.html", "notifications.html"].includes(href)
    ) {
      li.hidden = !isSignedIn;
    }
  });
}

export async function renderHeaderUtilities(forceSessionCheck = false) {
  const user = await restoreSession(forceSessionCheck);
  applyRoleBasedNav(user);

  const badge = document.getElementById("header-notif-count");
  const notifList = document.getElementById("header-notif-list");

  if (notifList) {
    notifList.textContent = "";
    if (!user) {
      if (badge) badge.hidden = true;
      const li = document.createElement("li");
      li.className = "popover-list-item muted";
      li.textContent = "Sign in to view notifications.";
      notifList.appendChild(li);
    } else {
      try {
        const items = await apiClient.getNotifications();
        const unreadCount = items.filter((item) => !item.read).length;
        if (badge) {
          badge.textContent = String(unreadCount);
          badge.hidden = unreadCount === 0;
        }
        if (items.length === 0) {
          const li = document.createElement("li");
          li.className = "popover-list-item muted";
          li.textContent = "No notifications yet.";
          notifList.appendChild(li);
        } else {
          items.slice(0, 3).forEach((item) => {
            const li = document.createElement("li");
            li.className = "popover-list-item";
            const title = document.createElement("strong");
            title.textContent = item.title || item.event_type || "Notification";
            const body = document.createElement("div");
            body.className = "muted";
            body.style.fontSize = "0.78rem";
            body.textContent = item.message || item.body || "";
            li.append(title, body);
            if (item.link_url) {
              const link = document.createElement("a");
              link.href = item.link_url.startsWith("/") ? item.link_url.slice(1) : item.link_url;
              link.className = "soft";
              link.style.fontSize = "0.76rem";
              link.textContent = "Open details";
              li.appendChild(link);
            }
            notifList.appendChild(li);
          });
        }
      } catch {
        if (badge) badge.hidden = true;
        const li = document.createElement("li");
        li.className = "popover-list-item muted";
        li.textContent = "Notifications unavailable right now.";
        notifList.appendChild(li);
      }
    }
  }

  const profileName = document.getElementById("header-profile-name");
  const profileMeta = document.getElementById("header-profile-meta");
  const signOutBtn = document.getElementById("header-signout-btn");

  if (profileName) {
    profileName.textContent = user ? user.display_name || user.email || user.uid : "Not signed in";
  }
  if (profileMeta) {
    profileMeta.textContent = user
      ? `Role: ${user.role} • ${user.email_verified ? "Verified Email" : "Unverified Email"}`
      : "Sign in with Firebase Authentication";
  }
  if (signOutBtn) {
    signOutBtn.hidden = !user;
    if (!signOutBtn.dataset.bound) {
      signOutBtn.dataset.bound = "true";
      signOutBtn.addEventListener("click", async () => {
        setButtonLoading(signOutBtn, true, "Signing out...");
        try {
          await apiClient.logout();
        } catch {
          // Ignore server errors if session already expired
        } finally {
          clearCachedSession();
          setButtonLoading(signOutBtn, false);
          await renderHeaderUtilities(true);
          showToast("Signed Out", "Session ended and refresh tokens revoked.", "info");
          const page = document.body.dataset.page;
          if (!["landing", "login", "register"].includes(page)) {
            window.location.href = "login.html";
          }
        }
      });
    }
  }

  return user;
}

export function initDialogLightDismissFallback() {
  if ("closedBy" in HTMLDialogElement.prototype) return;
  const outside = (e, dialog) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  document.querySelectorAll('dialog[closedby="any"]').forEach((dialog) => {
    let pressedOutside = false;
    dialog.addEventListener("pointerdown", (e) => {
      pressedOutside = outside(e, dialog);
    });
    dialog.addEventListener("pointerup", (e) => {
      if (pressedOutside && outside(e, dialog)) {
        dialog.close("dismissed");
      }
    });
  });
}

export function initPasswordToggles() {
  document.querySelectorAll("[data-password-toggle]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-password-toggle");
      const input = targetId ? document.getElementById(targetId) : null;
      if (!input) return;
      const showing = input.type === "text";
      input.type = showing ? "password" : "text";
      btn.setAttribute("aria-pressed", String(!showing));
      btn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
      btn.textContent = showing ? "Show" : "Hide";
    });
  });
}

async function detectImageFormatByBytes(file) {
  const buffer = await file.slice(0, 12).arrayBuffer();
  const bytes = new Uint8Array(buffer);
  if (bytes.length < 4) return null;

  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "image/jpeg";
  }
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return "image/png";
  }
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return "image/webp";
  }
  return null;
}

export function initImageUploaders() {
  document.querySelectorAll("[data-image-uploader]").forEach((zone) => {
    const input = zone.querySelector('input[type="file"]');
    const preview = zone.querySelector("[data-upload-preview]");
    const errorEl = zone.querySelector("[data-upload-error]");
    if (!input || !preview) return;

    const clearSelection = (message = "") => {
      preview.textContent = "";
      delete zone.dataset.previewReady;
      if (errorEl) errorEl.textContent = message;
      if (message) {
        input.setAttribute("aria-invalid", "true");
        input.setCustomValidity(message);
      } else {
        input.removeAttribute("aria-invalid");
        input.setCustomValidity("");
      }
    };

    const handleFile = async (file) => {
      clearSelection("");
      if (!file) return;

      const ext = (file.name.split(".").pop() || "").toLowerCase();
      const allowedExt = ["jpg", "jpeg", "png", "webp"];
      const allowedMime = ["image/jpeg", "image/png", "image/webp"];

      if (!allowedExt.includes(ext) || (file.type && !allowedMime.includes(file.type))) {
        input.value = "";
        clearSelection("Unsupported file format. Only JPEG, PNG, and WEBP images are allowed.");
        return;
      }
      if (file.size <= 0) {
        input.value = "";
        clearSelection("The selected image file is empty.");
        return;
      }
      if (file.size > MAX_IMAGE_BYTES) {
        input.value = "";
        clearSelection("Image exceeds the maximum allowed size of 5 MB.");
        return;
      }

      const actualFormat = await detectImageFormatByBytes(file);
      if (!actualFormat) {
        input.value = "";
        clearSelection("File content failed binary header validation for JPEG, PNG, or WEBP.");
        return;
      }

      const reader = new FileReader();
      reader.onload = () => {
        const url = String(reader.result || "");
        zone.dataset.previewReady = "true";
        preview.textContent = "";

        const img = document.createElement("img");
        img.src = url;
        img.alt = `Selected image preview: ${file.name}`;
        img.width = 180;
        img.height = 135;

        const infoWrap = document.createElement("div");
        infoWrap.className = "stack";
        infoWrap.style.gap = "0.4rem";

        const caption = document.createElement("span");
        caption.className = "soft";
        caption.textContent = `${file.name} (${Math.max(1, Math.round(file.size / 1024))} KB • ${actualFormat.replace("image/", "").toUpperCase()} ready to upload)`;

        const removeBtn = document.createElement("button");
        removeBtn.type = "button";
        removeBtn.className = "btn btn-secondary btn-sm";
        removeBtn.textContent = "Remove Image";
        removeBtn.addEventListener("click", () => {
          input.value = "";
          clearSelection("");
        });

        infoWrap.append(caption, removeBtn);
        preview.append(img, infoWrap);
      };
      reader.readAsDataURL(file);
    };

    input.addEventListener("change", () => {
      void handleFile(input.files?.[0]);
    });
    zone.addEventListener("dragover", (e) => {
      e.preventDefault();
      zone.classList.add("is-dragover");
    });
    zone.addEventListener("dragleave", () => zone.classList.remove("is-dragover"));
    zone.addEventListener("drop", (e) => {
      e.preventDefault();
      zone.classList.remove("is-dragover");
      const file = e.dataTransfer?.files?.[0];
      if (file) {
        try {
          const dt = new DataTransfer();
          dt.items.add(file);
          input.files = dt.files;
        } catch {
          // Ignore in restricted environments
        }
        void handleFile(file);
      }
    });
  });
}

export async function refreshBackendHealth() {
  const banner = document.getElementById("backend-status-banner");
  const summary = document.getElementById("backend-status-text");
  const jsonOutput = document.getElementById("health-json-output");
  const endpointLabel = document.getElementById("health-endpoint-label");
  const list = document.getElementById("integration-status-list");

  if (endpointLabel) endpointLabel.textContent = APP_CONFIG.healthEndpoint;

  try {
    const data = await apiClient.getHealth();
    if (banner) banner.dataset.state = "ok";
    if (summary) {
      summary.textContent = `FastAPI Online: ${data.app_name} v${data.version} (${data.environment}) • Python ${data.python_version}`;
    }
    if (list && data.integrations) {
      const labels = {
        firebase_admin_configured: "Firebase Admin SDK",
        firebase_initialized: "Firebase App Initialized",
        firebase_storage_configured: "Firebase Storage Bucket",
        gemini_configured: "Google Gemini API",
        vision_configured: "Google Cloud Vision",
        maps_configured: "Google Maps Platform",
        n8n_configured: "n8n Automation Webhook",
      };
      list.textContent = "";
      Object.entries(labels).forEach(([key, label]) => {
        const ok = Boolean(data.integrations[key]);
        const li = document.createElement("li");
        li.className = "integration-item";
        const name = document.createElement("span");
        name.textContent = label;
        const badge = document.createElement("span");
        badge.className = "badge";
        badge.dataset.state = ok ? "ok" : "warn";
        badge.textContent = ok ? "Configured" : "Pending .env";
        li.append(name, badge);
        list.appendChild(li);
      });
    }
    if (jsonOutput) jsonOutput.textContent = JSON.stringify(data, null, 2);
  } catch (err) {
    if (banner) banner.dataset.state = "error";
    if (summary) summary.textContent = err.message;
    if (jsonOutput) {
      jsonOutput.textContent = JSON.stringify(
        { error: err.code || "connection_error", message: err.message },
        null,
        2
      );
    }
  }
}

/**
 * Initialize approximate location map picker & consent controls for report forms.
 * Uses Google Maps JS when browser key is configured, or falls back cleanly to an
 * interactive approximate campus-zone picker (never requires location permission).
 */
export async function initLocationMapPicker({
  prefix,
  locationInput,
}) {
  const consentCheckbox = document.getElementById(`${prefix}-map-consent`);
  const statusEl = document.getElementById(`${prefix}-map-status`);
  const canvasEl = document.getElementById(`${prefix}-map-canvas`);
  const coordsDisplay = document.getElementById(`${prefix}-map-coords`);
  const latInput = document.getElementById(`${prefix}-lat`);
  const lngInput = document.getElementById(`${prefix}-lng`);
  const placeLabelInput = document.getElementById(`${prefix}-place-label`);
  const suggestionsEl = document.getElementById(`${prefix}-location-suggestions`);
  if (!consentCheckbox || !statusEl || !canvasEl) {
    return { reset: () => {} };
  }

  let mapsCfg = null;
  try {
    mapsCfg = await apiClient.getMapsConfig();
  } catch {
    mapsCfg = {
      maps_configured: false,
      provider: "offline_approximate_picker",
      default_center: { lat: 12.9716, lng: 77.5946 },
      approximate_precision_decimals: 2,
      preset_zones: [],
    };
  }

  const decimals = mapsCfg.approximate_precision_decimals || 2;
  const setApproxCoords = (lat, lng, label = null) => {
    const roundedLat = Number(lat).toFixed(decimals);
    const roundedLng = Number(lng).toFixed(decimals);
    if (latInput) latInput.value = roundedLat;
    if (lngInput) lngInput.value = roundedLng;
    if (placeLabelInput && label) placeLabelInput.value = label;
    if (coordsDisplay) {
      coordsDisplay.textContent = consentCheckbox.checked
        ? `Selected approximate zone: ${roundedLat}, ${roundedLng}${label ? ` (${label})` : ""}`
        : "Coordinates will NOT be stored unless location consent is checked.";
    }
  };

  consentCheckbox.addEventListener("change", () => {
    if (!consentCheckbox.checked) {
      if (latInput) latInput.value = "";
      if (lngInput) lngInput.value = "";
      if (placeLabelInput) placeLabelInput.value = "";
      if (coordsDisplay) coordsDisplay.textContent = "Location coordinates cleared (consent not granted).";
    } else if (latInput?.value && lngInput?.value) {
      setApproxCoords(latInput.value, lngInput.value, placeLabelInput?.value || null);
    }
  });

  const renderFallbackZones = () => {
    canvasEl.textContent = "";
    const zones = mapsCfg.preset_zones || [];
    const note = document.createElement("p");
    note.className = "muted";
    note.style.margin = "0 0 0.5rem";
    note.style.fontSize = "0.84rem";
    note.textContent = mapsCfg.maps_configured
      ? "Click a campus landmark or pick on the map to set an approximate zone:"
      : "Google Maps JS API key unconfigured — select an approximate campus zone below or type your location above:";
    canvasEl.appendChild(note);

    const chipRow = document.createElement("div");
    chipRow.className = "zone-chip-row";
    zones.forEach((z) => {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "btn btn-secondary btn-sm";
      chip.textContent = z.area || z.label;
      chip.addEventListener("click", () => {
        if (locationInput && !locationInput.value.trim()) {
          locationInput.value = z.area || z.label;
        }
        consentCheckbox.checked = true;
        setApproxCoords(z.lat, z.lng, z.area || z.label);
      });
      chipRow.appendChild(chip);
    });
    canvasEl.appendChild(chipRow);
  };

  statusEl.textContent = mapsCfg.maps_configured
    ? "Google Maps integration ready (approximate zone mode)."
    : "Google Maps API key unavailable — using approximate campus-zone & text fallback.";
  renderFallbackZones();

  if (mapsCfg.maps_configured && mapsCfg.browser_api_key) {
    try {
      await new Promise((resolve, reject) => {
        if (window.google?.maps) return resolve();
        const script = document.createElement("script");
        script.src = `https://maps.googleapis.com/maps/api/js?key=${encodeURIComponent(mapsCfg.browser_api_key)}`;
        script.async = true;
        script.onload = resolve;
        script.onerror = reject;
        document.head.appendChild(script);
      });
      const mapHost = document.createElement("div");
      mapHost.className = "google-map-embed";
      canvasEl.prepend(mapHost);
      const center = mapsCfg.default_center || { lat: 12.9716, lng: 77.5946 };
      const map = new window.google.maps.Map(mapHost, { center, zoom: 15 });
      const marker = new window.google.maps.Marker({ position: center, map });
      map.addListener("click", (evt) => {
        const pos = { lat: evt.latLng.lat(), lng: evt.latLng.lng() };
        marker.setPosition(pos);
        consentCheckbox.checked = true;
        setApproxCoords(pos.lat, pos.lng, locationInput?.value || "Pinned Map Zone");
      });
    } catch {
      statusEl.textContent = "Google Maps JS failed to load — using approximate zone fallback.";
    }
  }

  // Debounced server location suggestions
  let suggestTimer = null;
  if (locationInput && suggestionsEl) {
    locationInput.addEventListener("input", () => {
      window.clearTimeout(suggestTimer);
      const q = locationInput.value.trim();
      if (q.length < 2) {
        suggestionsEl.textContent = "";
        return;
      }
      suggestTimer = window.setTimeout(async () => {
        try {
          const res = await apiClient.suggestLocations(q);
          suggestionsEl.textContent = "";
          (res.suggestions || []).slice(0, 4).forEach((s) => {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "btn btn-secondary btn-sm";
            btn.textContent = s.approximate_area || s.label;
            btn.addEventListener("click", () => {
              locationInput.value = s.approximate_area || s.label;
              if (typeof s.latitude === "number" && typeof s.longitude === "number") {
                consentCheckbox.checked = true;
                setApproxCoords(s.latitude, s.longitude, s.approximate_area || s.label);
              }
              suggestionsEl.textContent = "";
            });
            suggestionsEl.appendChild(btn);
          });
        } catch {
          suggestionsEl.textContent = "";
        }
      }, 300);
    });
  }

  return {
    reset: () => {
      consentCheckbox.checked = false;
      if (latInput) latInput.value = "";
      if (lngInput) lngInput.value = "";
      if (placeLabelInput) placeLabelInput.value = "";
      if (coordsDisplay) coordsDisplay.textContent = "Optional: grant consent above to store approximate coordinates.";
      if (suggestionsEl) suggestionsEl.textContent = "";
    },
  };
}
