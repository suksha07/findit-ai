/**
 * Stage 4C Page Controllers for FindIt.AI.
 * Connects every page directly to FastAPI Stage 3 (Firebase Auth + RBAC)
 * and Stage 4B (Firestore Lost/Found CRUD, Public Search, Image Delivery, Admin) APIs.
 */

import { apiClient } from "./api.js";
import {
  clearCachedSession,
  hydrateClaimEvidenceImage,
  hydrateReportImage,
  initLocationMapPicker,
  installSessionExpirationGuard,
  redirectToLogin,
  refreshBackendHealth,
  renderHeaderUtilities,
  renderLoadingSkeletons,
  restoreSession,
  setButtonLoading,
  showToast,
} from "./ui.js";

function sanitizeSafeNextUrl(rawNext) {
  if (!rawNext) return "dashboard.html";
  const trimmed = rawNext.trim();
  if (/^[a-z0-9-]+\.html(?:\?[^#\s]*)?$/i.test(trimmed)) {
    return trimmed;
  }
  return "dashboard.html";
}

function decodeHtmlEntities(value) {
  return String(value ?? "")
    .replaceAll("&#x27;", "'")
    .replaceAll("&#39;", "'")
    .replaceAll("&quot;", '"')
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&");
}

function bindFieldValidation(input, errorEl, validator) {
  if (!input || !errorEl) return () => true;
  const run = () => {
    const msg = validator(input);
    input.setCustomValidity(msg);
    errorEl.textContent = msg;
    if (msg) {
      input.setAttribute("aria-invalid", "true");
      return false;
    }
    input.removeAttribute("aria-invalid");
    return true;
  };
  input.addEventListener("blur", run);
  input.addEventListener("input", () => {
    if (input.getAttribute("aria-invalid") === "true") run();
  });
  return run;
}

function setBannerError(bannerId, message) {
  const el = document.getElementById(bannerId);
  if (!el) return;
  if (!message) {
    el.hidden = true;
    el.textContent = "";
    return;
  }
  el.hidden = false;
  el.dataset.state = "error";
  el.textContent = message;
}

function splitDateTimeLocal(rawValue) {
  const [datePart, timePart] = String(rawValue || "").split("T");
  if (!datePart || !timePart) return null;
  const normalizedTime = timePart.length === 5 ? `${timePart}:00` : timePart;
  return { event_date: datePart, event_time: normalizedTime };
}

function populateTimezoneOptions(selectEl) {
  if (!selectEl) return;
  try {
    const localTz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (
      localTz &&
      !Array.from(selectEl.options).some((opt) => opt.value === localTz)
    ) {
      const opt = document.createElement("option");
      opt.value = localTz;
      opt.textContent = `${localTz} (Browser Local)`;
      selectEl.insertBefore(opt, selectEl.firstChild);
      selectEl.value = localTz;
    }
  } catch {
    // Keep default Asia/Kolkata and UTC options
  }
}

function initLandingPage() {
  const searchForm = document.getElementById("landing-search-form");
  if (searchForm) {
    searchForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const q = document.getElementById("landing-search-input")?.value.trim() || "";
      const cat = document.getElementById("landing-category-select")?.value || "all";
      const params = new URLSearchParams();
      if (q) params.set("q", q);
      if (cat !== "all") params.set("category", cat);
      window.location.href = `matches.html${params.toString() ? `?${params.toString()}` : ""}`;
    });
  }
}

function initLoginPage() {
  const params = new URLSearchParams(window.location.search);
  const reason = params.get("reason");
  if (reason) {
    setBannerError("login-error-banner", reason);
  }

  const form = document.getElementById("login-form");
  const emailInput = document.getElementById("login-email");
  const passInput = document.getElementById("login-password");
  const rememberInput = document.getElementById("remember-me");
  const emailErr = document.getElementById("login-email-error");
  const passErr = document.getElementById("login-password-error");

  const checkEmail = bindFieldValidation(emailInput, emailErr, (el) => {
    if (!el.value.trim()) return "Please enter your email address.";
    if (el.validity.typeMismatch) return "Please enter a valid email address.";
    return "";
  });

  const checkPass = bindFieldValidation(passInput, passErr, (el) => {
    if (!el.value) return "Please enter your password.";
    if (el.value.length < 8) return "Password must be at least 8 characters.";
    return "";
  });

  if (form) {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      setBannerError("login-error-banner", "");
      const okEmail = checkEmail();
      const okPass = checkPass();
      if (!form.reportValidity() || !okEmail || !okPass) {
        setBannerError("login-error-banner", "Please enter a valid email address and password (8+ characters).");
        return;
      }

      const btn = form.querySelector('button[type="submit"]');
      setButtonLoading(btn, true, "Signing in...");
      try {
        const res = await apiClient.login({
          email: emailInput.value.trim(),
          password: passInput.value,
          use_cookie_session: true,
          remember_me: Boolean(rememberInput?.checked),
        });
        await renderHeaderUtilities(true);
        showToast("Signed In", `Authenticated as ${res.user.role}.`, "ok");
        const nextUrl = sanitizeSafeNextUrl(params.get("next"));
        window.location.href = nextUrl;
      } catch (err) {
        setBannerError("login-error-banner", err.message);
        showToast("Sign-In Failed", err.message, "error");
      } finally {
        setButtonLoading(btn, false);
      }
    });
  }

  const googleBtn = document.getElementById("google-signin-btn");
  if (googleBtn) {
    googleBtn.addEventListener("click", async () => {
      setBannerError("login-error-banner", "");
      setButtonLoading(googleBtn, true, "Connecting Google...");
      try {
        const cfg = await apiClient.getFirebaseConfig();
        if (!cfg.configured) {
          throw new Error(
            "Google Sign-In is unavailable because Firebase Web configuration is not set in .env."
          );
        }
        const [{ initializeApp, getApps }, { getAuth, GoogleAuthProvider, signInWithPopup }] =
          await Promise.all([
            import("https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js"),
            import("https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js"),
          ]);
        const app = getApps().length ? getApps()[0] : initializeApp(cfg);
        const fbAuth = getAuth(app);
        const result = await signInWithPopup(fbAuth, new GoogleAuthProvider());
        const idToken = await result.user.getIdToken();

        const session = await apiClient.loginWithGoogle({
          id_token: idToken,
          preferred_role: "student",
          use_cookie_session: true,
        });
        await renderHeaderUtilities(true);
        showToast("Google Sign-In Complete", `Signed in as ${session.user.role}.`, "ok");
        window.location.href = sanitizeSafeNextUrl(params.get("next"));
      } catch (err) {
        setBannerError("login-error-banner", err.message);
        showToast("Google Sign-In Error", err.message, "error");
      } finally {
        setButtonLoading(googleBtn, false);
      }
    });
  }

  const forgotDialog = document.getElementById("forgot-dialog");
  const forgotOpenBtn = document.getElementById("forgot-open-btn");
  const forgotCancelBtn = document.getElementById("forgot-cancel-btn");
  const forgotForm = document.getElementById("forgot-form");

  forgotOpenBtn?.addEventListener("click", () => forgotDialog?.showModal());
  forgotCancelBtn?.addEventListener("click", () => forgotDialog?.close("cancel"));
  forgotDialog?.addEventListener("close", () => {
    forgotDialog.returnValue = "";
  });
  forgotForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const resetEmail = document.getElementById("forgot-email")?.value.trim();
    if (!resetEmail) return;
    try {
      const res = await apiClient.requestPasswordReset(resetEmail);
      forgotDialog?.close("sent");
      showToast("Password Reset", res.message, "ok");
    } catch (err) {
      forgotDialog?.close("error");
      setBannerError("login-error-banner", err.message);
      showToast("Password Reset Failed", err.message, "error");
    }
  });
}

function initRegisterPage() {
  const form = document.getElementById("register-form");
  const nameInput = document.getElementById("register-name");
  const emailInput = document.getElementById("register-email");
  const pass = document.getElementById("register-password");
  const confirm = document.getElementById("register-confirm-password");
  const nameErr = document.getElementById("register-name-error");
  const emailErr = document.getElementById("register-email-error");
  const passErr = document.getElementById("register-password-error");
  const confirmErr = document.getElementById("confirm-password-error");
  const successBanner = document.getElementById("register-success-banner");

  const checkName = bindFieldValidation(nameInput, nameErr, (el) => {
    if (!el.value.trim() || el.value.trim().length < 2) {
      return "Please enter your full name (at least 2 characters).";
    }
    return "";
  });
  const checkEmail = bindFieldValidation(emailInput, emailErr, (el) => {
    if (!el.value.trim()) return "Please enter your email address.";
    if (el.validity.typeMismatch) return "Please enter a valid email address.";
    return "";
  });
  const checkPass = bindFieldValidation(pass, passErr, (el) => {
    if (!el.value) return "Please choose a password.";
    if (el.value.length < 8) return "Password must be at least 8 characters.";
    return "";
  });

  const validateMatch = () => {
    if (!pass || !confirm) return true;
    if (confirm.value && pass.value !== confirm.value) {
      confirm.setCustomValidity("Passwords must match.");
      confirm.setAttribute("aria-invalid", "true");
      if (confirmErr) confirmErr.textContent = "Passwords do not match.";
      return false;
    }
    confirm.setCustomValidity("");
    confirm.removeAttribute("aria-invalid");
    if (confirmErr) confirmErr.textContent = "";
    return true;
  };

  pass?.addEventListener("input", validateMatch);
  confirm?.addEventListener("blur", validateMatch);
  confirm?.addEventListener("input", () => {
    if (confirm.value === pass?.value) validateMatch();
  });

  form?.addEventListener("submit", async (e) => {
    e.preventDefault();
    setBannerError("register-error-banner", "");
    if (successBanner) successBanner.hidden = true;

    const okName = checkName();
    const okEmail = checkEmail();
    const okPass = checkPass();
    const okMatch = validateMatch();
    if (!form.reportValidity() || !okName || !okEmail || !okPass || !okMatch) {
      setBannerError(
        "register-error-banner",
        "Please complete all required fields, match both passwords, and accept the policy."
      );
      return;
    }

    const btn = form.querySelector('button[type="submit"]');
    setButtonLoading(btn, true, "Creating account...");
    try {
      const res = await apiClient.register({
        display_name: nameInput.value.trim(),
        email: emailInput.value.trim(),
        password: pass.value,
        role: document.getElementById("register-role").value,
      });
      if (successBanner) successBanner.hidden = false;
      form.reset();
      showToast(
        "Registration Complete",
        `Account created with role '${res.user.role}'. Verify your email before signing in.`,
        "ok"
      );
    } catch (err) {
      setBannerError("register-error-banner", err.message);
      showToast("Registration Failed", err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  });
}

async function initReportPage(mode) {
  const user = await restoreSession();
  if (!user) {
    redirectToLogin(`Please sign in to report a ${mode} item.`);
    return;
  }

  const tzSelect = document.getElementById(mode === "lost" ? "lost-timezone" : "found-timezone");
  populateTimezoneOptions(tzSelect);

  if (!user.email_verified) {
    setBannerError(
      "report-error-banner",
      "Your email address is unverified. Please verify your email before submitting a report."
    );
  }

  const form = document.getElementById(mode === "lost" ? "report-lost-form" : "report-found-form");
  const uploader = document.querySelector("[data-image-uploader]");
  if (!form) return;

  const titleInput = document.getElementById(`${mode}-title`);
  const catInput = document.getElementById(`${mode}-category`);
  const descInput = document.getElementById(`${mode}-description`);
  const locationInput = document.getElementById(`${mode}-location`);
  const mapPicker = await initLocationMapPicker({ prefix: mode, locationInput });

  // Stage 7 Part C: Gemini AI description assistant (with honest unconfigured fallback)
  const aiBtn = document.getElementById(`${mode}-ai-assist-btn`);
  const aiPanel = document.getElementById(`${mode}-ai-assist-panel`);
  const aiBadge = document.getElementById(`${mode}-ai-provider-badge`);
  const aiText = document.getElementById(`${mode}-ai-suggestion-text`);
  const aiAttrs = document.getElementById(`${mode}-ai-attributes`);
  const aiDisclaimer = document.getElementById(`${mode}-ai-disclaimer`);
  const aiApplyBtn = document.getElementById(`${mode}-ai-apply-btn`);
  const aiDismissBtn = document.getElementById(`${mode}-ai-dismiss-btn`);
  let latestAiSuggestion = null;

  aiBtn?.addEventListener("click", async () => {
    const itemName = titleInput?.value.trim() || "";
    const description = descInput?.value.trim() || "";
    if (itemName.length < 2 || description.length < 5) {
      setBannerError("report-error-banner", "Enter an item name (2+ chars) and short draft description (5+ chars) before using AI assist.");
      return;
    }
    setBannerError("report-error-banner", "");
    setButtonLoading(aiBtn, true, "Analyzing...");
    try {
      const res = await apiClient.aiAssistDescription({
        report_type: mode,
        item_name: itemName,
        category: catInput?.value || "other",
        description,
      });
      latestAiSuggestion = res;
      if (aiBadge) {
        aiBadge.dataset.state = res.ai_available ? "ok" : "warn";
        aiBadge.textContent = res.ai_available ? "Gemini AI Active" : "Local Fallback (Gemini Key Missing)";
      }
      if (aiText) aiText.textContent = res.suggested_description || "";
      if (aiAttrs) {
        const a = res.extracted_attributes || {};
        const attrSummary = [
          a.primary_color ? `Color: ${a.primary_color}` : null,
          a.brand ? `Brand: ${a.brand}` : null,
          a.item_type ? `Type: ${a.item_type}` : null,
          a.material ? `Material: ${a.material}` : null,
        ].filter(Boolean).join(" • ");
        aiAttrs.textContent = attrSummary || "No extra public attributes extracted.";
      }
      if (aiDisclaimer) aiDisclaimer.textContent = res.disclaimer || "";
      if (aiPanel) aiPanel.hidden = false;
    } catch (err) {
      showToast("AI Assist Unavailable", err.message, "error");
    } finally {
      setButtonLoading(aiBtn, false);
    }
  });

  aiApplyBtn?.addEventListener("click", () => {
    if (!latestAiSuggestion) return;
    if (descInput && latestAiSuggestion.suggested_description) {
      descInput.value = latestAiSuggestion.suggested_description;
    }
    if (catInput && !catInput.value && latestAiSuggestion.suggested_category) {
      catInput.value = latestAiSuggestion.suggested_category;
    }
    if (aiPanel) aiPanel.hidden = true;
    showToast("Suggestion Applied", "Review your description before submitting.", "info");
  });

  aiDismissBtn?.addEventListener("click", () => {
    if (aiPanel) aiPanel.hidden = true;
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    setBannerError("report-error-banner", "");
    const statusBox = document.getElementById("report-submit-status");
    if (statusBox) statusBox.hidden = true;

    if (!form.reportValidity()) {
      setBannerError("report-error-banner", "Please complete all required report fields.");
      return;
    }

    const dtValue = form.querySelector('input[name="event_datetime"]')?.value || "";
    const splitDt = splitDateTimeLocal(dtValue);
    if (!splitDt) {
      setBannerError("report-error-banner", "Please select a valid event date and time.");
      return;
    }

    const data = new FormData(form);
    const itemName = String(data.get("item_name") || "").trim();
    const categoryVal = String(data.get("category") || "").trim();
    const descriptionVal = String(data.get("description") || "").trim();
    const locationVal = String(data.get("location") || "").trim();
    const privateVal = String(data.get(mode === "lost" ? "private_traits" : "private_details") || "").trim();

    if (itemName.length < 2 || !categoryVal || descriptionVal.length < 10 || locationVal.length < 2 || privateVal.length < 5) {
      setBannerError(
        "report-error-banner",
        "Check minimum field lengths: item name (2+), description (10+), location (2+), and private details (5+)."
      );
      return;
    }

    const fileInput = uploader?.querySelector('input[type="file"]');
    const file = fileInput?.files?.[0] || null;
    if (fileInput?.validationMessage) {
      setBannerError("report-error-banner", fileInput.validationMessage);
      return;
    }

    const btn = form.querySelector('button[type="submit"]');
    setButtonLoading(btn, true, "Submitting report...");

    try {
      let imageId = null;
      if (file) {
        const uploaded = await apiClient.uploadImage(file, mode);
        imageId = uploaded.image_id;
      }

      const consentChecked = Boolean(document.getElementById(`${mode}-map-consent`)?.checked);
      const rawLat = document.getElementById(`${mode}-lat`)?.value.trim();
      const rawLng = document.getElementById(`${mode}-lng`)?.value.trim();
      const rawLabel = document.getElementById(`${mode}-place-label`)?.value.trim();

      const payload = {
        item_name: itemName,
        category: categoryVal,
        description: descriptionVal,
        location: locationVal,
        event_date: splitDt.event_date,
        event_time: splitDt.event_time,
        event_timezone: String(data.get("event_timezone") || "UTC"),
        visibility: String(data.get("visibility") || "public_summary"),
        image_id: imageId,
        location_consent: consentChecked,
        ...(consentChecked && rawLat && rawLng
          ? {
              latitude: Number(rawLat),
              longitude: Number(rawLng),
              ...(rawLabel ? { map_place_label: rawLabel } : {}),
            }
          : {}),
      };

      let created;
      if (mode === "lost") {
        payload.private_traits = privateVal;
        created = await apiClient.createLostReport(payload);
      } else {
        payload.private_details = privateVal;
        created = await apiClient.createFoundReport(payload);
      }

      const statusText = document.getElementById("report-submit-text");
      const detailLink = document.getElementById("report-detail-link");
      if (statusText) {
        statusText.textContent = `Report ${created.report_id} saved to Cloud Firestore!`;
      }
      if (detailLink) {
        detailLink.href = `item-detail.html?type=${mode}&id=${encodeURIComponent(created.report_id)}`;
      }
      if (statusBox) statusBox.hidden = false;

      form.reset();
      mapPicker.reset();
      if (aiPanel) aiPanel.hidden = true;
      populateTimezoneOptions(tzSelect);
      const preview = uploader?.querySelector("[data-upload-preview]");
      if (preview) preview.textContent = "";
      if (uploader) delete uploader.dataset.previewReady;

      showToast("Report Created", `${created.item_name} (${created.report_id}) submitted.`, "ok");
    } catch (err) {
      setBannerError("report-error-banner", err.message);
      showToast("Submission Failed", err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  });
}

async function initDashboardPage() {
  const user = await restoreSession();
  if (!user) {
    redirectToLogin("Please sign in to access your dashboard.");
    return;
  }

  const welcomeEl = document.getElementById("dashboard-welcome");
  const roleBadge = document.getElementById("dashboard-role-badge");
  if (welcomeEl) {
    welcomeEl.textContent = `Welcome, ${user.display_name || user.email || user.uid}`;
  }
  if (roleBadge) {
    roleBadge.textContent = `Role: ${user.role}`;
    roleBadge.dataset.state = "ok";
  }

  const verifyBanner = document.getElementById("verify-email-banner");
  if (verifyBanner) {
    verifyBanner.hidden = Boolean(user.email_verified);
  }
  const resendBtn = document.getElementById("resend-verification-btn");
  if (resendBtn && !resendBtn.dataset.bound) {
    resendBtn.dataset.bound = "true";
    resendBtn.addEventListener("click", async () => {
      setButtonLoading(resendBtn, true, "Sending...");
      try {
        const res = await apiClient.sendVerificationEmail();
        showToast("Verification Email Sent", res.message, "ok");
      } catch (err) {
        showToast("Verification Error", err.message, "error");
      } finally {
        setButtonLoading(resendBtn, false);
      }
    });
  }

  const state = {
    lostItems: [],
    foundItems: [],
    lostCursor: null,
    foundCursor: null,
  };

  const listEl = document.getElementById("dashboard-activity-list");
  const emptyEl = document.getElementById("dashboard-empty-state");
  const moreLostBtn = document.getElementById("dashboard-load-more-lost");
  const moreFoundBtn = document.getElementById("dashboard-load-more-found");
  const editDialog = document.getElementById("edit-report-dialog");
  const editForm = document.getElementById("edit-report-form");
  const deleteDialog = document.getElementById("delete-confirm-dialog");
  const deleteForm = document.getElementById("delete-confirm-form");
  let pendingDeleteTarget = null;

  const setStat = (id, value) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(value);
  };

  const renderCards = () => {
    if (!listEl || !emptyEl) return;
    const typeFilter = document.getElementById("dashboard-type-filter")?.value || "all";
    const statusFilter = document.getElementById("dashboard-status-filter")?.value || "all";

    const combined = [...state.lostItems, ...state.foundItems]
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))
      .filter((item) => {
        const okType = typeFilter === "all" || item.report_type === typeFilter;
        const okStatus = statusFilter === "all" || item.status === statusFilter;
        return okType && okStatus;
      });

    listEl.textContent = "";
    if (combined.length === 0) {
      emptyEl.hidden = false;
      return;
    }
    emptyEl.hidden = true;

    combined.forEach((item) => {
      const card = document.createElement("article");
      card.className = "glass-card stack";

      const img = document.createElement("img");
      img.className = "report-thumb";
      img.alt = `${item.item_name} photograph`;
      img.width = 320;
      img.height = 200;
      void hydrateReportImage(img, item.report_type, item.report_id, item.has_image);

      const top = document.createElement("div");
      top.className = "row-between";
      const title = document.createElement("h3");
      title.style.margin = "0";
      title.textContent = `${item.report_type.toUpperCase()}: ${item.item_name}`;
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.dataset.state = item.status === "recovered" ? "ok" : item.status === "closed" ? "error" : "warn";
      badge.textContent = item.status;
      top.append(title, badge);

      const meta = document.createElement("p");
      meta.className = "muted";
      meta.style.margin = "0";
      meta.textContent = `${item.report_id} • ${item.category} • ${item.location} • ${item.event_date}`;

      const desc = document.createElement("p");
      desc.className = "soft";
      desc.style.margin = "0";
      desc.textContent = item.description;

      const actions = document.createElement("div");
      actions.className = "actions-row";

      const detailLink = document.createElement("a");
      detailLink.className = "btn btn-secondary btn-sm";
      detailLink.href = `item-detail.html?type=${encodeURIComponent(item.report_type)}&id=${encodeURIComponent(item.report_id)}`;
      detailLink.textContent = "Details";
      actions.appendChild(detailLink);

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-secondary btn-sm";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", () => {
        document.getElementById("edit-report-type").value = item.report_type;
        document.getElementById("edit-report-id").value = item.report_id;
        document.getElementById("edit-item-name").value = decodeHtmlEntities(item.item_name);
        document.getElementById("edit-description").value = decodeHtmlEntities(item.description);
        document.getElementById("edit-location").value = decodeHtmlEntities(item.location);
        editDialog?.showModal();
      });
      actions.appendChild(editBtn);

      if (item.status === "active") {
        const recBtn = document.createElement("button");
        recBtn.type = "button";
        recBtn.className = "btn btn-primary btn-sm";
        recBtn.textContent = "Mark Recovered";
        recBtn.addEventListener("click", () => void handleStatusChange(item, "recovered", recBtn));
        actions.appendChild(recBtn);
      }

      if (item.status === "active" || item.status === "recovered") {
        const closeBtn = document.createElement("button");
        closeBtn.type = "button";
        closeBtn.className = "btn btn-secondary btn-sm";
        closeBtn.textContent = "Close";
        closeBtn.addEventListener("click", () => void handleStatusChange(item, "closed", closeBtn));
        actions.appendChild(closeBtn);
      }

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger btn-sm";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", () => {
        pendingDeleteTarget = item;
        deleteDialog?.showModal();
      });
      actions.appendChild(delBtn);

      card.append(img, top, meta, desc, actions);
      listEl.appendChild(card);
    });
  };

  const updateSummaryStats = () => {
    const all = [...state.lostItems, ...state.foundItems];
    setStat("stat-lost-count", state.lostItems.length);
    setStat("stat-found-count", state.foundItems.length);
    setStat("stat-active-count", all.filter((r) => r.status === "active").length);
    setStat(
      "stat-recovered-count",
      all.filter((r) => r.status === "recovered" || r.status === "closed").length
    );
  };

  const loadReports = async (appendType = null) => {
    setBannerError("dashboard-error-banner", "");
    if (!appendType) {
      renderLoadingSkeletons(listEl, 3);
      state.lostCursor = null;
      state.foundCursor = null;
    }

    try {
      if (!appendType || appendType === "lost") {
        const lostPage = await apiClient.getMyReports("lost", {
          limit: 10,
          cursor: appendType === "lost" ? state.lostCursor : null,
        });
        state.lostItems = appendType === "lost" ? [...state.lostItems, ...lostPage.items] : lostPage.items;
        state.lostCursor = lostPage.next_cursor;
      }
      if (!appendType || appendType === "found") {
        const foundPage = await apiClient.getMyReports("found", {
          limit: 10,
          cursor: appendType === "found" ? state.foundCursor : null,
        });
        state.foundItems = appendType === "found" ? [...state.foundItems, ...foundPage.items] : foundPage.items;
        state.foundCursor = foundPage.next_cursor;
      }

      if (moreLostBtn) moreLostBtn.hidden = !state.lostCursor;
      if (moreFoundBtn) moreFoundBtn.hidden = !state.foundCursor;

      updateSummaryStats();
      renderCards();
    } catch (err) {
      if (listEl) listEl.textContent = "";
      setStat("stat-lost-count", "Unavailable");
      setStat("stat-found-count", "Unavailable");
      setStat("stat-active-count", "Unavailable");
      setStat("stat-recovered-count", "Unavailable");
      setBannerError("dashboard-error-banner", err.message);
    }
  };

  const handleStatusChange = async (item, newStatus, btn) => {
    setButtonLoading(btn, true, "Updating...");
    try {
      await apiClient.updateReportStatus(item.report_type, item.report_id, {
        status: newStatus,
        reason: `Updated from dashboard to ${newStatus}`,
      });
      showToast("Status Updated", `${item.report_id} transitioned to ${newStatus}.`, "ok");
      await loadReports();
    } catch (err) {
      showToast("Status Transition Failed", err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  };

  document.getElementById("edit-cancel-btn")?.addEventListener("click", () => editDialog?.close("cancel"));
  editDialog?.addEventListener("close", () => {
    editDialog.returnValue = "";
  });
  editForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const rType = document.getElementById("edit-report-type").value;
    const rId = document.getElementById("edit-report-id").value;
    const submitBtn = editForm.querySelector('button[type="submit"]');
    setButtonLoading(submitBtn, true, "Saving...");
    try {
      await apiClient.updateReport(rType, rId, {
        item_name: document.getElementById("edit-item-name").value.trim(),
        description: document.getElementById("edit-description").value.trim(),
        location: document.getElementById("edit-location").value.trim(),
      });
      editDialog?.close("saved");
      showToast("Report Updated", `${rId} changes saved.`, "ok");
      await loadReports();
    } catch (err) {
      showToast("Update Failed", err.message, "error");
    } finally {
      setButtonLoading(submitBtn, false);
    }
  });

  document.getElementById("delete-cancel-btn")?.addEventListener("click", () => {
    pendingDeleteTarget = null;
    deleteDialog?.close("cancel");
  });
  deleteDialog?.addEventListener("close", () => {
    deleteDialog.returnValue = "";
  });
  deleteForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!pendingDeleteTarget) return;
    const target = pendingDeleteTarget;
    const submitBtn = deleteForm.querySelector('button[type="submit"]');
    setButtonLoading(submitBtn, true, "Deleting...");
    try {
      await apiClient.deleteReport(target.report_type, target.report_id);
      deleteDialog?.close("deleted");
      pendingDeleteTarget = null;
      showToast("Report Deleted", `${target.report_id} permanently removed.`, "ok");
      await loadReports();
    } catch (err) {
      showToast("Delete Failed", err.message, "error");
    } finally {
      setButtonLoading(submitBtn, false);
    }
  });

  document.getElementById("dashboard-type-filter")?.addEventListener("change", renderCards);
  document.getElementById("dashboard-status-filter")?.addEventListener("change", renderCards);
  document.getElementById("dashboard-reset-filters")?.addEventListener("click", () => {
    document.getElementById("dashboard-type-filter").value = "all";
    document.getElementById("dashboard-status-filter").value = "all";
    renderCards();
  });
  document.getElementById("dashboard-refresh-btn")?.addEventListener("click", () => void loadReports());
  moreLostBtn?.addEventListener("click", () => void loadReports("lost"));
  moreFoundBtn?.addEventListener("click", () => void loadReports("found"));

  const loadDashboardStage7Panels = async () => {
    const recEl = document.getElementById("dashboard-recovery-list");
    const svcEl = document.getElementById("dashboard-services-list");
    if (recEl) {
      try {
        const recItems = await apiClient.getMyRecoveries();
        recEl.textContent = "";
        if (recItems.length === 0) {
          const p = document.createElement("p");
          p.className = "muted";
          p.textContent = "No active recovery handoffs right now.";
          recEl.appendChild(p);
        } else {
          recItems.slice(0, 3).forEach((rec) => {
            const row = document.createElement("div");
            row.className = "integration-item";
            const label = document.createElement("span");
            label.textContent = `${rec.claim_id} • ${rec.handoff_location || "Handoff TBD"}`;
            const badge = document.createElement("span");
            badge.className = "badge";
            badge.dataset.state = rec.status === "recovered" ? "ok" : rec.status === "disputed" ? "error" : "warn";
            badge.textContent = rec.status;
            row.append(label, badge);
            recEl.appendChild(row);
          });
        }
      } catch {
        recEl.textContent = "Recovery list unavailable.";
      }
    }
    if (svcEl) {
      try {
        const statusData = await apiClient.getServicesStatus();
        const intStatus = statusData.integrations || {};
        svcEl.textContent = "";
        [
          ["Gemini AI", Boolean(intStatus.gemini_configured)],
          ["Google Maps Platform", Boolean(intStatus.maps_configured)],
          ["n8n Automation", Boolean(intStatus.n8n_configured)],
          ["Firebase Admin SDK", Boolean(intStatus.firebase_admin_configured)],
        ].forEach(([name, ok]) => {
          const row = document.createElement("div");
          row.className = "integration-item";
          const k = document.createElement("span");
          k.textContent = name;
          const v = document.createElement("span");
          v.className = "badge";
          v.dataset.state = ok ? "ok" : "warn";
          v.textContent = ok ? "Configured" : "Fallback / Unconfigured";
          row.append(k, v);
          svcEl.appendChild(row);
        });
      } catch {
        svcEl.textContent = "Integration status unavailable.";
      }
    }
  };

  await Promise.all([loadReports(), loadDashboardStage7Panels()]);
}

async function initMatchesPage() {
  const user = await restoreSession();
  if (!user) {
    redirectToLogin("Sign in to search public lost and found reports.");
    return;
  }

  const params = new URLSearchParams(window.location.search);
  const form = document.getElementById("matches-filter-form");
  const typeSelect = document.getElementById("search-report-type");
  const queryInput = document.getElementById("match-search");
  const categorySelect = document.getElementById("match-category");
  const statusSelect = document.getElementById("search-status");
  const locationInput = document.getElementById("search-location");
  const dateFromInput = document.getElementById("search-date-from");
  const dateToInput = document.getElementById("search-date-to");
  const sortSelect = document.getElementById("search-sort-order");
  const grid = document.getElementById("matches-grid");
  const emptyEl = document.getElementById("matches-empty-state");
  const loadMoreBtn = document.getElementById("search-load-more-btn");

  if (queryInput && params.get("q")) queryInput.value = params.get("q");
  if (categorySelect && params.get("category")) categorySelect.value = params.get("category");

  let nextCursor = null;
  let debounceTimer = null;

  // Stage 5 AI Smart Matches section
  const aiGrid = document.getElementById("ai-matches-grid");
  const aiEmpty = document.getElementById("ai-matches-empty");
  const aiStatusBanner = document.getElementById("ai-matches-provider-status");
  const aiStatusFilter = document.getElementById("ai-matches-status-filter");
  const aiRefreshBtn = document.getElementById("ai-matches-refresh-btn");
  const aiLoadMoreBtn = document.getElementById("ai-matches-load-more-btn");
  let aiNextCursor = null;

  const appendAiMatches = (items, reset) => {
    if (!aiGrid || !aiEmpty) return;
    if (reset) aiGrid.textContent = "";
    if (reset && items.length === 0) {
      aiEmpty.hidden = false;
      return;
    }
    aiEmpty.hidden = true;

    items.forEach((m) => {
      const card = document.createElement("article");
      card.className = "glass-card interactive stack";

      const img = document.createElement("img");
      img.className = "report-thumb";
      img.alt = `${m.found_summary.item_name} photograph`;
      img.width = 320;
      img.height = 200;
      void hydrateReportImage(img, "found", m.found_report_id, m.found_summary.has_image);

      const headerRow = document.createElement("div");
      headerRow.className = "row-between";
      const labelBadge = document.createElement("span");
      labelBadge.className = "badge";
      labelBadge.dataset.state =
        m.match_label === "Strong potential match"
          ? "ok"
          : m.match_label === "Possible match"
            ? "warn"
            : "error";
      labelBadge.textContent = `${m.match_label} • Score ${Number(m.overall_score).toFixed(2)}`;
      const reviewBadge = document.createElement("span");
      reviewBadge.className = "badge";
      reviewBadge.textContent = m.review_status || "pending";
      headerRow.append(labelBadge, reviewBadge);

      const title = document.createElement("h3");
      title.style.margin = "0";
      title.textContent = `${m.lost_summary.item_name} ↔ ${m.found_summary.item_name}`;

      const summaryMeta = document.createElement("p");
      summaryMeta.className = "muted";
      summaryMeta.style.margin = "0";
      summaryMeta.textContent = `Lost: ${m.lost_summary.location} (${m.lost_summary.event_date}) • Found: ${m.found_summary.location} (${m.found_summary.event_date})`;

      const comp = m.score_components || {};
      const imgTxt =
        comp.image_similarity !== null && comp.image_similarity !== undefined
          ? Number(comp.image_similarity).toFixed(2)
          : `N/A (${comp.image_status || "unavailable"})`;
      const breakdown = document.createElement("p");
      breakdown.className = "soft";
      breakdown.style.margin = "0";
      breakdown.style.fontSize = "0.85rem";
      breakdown.textContent =
        `Text: ${Number(comp.text_similarity ?? 0).toFixed(2)} • Category: ${Number(comp.category_similarity ?? 0).toFixed(2)} • ` +
        `Location: ${Number(comp.location_similarity ?? 0).toFixed(2)} • Date: ${Number(comp.date_similarity ?? 0).toFixed(2)} • Image: ${imgTxt}`;

      card.append(img, headerRow, title, summaryMeta, breakdown);

      if (Array.isArray(m.positive_reasons) && m.positive_reasons.length > 0) {
        const ul = document.createElement("ul");
        ul.className = "reason-list";
        m.positive_reasons.forEach((r) => {
          const li = document.createElement("li");
          li.textContent = r;
          ul.appendChild(li);
        });
        card.appendChild(ul);
      }

      if (Array.isArray(m.conflicting_info) && m.conflicting_info.length > 0) {
        const conflictEl = document.createElement("p");
        conflictEl.className = "muted";
        conflictEl.style.margin = "0";
        conflictEl.style.fontSize = "0.82rem";
        conflictEl.textContent = `Caveats: ${m.conflicting_info.join(" | ")}`;
        card.appendChild(conflictEl);
      }

      const disclaimer = document.createElement("p");
      disclaimer.className = "muted";
      disclaimer.style.margin = "0";
      disclaimer.style.fontSize = "0.78rem";
      disclaimer.textContent = `${m.score_disclaimer || ""} (${m.algorithm_version})`;
      card.appendChild(disclaimer);

      const actions = document.createElement("div");
      actions.className = "actions-row";

      const detailFound = document.createElement("a");
      detailFound.className = "btn btn-secondary btn-sm";
      detailFound.href = `item-detail.html?type=found&id=${encodeURIComponent(m.found_report_id)}`;
      detailFound.textContent = "View Found Report";

      const verifyLink = document.createElement("a");
      verifyLink.className = "btn btn-primary btn-sm";
      verifyLink.href = `verification.html?found_id=${encodeURIComponent(m.found_report_id)}&lost_id=${encodeURIComponent(m.lost_report_id)}`;
      verifyLink.textContent = "Start Verification";

      actions.append(detailFound, verifyLink);

      if (m.review_status !== "dismissed") {
        const dismissBtn = document.createElement("button");
        dismissBtn.type = "button";
        dismissBtn.className = "btn btn-secondary btn-sm";
        dismissBtn.textContent = "Not Relevant";
        dismissBtn.addEventListener("click", async () => {
          setButtonLoading(dismissBtn, true, "Saving...");
          try {
            await apiClient.reviewMatch(m.match_id, {
              review_status: "dismissed",
              reason: "Marked not relevant by user",
            });
            showToast("Match Dismissed", `${m.match_id} marked dismissed.`, "info");
            await loadAiMatches(false);
          } catch (err) {
            showToast("Review Failed", err.message, "error");
            setButtonLoading(dismissBtn, false);
          }
        });
        actions.appendChild(dismissBtn);
      }

      card.appendChild(actions);
      aiGrid.appendChild(card);
    });
  };

  const loadAiMatches = async (append = false) => {
    if (!aiGrid) return;
    setBannerError("ai-matches-error-banner", "");
    if (!append) {
      aiNextCursor = null;
      renderLoadingSkeletons(aiGrid, 2);
      if (aiEmpty) aiEmpty.hidden = true;
    }
    const reviewFilter = aiStatusFilter?.value || "all";
    try {
      const res = await apiClient.getMatches({
        review_status: reviewFilter === "all" ? undefined : reviewFilter,
        limit: 10,
        cursor: append ? aiNextCursor : undefined,
      });
      aiNextCursor = res.next_cursor;
      if (aiLoadMoreBtn) aiLoadMoreBtn.hidden = !aiNextCursor;
      if (aiStatusBanner) {
        aiStatusBanner.dataset.state = "ok";
        aiStatusBanner.textContent =
          `Engine: ${res.algorithm_version} • Semantic Mode: ${res.gemini_configured ? "Gemini + Local Synonyms" : "Deterministic Local Synonyms (Gemini unconfigured)"} • ` +
          `Image Matching: ${res.image_matching_configured ? "Configured" : "Unavailable (no visual model configured)"}`;
      }
      appendAiMatches(res.items || [], !append);
    } catch (err) {
      if (!append) aiGrid.textContent = "";
      if (aiLoadMoreBtn) aiLoadMoreBtn.hidden = true;
      setBannerError("ai-matches-error-banner", err.message);
    }
  };

  aiRefreshBtn?.addEventListener("click", async () => {
    setButtonLoading(aiRefreshBtn, true, "Matching...");
    try {
      const refreshRes = await apiClient.refreshMatches({});
      showToast(
        "AI Matching Complete",
        `Evaluated ${refreshRes.refreshed_reports} report(s); ${refreshRes.matches_persisted} match suggestion(s) updated.`,
        "ok"
      );
      await loadAiMatches(false);
    } catch (err) {
      setBannerError("ai-matches-error-banner", err.message);
      showToast("Refresh Failed", err.message, "error");
    } finally {
      setButtonLoading(aiRefreshBtn, false);
    }
  });
  aiStatusFilter?.addEventListener("change", () => void loadAiMatches(false));
  aiLoadMoreBtn?.addEventListener("click", () => void loadAiMatches(true));

  const appendResults = (items, reset) => {
    if (!grid || !emptyEl) return;
    if (reset) grid.textContent = "";

    if (reset && items.length === 0) {
      emptyEl.hidden = false;
      return;
    }
    emptyEl.hidden = true;

    const rType = typeSelect?.value || "found";
    items.forEach((item) => {
      const card = document.createElement("article");
      card.className = "glass-card interactive stack";

      const img = document.createElement("img");
      img.className = "report-thumb";
      img.alt = `${item.item_name} public photograph`;
      img.width = 320;
      img.height = 200;
      void hydrateReportImage(img, rType, item.report_id, item.has_image);

      const top = document.createElement("div");
      top.className = "row-between";
      const h2 = document.createElement("h2");
      h2.style.margin = "0";
      h2.style.fontSize = "1.15rem";
      h2.textContent = item.item_name;

      const statusBadge = document.createElement("span");
      statusBadge.className = "badge";
      statusBadge.dataset.state = item.status === "active" ? "ok" : "warn";
      statusBadge.textContent = item.status;
      top.append(h2, statusBadge);

      const meta = document.createElement("p");
      meta.className = "muted";
      meta.style.margin = "0";
      meta.textContent = `${item.category} • ${item.location} • ${item.event_date}`;

      const desc = document.createElement("p");
      desc.className = "soft";
      desc.style.margin = "0";
      desc.textContent = item.description;

      const actions = document.createElement("div");
      actions.className = "actions-row";
      const detailLink = document.createElement("a");
      detailLink.className = "btn btn-primary btn-sm";
      detailLink.href = `item-detail.html?type=${encodeURIComponent(rType)}&id=${encodeURIComponent(item.report_id)}`;
      detailLink.textContent = "View Details";
      actions.appendChild(detailLink);

      if (rType === "found" && item.status === "active") {
        const claimLink = document.createElement("a");
        claimLink.className = "btn btn-secondary btn-sm";
        claimLink.href = `verification.html?found_id=${encodeURIComponent(item.report_id)}`;
        claimLink.textContent = "Submit Claim";
        actions.appendChild(claimLink);
      }

      card.append(img, top, meta, desc, actions);
      grid.appendChild(card);
    });
  };

  const runSearch = async (append = false) => {
    setBannerError("search-error-banner", "");
    if (dateFromInput?.value && dateToInput?.value && dateFromInput.value > dateToInput.value) {
      setBannerError("search-error-banner", "'From date' cannot be later than 'To date'.");
      return;
    }
    if (!append) {
      nextCursor = null;
      renderLoadingSkeletons(grid, 3);
      if (emptyEl) emptyEl.hidden = true;
    }

    const cat = categorySelect?.value || "all";
    const queryParams = {
      report_type: typeSelect?.value || "found",
      q: queryInput?.value.trim() || undefined,
      category: cat === "all" ? undefined : cat,
      status: statusSelect?.value || "active",
      location_query: locationInput?.value.trim() || undefined,
      date_from: dateFromInput?.value || undefined,
      date_to: dateToInput?.value || undefined,
      sort_order: sortSelect?.value || "desc",
      limit: 12,
      cursor: append ? nextCursor : undefined,
    };

    try {
      const res = await apiClient.searchReports(queryParams);
      nextCursor = res.next_cursor;
      if (loadMoreBtn) loadMoreBtn.hidden = !nextCursor;
      const items = res.items || [];
      appendResults(items, !append);
      if (append && items.length === 0 && !nextCursor) {
        showToast("End of Results", "No additional matching reports were found.", "info");
      }
    } catch (err) {
      if (!append && grid) grid.textContent = "";
      if (loadMoreBtn) loadMoreBtn.hidden = true;
      setBannerError("search-error-banner", err.message);
    }
  };

  const scheduleSearch = () => {
    window.clearTimeout(debounceTimer);
    debounceTimer = window.setTimeout(() => void runSearch(false), 350);
  };

  form?.addEventListener("submit", (e) => {
    e.preventDefault();
    void runSearch(false);
  });
  queryInput?.addEventListener("input", scheduleSearch);
  locationInput?.addEventListener("input", scheduleSearch);
  [typeSelect, categorySelect, statusSelect, dateFromInput, dateToInput, sortSelect].forEach((el) => {
    el?.addEventListener("change", () => void runSearch(false));
  });
  loadMoreBtn?.addEventListener("click", () => void runSearch(true));
  document.getElementById("matches-reset-btn")?.addEventListener("click", () => {
    if (queryInput) queryInput.value = "";
    if (categorySelect) categorySelect.value = "all";
    if (statusSelect) statusSelect.value = "active";
    if (locationInput) locationInput.value = "";
    if (dateFromInput) dateFromInput.value = "";
    if (dateToInput) dateToInput.value = "";
    if (sortSelect) sortSelect.value = "desc";
    void runSearch(false);
  });

  await Promise.all([loadAiMatches(false), runSearch(false)]);
}

async function initItemDetailPage() {
  const user = await restoreSession();
  if (!user) {
    redirectToLogin("Sign in to view report details.");
    return;
  }

  const params = new URLSearchParams(window.location.search);
  const reportType = params.get("type") === "lost" ? "lost" : "found";
  const reportId = params.get("id");
  const container = document.getElementById("detail-content");
  const titleEl = document.getElementById("detail-title");
  const badgeEl = document.getElementById("detail-type-badge");

  if (!reportId) {
    setBannerError("detail-error-banner", "Missing report ID in URL.");
    if (titleEl) titleEl.textContent = "Report Not Specified";
    return;
  }

  if (container) renderLoadingSkeletons(container, 2);

  try {
    const item = await apiClient.getReportById(reportType, reportId);
    if (badgeEl) badgeEl.textContent = `${reportType.toUpperCase()} • ${item.status}`;
    if (titleEl) titleEl.textContent = item.item_name;

    if (!container) return;
    container.textContent = "";

    const photoCard = document.createElement("article");
    photoCard.className = "glass-card stack";
    const img = document.createElement("img");
    img.className = "report-thumb";
    img.alt = `${item.item_name} photograph`;
    img.width = 480;
    img.height = 300;
    void hydrateReportImage(img, reportType, item.report_id, item.has_image);
    photoCard.appendChild(img);

    const infoCard = document.createElement("article");
    infoCard.className = "glass-card stack";
    const addField = (label, val) => {
      const row = document.createElement("div");
      row.className = "integration-item";
      const k = document.createElement("span");
      k.className = "muted";
      k.textContent = label;
      const v = document.createElement("strong");
      v.style.textAlign = "end";
      v.textContent = val;
      row.append(k, v);
      infoCard.appendChild(row);
    };

    addField("Report ID", item.report_id);
    addField("Category", item.category);
    addField("Status", item.status);
    addField("Visibility", item.visibility);
    addField("Location", item.location);
    addField("Event Date (UTC)", `${item.event_date} ${item.event_time} (${item.event_timezone})`);

    const descP = document.createElement("p");
    descP.className = "soft";
    descP.textContent = item.description;
    infoCard.appendChild(descP);

    if (item.private_traits) addField("Private Traits (Owner/Admin)", item.private_traits);
    if (item.private_details) addField("Private Details (Owner/Admin)", item.private_details);

    if (reportType === "found" && item.status === "active" && !item.owner_uid) {
      const claimBtn = document.createElement("a");
      claimBtn.className = "btn btn-primary";
      claimBtn.href = `verification.html?found_id=${encodeURIComponent(item.report_id)}`;
      claimBtn.textContent = "Submit Ownership Claim";
      infoCard.appendChild(claimBtn);
    }

    container.append(photoCard, infoCard);

    const locSection = document.getElementById("detail-location-section");
    const locBadge = document.getElementById("detail-map-coords-badge");
    const locCanvas = document.getElementById("detail-map-canvas");
    if (locSection && locBadge && locCanvas) {
      locSection.hidden = false;
      locCanvas.textContent = "";
      if (item.has_coordinates && item.approximate_latitude != null && item.approximate_longitude != null) {
        locBadge.dataset.state = "ok";
        locBadge.textContent = `Zone ~${item.approximate_latitude}, ${item.approximate_longitude}`;
        const p = document.createElement("p");
        p.className = "soft";
        p.style.margin = "0";
        p.textContent = `Approximate Area: ${item.location} (coordinates rounded to protect privacy).`;
        locCanvas.appendChild(p);
      } else {
        locBadge.dataset.state = "warn";
        locBadge.textContent = "Text Location Only";
        const p = document.createElement("p");
        p.className = "muted";
        p.style.margin = "0";
        p.textContent = `Area summary: ${item.location}. Approximate map coordinates were not attached.`;
        locCanvas.appendChild(p);
      }
    }
  } catch (err) {
    if (container) container.textContent = "";
    if (titleEl) titleEl.textContent = "Unable to Load Report";
    setBannerError("detail-error-banner", err.message);
  }
}

async function initNotificationsPage() {
  const user = await restoreSession();
  if (!user) {
    redirectToLogin("Sign in to view your notifications.");
    return;
  }

  const listEl = document.getElementById("notifications-list");
  const emptyEl = document.getElementById("notifications-empty-state");
  const unreadSummaryEl = document.getElementById("notif-unread-summary");
  const categorySelect = document.getElementById("notif-category-filter");
  const unreadOnlyBox = document.getElementById("notif-unread-only");
  const markAllBtn = document.getElementById("notifications-mark-all-btn");

  const loadNotifications = async () => {
    setBannerError("notifications-error-banner", "");
    if (listEl) renderLoadingSkeletons(listEl, 2);
    try {
      const cat = categorySelect?.value || "all";
      const unreadOnly = Boolean(unreadOnlyBox?.checked);
      const [items, summary] = await Promise.all([
        apiClient.getNotifications({
          ...(cat !== "all" ? { category: cat } : {}),
          ...(unreadOnly ? { unread_only: true } : {}),
        }),
        apiClient.getNotificationsSummary().catch(() => null),
      ]);
      if (unreadSummaryEl) {
        const unreadVal = summary ? summary.unread_count : items.filter((i) => !i.read).length;
        unreadSummaryEl.textContent = `${unreadVal} Unread`;
        unreadSummaryEl.dataset.state = unreadVal > 0 ? "warn" : "ok";
      }
      if (!listEl || !emptyEl) return;
      listEl.textContent = "";
      if (items.length === 0) {
        emptyEl.hidden = false;
        return;
      }
      emptyEl.hidden = true;
      items.forEach((n) => {
        const card = document.createElement("article");
        card.className = "glass-card stack";

        const top = document.createElement("div");
        top.className = "row-between";
        const h2 = document.createElement("h2");
        h2.style.margin = "0";
        h2.style.fontSize = "1.08rem";
        h2.textContent = n.title || n.event_type || "Notification";
        const badge = document.createElement("span");
        badge.className = "badge";
        badge.dataset.state = n.read ? "ok" : "warn";
        badge.textContent = n.read ? "Read" : "Unread";
        top.append(h2, badge);

        const p = document.createElement("p");
        p.className = "soft";
        p.style.margin = "0";
        p.textContent = n.message || n.body || "";

        const metaRow = document.createElement("div");
        metaRow.className = "row-between";
        const ts = document.createElement("span");
        ts.className = "muted";
        ts.style.fontSize = "0.82rem";
        ts.textContent = n.created_at_utc ? `Recorded (UTC): ${n.created_at_utc}` : "";
        metaRow.appendChild(ts);

        const rowActions = document.createElement("div");
        rowActions.className = "actions-row";
        if (n.link_url) {
          const jump = document.createElement("a");
          jump.className = "btn btn-secondary btn-sm";
          jump.href = n.link_url.startsWith("/") ? n.link_url.slice(1) : n.link_url;
          jump.textContent = "View Related";
          rowActions.appendChild(jump);
        }

        if (!n.read && n.id) {
          const readBtn = document.createElement("button");
          readBtn.type = "button";
          readBtn.className = "btn btn-secondary btn-sm";
          readBtn.textContent = "Mark Read";
          readBtn.addEventListener("click", async () => {
            setButtonLoading(readBtn, true, "Saving...");
            try {
              await apiClient.markNotificationRead(n.id);
              await Promise.all([loadNotifications(), renderHeaderUtilities(true)]);
            } catch (err) {
              showToast("Notification Error", err.message, "error");
              setButtonLoading(readBtn, false);
            }
          });
          rowActions.appendChild(readBtn);
        }
        metaRow.appendChild(rowActions);

        card.append(top, p, metaRow);
        listEl.appendChild(card);
      });
    } catch (err) {
      if (listEl) listEl.textContent = "";
      setBannerError("notifications-error-banner", err.message);
    }
  };

  markAllBtn?.addEventListener("click", async () => {
    setButtonLoading(markAllBtn, true, "Marking...");
    try {
      const res = await apiClient.markAllNotificationsRead();
      showToast("Notifications Updated", `Marked ${res.updated_count || 0} notification(s) as read.`, "ok");
      await Promise.all([loadNotifications(), renderHeaderUtilities(true)]);
    } catch (err) {
      showToast("Action Failed", err.message, "error");
    } finally {
      setButtonLoading(markAllBtn, false);
    }
  });

  categorySelect?.addEventListener("change", () => void loadNotifications());
  unreadOnlyBox?.addEventListener("change", () => void loadNotifications());
  document.getElementById("notifications-refresh-btn")?.addEventListener("click", () => void loadNotifications());
  await loadNotifications();
}

async function initVerificationPage() {
  const user = await restoreSession();
  if (!user) {
    redirectToLogin("Sign in to submit an ownership claim.");
    return;
  }

  const params = new URLSearchParams(window.location.search);
  const foundInput = document.getElementById("claim-found-id");
  const lostInput = document.getElementById("claim-lost-id");
  if (foundInput && params.get("found_id")) {
    foundInput.value = params.get("found_id");
  }
  if (lostInput && params.get("lost_id")) {
    lostInput.value = params.get("lost_id");
  }

  const form = document.getElementById("claim-submit-form");
  const uploader = form?.querySelector("[data-image-uploader]");
  const successBanner = document.getElementById("claim-success-banner");
  const claimsList = document.getElementById("my-claims-list");
  const claimsEmpty = document.getElementById("my-claims-empty");
  const statusFilterSelect = document.getElementById("claims-status-filter");
  const detailDialog = document.getElementById("claim-detail-dialog");
  const detailBody = document.getElementById("claim-detail-body");
  document.getElementById("claim-detail-close-btn")?.addEventListener("click", () => detailDialog?.close("close"));

  const openClaimDetail = async (claimId) => {
    if (!detailDialog || !detailBody) return;
    detailBody.textContent = "Loading claim details...";
    detailDialog.showModal();
    try {
      const detail = await apiClient.getClaimDetail(claimId);
      detailBody.textContent = "";

      const meta = document.createElement("p");
      meta.className = "muted";
      meta.style.margin = "0";
      meta.textContent = `${detail.id} • Status: ${detail.status} • Found: ${detail.found_report_id}${detail.lost_report_id ? ` • Lost: ${detail.lost_report_id}` : ""}`;
      detailBody.appendChild(meta);

      const addDetailRow = (label, value) => {
        if (!value) return;
        const p = document.createElement("p");
        p.className = "soft";
        p.style.margin = "0";
        p.textContent = `${label}: ${value}`;
        detailBody.appendChild(p);
      };
      addDetailRow("Statement", detail.statement);
      addDetailRow("Distinctive Characteristics", detail.distinctive_characteristics);
      addDetailRow("Purchase Details", detail.purchase_details);
      addDetailRow("Approx. Purchase Date", detail.approximate_purchase_date);
      addDetailRow("Private Identifying Details", detail.private_identifying_details);
      addDetailRow("Additional Notes", detail.additional_notes);
      addDetailRow("Reviewer Info Request", detail.info_request_question);
      addDetailRow("Review Outcome Reason", detail.review_reason);

      if (detail.has_evidence_image) {
        const img = document.createElement("img");
        img.className = "report-thumb";
        img.alt = "Private claim evidence photo";
        img.width = 360;
        img.height = 220;
        void hydrateClaimEvidenceImage(img, detail.id, true);
        detailBody.appendChild(img);
      }

      if (Array.isArray(detail.history) && detail.history.length > 0) {
        const ul = document.createElement("ul");
        ul.className = "reason-list";
        detail.history.forEach((h) => {
          const li = document.createElement("li");
          li.textContent = `${h.changed_at_utc}: ${h.from_status} → ${h.to_status} (${h.actor_role})${h.note ? ` — ${h.note}` : ""}`;
          ul.appendChild(li);
        });
        detailBody.appendChild(ul);
      }
    } catch (err) {
      detailBody.textContent = err.message;
    }
  };

  const loadMyClaims = async () => {
    if (!claimsList || !claimsEmpty) return;
    renderLoadingSkeletons(claimsList, 2);
    try {
      const claims = await apiClient.getMyClaims(statusFilterSelect?.value || "all");
      claimsList.textContent = "";
      if (claims.length === 0) {
        claimsEmpty.hidden = false;
        return;
      }
      claimsEmpty.hidden = true;
      claims.forEach((claim) => {
        const card = document.createElement("article");
        card.className = "glass-card stack";

        const top = document.createElement("div");
        top.className = "row-between";
        const heading = document.createElement("strong");
        heading.textContent = `${claim.id} • Found Report: ${claim.found_report_id}${claim.is_finder ? " (Reviewer)" : ""}`;
        const badge = document.createElement("span");
        badge.className = "badge";
        badge.dataset.state =
          claim.status === "approved"
            ? "ok"
            : claim.status === "rejected" || claim.status === "withdrawn"
              ? "error"
              : "warn";
        badge.textContent = `${claim.status} (attempts: ${claim.attempt_count ?? 0})`;
        top.append(heading, badge);

        const stmt = document.createElement("p");
        stmt.className = "soft";
        stmt.style.margin = "0";
        stmt.textContent = claim.statement || "";
        card.append(top, stmt);

        if (claim.info_request_question) {
          const infoBox = document.createElement("div");
          infoBox.className = "status-banner";
          infoBox.dataset.state = "warn";
          infoBox.textContent = `Reviewer Requested Info: ${claim.info_request_question}`;
          card.appendChild(infoBox);
        }

        if (claim.safe_location) {
          const locP = document.createElement("p");
          locP.className = "muted";
          locP.style.margin = "0";
          locP.textContent = `Recovery location: ${claim.safe_location}`;
          card.appendChild(locP);
        }

        if (claim.is_claimant && ["pending", "needs_more_information", "under_review"].includes(claim.status)) {
          const verifyForm = document.createElement("form");
          verifyForm.className = "actions-row";
          const ansInput = document.createElement("input");
          ansInput.type = "text";
          ansInput.minLength = 2;
          ansInput.maxLength = 1000;
          ansInput.required = true;
          ansInput.placeholder =
            claim.status === "needs_more_information"
              ? "Provide requested verification details..."
              : "Enter private ownership verification detail...";
          ansInput.setAttribute("aria-label", `Verification answer for ${claim.id}`);
          ansInput.style.flex = "1";
          const verifyBtn = document.createElement("button");
          verifyBtn.type = "submit";
          verifyBtn.className = "btn btn-secondary btn-sm";
          verifyBtn.textContent = "Submit Verification";
          verifyForm.append(ansInput, verifyBtn);
          verifyForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            if (!verifyForm.reportValidity()) return;
            setButtonLoading(verifyBtn, true, "Sending...");
            try {
              const vr = await apiClient.verifyClaim(claim.id, ansInput.value.trim());
              showToast("Verification Recorded", `${claim.id} status: ${vr.status} (#${vr.attempt_number}).`, "ok");
              await loadMyClaims();
            } catch (err) {
              setBannerError("claim-error-banner", err.message);
              showToast("Verification Failed", err.message, "error");
            } finally {
              setButtonLoading(verifyBtn, false);
            }
          });
          card.appendChild(verifyForm);

          const addEvForm = document.createElement("form");
          addEvForm.className = "actions-row";
          const evInput = document.createElement("input");
          evInput.type = "text";
          evInput.minLength = 3;
          evInput.maxLength = 500;
          evInput.required = true;
          evInput.placeholder = "Add additional ownership evidence note (PATCH)...";
          evInput.setAttribute("aria-label", `Additional evidence for ${claim.id}`);
          evInput.style.flex = "1";
          const evBtn = document.createElement("button");
          evBtn.type = "submit";
          evBtn.className = "btn btn-secondary btn-sm";
          evBtn.textContent = "Add Evidence";
          addEvForm.append(evInput, evBtn);
          addEvForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            if (!addEvForm.reportValidity()) return;
            setButtonLoading(evBtn, true, "Saving...");
            try {
              await apiClient.updateClaimEvidence(claim.id, { additional_notes: evInput.value.trim() });
              showToast("Evidence Added", `${claim.id} updated to under_review.`, "ok");
              await loadMyClaims();
            } catch (err) {
              setBannerError("claim-error-banner", err.message);
              showToast("Evidence Error", err.message, "error");
            } finally {
              setButtonLoading(evBtn, false);
            }
          });
          card.appendChild(addEvForm);
        }

        const cardActions = document.createElement("div");
        cardActions.className = "actions-row";

        const detailsBtn = document.createElement("button");
        detailsBtn.type = "button";
        detailsBtn.className = "btn btn-secondary btn-sm";
        detailsBtn.textContent = "View Details";
        detailsBtn.addEventListener("click", () => void openClaimDetail(claim.id));
        cardActions.appendChild(detailsBtn);

        if (claim.is_claimant && ["pending", "needs_more_information", "under_review"].includes(claim.status)) {
          const withdrawBtn = document.createElement("button");
          withdrawBtn.type = "button";
          withdrawBtn.className = "btn btn-danger btn-sm";
          withdrawBtn.textContent = "Withdraw Claim";
          withdrawBtn.addEventListener("click", async () => {
            setButtonLoading(withdrawBtn, true, "Withdrawing...");
            try {
              await apiClient.withdrawClaim(claim.id, "Withdrawn by claimant");
              showToast("Claim Withdrawn", `${claim.id} withdrawn.`, "info");
              await loadMyClaims();
            } catch (err) {
              showToast("Withdraw Failed", err.message, "error");
              setButtonLoading(withdrawBtn, false);
            }
          });
          cardActions.appendChild(withdrawBtn);
        }

        if (
          (claim.is_finder || user.role === "admin") &&
          ["pending", "needs_more_information", "under_review"].includes(claim.status)
        ) {
          const reqInfoBtn = document.createElement("button");
          reqInfoBtn.type = "button";
          reqInfoBtn.className = "btn btn-secondary btn-sm";
          reqInfoBtn.textContent = "Request More Info";
          reqInfoBtn.addEventListener("click", async () => {
            setButtonLoading(reqInfoBtn, true, "Sending...");
            try {
              await apiClient.requestClaimInfo(
                claim.id,
                "Please describe any unique hidden detail or purchase context confirming ownership."
              );
              showToast("Info Requested", `Requested clarification for ${claim.id}.`, "ok");
              await loadMyClaims();
            } catch (err) {
              showToast("Request Failed", err.message, "error");
              setButtonLoading(reqInfoBtn, false);
            }
          });

          const approveBtn = document.createElement("button");
          approveBtn.type = "button";
          approveBtn.className = "btn btn-primary btn-sm";
          approveBtn.textContent = "Approve Claim";
          approveBtn.addEventListener("click", async () => {
            setButtonLoading(approveBtn, true, "Approving...");
            try {
              await apiClient.reviewClaim(claim.id, "approve", "Ownership evidence verified by reviewer.");
              showToast("Claim Approved", `${claim.id} approved for recovery scheduling.`, "ok");
              await Promise.all([loadMyClaims(), loadRecoveries()]);
            } catch (err) {
              showToast("Review Failed", err.message, "error");
              setButtonLoading(approveBtn, false);
            }
          });

          const rejectBtn = document.createElement("button");
          rejectBtn.type = "button";
          rejectBtn.className = "btn btn-danger btn-sm";
          rejectBtn.textContent = "Reject Claim";
          rejectBtn.addEventListener("click", async () => {
            setButtonLoading(rejectBtn, true, "Rejecting...");
            try {
              await apiClient.reviewClaim(claim.id, "reject", "Provided ownership details did not match item.");
              showToast("Claim Rejected", `${claim.id} rejected.`, "info");
              await loadMyClaims();
            } catch (err) {
              showToast("Review Failed", err.message, "error");
              setButtonLoading(rejectBtn, false);
            }
          });

          cardActions.append(reqInfoBtn, approveBtn, rejectBtn);
        }

        if ((claim.is_finder || user.role === "admin") && claim.status === "approved") {
          const recBtn = document.createElement("button");
          recBtn.type = "button";
          recBtn.className = "btn btn-primary btn-sm";
          recBtn.textContent = "Confirm Handoff Desk";
          recBtn.addEventListener("click", async () => {
            setButtonLoading(recBtn, true, "Confirming...");
            try {
              await apiClient.respondRecovery(claim.id, {
                action: "confirm_handoff_window",
                safe_location: "Campus Security Desk",
              });
              showToast("Recovery Scheduled", `${claim.id} scheduled at Campus Security Desk.`, "ok");
              await Promise.all([loadMyClaims(), loadRecoveries()]);
            } catch (err) {
              showToast("Recovery Error", err.message, "error");
            } finally {
              setButtonLoading(recBtn, false);
            }
          });
          cardActions.appendChild(recBtn);
        }

        card.appendChild(cardActions);
        claimsList.appendChild(card);
      });
    } catch (err) {
      claimsList.textContent = "";
      setBannerError("claim-error-banner", err.message);
    }
  };

  form?.addEventListener("submit", async (e) => {
    e.preventDefault();
    setBannerError("claim-error-banner", "");
    if (successBanner) successBanner.hidden = true;
    if (!form.reportValidity()) {
      setBannerError("claim-error-banner", "Enter a valid Found Report ID and a statement (10+ characters).");
      return;
    }

    const fileInput = uploader?.querySelector('input[type="file"]');
    const file = fileInput?.files?.[0] || null;
    if (fileInput?.validationMessage) {
      setBannerError("claim-error-banner", fileInput.validationMessage);
      return;
    }

    const btn = form.querySelector('button[type="submit"]');
    setButtonLoading(btn, true, "Submitting claim...");
    try {
      let evidenceImageId = null;
      if (file) {
        const up = await apiClient.uploadImage(file, "claim_evidence");
        evidenceImageId = up.image_id;
      }

      const lostId = document.getElementById("claim-lost-id")?.value.trim();
      const distinctive = document.getElementById("claim-distinctive")?.value.trim();
      const purchaseDetails = document.getElementById("claim-purchase-details")?.value.trim();
      const purchaseDate = document.getElementById("claim-purchase-date")?.value.trim();
      const privateDetails = document.getElementById("claim-private-details")?.value.trim();

      const res = await apiClient.submitClaim({
        found_report_id: foundInput.value.trim(),
        ...(lostId ? { lost_report_id: lostId } : {}),
        statement: document.getElementById("claim-statement").value.trim(),
        ...(distinctive ? { distinctive_characteristics: distinctive } : {}),
        ...(purchaseDetails ? { purchase_details: purchaseDetails } : {}),
        ...(purchaseDate ? { approximate_purchase_date: purchaseDate } : {}),
        ...(privateDetails ? { private_identifying_details: privateDetails } : {}),
        ...(evidenceImageId ? { evidence_image_id: evidenceImageId } : {}),
      });
      if (successBanner) {
        successBanner.hidden = false;
        successBanner.textContent = `Claim ${res.id} submitted (${res.status}).`;
      }
      form.reset();
      const preview = uploader?.querySelector("[data-upload-preview]");
      if (preview) preview.textContent = "";
      if (uploader) delete uploader.dataset.previewReady;
      showToast("Claim Submitted", `Claim ${res.id} recorded.`, "ok");
      await loadMyClaims();
    } catch (err) {
      setBannerError("claim-error-banner", err.message);
      showToast("Claim Failed", err.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  });

  const recoveryList = document.getElementById("recovery-list");
  const recoveryEmpty = document.getElementById("recovery-empty");

  const loadRecoveries = async () => {
    if (!recoveryList || !recoveryEmpty) return;
    renderLoadingSkeletons(recoveryList, 2);
    try {
      const items = await apiClient.getMyRecoveries();
      recoveryList.textContent = "";
      if (!items || items.length === 0) {
        recoveryEmpty.hidden = false;
        return;
      }
      recoveryEmpty.hidden = true;
      items.forEach((rec) => {
        const card = document.createElement("article");
        card.className = "glass-card stack";

        const top = document.createElement("div");
        top.className = "row-between";
        const heading = document.createElement("h3");
        heading.style.margin = "0";
        heading.textContent = `Recovery ${rec.recovery_id} (Claim ${rec.claim_id})`;
        const badge = document.createElement("span");
        badge.className = "badge";
        badge.dataset.state = rec.status === "recovered" ? "ok" : rec.status === "disputed" || rec.status === "handoff_cancelled" ? "error" : "warn";
        badge.textContent = rec.status;
        top.append(heading, badge);

        const meta = document.createElement("p");
        meta.className = "muted";
        meta.style.margin = "0";
        meta.textContent = `Location: ${rec.handoff_location || "Not scheduled"} • Time (UTC): ${rec.scheduled_time_utc || "TBD"} • Claimant confirmed: ${rec.claimant_confirmed ? "Yes" : "No"} • Finder confirmed: ${rec.finder_confirmed ? "Yes" : "No"}`;

        card.append(top, meta);

        if (Array.isArray(rec.timeline) && rec.timeline.length > 0) {
          const tl = document.createElement("ul");
          tl.className = "timeline-list";
          rec.timeline.slice(-5).forEach((entry) => {
            const li = document.createElement("li");
            li.className = "timeline-item";
            li.textContent = `${entry.status} (${entry.actor_role}): ${entry.note || entry.action} — ${entry.timestamp_utc}`;
            tl.appendChild(li);
          });
          card.appendChild(tl);
        }

        if (!["recovered", "handoff_cancelled", "disputed"].includes(rec.status)) {
          const schedRow = document.createElement("div");
          schedRow.className = "actions-row";
          const locField = document.createElement("input");
          locField.type = "text";
          locField.placeholder = "Public campus desk (e.g., Library Security Desk)";
          locField.value = rec.handoff_location || "Campus Security Desk";
          locField.style.maxInlineSize = "18rem";

          const timeField = document.createElement("input");
          timeField.type = "datetime-local";
          const defaultDt = new Date(Date.now() + 2 * 3600 * 1000);
          timeField.value = defaultDt.toISOString().slice(0, 16);

          const schedBtn = document.createElement("button");
          schedBtn.type = "button";
          schedBtn.className = "btn btn-secondary btn-sm";
          schedBtn.textContent = rec.status === "awaiting_handoff" ? "Schedule Handoff" : "Reschedule";
          schedBtn.addEventListener("click", async () => {
            setButtonLoading(schedBtn, true, "Scheduling...");
            try {
              const isoTime = timeField.value ? new Date(timeField.value).toISOString() : new Date().toISOString();
              await apiClient.scheduleRecovery(rec.claim_id, {
                handoff_location: locField.value.trim() || "Campus Security Desk",
                scheduled_time: isoTime,
              });
              showToast("Handoff Scheduled", `Updated handoff schedule for ${rec.claim_id}.`, "ok");
              await Promise.all([loadRecoveries(), loadMyClaims()]);
            } catch (err) {
              showToast("Schedule Error", err.message, "error");
            } finally {
              setButtonLoading(schedBtn, false);
            }
          });

          const startBtn = document.createElement("button");
          startBtn.type = "button";
          startBtn.className = "btn btn-secondary btn-sm";
          startBtn.textContent = "Start Handoff";
          startBtn.addEventListener("click", async () => {
            setButtonLoading(startBtn, true, "Updating...");
            try {
              await apiClient.confirmRecovery(rec.claim_id, { action: "start_handoff" });
              showToast("Handoff In Progress", "Meet at the verified public campus desk.", "info");
              await loadRecoveries();
            } catch (err) {
              showToast("Recovery Error", err.message, "error");
            } finally {
              setButtonLoading(startBtn, false);
            }
          });

          const confirmBtn = document.createElement("button");
          confirmBtn.type = "button";
          confirmBtn.className = "btn btn-primary btn-sm";
          confirmBtn.textContent = "Confirm Recovered";
          confirmBtn.addEventListener("click", async () => {
            setButtonLoading(confirmBtn, true, "Confirming...");
            try {
              const res = await apiClient.confirmRecovery(rec.claim_id, { action: "confirm_recovered" });
              showToast("Recovery Updated", `Status: ${res.status}`, "ok");
              await Promise.all([loadRecoveries(), loadMyClaims()]);
            } catch (err) {
              showToast("Confirm Error", err.message, "error");
            } finally {
              setButtonLoading(confirmBtn, false);
            }
          });

          const disputeBtn = document.createElement("button");
          disputeBtn.type = "button";
          disputeBtn.className = "btn btn-danger btn-sm";
          disputeBtn.textContent = "Report Dispute";
          disputeBtn.addEventListener("click", async () => {
            setButtonLoading(disputeBtn, true, "Sending...");
            try {
              await apiClient.disputeRecovery(rec.claim_id, "Participant requested moderator assistance during handoff.");
              showToast("Dispute Opened", "Administrators have been alerted.", "warn");
              await loadRecoveries();
            } catch (err) {
              showToast("Dispute Error", err.message, "error");
            } finally {
              setButtonLoading(disputeBtn, false);
            }
          });

          schedRow.append(locField, timeField, schedBtn, startBtn, confirmBtn, disputeBtn);
          card.appendChild(schedRow);
        }

        recoveryList.appendChild(card);
      });
    } catch (err) {
      recoveryList.textContent = "";
      showToast("Recovery Load Error", err.message, "error");
    }
  };

  statusFilterSelect?.addEventListener("change", () => void loadMyClaims());
  document.getElementById("claims-refresh-btn")?.addEventListener("click", () => void loadMyClaims());
  document.getElementById("recovery-refresh-btn")?.addEventListener("click", () => void loadRecoveries());
  await Promise.all([loadMyClaims(), loadRecoveries()]);
}

async function initAdminPage() {
  const user = await restoreSession();
  if (!user) {
    redirectToLogin("Sign in with an Admin account to access the moderation console.");
    return;
  }

  const protectedSection = document.getElementById("admin-protected-content");
  if (user.role !== "admin") {
    if (protectedSection) protectedSection.hidden = true;
    setBannerError(
      "admin-error-banner",
      `Access denied (403): Your account role is '${user.role}'. Administrator privileges verified by the backend are required.`
    );
    return;
  }

  if (protectedSection) protectedSection.hidden = false;

  const setStat = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(val);
  };

  const loadAdminData = async () => {
    setBannerError("admin-error-banner", "");
    const reportsBody = document.getElementById("admin-reports-tbody");
    const reportsEmpty = document.getElementById("admin-reports-empty");
    const claimsBody = document.getElementById("admin-claims-tbody");
    const claimsEmpty = document.getElementById("admin-empty-state");

    const adminClaimsFilter = document.getElementById("admin-claims-status-filter");
    const statusFilterVal = adminClaimsFilter?.value || "all";

    try {
      const [reportsData, claims, alerts, users] = await Promise.all([
        apiClient.adminGetReports(),
        apiClient.adminGetClaims(statusFilterVal),
        apiClient.adminGetSecurityAlerts(),
        apiClient.adminGetUsers(),
      ]);

      const lostList = (reportsData.lost_reports || []).map((r) => ({ ...r, _type: "lost" }));
      const foundList = (reportsData.found_reports || []).map((r) => ({ ...r, _type: "found" }));
      const allReports = [...lostList, ...foundList];

      setStat("admin-stat-users", users.length);
      setStat("admin-stat-reports", allReports.length);
      setStat("admin-stat-alerts", alerts.length);
      setStat("admin-stat-claims", claims.length);

      if (reportsBody && reportsEmpty) {
        reportsBody.textContent = "";
        if (allReports.length === 0) {
          reportsEmpty.hidden = false;
        } else {
          reportsEmpty.hidden = true;
          allReports.forEach((r) => {
            const rid = r.report_id || r.id;
            const tr = document.createElement("tr");
            tr.innerHTML = "";
            const cells = [rid, r._type, r.item_name || r.title || "", r.status || "", r.visibility || ""];
            cells.forEach((val) => {
              const td = document.createElement("td");
              td.textContent = String(val);
              tr.appendChild(td);
            });

            const tdAct = document.createElement("td");
            const wrap = document.createElement("div");
            wrap.className = "actions-row";
            [
              ["approve", "Approve", "btn-primary"],
              ["flag_suspicious", "Flag", "btn-secondary"],
              ["reject", "Reject", "btn-danger"],
            ].forEach(([decision, label, cls]) => {
              const btn = document.createElement("button");
              btn.type = "button";
              btn.className = `btn ${cls} btn-sm`;
              btn.textContent = label;
              btn.addEventListener("click", async () => {
                setButtonLoading(btn, true, "...");
                try {
                  await apiClient.adminModerateReport(r._type, rid, {
                    decision,
                    reason: `Moderated (${decision}) by Admin console`,
                  });
                  showToast("Report Moderated", `${rid} updated (${decision}).`, "ok");
                  await loadAdminData();
                } catch (err) {
                  showToast("Moderation Failed", err.message, "error");
                } finally {
                  setButtonLoading(btn, false);
                }
              });
              wrap.appendChild(btn);
            });
            tdAct.appendChild(wrap);
            tr.appendChild(tdAct);
            reportsBody.appendChild(tr);
          });
        }
      }

      if (claimsBody && claimsEmpty) {
        claimsBody.textContent = "";
        if (claims.length === 0) {
          claimsEmpty.hidden = false;
        } else {
          claimsEmpty.hidden = true;
          claims.forEach((c) => {
            const cid = c.id || c.claim_id;
            const risk = c.fraud_risk || {};
            const riskText = risk.risk_level
              ? `${risk.risk_level} (${risk.risk_score ?? 0}) — ${(risk.explanations || [])[0] || ""}`
              : "Low risk";
            const reportsRef = `${c.found_report_id || ""}${c.lost_report_id ? ` / ${c.lost_report_id}` : ""}`;
            const tr = document.createElement("tr");
            [cid, reportsRef, c.status || "", riskText, String(c.attempt_count ?? 0)].forEach((val) => {
              const td = document.createElement("td");
              td.textContent = String(val);
              tr.appendChild(td);
            });
            const tdAct = document.createElement("td");
            const wrap = document.createElement("div");
            wrap.className = "actions-row";
            [
              ["approve", "Approve", "btn-primary"],
              ["flag_suspicious", "Flag", "btn-secondary"],
              ["reject", "Reject", "btn-danger"],
            ].forEach(([decision, label, cls]) => {
              const btn = document.createElement("button");
              btn.type = "button";
              btn.className = `btn ${cls} btn-sm`;
              btn.textContent = label;
              btn.addEventListener("click", async () => {
                setButtonLoading(btn, true, "...");
                try {
                  await apiClient.adminDecideClaim(cid, {
                    decision,
                    reason: `Claim ${decision} via Admin console`,
                  });
                  showToast("Claim Updated", `${cid} marked ${decision}.`, "ok");
                  await loadAdminData();
                } catch (err) {
                  showToast("Claim Update Failed", err.message, "error");
                } finally {
                  setButtonLoading(btn, false);
                }
              });
              wrap.appendChild(btn);
            });
            tdAct.appendChild(wrap);
            tr.appendChild(tdAct);
            claimsBody.appendChild(tr);
          });
        }
      }

      const alertsBody = document.getElementById("admin-alerts-tbody");
      const alertsEmpty = document.getElementById("admin-alerts-empty");
      if (alertsBody && alertsEmpty) {
        alertsBody.textContent = "";
        if (alerts.length === 0) {
          alertsEmpty.hidden = false;
        } else {
          alertsEmpty.hidden = true;
          alerts.forEach((a) => {
            const tr = document.createElement("tr");
            [a.alert_type || "", a.severity || "", a.summary || "", a.status || "open"].forEach((val) => {
              const td = document.createElement("td");
              td.textContent = String(val);
              tr.appendChild(td);
            });
            const tdAct = document.createElement("td");
            if (a.status !== "resolved" && a.id) {
              const resBtn = document.createElement("button");
              resBtn.type = "button";
              resBtn.className = "btn btn-secondary btn-sm";
              resBtn.textContent = "Resolve";
              resBtn.addEventListener("click", async () => {
                setButtonLoading(resBtn, true, "...");
                try {
                  await apiClient.adminResolveSecurityAlert(a.id, "Reviewed by Admin console");
                  showToast("Alert Resolved", `${a.id} marked resolved.`, "ok");
                  await loadAdminData();
                } catch (err) {
                  showToast("Alert Update Failed", err.message, "error");
                } finally {
                  setButtonLoading(resBtn, false);
                }
              });
              tdAct.appendChild(resBtn);
            } else {
              tdAct.textContent = "Reviewed";
            }
            tr.appendChild(tdAct);
            alertsBody.appendChild(tr);
          });
        }
      }
    } catch (err) {
      setStat("admin-stat-users", "Unavailable");
      setStat("admin-stat-reports", "Unavailable");
      setStat("admin-stat-alerts", "Unavailable");
      setStat("admin-stat-claims", "Unavailable");
      setBannerError("admin-error-banner", err.message);
    }
  };

  document.getElementById("admin-claims-status-filter")?.addEventListener("change", () => void loadAdminData());
  document.getElementById("admin-reload-btn")?.addEventListener("click", () => void loadAdminData());
  await loadAdminData();
}

export async function initCurrentPage() {
  installSessionExpirationGuard();
  const page = document.body.dataset.page;
  void refreshBackendHealth();

  switch (page) {
    case "landing":
      initLandingPage();
      break;
    case "login":
      initLoginPage();
      break;
    case "register":
      initRegisterPage();
      break;
    case "dashboard":
      await initDashboardPage();
      break;
    case "report-lost":
      await initReportPage("lost");
      break;
    case "report-found":
      await initReportPage("found");
      break;
    case "matches":
      await initMatchesPage();
      break;
    case "item-detail":
      await initItemDetailPage();
      break;
    case "notifications":
      await initNotificationsPage();
      break;
    case "verification":
      await initVerificationPage();
      break;
    case "admin":
      await initAdminPage();
      break;
    default:
      break;
  }
}
