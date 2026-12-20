/**
 * FindIt.AI Stage 4C Frontend Entrypoint.
 */

import { initNavigation } from "./nav.js";
import { initCurrentPage } from "./pages.js";
import {
  initDialogLightDismissFallback,
  initImageUploaders,
  initPasswordToggles,
  refreshBackendHealth,
  renderHeaderUtilities,
} from "./ui.js";

document.addEventListener("DOMContentLoaded", async () => {
  initNavigation();
  initDialogLightDismissFallback();
  initPasswordToggles();
  initImageUploaders();

  await renderHeaderUtilities();
  await initCurrentPage();

  const retryBtn = document.getElementById("refresh-health-btn");
  if (retryBtn) {
    retryBtn.addEventListener("click", () => {
      void refreshBackendHealth();
    });
  }
});
