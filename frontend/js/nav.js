/**
 * Responsive single-tree navigation controller.
 * Toggles inline (`is-wide`) vs native popover (`popover="auto"`) based on available row width.
 */

export function initNavigation() {
  const header = document.querySelector(".site-header");
  const inner = header?.querySelector(".header-inner");
  const menu = document.getElementById("site-menu");

  if (!header || !inner || !menu) {
    return;
  }

  // Highlight current page link accurately across `/` and `/*.html`
  const rawPath = window.location.pathname.split("/").pop() || "index.html";
  const currentFile = rawPath === "" ? "index.html" : rawPath;
  menu.querySelectorAll("a").forEach((link) => {
    const href = link.getAttribute("href");
    if (href === currentFile) {
      link.setAttribute("aria-current", "page");
    } else {
      link.removeAttribute("aria-current");
    }
  });

  let lastWide = null;
  let lastHeaderWidth = 0;

  const syncLayout = (force = false) => {
    const headerWidth = header.getBoundingClientRect().width;
    if (!force && lastWide === false && headerWidth <= lastHeaderWidth) {
      return;
    }
    lastHeaderWidth = headerWidth;

    const wasOpen =
      !lastWide &&
      typeof menu.matches === "function" &&
      menu.hasAttribute("popover") &&
      menu.matches(":popover-open");

    header.classList.add("is-measuring", "is-wide");
    menu.removeAttribute("popover");
    const fitsInline = inner.scrollWidth <= inner.clientWidth;

    if (fitsInline) {
      header.classList.add("is-wide");
      menu.removeAttribute("popover");
    } else {
      header.classList.remove("is-wide");
      menu.setAttribute("popover", "auto");
      if (wasOpen && typeof menu.showPopover === "function") {
        menu.showPopover();
      }
    }

    lastWide = fitsInline;
    requestAnimationFrame(() => header.classList.remove("is-measuring"));
  };

  const observer = new ResizeObserver(() => syncLayout(true));
  observer.observe(header);
  observer.observe(menu);
  syncLayout(true);
}
