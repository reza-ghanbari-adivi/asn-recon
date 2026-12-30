/* ASN Recon dashboard — small progressive enhancements, no external dependencies. */
(function () {
  "use strict";

  // Dismissible flash messages
  document.addEventListener("click", function (event) {
    var button = event.target.closest("[data-dismiss]");
    if (!button) return;
    var flash = button.closest(".flash");
    if (flash) flash.remove();
  });

  // Auto-submit the dataset selector
  document.querySelectorAll("[data-auto-submit]").forEach(function (select) {
    select.addEventListener("change", function () {
      if (select.form) select.form.submit();
    });
  });

  // Confirm destructive actions
  document.querySelectorAll("[data-confirm]").forEach(function (el) {
    el.addEventListener("click", function (event) {
      if (!window.confirm(el.getAttribute("data-confirm"))) {
        event.preventDefault();
      }
    });
  });

  // Mobile sidebar
  var body = document.body;
  var toggle = document.getElementById("menuToggle");
  var backdrop = document.getElementById("sidebarBackdrop");
  function closeNav() { body.classList.remove("nav-open"); }
  if (toggle) {
    toggle.addEventListener("click", function () {
      body.classList.toggle("nav-open");
    });
  }
  if (backdrop) backdrop.addEventListener("click", closeNav);
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") closeNav();
  });
})();
