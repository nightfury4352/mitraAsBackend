// Small progressive enhancements for the MITRA console (no inline scripts: CSP forbids them).
document.addEventListener("DOMContentLoaded", () => {
  // Confirmation for dangerous actions: <form data-confirm="...">
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (e) => {
      if (!window.confirm(form.dataset.confirm)) e.preventDefault();
    });
  });
  // Click-to-copy for <code class="copy">
  document.querySelectorAll("code.copy").forEach((el) => {
    el.title = "Click to copy";
    el.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(el.textContent.trim());
        el.classList.add("copied");
        setTimeout(() => el.classList.remove("copied"), 900);
      } catch (_) { /* clipboard not available */ }
    });
  });
  // Keep the simulator chat scrolled to the newest message
  const chat = document.getElementById("chat");
  if (chat) chat.scrollTop = chat.scrollHeight;
  // Close the configuration menu when clicking elsewhere
  document.addEventListener("click", (e) => {
    document.querySelectorAll("details.menu[open]").forEach((d) => { if (!d.contains(e.target)) d.open = false; });
  });
});
