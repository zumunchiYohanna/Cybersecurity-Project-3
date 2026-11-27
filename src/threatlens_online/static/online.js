(() => {
  const tokenInput = document.querySelector("[data-token-input]");
  const token = new URLSearchParams(window.location.hash.slice(1)).get("token");

  if (tokenInput && token) {
    tokenInput.value = token;
  }

  if (window.location.hash) {
    window.history.replaceState(
      null,
      "",
      window.location.pathname + window.location.search,
    );
  }
})();
