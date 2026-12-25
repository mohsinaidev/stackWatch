/* Minimal device actions: test push and remove device. */
(function () {
  document.querySelectorAll(".js-revoke-device").forEach((button) => {
    button.addEventListener("click", async () => {
      if (!confirm("Remove this device from server notifications?")) return;
      const response = await fetch(`/api/devices/${button.dataset.id}`, {
        method: "DELETE",
        headers: { "X-CSRF-Token": button.dataset.csrf || "" }
      });
      if (response.ok) window.location.reload();
    });
  });

  document.querySelectorAll(".js-test-push").forEach((button) => {
    button.addEventListener("click", async () => {
      button.disabled = true;
      const response = await fetch(`/api/devices/${button.dataset.id}/test`, {
        method: "POST",
        headers: { "X-CSRF-Token": button.dataset.csrf || "" }
      });
      const data = await response.json();
      alert(`Test push: ${data.status}${data.error_detail ? " (" + data.error_detail + ")" : ""}`);
      button.disabled = false;
    });
  });
})();
