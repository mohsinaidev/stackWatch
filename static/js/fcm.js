/* stackWatch browser FCM registration flow (no token console logging, explicit capability detection). */
(function () {
  const banner = document.getElementById("pushStatusBanner");
  let messaging;
  let enrollmentComplete = false;

  function showStatus(message) {
    if (!banner) return;
    banner.textContent = message;
    banner.classList.remove("hidden");
  }

  function initializeMessaging(publicConfig) {
    if (messaging) return messaging;
    if (!window.firebase || !window.firebase.messaging) {
      throw new Error("Firebase scripts could not load. Check access to gstatic.com.");
    }
    if (!window.firebase.apps.length) window.firebase.initializeApp(publicConfig);
    messaging = window.firebase.messaging();
    messaging.onMessage(async (payload) => {
      const data = payload.data || {};
      const title = data.title || "stackWatch update";
      showStatus(`Live alert: ${title} - ${data.body || ""}`);
      try {
        if (Notification.permission !== "granted") return;
        const registration = await navigator.serviceWorker.getRegistration("/");
        if (registration) {
          await registration.showNotification(title, {
            body: data.body || "Server alert received.",
            tag: data.tag || "stackwatch-alert",
            icon: data.icon || "/assets/mohsinaidev-192.png",
            data: { link: data.link || "/" }
          });
        }
      } catch (_) {
        showStatus("An alert arrived, but the device notification could not be displayed.");
      }
    });
    return messaging;
  }

  function detectPushSupport() {
    if (!window.isSecureContext) {
      return { ok: false, reason: "Push notifications require a trusted HTTPS origin." };
    }
    if (!("Notification" in window) || !("serviceWorker" in navigator) || !("PushManager" in window)) {
      return {
        ok: false,
        reason: "This browser does not support Web Push. On iPhone (iOS 16.4+), add stackWatch to your Home Screen and launch it from its icon."
      };
    }
    return { ok: true };
  }

  async function obtainFcmToken(publicConfig) {
    const permission = await Notification.requestPermission();
    if (permission !== "granted") {
      throw new Error("Notification permission was denied or dismissed.");
    }
    let serviceWorkerRegistration;
    try {
      serviceWorkerRegistration = await navigator.serviceWorker.register("/firebase-messaging-sw.js", { scope: "/" });
      await navigator.serviceWorker.ready;
    } catch (_) {
      throw new Error("Browser permission is allowed, but push setup failed: the notification worker could not load. Trust the stackWatch CA in iPhone HTTPS setup and reopen without a certificate warning. No device has been enrolled by this attempt.");
    }
    const token = await initializeMessaging(publicConfig).getToken({
      vapidKey: publicConfig.vapidPublicKey,
      serviceWorkerRegistration: serviceWorkerRegistration
    });
    if (!token) {
      throw new Error("Firebase did not return a device registration token.");
    }
    return token;
  }

  function loadPublicConfig() {
    const configElement = document.getElementById("publicFirebaseConfig");
    if (!configElement) return null;
    try {
      return JSON.parse(configElement.textContent || "{}");
    } catch (_) {
      return null;
    }
  }

  const publicConfig = loadPublicConfig();
  if (publicConfig && detectPushSupport().ok && Notification.permission === "granted") {
    try {
      initializeMessaging(publicConfig);
    } catch (error) {
      showStatus(String(error.message || error));
    }
  }

  const enableNotificationsButton = document.getElementById("turnOnNotificationsBtn");
  if (enableNotificationsButton) {
    enableNotificationsButton.addEventListener("click", async () => {
      if (enrollmentComplete || enableNotificationsButton.disabled) return;
      const support = detectPushSupport();
      if (!support.ok) {
        showStatus(support.reason);
        return;
      }
      if (enableNotificationsButton.dataset.fcmEnabled !== "true") {
        showStatus("FCM is currently disabled (FCM_ENABLED=false). Configure Firebase settings in .env first.");
        return;
      }
      const config = loadPublicConfig();
      if (!config || !config.projectId || !config.vapidPublicKey) {
        showStatus("Firebase web configuration or VAPID public key is incomplete.");
        return;
      }
      enableNotificationsButton.disabled = true;
      showStatus("Requesting notification permission...");
      try {
        const token = await obtainFcmToken(config);
        const response = await fetch("/api/devices", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": enableNotificationsButton.dataset.csrf || ""
          },
          body: JSON.stringify({
            fcm_token: token,
            label: navigator.userAgent.includes("iPhone") ? "My iPhone" : "My Browser",
            platform: navigator.userAgent.includes("iPhone") ? "ios-pwa" : "web"
          })
        });
        const data = await response.json();
        if (!response.ok) {
          showStatus(`Device registration failed: ${data.error || response.status}`);
        } else {
          if (data.enrollment_closed) {
            enrollmentComplete = true;
            document.querySelectorAll("button, input, select, textarea").forEach((control) => {
              control.disabled = true;
            });
            enableNotificationsButton.dataset.csrf = "";
            showStatus("Notifications enabled. You are signed out and Wi-Fi dashboard access is closed. You can disconnect from Wi-Fi; alerts continue while your phone and the monitoring laptop have internet access.");
          } else {
            showStatus("Server notifications enabled for this device.");
          }
        }
      } catch (error) {
        showStatus(String(error.message || error));
      } finally {
        enableNotificationsButton.disabled = enrollmentComplete;
      }
    });
  }
})();
