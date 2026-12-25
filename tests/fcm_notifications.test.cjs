const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const source = fs.readFileSync(path.join(__dirname, "../static/js/fcm.js"), "utf8");

function browser({ permission = "granted", workerFails = false, enrollmentClosed = false } = {}) {
  const shown = [];
  const handlers = [];
  const clicks = {};
  const posts = [];
  let permissionRequests = 0;
  let subscriptions = 0;
  const registration = {
    showNotification: async (title, options) => shown.push({ title, options })
  };
  const elements = {
    pushStatusBanner: { textContent: "", classList: { remove() {} } },
    publicFirebaseConfig: { textContent: JSON.stringify({ projectId: "test", vapidPublicKey: "public" }) },
    turnOnNotificationsBtn: {
      dataset: { fcmEnabled: "true", csrf: "test-csrf" },
      addEventListener: (name, fn) => { clicks[name] = fn; }
    }
  };
  const messaging = {
    onMessage: (handler) => handlers.push(handler),
    getToken: async () => { subscriptions++; return "test-device-token"; }
  };
  const context = {
    isSecureContext: true,
    PushManager: function () {},
    Notification: {
      permission,
      requestPermission: async () => { permissionRequests++; return "granted"; }
    },
    navigator: {
      userAgent: "TestBrowser",
      serviceWorker: {
        ready: Promise.resolve(registration),
        register: async () => {
          if (workerFails) throw new Error("certificate failure");
          return registration;
        },
        getRegistration: async () => registration
      }
    },
    document: {
      getElementById: (id) => elements[id] || null,
      querySelectorAll: () => [elements.turnOnNotificationsBtn]
    },
    firebase: { apps: [{}], messaging: () => messaging },
    fetch: async (url, options) => {
      posts.push({ url, options });
      return { ok: true, json: async () => ({ enrollment_closed: enrollmentClosed }) };
    }
  };
  context.window = context;
  vm.runInNewContext(source, context);
  return { shown, handlers, clicks, posts, elements,
    permissionRequests: () => permissionRequests, subscriptions: () => subscriptions };
}

test("foreground delivery survives navigation without a new permission or subscription", async () => {
  const page = browser();
  assert.equal(page.handlers.length, 1);
  await page.handlers[0]({ data: {
    title: "TEST local error", body: "Synthetic incident", tag: "incident-2", link: "/incidents?highlight=2"
  } });
  assert.equal(page.shown.length, 1);
  assert.equal(page.shown[0].title, "TEST local error");
  assert.equal(page.shown[0].options.tag, "incident-2");
  assert.equal(page.shown[0].options.icon, "/assets/mohsinaidev-192.png");
  assert.equal(page.shown[0].options.data.link, "/incidents?highlight=2");
  assert.equal(page.permissionRequests(), 0);
  assert.equal(page.subscriptions(), 0);
  assert.equal(page.posts.length, 0);
});

test("enrolling again keeps one foreground handler", async () => {
  const page = browser();
  await page.clicks.click();
  await page.clicks.click();
  assert.equal(page.handlers.length, 1);
  assert.equal(page.posts.length, 2);
  assert.equal(page.posts[0].url, "/api/devices");
  assert.equal(page.posts[0].options.headers["X-CSRF-Token"], "test-csrf");
});

test("loading a page never requests notification permission", () => {
  const page = browser({ permission: "default" });
  assert.equal(page.handlers.length, 0);
  assert.equal(page.permissionRequests(), 0);
  assert.equal(page.posts.length, 0);
});

test("closed enrollment signs out the page and preserves foreground push", async () => {
  const page = browser({ enrollmentClosed: true });
  await page.clicks.click();
  assert.equal(page.elements.turnOnNotificationsBtn.disabled, true);
  assert.equal(page.elements.turnOnNotificationsBtn.dataset.csrf, "");
  assert.match(page.elements.pushStatusBanner.textContent, /signed out/);
  await page.clicks.click();
  assert.equal(page.posts.length, 1);
  await page.handlers[0]({ data: { title: "Still receiving alerts" } });
  assert.equal(page.shown.length, 1);
});

test("failed worker registration never reports successful device enrollment", async () => {
  const page = browser({ workerFails: true });
  await page.clicks.click();
  assert.equal(page.posts.length, 0);
  assert.equal(page.subscriptions(), 0);
  assert.match(page.elements.pushStatusBanner.textContent, /push setup failed/);
  assert.match(page.elements.pushStatusBanner.textContent, /No device has been enrolled/);
});
