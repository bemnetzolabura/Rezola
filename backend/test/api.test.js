const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");

process.env.SUPABASE_URL = process.env.SUPABASE_URL || "https://example.supabase.co";
process.env.SUPABASE_KEY = process.env.SUPABASE_KEY || "test-key";

const app = require("../app");

let server;
let baseUrl;

before(async () => {
  server = app.listen(0);
  await new Promise((resolve) => server.once("listening", resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(() => new Promise((resolve) => server.close(resolve)));

const postJson = (path, body, headers = {}) =>
  fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });

test("protected routes reject requests without a session cookie", async () => {
  for (const [method, path] of [
    ["GET", "/me"],
    ["GET", "/bookings"],
    ["POST", "/bookings"],
    ["GET", "/favorites"],
    ["POST", "/favorites"],
    ["DELETE", "/favorites/1"],
    ["GET", "/admin/users"],
  ]) {
    const res = await fetch(`${baseUrl}${path}`, { method });
    assert.equal(res.status, 401, `${method} ${path} should be 401`);
  }
});

test("register validates required fields", async () => {
  const res = await postJson("/register", {});
  assert.equal(res.status, 400);
  const body = await res.json();
  assert.match(body.error, /required/);
});

test("register rejects invalid email and short password", async () => {
  const badEmail = await postJson("/register", {
    fullName: "Ada",
    email: "not-an-email",
    password: "secret123",
  });
  assert.equal(badEmail.status, 400);

  const shortPassword = await postJson("/register", {
    fullName: "Ada",
    email: "ada@example.com",
    password: "123",
  });
  assert.equal(shortPassword.status, 400);
});

test("login requires email and password", async () => {
  const res = await postJson("/login", { email: "ada@example.com" });
  assert.equal(res.status, 400);
  const body = await res.json();
  assert.equal(body.success, false);
});

test("contact validates fields and email format", async () => {
  const missing = await postJson("/contact", { name: "Ada" });
  assert.equal(missing.status, 400);

  const badEmail = await postJson("/contact", {
    name: "Ada",
    email: "nope",
    message: "Hello",
  });
  assert.equal(badEmail.status, 400);

  const tooLong = await postJson("/contact", {
    name: "Ada",
    email: "ada@example.com",
    message: "x".repeat(5001),
  });
  assert.equal(tooLong.status, 400);
});

test("unknown routes return JSON 404", async () => {
  const res = await fetch(`${baseUrl}/does-not-exist`);
  assert.equal(res.status, 404);
  assert.deepEqual(await res.json(), { error: "Not found" });
});

test("malformed JSON returns JSON 400", async () => {
  const res = await postJson("/login", "{bad json");
  assert.equal(res.status, 400);
  const body = await res.json();
  assert.equal(body.error, "Invalid JSON body");
});
