require("dotenv").config();
const express = require("express");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const bcrypt = require("bcrypt");
const { createClient } = require("@supabase/supabase-js");

if (!process.env.SUPABASE_URL || !process.env.SUPABASE_KEY) {
  throw new Error(
    "Missing SUPABASE_URL or SUPABASE_KEY. Copy backend/.env.example to backend/.env and fill it in."
  );
}

const PORT = Number(process.env.PORT) || 5000;
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || "http://localhost:5173";
const COOKIE_NAME = "sb-token";

// Server-side client: never persist or refresh auth sessions on the shared
// client, otherwise one user's session leaks into other requests.
const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_KEY, {
  auth: {
    persistSession: false,
    autoRefreshToken: false,
    detectSessionInUrl: false,
  },
});

const app = express();
app.use(cors({ origin: CLIENT_ORIGIN, credentials: true }));
app.use(express.json());
app.use(cookieParser());

const cookieOptions = () => ({
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "strict",
  maxAge: 60 * 60 * 24 * 7 * 1000,
});

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const PUBLIC_USER_COLUMNS = "id, full_name, email, role, provider, birthday";

const isNonEmptyString = (value) => typeof value === "string" && value.trim().length > 0;
const isValidDate = (value) =>
  typeof value === "string" && value.length > 0 && !Number.isNaN(Date.parse(value));

app.post("/register", async (req, res) => {
  const { fullName, email, password, birthday } = req.body ?? {};
  if (!isNonEmptyString(fullName) || !isNonEmptyString(email) || !isNonEmptyString(password)) {
    return res.status(400).json({ error: "fullName, email and password are required" });
  }
  if (!EMAIL_RE.test(email)) {
    return res.status(400).json({ error: "Invalid email address" });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: "Password must be at least 6 characters" });
  }
  if (birthday && !isValidDate(birthday)) {
    return res.status(400).json({ error: "Invalid birthday" });
  }

  const { data: authData, error: authError } = await supabase.auth.signUp({
    email,
    password,
  });
  if (authError) return res.status(400).json({ error: authError.message });

  const hashed = await bcrypt.hash(password, 10);
  const { error: insertError } = await supabase.from("users").insert([
    {
      id: authData.user.id,
      full_name: fullName,
      email,
      password: hashed,
      birthday,
      role: "user",
      provider: "email",
    },
  ]);
  if (insertError) return res.status(400).json({ error: insertError.message });

  // With "Confirm email" enabled Supabase returns no session on sign-up.
  if (!authData.session?.access_token) {
    return res.status(201).json({
      success: true,
      requiresEmailConfirmation: true,
      message: "Check your email to confirm your account, then sign in.",
      user: { fullName, email, role: "user" },
    });
  }

  res.cookie(COOKIE_NAME, authData.session.access_token, cookieOptions());
  res.status(201).json({ success: true, user: { fullName, email, role: "user" } });
});

app.post("/login", async (req, res) => {
  const { email, password } = req.body ?? {};
  if (!isNonEmptyString(email) || !isNonEmptyString(password)) {
    return res.status(400).json({ success: false, message: "Email and password are required" });
  }
  try {
    const { data, error } = await supabase.auth.signInWithPassword({
      email,
      password,
    });
    if (error) {
      return res.status(401).json({ success: false, message: error.message });
    }
    if (!data.session?.access_token) {
      return res.status(401).json({ success: false, message: "Could not create a session" });
    }
    const { data: profile } = await supabase
      .from("users")
      .select("full_name, role")
      .eq("email", email)
      .single();
    res.cookie(COOKIE_NAME, data.session.access_token, cookieOptions());
    res.json({
      success: true,
      user: {
        fullName: profile?.full_name || "User",
        email: data.user.email,
        role: profile?.role || "user",
      },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: "Server error" });
  }
});

app.post("/logout", async (req, res) => {
  const { maxAge, ...clearOptions } = cookieOptions();
  res.clearCookie(COOKIE_NAME, clearOptions);
  res.json({ success: true });
});

const verifyToken = async (req, res, next) => {
  const token = req.cookies?.[COOKIE_NAME];
  if (!token) {
    return res.status(401).json({ error: "Not authenticated" });
  }
  try {
    const {
      data: { user },
      error,
    } = await supabase.auth.getUser(token);
    if (error || !user) {
      return res.status(401).json({ error: "Invalid token" });
    }
    req.user = user;
    next();
  } catch (err) {
    console.error("Token verification failed:", err);
    res.status(500).json({ error: "Authentication service unavailable" });
  }
};

app.get("/me", verifyToken, async (req, res) => {
  const { data: profile } = await supabase
    .from("users")
    .select("full_name, role")
    .eq("email", req.user.email)
    .single();
  res.json({
    fullName: profile?.full_name || "User",
    email: req.user.email,
    role: profile?.role || "user",
  });
});

app.get("/destinations", async (req, res) => {
  const { data, error } = await supabase.from("destinations").select("*");
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.get("/destinations/:id", async (req, res) => {
  const { data, error } = await supabase
    .from("destinations")
    .select("*")
    .eq("id", req.params.id)
    .single();
  if (error) return res.status(404).json({ error: "Not found" });
  res.json(data);
});

app.post("/bookings", verifyToken, async (req, res) => {
  const { destination_id, check_in, check_out, guests, total_price } = req.body ?? {};
  if (!isNonEmptyString(String(destination_id ?? ""))) {
    return res.status(400).json({ error: "destination_id is required" });
  }
  if (!isValidDate(check_in) || !isValidDate(check_out)) {
    return res.status(400).json({ error: "check_in and check_out must be valid dates" });
  }
  const checkIn = new Date(check_in);
  const checkOut = new Date(check_out);
  if (checkOut <= checkIn) {
    return res.status(400).json({ error: "check_out must be after check_in" });
  }
  const guestCount = Number(guests);
  if (!Number.isInteger(guestCount) || guestCount < 1) {
    return res.status(400).json({ error: "guests must be a positive integer" });
  }

  const { data: destination, error: destinationError } = await supabase
    .from("destinations")
    .select("*")
    .eq("id", destination_id)
    .single();
  if (destinationError || !destination) {
    return res.status(404).json({ error: "Destination not found" });
  }

  const nights = Math.max(1, Math.ceil((checkOut - checkIn) / 86_400_000));
  let price;
  if (typeof destination.price === "number") {
    // Never trust a client-supplied price when the catalog has one.
    price = destination.price * nights;
  } else {
    price = Number(total_price);
    if (!Number.isFinite(price) || price < 0) {
      return res.status(400).json({ error: "total_price must be a non-negative number" });
    }
  }

  const { data, error } = await supabase
    .from("bookings")
    .insert([
      {
        user_id: req.user.id,
        destination_id,
        check_in,
        check_out,
        guests: guestCount,
        total_price: price,
        status: "confirmed",
      },
    ])
    .select();
  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json(data);
});

app.get("/bookings", verifyToken, async (req, res) => {
  const { data, error } = await supabase
    .from("bookings")
    .select("*, destinations(*)")
    .eq("user_id", req.user.id);
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.post("/favorites", verifyToken, async (req, res) => {
  const { destination_id } = req.body ?? {};
  if (!isNonEmptyString(String(destination_id ?? ""))) {
    return res.status(400).json({ error: "destination_id is required" });
  }

  const { data, error } = await supabase
    .from("favorites")
    .insert([{ user_id: req.user.id, destination_id }])
    .select();
  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json(data);
});

app.get("/favorites", verifyToken, async (req, res) => {
  const { data, error } = await supabase
    .from("favorites")
    .select("*, destinations(*)")
    .eq("user_id", req.user.id);
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.delete("/favorites/:destinationId", verifyToken, async (req, res) => {
  const { error } = await supabase
    .from("favorites")
    .delete()
    .eq("user_id", req.user.id)
    .eq("destination_id", req.params.destinationId);

  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: "Removed" });
});

app.get("/admin/users", verifyToken, async (req, res) => {
  const { data: profile } = await supabase
    .from("users")
    .select("role")
    .eq("id", req.user.id)
    .single();
  if (profile?.role !== "admin") {
    return res.status(403).json({ error: "Admin only" });
  }
  // Explicit columns: never return password hashes to the client.
  const { data, error } = await supabase.from("users").select(PUBLIC_USER_COLUMNS);
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.post("/contact", async (req, res) => {
  const { name, email, message } = req.body ?? {};
  if (!isNonEmptyString(name) || !isNonEmptyString(email) || !isNonEmptyString(message)) {
    return res.status(400).json({ error: "name, email and message are required" });
  }
  if (!EMAIL_RE.test(email)) {
    return res.status(400).json({ error: "Invalid email address" });
  }
  if (message.length > 5000) {
    return res.status(400).json({ error: "Message is too long" });
  }
  const { error } = await supabase.from("contacts").insert([{ name, email, message }]);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: "Message sent" });
});

app.use((req, res) => {
  res.status(404).json({ error: "Not found" });
});

app.use((err, req, res, next) => {
  if (err?.type === "entity.parse.failed") {
    return res.status(400).json({ error: "Invalid JSON body" });
  }
  console.error(err);
  res.status(500).json({ error: "Internal server error" });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

module.exports = app;
