require("dotenv").config();

const express = require("express");
const session = require("express-session");
const MySQLStoreFactory = require("express-mysql-session");
const cookieParser = require("cookie-parser");
const mysql = require("mysql2/promise");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");

const required = ["DB_HOST", "DB_USER", "DB_PASSWORD", "SESSION_SECRET"];
const missing = required.filter((key) => !process.env[key]);
if (missing.length) {
  throw new Error(`Missing required environment variables: ${missing.join(", ")}`);
}
if (process.env.SESSION_SECRET.length < 32) {
  throw new Error("SESSION_SECRET must be at least 32 characters long.");
}

const port = Number(process.env.PORT || 3000);
const database = process.env.DB_NAME || "kali";
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

const app = express();
const MySQLStore = MySQLStoreFactory(session);
const sessionStore = new MySQLStore({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database,
  createDatabaseTable: true
});

app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:"],
      scriptSrc: ["'self'"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  }
}));
app.use(express.json({ limit: "16kb" }));
app.use(cookieParser());
app.use(session({
  name: "velvet.sid",
  secret: process.env.SESSION_SECRET,
  store: sessionStore,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 24 * 7
  }
}));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: "draft-7", legacyHeaders: false });
const topupLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 5, standardHeaders: "draft-7", legacyHeaders: false });

app.get("/api/health", (_req, res) => res.json({ ok: true }));
app.get("/api/age/status", (req, res) => res.json({ confirmed: req.cookies?.adult_confirmed === "1" }));
app.post("/api/age/confirm", (req, res) => {
  res.cookie("adult_confirmed", "1", {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 12
  });
  res.json({ confirmed: true });
});

app.use("/api", (req, res, next) => {
  if (req.path === "/health" || req.path === "/age/status" || req.path === "/age/confirm") return next();
  if (req.cookies?.adult_confirmed !== "1") {
    return res.status(403).json({ error: "Confirm that you are an adult to continue." });
  }
  next();
});

app.get("/api/videos", async (req, res, next) => {
  const query = typeof req.query.q === "string" ? req.query.q.trim().slice(0, 100) : "";
  const category = typeof req.query.category === "string" ? req.query.category.trim().slice(0, 40) : "";
  try {
    const filters = ["status = 'published'"];
    const params = [];
    if (query) {
      filters.push("(title LIKE ? OR creator_name LIKE ?)");
      params.push(`%${query}%`, `%${query}%`);
    }
    if (category) {
      filters.push("category = ?");
      params.push(category);
    }
    const [videos] = await pool.execute(
      `SELECT id, title, creator_name, category, duration_minutes FROM videos WHERE ${filters.join(" AND ")} ORDER BY published_at DESC LIMIT 40`,
      params
    );
    res.json({ videos });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/register", authLimiter, async (req, res, next) => {
  const name = typeof req.body.name === "string" ? req.body.name.trim() : "";
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";
  if (name.length < 2 || name.length > 80 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 || password.length < 10 || password.length > 72) {
    return res.status(400).json({ error: "Enter a valid name and email, and a password between 10 and 72 characters." });
  }
  try {
    const passwordHash = await bcrypt.hash(password, 12);
    const connection = await pool.getConnection();
    let userId;
    try {
      await connection.beginTransaction();
      const [result] = await connection.execute(
        "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
        [name, email, passwordHash]
      );
      userId = result.insertId;
      await connection.execute("INSERT INTO wallets (user_id, balance_cents) VALUES (?, 0)", [userId]);
      await connection.commit();
    } catch (error) {
      await connection.rollback();
      throw error;
    } finally {
      connection.release();
    }
    await startUserSession(req, userId);
    res.status(201).json({ ok: true });
  } catch (error) {
    if (error.code === "ER_DUP_ENTRY") return res.status(409).json({ error: "An account with that email already exists." });
    next(error);
  }
});

app.post("/api/auth/login", authLimiter, async (req, res, next) => {
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";
  try {
    const [users] = await pool.execute("SELECT id, password_hash FROM users WHERE email = ? LIMIT 1", [email]);
    if (!users.length || !(await bcrypt.compare(password, users[0].password_hash))) {
      return res.status(401).json({ error: "Email or password is incorrect." });
    }
    await startUserSession(req, users[0].id);
    res.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/logout", (req, res, next) => {
  req.session.destroy((error) => {
    if (error) return next(error);
    res.clearCookie("velvet.sid", { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production" });
    res.json({ ok: true });
  });
});

app.get("/api/me", async (req, res, next) => {
  if (!req.session.userId) return res.json({ user: null });
  try {
    const [rows] = await pool.execute(
      "SELECT u.id, u.name, w.balance_cents AS balanceCents FROM users u JOIN wallets w ON w.user_id = u.id WHERE u.id = ? LIMIT 1",
      [req.session.userId]
    );
    if (!rows.length) return res.json({ user: null });
    res.json({ user: rows[0] });
  } catch (error) {
    next(error);
  }
});

app.post("/api/wallet/topups", topupLimiter, async (req, res, next) => {
  const amountCents = req.body.amountCents;
  if (!Number.isSafeInteger(amountCents) || amountCents < 500 || amountCents > 100000) {
    return res.status(400).json({ error: "Choose a top-up amount between $5 and $1,000." });
  }
  if (!req.session.userId) return res.status(401).json({ error: "Sign in to request a top-up." });
  try {
    const [result] = await pool.execute(
      "INSERT INTO wallet_transactions (user_id, amount_cents, status) VALUES (?, ?, 'pending')",
      [req.session.userId, amountCents]
    );
    res.status(201).json({ ok: true, transactionId: result.insertId, status: "pending" });
  } catch (error) {
    next(error);
  }
});

app.get("/api/wallet/transactions", async (req, res, next) => {
  if (!req.session.userId) return res.status(401).json({ error: "Sign in to view wallet activity." });
  try {
    const [transactions] = await pool.execute(
      "SELECT id, amount_cents, status, created_at FROM wallet_transactions WHERE user_id = ? ORDER BY created_at DESC LIMIT 20",
      [req.session.userId]
    );
    res.json({ transactions });
  } catch (error) {
    next(error);
  }
});

app.use(express.static(path.join(__dirname, "public"), { index: false, dotfiles: "deny" }));
app.get("/", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

app.use((error, _req, res, _next) => {
  console.error(error);
  res.status(500).json({ error: "The server could not complete that request." });
});

function startUserSession(req, userId) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((error) => {
      if (error) return reject(error);
      req.session.userId = userId;
      req.session.save((saveError) => saveError ? reject(saveError) : resolve());
    });
  });
}

async function start() {
  await pool.query("SELECT 1");
  app.listen(port, () => console.log(`Velvet is running at http://localhost:${port}`));
}

start().catch((error) => {
  console.error("Could not start the server. Check the MySQL connection and database setup.", error);
  process.exitCode = 1;
});
