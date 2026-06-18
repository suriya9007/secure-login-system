const express = require("express");
const sqlite3 = require("sqlite3").verbose();
const bcrypt = require("bcrypt");
const session = require("express-session");

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(
  session({
    secret: "mysecretkey",
    resave: false,
    saveUninitialized: false
  })
);

// Database
const db = new sqlite3.Database("users.db");

db.run(`
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT
)
`);

// Registration
app.post("/register", async (req, res) => {
  const { username, password } = req.body;

  if (!username || password.length < 8) {
    return res.send("Invalid input");
  }

  try {
    const hashedPassword = await bcrypt.hash(password, 10);

    db.run(
      "INSERT INTO users(username, password) VALUES (?, ?)",
      [username, hashedPassword],
      function (err) {
        if (err) {
          return res.send("User already exists");
        }
        res.send("Registration successful");
      }
    );
  } catch (error) {
    res.send("Error");
  }
});

// Login
app.post("/login", (req, res) => {
  const { username, password } = req.body;

  db.get(
    "SELECT * FROM users WHERE username = ?",
    [username],
    async (err, user) => {
      if (!user) {
        return res.send("Invalid credentials");
      }

      const match = await bcrypt.compare(password, user.password);

      if (match) {
        req.session.user = username;
        res.send("Login successful");
      } else {
        res.send("Invalid credentials");
      }
    }
  );
});

// Protected Page
app.get("/dashboard", (req, res) => {
  if (!req.session.user) {
    return res.send("Please login first");
  }

  res.send(`Welcome ${req.session.user}`);
});

// Logout
app.get("/logout", (req, res) => {
  req.session.destroy();
  res.send("Logged out successfully");
});

app.listen(3000, () => {
  console.log("Server running on port 3000");
});
