import express from "express";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";

dotenv.config();
const app = express();
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || "mysecretkey";

const users = [
  { username: "admin", password: "12345", role: "Admin" },
  { username: "mod", password: "12345", role: "Moderator" },
  { username: "user", password: "12345", role: "User" },
];

app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const foundUser = users.find(
    (u) => u.username === username && u.password === password
  );

  if (!foundUser) {
    return res.status(401).json({ message: "Invalid credentials" });
  }

  const token = jwt.sign(
    { username: foundUser.username, role: foundUser.role },
    JWT_SECRET,
    { expiresIn: "1h" }
  );

  res.json({
    message: `Login successful for ${foundUser.role}`,
    token,
  });
});

function verifyToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) return res.status(403).json({ message: "No token provided" });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(401).json({ message: "Invalid token" });
    req.user = user;
    next();
  });
}

function authorizeRoles(...allowedRoles) {
  return (req, res, next) => {
    if (!allowedRoles.includes(req.user.role)) {
      return res
        .status(403)
        .json({ message: `Access denied for role: ${req.user.role}` });
    }
    next();
  };
}

app.get("/admin", verifyToken, authorizeRoles("Admin"), (req, res) => {
  res.json({ message: "Welcome Admin! Access to admin dashboard granted." });
});

app.get("/moderator", verifyToken, authorizeRoles("Moderator", "Admin"), (req, res) => {
  res.json({ message: "Welcome Moderator! You can manage content." });
});

app.get("/user", verifyToken, authorizeRoles("User", "Moderator", "Admin"), (req, res) => {
  res.json({ message: "Welcome User! Access to profile granted." });
});

app.get("/", (req, res) => res.send("Role-Based Access API is running..."));

app.listen(3000, '0.0.0.0', () => console.log("Server running on port 3000"));