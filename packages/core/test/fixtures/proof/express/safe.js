const express = require("express");
const fs = require("fs");
const path = require("path");
const router = express.Router();
router.use(authenticate);

router.get("/api/invoices/:id", async (req, res) => {
  const invoice = await Invoice.findOne({ _id: req.params.id, ownerId: req.user.id });
  if (!invoice) return res.sendStatus(404);
  res.json(invoice);
});

router.patch("/api/me/profile", async (req, res) => {
  const { displayName, bio } = req.body;
  const user = await User.findByIdAndUpdate(req.user.id, { displayName, bio });
  res.json(user);
});

router.post("/api/preview", async (req, res) => {
  const target = new URL(req.body.url);
  if (!ALLOWED_HOSTS.includes(target.hostname)) return res.sendStatus(400);
  const page = await fetch(target);
  res.send(await page.text());
});

router.get("/go", (req, res) => {
  const next = String(req.query.next || "/");
  if (!next.startsWith("/") || next.startsWith("//")) return res.redirect("/");
  res.redirect(next);
});

router.get("/download", (req, res) => {
  const name = path.basename(String(req.query.name));
  fs.readFile(path.join(__dirname, "uploads", name), (err, data) => res.send(data));
});

router.post("/login", async (req, res) => {
  res.json(await login(req.body));
});

// Client code, not a route:
async function load(id) {
  return axios.get("/api/invoices/" + id);
}
