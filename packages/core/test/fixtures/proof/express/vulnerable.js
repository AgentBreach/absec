const express = require("express");
const fs = require("fs");
const path = require("path");
const axios = require("axios");
const router = express.Router();

router.get("/api/invoices/:id", async (req, res) => {
  const invoice = await Invoice.findById(req.params.id);
  res.json(invoice);
});

router.patch("/api/users/:userId/profile", requireAuth, async (req, res) => {
  const user = await User.findByIdAndUpdate(req.params.userId, req.body, { new: true });
  res.json(user);
});

router.post("/api/preview", requireAuth, async (req, res) => {
  const { url } = req.body;
  const page = await axios.get(url);
  res.send(page.data.slice(0, 200));
});

router.get("/go", (req, res) => {
  const next = req.query.next;
  res.redirect(next);
});

router.get("/download", requireAuth, (req, res) => {
  const file = path.join(__dirname, "uploads", req.query.name);
  fs.readFile(file, (err, data) => res.send(data));
});

router.delete("/api/projects/:projectId", async (req, res) => {
  await Project.deleteOne({ _id: req.params.projectId });
  res.sendStatus(204);
});

module.exports = router;
// role and isAdmin live on User
