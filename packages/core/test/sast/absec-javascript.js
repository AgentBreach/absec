const cp = require("child_process");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

function evals(input) {
  // ruleid: absec-js-eval-dynamic
  eval(input);
  // ok: absec-js-eval-dynamic
  eval("1 + 1");
  // ruleid: absec-js-eval-dynamic
  const f = new Function("a", input);
}

function commands(name) {
  // ruleid: absec-js-command-injection
  cp.exec(`ls ${name}`);
  // ruleid: absec-js-command-injection
  cp.execSync("cat " + name);
  // ok: absec-js-command-injection
  cp.execFile("ls", [name]);
}

async function sql(db, id) {
  // ruleid: absec-js-sql-string-building
  await db.query(`SELECT * FROM users WHERE id = ${id}`);
  // ruleid: absec-js-sql-string-building
  await db.query("SELECT * FROM users WHERE id = " + id);
  // ok: absec-js-sql-string-building
  await db.query("SELECT * FROM users WHERE id = $1", [id]);
  // ruleid: absec-js-sql-string-building
  await prisma.$queryRawUnsafe(`SELECT * FROM t WHERE a = '${id}'`);
}

// ruleid: absec-js-tls-verification-disabled
const agent = new https.Agent({ rejectUnauthorized: false });
// ruleid: absec-js-tls-verification-disabled
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

function tokens(user) {
  // ruleid: absec-js-hardcoded-jwt-secret
  jwt.sign({ sub: user.id }, "super-secret-value");
  // ok: absec-js-hardcoded-jwt-secret
  jwt.sign({ sub: user.id }, process.env.JWT_SECRET);
  // ruleid: absec-js-insecure-random-secret
  const resetToken = Math.random().toString(36).slice(2);
  // ok: absec-js-insecure-random-secret
  const jitter = Math.random() * 10;
  // ruleid: absec-js-weak-password-hash
  const h = crypto.createHash("md5").update(password).digest("hex");
  // ok: absec-js-weak-password-hash
  const etag = crypto.createHash("md5").update(body).digest("hex");
  // ruleid: absec-js-jwt-ignore-expiration
  jwt.verify(t, key, { ignoreExpiration: true });
}

// ruleid: absec-js-hardcoded-session-secret
app.use(session({ secret: "keyboard cat", resave: false }));
// ok: absec-js-hardcoded-session-secret
app.use(session({ secret: process.env.SESSION_SECRET }));

function dom(el, html) {
  // ruleid: absec-js-dom-html-sink
  el.innerHTML = html;
  // ok: absec-js-dom-html-sink
  el.innerHTML = "<b>static</b>";
  // ok: absec-js-dom-html-sink
  el.innerHTML = DOMPurify.sanitize(html);
}

app.get("/hello", (req, res) => {
  // ruleid: absec-js-express-reflected-input
  res.send("Hello " + req.query.name);
  // ok: absec-js-express-reflected-input
  res.json({ name: req.query.name });
});

// ruleid: absec-js-cors-any-origin-with-credentials
app.use(cors({ origin: true, credentials: true }));
// ok: absec-js-cors-any-origin-with-credentials
app.use(cors({ origin: ["https://app.example.com"], credentials: true }));

app.post("/login", (req, res) => {
  // ruleid: absec-js-cookie-flags-disabled
  res.cookie("sid", token, { httpOnly: false });
  // ok: absec-js-cookie-flags-disabled
  res.cookie("sid", token, { httpOnly: true, secure: true });
});
