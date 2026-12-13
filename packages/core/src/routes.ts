/**
 * Route-aware proof-candidate rules.
 *
 * These rules find code patterns that static analysis can only SUSPECT
 * (missing ownership checks, mass assignment, SSRF, open redirect, path
 * traversal, missing auth on write routes). Each finding carries a `proof`
 * hint so a coding agent can ask Agent Breach to test the route on the
 * running application. They are never reported as confirmed.
 *
 * Supported: Express-style routers (Express, Fastify, Koa router, Hono),
 * Next.js App Router route handlers and Pages API routes, FastAPI, Flask,
 * and Django function views. Heuristic and intentionally conservative.
 */
import type { Finding, ProofHint, Severity } from "./types.js";
import { redactSnippet } from "./redact.js";

export interface ProjectContext {
  /** Next.js middleware.ts exists at the project root or src/ (auth may live there). */
  hasNextMiddleware?: boolean;
  /** Django view name -> route path, collected from urls.py files. */
  djangoRoutes?: Record<string, string>;
}

export type Framework = "express" | "nextjs-app" | "nextjs-pages" | "fastapi" | "flask" | "django";
type Lang = "js" | "py";

export interface RouteHandler {
  framework: Framework;
  lang: Lang;
  methods: string[];
  path: string;
  line: number;
  /** Handler code (signature + body), or null when it lives in another file. */
  body: string | null;
  /** Absolute offset of `body` in the file text. */
  bodyOffset: number;
  /** Text between the path and the handler: middleware, decorators, deps. */
  guards: string;
  /** Names bound to user input in the handler signature (Python path/query params). */
  inputParams: string[];
  /** Identifier names of path parameters (":id", "{item_id}", "<int:pk>", "[id]"). */
  pathParams: string[];
}

const WRITE = new Set(["POST", "PUT", "PATCH", "DELETE"]);

// ---------------------------------------------------------------------------
// Low-level text helpers
// ---------------------------------------------------------------------------

export function lineAt(text: string, index: number): number {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

/**
 * Given the index of an opening bracket, return the index just past its
 * matching close. Skips JS/Python strings and comments. Returns text.length
 * when unbalanced.
 */
export function matchBracket(text: string, open: number, lang: Lang = "js"): number {
  const pairs: Record<string, string> = { "(": ")", "[": "]", "{": "}" };
  const stack: string[] = [];
  let i = open;
  while (i < text.length) {
    const c = text[i];
    const n = text[i + 1];
    if (lang === "js" && c === "/" && n === "/") {
      const e = text.indexOf("\n", i);
      i = e < 0 ? text.length : e;
      continue;
    }
    if (lang === "js" && c === "/" && n === "*") {
      const e = text.indexOf("*/", i + 2);
      i = e < 0 ? text.length : e + 2;
      continue;
    }
    if (lang === "py" && c === "#") {
      const e = text.indexOf("\n", i);
      i = e < 0 ? text.length : e;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") {
      if (lang === "py" && text.startsWith(c.repeat(3), i)) {
        const e = text.indexOf(c.repeat(3), i + 3);
        i = e < 0 ? text.length : e + 3;
        continue;
      }
      i++;
      while (i < text.length && text[i] !== c) {
        if (text[i] === "\\") i++;
        else if (c !== "`" && text[i] === "\n") break;
        i++;
      }
      i++;
      continue;
    }
    if (pairs[c]) stack.push(pairs[c]);
    else if (c === ")" || c === "]" || c === "}") {
      if (stack.pop() !== c) return i + 1;
      if (stack.length === 0) return i + 1;
    }
    i++;
  }
  return text.length;
}

/** Text of the call arguments starting at the "(" index, without the parens. */
function callArgs(text: string, openParen: number, lang: Lang): string {
  const end = matchBracket(text, openParen, lang);
  return text.slice(openParen + 1, Math.max(openParen + 1, end - 1));
}

/** Split top-level comma-separated arguments. */
function splitArgs(args: string, lang: Lang): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = "";
  for (let i = 0; i < args.length; i++) {
    const c = args[i];
    if (c === '"' || c === "'" || c === "`") {
      const start = i;
      i++;
      while (i < args.length && args[i] !== c) {
        if (args[i] === "\\") i++;
        i++;
      }
      cur += args.slice(start, i + 1);
      continue;
    }
    if ("([{".includes(c)) depth++;
    if (")]}".includes(c)) depth--;
    if (c === "," && depth === 0) {
      out.push(cur.trim());
      cur = "";
      continue;
    }
    cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  void lang;
  return out;
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function wordIn(name: string, text: string): boolean {
  return new RegExp(`(?<![\\w$.])${escapeRe(name)}(?![\\w$])`).test(text);
}

// ---------------------------------------------------------------------------
// Route extraction: JavaScript / TypeScript
// ---------------------------------------------------------------------------

const CLIENT_RECEIVERS =
  /^(?:axios|http|https|fetch|client|got|superagent|ky|request|\$http|this\.http|httpClient|apiClient|instance|api\.client|supertest|agent)$/i;

const HANDLER_SIG =
  /(?:async\s+)?(?:function\s*\w*\s*)?\(\s*(?:req|request|ctx|c|context|_req)\b[^)]*\)\s*(?:=>|\{)|\b(?:async\s+)?(?:req|ctx|c)\s*=>/;

function jsPathParams(path: string): string[] {
  const out: string[] = [];
  for (const m of path.matchAll(/:([A-Za-z_$][\w$]*)/g)) out.push(m[1]);
  for (const m of path.matchAll(/\[(?:\.\.\.)?([A-Za-z_$][\w$]*)\]/g)) out.push(m[1]);
  return out;
}

function extractExpress(text: string): RouteHandler[] {
  const routes: RouteHandler[] = [];
  // React client components never register server routes.
  if (/^\s*(?:\/\/[^\n]*\n\s*)*['"]use client['"]/.test(text)) return routes;
  const re =
    /\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\.\s*(get|post|put|patch|delete|del|all)\s*\(\s*(['"`])(\/[^'"`]*)\3/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    const receiver = m[1];
    if (CLIENT_RECEIVERS.test(receiver)) continue;
    const open = text.indexOf("(", m.index + m[1].length);
    const args = callArgs(text, open, "js");
    const parts = splitArgs(args, "js").slice(1);
    if (!parts.length) continue; // client call such as api.get("/x")
    const last = parts[parts.length - 1];
    let body: string | null = null;
    let bodyOffset = 0;
    let guards = parts.slice(0, -1).join(", ");
    if (HANDLER_SIG.test(last) || /^(?:async\s+)?function\b/.test(last)) {
      body = last;
      bodyOffset = text.indexOf(last, open);
    } else if (/^[A-Za-z_$][\w$.]*$/.test(last)) {
      // Named handler: resolve within the same file when possible.
      const name = last.split(".").pop() as string;
      const def = new RegExp(
        `(?:function\\s+${escapeRe(name)}\\s*\\(|(?:const|let|var)\\s+${escapeRe(name)}\\s*=|\\b${escapeRe(name)}\\s*\\([^)]*\\)\\s*\\{)`,
      ).exec(text);
      if (def) {
        const brace = text.indexOf("{", def.index);
        if (brace >= 0) {
          const end = matchBracket(text, brace, "js");
          body = text.slice(def.index, end);
          bodyOffset = def.index;
        }
      }
    } else if (/=>|\bfunction\b/.test(last) && /^[\w$.]+\s*\(/.test(last)) {
      // Wrapped handler such as asyncHandler(async (req, res) => ...): body and guard.
      body = last;
      bodyOffset = text.indexOf(last, open);
      guards = parts.join(", ");
    } else {
      // Object literal, string or other data: this is a client call, not a route.
      continue;
    }
    const method = m[2].toUpperCase() === "DEL" ? "DELETE" : m[2].toUpperCase();
    routes.push({
      framework: "express",
      lang: "js",
      methods: method === "ALL" ? ["GET", "POST", "PUT", "PATCH", "DELETE"] : [method],
      path: m[4],
      line: lineAt(text, m.index),
      body,
      bodyOffset,
      guards,
      inputParams: [],
      pathParams: jsPathParams(m[4]),
    });
  }
  return routes;
}

function nextAppRoutePath(file: string): string | null {
  const f = file.replace(/\\/g, "/");
  const m = /(?:^|\/)app\/(.*?)\/?route\.(?:[cm]?[jt]sx?)$/.exec(f);
  if (!m) return null;
  const segs = m[1]
    .split("/")
    .filter((s) => s && !/^\(.*\)$/.test(s) && !s.startsWith("@"))
    .map((s) =>
      s
        .replace(/^\[\[\.\.\.(\w+)\]\]$/, ":$1*")
        .replace(/^\[\.\.\.(\w+)\]$/, ":$1*")
        .replace(/^\[(\w+)\]$/, ":$1"),
    );
  return `/${segs.join("/")}`;
}

function nextPagesApiPath(file: string): string | null {
  const f = file.replace(/\\/g, "/");
  const m = /(?:^|\/)pages\/(api\/.*)\.(?:[cm]?[jt]sx?)$/.exec(f);
  if (!m) return null;
  const segs = m[1]
    .split("/")
    .map((s) => s.replace(/^\[\.\.\.(\w+)\]$/, ":$1*").replace(/^\[(\w+)\]$/, ":$1"));
  if (segs[segs.length - 1] === "index") segs.pop();
  return `/${segs.join("/")}`;
}

function extractNextApp(text: string, file: string): RouteHandler[] {
  const path = nextAppRoutePath(file);
  if (!path) return [];
  const routes: RouteHandler[] = [];
  const re =
    /export\s+(?:async\s+function\s+|function\s+|const\s+)(GET|POST|PUT|PATCH|DELETE)\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    // Body: first "{" after the signature (function) or after "=" (const), balanced.
    let start = m.index + m[0].length;
    let open = -1;
    if (/const\s+$/.test(m[0].slice(0, -m[1].length))) {
      const eq = text.indexOf("=", start);
      const brace = text.indexOf("{", eq);
      const paren = text.indexOf("(", eq);
      open = paren >= 0 && (brace < 0 || paren < brace) ? paren : brace;
    } else {
      const paren = text.indexOf("(", start);
      const sigEnd = matchBracket(text, paren, "js");
      open = text.indexOf("{", sigEnd);
      start = m.index;
    }
    if (open < 0) continue;
    const end = matchBracket(text, open, "js");
    const body = text.slice(m.index, end);
    routes.push({
      framework: "nextjs-app",
      lang: "js",
      methods: [m[1]],
      path,
      line: lineAt(text, m.index),
      body,
      bodyOffset: m.index,
      guards: "",
      inputParams: [],
      pathParams: jsPathParams(path.replace(/:(\w+)\*/g, ":$1")),
    });
  }
  return routes;
}

function extractNextPages(text: string, file: string): RouteHandler[] {
  const path = nextPagesApiPath(file);
  if (!path || !/export\s+default/.test(text)) return [];
  const methods = new Set<string>();
  for (const m of text.matchAll(/method\s*[!=]==?\s*['"](GET|POST|PUT|PATCH|DELETE)['"]/g)) methods.add(m[1]);
  for (const m of text.matchAll(/case\s+['"](GET|POST|PUT|PATCH|DELETE)['"]/g)) methods.add(m[1]);
  const idx = text.search(/export\s+default/);
  return [
    {
      framework: "nextjs-pages",
      lang: "js",
      methods: methods.size ? [...methods] : ["ANY"],
      path,
      line: lineAt(text, idx),
      body: text,
      bodyOffset: 0,
      guards: "",
      inputParams: [],
      pathParams: jsPathParams(path.replace(/:(\w+)\*/g, ":$1")),
    },
  ];
}

// ---------------------------------------------------------------------------
// Route extraction: Python
// ---------------------------------------------------------------------------

interface PyFunc {
  name: string;
  defIndex: number;
  /** Signature (between parens). */
  params: string;
  /** Full function text: def line through end of indented body. */
  text: string;
  decorators: string;
  decoratorIndex: number;
}

/** Parse the function that follows a decorator starting at `decoIndex`. */
function pyFunctionAfter(text: string, decoIndex: number): PyFunc | null {
  const defRe = /^([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(/gm;
  defRe.lastIndex = decoIndex;
  const d = defRe.exec(text);
  if (!d) return null;
  const between = text.slice(decoIndex, d.index);
  const indent = d[1].length;
  const parenOpen = text.indexOf("(", d.index + d[0].length - 1);
  const parenClose = matchBracket(text, parenOpen, "py");
  const params = text.slice(parenOpen + 1, parenClose - 1);
  const colon = text.indexOf(":", parenClose);
  const bodyStartLine = text.indexOf("\n", colon);
  let end = text.length;
  if (bodyStartLine >= 0) {
    const lines = text.slice(bodyStartLine + 1).split("\n");
    let offset = bodyStartLine + 1;
    for (const ln of lines) {
      if (ln.trim() !== "" && !ln.trim().startsWith("#")) {
        const ind = ln.length - ln.trimStart().length;
        if (ind <= indent) {
          end = offset;
          break;
        }
      }
      offset += ln.length + 1;
    }
  }
  return {
    name: d[2],
    defIndex: d.index,
    params,
    text: text.slice(d.index, end),
    decorators: between,
    decoratorIndex: decoIndex,
  };
}

function pyParamNames(params: string): { inputs: string[]; all: string[] } {
  const inputs: string[] = [];
  const all: string[] = [];
  for (const raw of splitArgs(params, "py")) {
    const name = raw.replace(/^\*+/, "").split(/[:=]/)[0].trim();
    if (!name || name === "self" || name === "cls") continue;
    all.push(name);
    if (/Depends\(|Security\(/.test(raw)) continue;
    if (/^(request|req|db|session|background_tasks|response|current_user|user)$/i.test(name)) continue;
    if (/:\s*(?:Request|Session|AsyncSession|Response|BackgroundTasks|HTTPConnection|WebSocket)\b/.test(raw)) continue;
    inputs.push(name);
  }
  return { inputs, all };
}

function pyPathParams(path: string): string[] {
  const out: string[] = [];
  for (const m of path.matchAll(/\{(\w+)(?::[^}]*)?\}/g)) out.push(m[1]);
  for (const m of path.matchAll(/<(?:\w+:)?(\w+)>/g)) out.push(m[1]);
  return out;
}

function detectPyFramework(text: string): "fastapi" | "flask" | "django" | null {
  if (/\bfrom\s+fastapi\b|\bimport\s+fastapi\b|APIRouter\(|FastAPI\(/.test(text)) return "fastapi";
  if (/\bfrom\s+flask\b|\bimport\s+flask\b|Blueprint\(|Flask\(__name__/.test(text)) return "flask";
  if (/\bfrom\s+django\b|\bfrom\s+rest_framework\b/.test(text)) return "django";
  return null;
}

function extractPyDecorated(text: string, fw: "fastapi" | "flask"): RouteHandler[] {
  const routes: RouteHandler[] = [];
  const re =
    /^[ \t]*@\s*(\w+)\s*\.\s*(get|post|put|patch|delete|route|api_route)\s*\(\s*(?:path\s*=\s*)?(?:r|f)?(['"])([^'"]*)\3/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    const open = text.indexOf("(", m.index);
    const decoArgs = callArgs(text, open, "py");
    let methods: string[];
    if (m[2] === "route" || m[2] === "api_route") {
      const mm = /methods\s*=\s*[[(]([^\])]*)[\])]/.exec(decoArgs);
      methods = mm
        ? [...mm[1].matchAll(/['"](\w+)['"]/g)].map((x) => x[1].toUpperCase())
        : ["GET"];
    } else methods = [m[2].toUpperCase()];
    const fn = pyFunctionAfter(text, m.index);
    if (!fn) continue;
    const { inputs } = pyParamNames(fn.params);
    routes.push({
      framework: fw,
      lang: "py",
      methods,
      path: m[4] || "/",
      line: lineAt(text, m.index),
      body: fn.text,
      bodyOffset: fn.defIndex,
      guards: `${fn.decorators}\n${fn.params}`,
      inputParams: inputs,
      pathParams: pyPathParams(m[4]),
    });
    re.lastIndex = fn.defIndex + 1;
  }
  return routes;
}

function extractDjango(text: string, ctx: ProjectContext): RouteHandler[] {
  const routes: RouteHandler[] = [];
  const re = /^([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(\s*request\b/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    if (m[1].length > 0) continue; // methods of classes are out of scope
    // Decorators directly above the def.
    const before = text.slice(0, m.index);
    const decoMatch = /((?:^[ \t]*@[^\n]*\n(?:[ \t]+[^\n]*\n)*)+)$/m.exec(before);
    const decoIndex = decoMatch ? m.index - decoMatch[1].length : m.index;
    const fn = pyFunctionAfter(text, decoIndex);
    if (!fn) continue;
    const { inputs } = pyParamNames(fn.params);
    const methods = new Set<string>();
    if (/@require_POST\b/.test(fn.decorators)) methods.add("POST");
    if (/@require_GET\b/.test(fn.decorators)) methods.add("GET");
    const hm = /@(?:require_http_methods|api_view)\s*\(\s*\[([^\]]*)\]/.exec(fn.decorators);
    if (hm) for (const x of hm[1].matchAll(/['"](\w+)['"]/g)) methods.add(x[1].toUpperCase());
    for (const x of fn.text.matchAll(/request\.method\s*==\s*['"](\w+)['"]/g)) methods.add(x[1].toUpperCase());
    if (!methods.size) methods.add("GET");
    const route = ctx.djangoRoutes?.[fn.name] ?? `view ${fn.name} (route defined in urls.py)`;
    routes.push({
      framework: "django",
      lang: "py",
      methods: [...methods],
      path: route,
      line: lineAt(text, decoIndex),
      body: fn.text,
      bodyOffset: fn.defIndex,
      guards: fn.decorators,
      inputParams: inputs,
      pathParams: inputs.filter((p) => /(?:^|_)(?:pk|id|uuid|slug)$/i.test(p)),
    });
    re.lastIndex = fn.defIndex + 1;
  }
  return routes;
}

/** Collect Django `path("x/<int:pk>/", views.detail)` mappings from a urls.py file. */
export function collectDjangoRoutes(text: string, into: Record<string, string> = {}): Record<string, string> {
  const re = /\b(?:re_)?path\s*\(\s*r?(['"])([^'"]*)\1\s*,\s*([\w.]+)/g;
  for (const m of text.matchAll(re)) {
    const view = m[3].split(".").pop() as string;
    if (view === "include") continue;
    into[view] = `/${m[2].replace(/^\^|\$$/g, "")}`.replace(/\/+/g, "/");
  }
  return into;
}

export function extractRoutes(text: string, file: string, ctx: ProjectContext = {}): RouteHandler[] {
  if (/\.py$/i.test(file)) {
    const fw = detectPyFramework(text);
    if (fw === "fastapi" || fw === "flask") return extractPyDecorated(text, fw);
    if (fw === "django" && !/(?:^|[/\\])urls\.py$/i.test(file)) return extractDjango(text, ctx);
    return [];
  }
  if (!/\.(?:[cm]?[jt]sx?)$/i.test(file)) return [];
  const next = extractNextApp(text, file);
  if (next.length) return next;
  const pages = extractNextPages(text, file);
  if (pages.length) return pages;
  return extractExpress(text);
}

// ---------------------------------------------------------------------------
// Taint: names bound to user input inside a handler
// ---------------------------------------------------------------------------

const JS_SOURCE =
  /\b(?:req|request|ctx|c)\s*\.\s*(?:query|body|params|cookies|headers)\b|\bctx\.request\.(?:body|query)\b|\bsearchParams\s*\.\s*get\s*\(|\b(?:req|request)\s*\.\s*(?:json|formData|text)\s*\(\s*\)|\bc\.req\.(?:query|param|json)\s*\(|\b(?:await\s+)?params\b/;

const PY_SOURCE =
  /\brequest\s*\.\s*(?:args|form|json|get_json|values|files|GET|POST|data|query_params|path_params|body|cookies|headers)\b/;

const ID_LIKE = /(?:^|_|[a-z])(?:id|Id|ID|pk|uuid)$|^id$/;
/** Right-hand sides that fetch records: their result is stored data, not request input. */
const LOOKUP_RHS =
  /\b(?:get_object_or_404|findById|findByPk|findOne|findUnique|findFirst|findMany|find_one|get_or_404|first_or_404)\s*\(|\.(?:query|filter|filter_by|objects|first|one|scalar|scalars|get|all)\s*\(|\bprisma\.|\bdb\.|\bsession\.(?:get|execute|query)\s*\(/;

/** Identifiers that hold user input within a handler body (one hop + one transitive hop). */
export function taintedNames(route: RouteHandler): Set<string> {
  const names = new Set<string>(route.inputParams);
  if (!route.body) return names;
  const body = route.body;
  const src = route.lang === "js" ? JS_SOURCE : PY_SOURCE;
  // Id-like path params select records; they do not carry attacker-chosen URLs or paths.
  for (const p of route.pathParams) if (!ID_LIKE.test(p)) names.add(p);
  for (const p of [...names]) if (ID_LIKE.test(p)) names.delete(p);
  for (let pass = 0; pass < 3; pass++) {
    if (route.lang === "js") {
      for (const m of body.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*([^;\n]+)/g)) {
        if (src.test(m[2]) || (!LOOKUP_RHS.test(m[2]) && [...names].some((n) => wordIn(n, m[2])))) names.add(m[1]);
      }
      for (const m of body.matchAll(/\b(?:const|let|var)\s*\{([^}]*)\}\s*(?::[^=]+)?=\s*([^;\n]+)/g)) {
        if (src.test(m[2]) || [...names].some((n) => wordIn(n, m[2]))) {
          for (const part of m[1].split(",")) {
            const n = part.split(":").pop()?.split("=")[0].trim();
            if (n && /^[A-Za-z_$][\w$]*$/.test(n)) names.add(n);
          }
        }
      }
    } else {
      for (const m of body.matchAll(/^[ \t]*([A-Za-z_]\w*)\s*(?::[^=\n]+)?=(?!=)\s*([^\n]+)/gm)) {
        if (/,\s*$/.test(m[2])) continue; // keyword argument inside a call, not an assignment
        if (src.test(m[2]) || (!LOOKUP_RHS.test(m[2]) && [...names].some((n) => wordIn(n, m[2])))) names.add(m[1]);
      }
    }
  }
  return names;
}

/** Name of the request parameter read right after a source expression: req.query.next, request.args.get("next"), searchParams.get("next"). */
function paramAfterSource(rest: string): string | null {
  const m =
    /^\s*\[\s*['"]([\w.-]{1,60})['"]\s*\]/.exec(rest) ??
    /^\s*\.\s*(?:get|getlist|getAll|get_all)\s*\(\s*['"]([\w.-]{1,60})['"]/.exec(rest) ??
    /^\s*['"]([\w.-]{1,60})['"]/.exec(rest) ?? // source pattern ended at "(" (searchParams.get( / c.req.query( )
    /^\s*\??\.\s*([A-Za-z_$][\w$]*)(?![\w$])(?!\s*\()/.exec(rest);
  return m ? m[1] : null;
}

/** Request parameter a tainted local name was read from, when the handler shows it. */
function paramForName(route: RouteHandler, name: string): string | null {
  const body = route.body as string;
  const src = route.lang === "js" ? JS_SOURCE : PY_SOURCE;
  const id = escapeRe(name);
  if (route.lang === "js") {
    // const { next } = req.query   /   const { next: target } = req.query
    for (const m of body.matchAll(/\b(?:const|let|var)\s*\{([^}]*)\}\s*(?::[^=]+)?=\s*([^;\n]+)/g)) {
      if (!src.test(m[2])) continue;
      for (const part of m[1].split(",")) {
        const [key, alias] = part.split("=")[0].split(":").map((x) => x.trim());
        if ((alias ?? key) === name && /^[A-Za-z_$][\w$]*$/.test(key)) return key;
      }
    }
  }
  const assign =
    route.lang === "js"
      ? new RegExp(`\\b(?:const|let|var)\\s+${id}\\s*(?::[^=]+)?=\\s*([^;\\n]+)`)
      : new RegExp(`^[ \\t]*${id}\\s*(?::[^=\\n]+)?=(?!=)\\s*([^\\n]+)`, "m");
  const am = assign.exec(body);
  if (am) {
    const sm = src.exec(am[1]);
    if (sm) return paramAfterSource(am[1].slice(sm.index + sm[0].length));
    return null;
  }
  // A declared handler input (FastAPI/Flask/Django argument, Next.js route param) is the parameter itself.
  return route.inputParams.includes(name) || route.pathParams.includes(name) ? name : null;
}

function argIsTainted(rawArg: string, route: RouteHandler, tainted: Set<string>): { via: string; param: string | null } | null {
  const src = route.lang === "js" ? JS_SOURCE : PY_SOURCE;
  // Python keyword argument names (url=..., path=...) are not values.
  const arg = route.lang === "py" ? rawArg.replace(/^\s*[A-Za-z_]\w*\s*=(?!=)/, "") : rawArg;
  let via: string | null = null;
  let param: string | null = null;
  let at = -1;
  const sm = src.exec(arg);
  if (sm) {
    via = sm[0].replace(/\s+/g, "");
    at = sm.index;
    param = paramAfterSource(arg.slice(sm.index + sm[0].length));
  } else {
    for (const n of tainted) {
      const m = new RegExp(`(?<![\\w$.])${escapeRe(n)}(?![\\w$])`).exec(arg);
      if (m) {
        via = n;
        at = m.index;
        param = paramForName(route, n);
        break;
      }
    }
  }
  if (!via) return null;
  // Input only in the query string, or after a fixed scheme+host / configured base,
  // cannot change where the request or redirect goes.
  const before = arg.slice(0, at);
  if (before.includes("?")) return null;
  if (/^\s*(?:f|rf|fr)?[`'"]https?:\/\/[^/$`'"{]+\//i.test(before)) return null;
  if (/^\s*(?:f|rf|fr)?[`'"](?:\$\{|\{)\s*(?:settings|config|conf|process\.env|env|[A-Z][A-Z0-9_]{2,})\b/.test(before)) return null;
  return { via, param };
}

interface SinkHit {
  index: number;
  arg: string;
  /** Expression or local name the input reaches the sink through (for the message). */
  via: string;
  /** Request parameter name when the handler shows it; never a guess. */
  param: string | null;
}

/** How a finding message names the input: the parameter when known, otherwise the expression. */
function inputLabel(hit: SinkHit): string {
  return safeIdent(hit.param ?? hit.via);
}

function findSinks(route: RouteHandler, sink: RegExp, tainted: Set<string>, firstArgOnly = true): SinkHit[] {
  const hits: SinkHit[] = [];
  const body = route.body as string;
  sink.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = sink.exec(body))) {
    const open = m.index + m[0].length - 1;
    if (body[open] !== "(") continue;
    const args = callArgs(body, open, route.lang);
    const list = splitArgs(args, route.lang);
    const candidates = firstArgOnly ? [list[0] ?? ""] : list;
    for (const target of candidates) {
      const t = argIsTainted(target, route, tainted);
      if (t) {
        hits.push({ index: m.index, arg: target, via: t.via, param: t.param });
        break;
      }
    }
  }
  return hits;
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

export interface ProofRuleMeta {
  id: string;
  cls: ProofHint["class"];
  title: string;
  cwe: string;
}

export const PROOF_RULES: Record<ProofHint["class"], ProofRuleMeta> = {
  bola: { id: "ABSEC-BOLA-001", cls: "bola", title: "Id-addressed route without ownership or tenant check", cwe: "CWE-639" },
  mass_assignment: { id: "ABSEC-MASS-001", cls: "mass_assignment", title: "Request body written to a model without a field allowlist", cwe: "CWE-915" },
  ssrf: { id: "ABSEC-SSRF-001", cls: "ssrf", title: "Outbound request to a user-controlled URL", cwe: "CWE-918" },
  open_redirect: { id: "ABSEC-REDIR-001", cls: "open_redirect", title: "Redirect to a user-controlled location", cwe: "CWE-601" },
  path_traversal: { id: "ABSEC-PATH-001", cls: "path_traversal", title: "File system access with a user-controlled path", cwe: "CWE-22" },
  missing_auth: { id: "ABSEC-AUTH-001", cls: "missing_auth", title: "Write route without visible authentication", cwe: "CWE-306" },
};

function safeIdent(s: string): string {
  return s.replace(/[^\w.$-]/g, "").slice(0, 40);
}

export function routeLabel(route: RouteHandler): string {
  const methods = route.methods.join("|");
  const path = (redactSnippet(route.path) ?? "").replace(/[?#].*$/, "").slice(0, 200);
  return `${methods} ${path}`;
}

function planRequest(cls: ProofHint["class"], route: string, param?: string): string {
  const p = param ? ` (parameter "${safeIdent(param)}")` : "";
  switch (cls) {
    case "bola":
      return `Test ${route} for broken object level authorization (BOLA/IDOR): as one user, request objects owned by another user or tenant by changing the identifier${p}, and confirm whether their data is returned or changed.`;
    case "mass_assignment":
      return `Test ${route} for mass assignment: send the normal request body plus privileged fields such as role, isAdmin, ownerId, tenantId, plan or credits, and confirm whether the server stores them.`;
    case "ssrf":
      return `Test ${route} for server-side request forgery (SSRF): put an internal or out-of-band callback URL in the user-controlled URL input${p} and confirm whether the server fetches it.`;
    case "open_redirect":
      return `Test ${route} for open redirect: put an absolute external URL in the redirect input${p} and confirm whether the response redirects off-site.`;
    case "path_traversal":
      return `Test ${route} for path traversal: put ../ sequences in the file or path input${p} and confirm whether files outside the intended directory are read or written.`;
    case "missing_auth":
      return `Test ${route} for missing authentication: call the write operation without a session or token and confirm whether it succeeds.`;
  }
}

function makeFinding(
  cls: ProofHint["class"],
  route: RouteHandler,
  file: string,
  line: number,
  severity: Severity,
  message: string,
  fix: string,
  snippet: string | undefined,
  param?: string,
): Finding {
  const meta = PROOF_RULES[cls];
  const label = routeLabel(route);
  return {
    ruleId: meta.id,
    pack: "proof-candidates",
    engine: "absec",
    title: meta.title,
    message: `Suspected, not confirmed: ${message}`,
    severity,
    cwe: meta.cwe,
    file,
    line,
    snippet: redactSnippet(snippet),
    fix,
    proof: {
      needs_runtime_proof: true,
      class: cls,
      route: label,
      plan_scan_request: planRequest(cls, label, param),
    },
  };
}

const OWNERSHIP_JS =
  /\b(?:userId|user_id|ownerId|owner_id|ownedBy|createdBy|authorId|tenantId|tenant_id|orgId|organizationId|workspaceId|accountId|teamId)\b|\b(?:req|request|ctx)\.(?:user|auth|session)\.(?:id|sub|userId|tenantId|orgId)\b|\bsession\.user\.id\b|\bcurrentUser\.id\b|\buser\.id\s*[!=]==?|\b(?:authorize|can|cannot|ability|checkAccess|canAccess|assertOwner|checkOwnership|ensureOwner|isOwner|enforce|permit|policy)\s*\(|\bForbidden\b|\b403\b/;

const OWNERSHIP_PY =
  /\b(?:user|owner|created_by|author|tenant|organization|org|account|team)(?:_id)?\s*=\s*(?:request\.user|current_user|user)\b|\b(?:user_id|owner_id|tenant_id|org_id|organization_id|account_id|workspace_id|team_id)\b|\brequest\.user\.(?:id|pk)\b|\bcurrent_user\.id\b|\bcheck_object_permissions\b|\bhas_object_permission\b|\b(?:authorize|ensure_owner|check_owner|require_owner|can_access|has_permission|is_owner)\s*\(|\bPermissionDenied\b|\bstatus_code\s*=\s*403\b|\babort\(\s*403\b|HTTP_403|\bForbidden\b/;

const LOOKUP_JS =
  /\b(?:findById|findByPk|findOne|findOneBy|findUnique|findUniqueOrThrow|findFirst|findFirstOrThrow|findByIdAndUpdate|findByIdAndDelete|findOneAndUpdate|findOneAndDelete|getById|deleteOne|updateOne|destroy|delete|update|upsert|doc|get|select|from|query|execute|where)\s*\(|\bsql\s*`|\.\s*(?:findMany|find)\s*\(\s*\{/;

const LOOKUP_PY =
  /\bget_object_or_404\s*\(|\.objects\s*\.|\bsession\.(?:get|query|execute|delete)\s*\(|\bdb\.(?:get|query|execute|delete)\s*\(|\.query\s*\(|\.get_or_404\s*\(|\.find_one\s*\(|\.execute\s*\(|\bselect\s*\(|\.filter(?:_by)?\s*\(|\.get\s*\(\s*\w*(?:id|pk)\b/;

const PRINCIPAL =
  /\b(?:current_?user|currentUser|request\.user|req\.user|ctx\.state\.user|session\.user|session|user|principal|identity|claims|auth|me|viewer|org_user_ids|org_ids|orgUserIds|tenant|tenant_id|tenantId|org|org_id|orgId|organization|organization_id|workspace|account)\b/;

const OWNERSHIP_HELPER =
  /\b\w*(?:_for_(?:org|user|owner|tenant|team|workspace|account)|For(?:Org|User|Owner|Tenant|Team|Workspace|Account)|org_?context|OrgContext|check_\w*(?:role|access|perm)\w*|check\w*(?:Role|Access|Perm)\w*|require_\w*(?:role|access|perm|owner)\w*|require\w*(?:Role|Access|Perm|Owner)\w*|has_?access|hasAccess|can_?access)\s*\(/;

/** A call that receives both the id and the caller (e.g. load_note(db, note_id, current_user)). */
function scopedHelperCall(body: string, idParam: string): boolean {
  const idRe = new RegExp(`(?<![\\w$])${escapeRe(idParam)}(?![\\w$])`);
  for (const m of body.matchAll(/\b[A-Za-z_$][\w$.]*\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g)) {
    if (idRe.test(m[1]) && PRINCIPAL.test(m[1].replace(idRe, ""))) return true;
  }
  return false;
}

const ADMIN_GUARD = /\b\w*(?:admin|Admin|ADMIN|superuser|Superuser|is_staff|staff_member|isStaff)\w*\b/;

function ruleBola(route: RouteHandler, file: string, out: Finding[]) {
  if (!route.body || !route.pathParams.length) return;
  const write = route.methods.some((m) => WRITE.has(m));
  const idParam =
    route.pathParams.find((p) => /(?:^|_|[a-z])(?:id|Id|ID|pk|uuid|number|no)$/.test(p) || p === "id") ??
    (write ? route.pathParams.find((p) => /(?:^|_|[a-z])(?:slug|key)$/i.test(p)) : undefined) ??
    null;
  if (!idParam) return;
  // Admin-only routes and public resources are out of scope for object ownership.
  if (ADMIN_GUARD.test(route.guards)) return;
  if (/(?:^|[/\\_-])public(?:[/\\_.-]|$)/i.test(route.path) || /(?:^|[/\\])public[_-]/i.test(file)) return;
  const body = route.body;
  // req.params.id / params.id / { id } all count as using the id.
  if (!new RegExp(`(?<![\\w$])${escapeRe(idParam)}(?![\\w$])`).test(body)) return;
  const lookup = route.lang === "js" ? LOOKUP_JS : LOOKUP_PY;
  const lm = lookup.exec(body);
  if (!lm) return;
  const ownership = route.lang === "js" ? OWNERSHIP_JS : OWNERSHIP_PY;
  // The id parameter itself (e.g. ":userId") is not evidence of an ownership check.
  const masked = body.replace(new RegExp(`(?<![\\w$])${escapeRe(idParam)}(?![\\w$])`, "g"), "__absec_id__");
  if (ownership.test(masked) || OWNERSHIP_HELPER.test(body) || scopedHelperCall(body, idParam)) return;
  if (OWNERSHIP_HELPER.test(route.guards)) return;
  const idx = route.bodyOffset + lm.index;
  out.push(
    makeFinding(
      "bola",
      route,
      file,
      0, // filled by caller
      write ? "high" : "medium",
      `${routeLabel(route)} ${write ? "loads or changes" : "loads"} a record by "${safeIdent(idParam)}" with no visible ownership, tenant or permission check in the handler.`,
      "Scope the lookup to the caller (for example WHERE id = ? AND owner_id = current user, or tenant id) or call an authorization policy before returning or changing the object. If the check lives in shared middleware, suppress with absec-ignore: ABSEC-BOLA-001.",
      body.slice(lm.index, lm.index + 120).split("\n")[0],
      idParam,
    ),
  );
  out[out.length - 1].line = lineAtOffset(idx);
}

// lineAtOffset is rebound per file by analyzeRoutes.
let lineAtOffset: (i: number) => number = () => 1;

const PRIVILEGED_FIELDS =
  /\b(?:role|roles|is_?admin|isAdmin|is_?staff|isStaff|is_superuser|isSuperuser|permissions|scopes?|plan|tier|credits?|balance|is_?verified|isVerified|email_?verified|emailVerified|owner_?[iI]d|tenant_?[iI]d|org(?:anization)?_?[iI]d|account_?[iI]d|price|discount|approved|is_?active)\b/;

/** Field names that a caller should never set on their own record. */
const PRIVILEGED_FIELD_NAME =
  /role|admin|superuser|staff|permission|scope|plan|tier|credit|balance|verified|owner|tenant|org_?id|orgId|organization|account_?id|accountId|price|discount|approved|quota|is_active|isActive/i;

function ruleMassAssignment(route: RouteHandler, file: string, out: Finding[]) {
  if (!route.body || !route.methods.some((m) => WRITE.has(m) || m === "ANY")) return;
  const body = route.body;
  let hit: { index: number; text: string } | null = null;
  let validated = false;
  let schemaNames: string[] = [];
  if (route.lang === "js") {
    const bodyVars = new Set<string>(["req.body", "request.body", "ctx.request.body"]);
    for (const m of body.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:await\s+)?(?:(?:req|request)\.(?:body\b|json\s*\(\s*\))|ctx\.request\.body\b|c\.req\.json\s*\(\s*\))/g)) {
      bodyVars.add(m[1]);
    }
    const parsedVars = new Set<string>();
    for (const m of body.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?([\w$]+)\.(?:parse|parseAsync)\s*\(/g)) {
      parsedVars.add(m[1]);
      schemaNames.push(m[2]);
    }
    const alt = [...bodyVars, ...parsedVars].map(escapeRe).join("|");
    const sink = new RegExp(
      [
        `\\.(?:create|insert|insertOne|insertMany|save|build|upsert|update|updateOne|updateMany|set|merge|assign)\\s*\\(\\s*(?:\\{\\s*data\\s*:\\s*)?(?:${alt})\\s*[,)}]`,
        `\\.(?:update|upsert|create)\\s*\\(\\s*\\{[\\s\\S]{0,240}?\\bdata\\s*:\\s*(?:${alt})(?![\\w$.])`,
        `\\.(?:findByIdAndUpdate|findOneAndUpdate|updateOne|updateMany|update)\\s*\\([^,]+,\\s*(?:\\{\\s*\\$set\\s*:\\s*)?(?:${alt})\\s*[,)}]`,
        `Object\\.assign\\s*\\(\\s*[\\w$.]+\\s*,\\s*(?:${alt})\\s*\\)`,
        `\\{\\s*\\.\\.\\.(?:${alt})\\s*[,}]`,
        `\\bnew\\s+[A-Z][\\w$]*\\s*\\(\\s*(?:${alt})\\s*\\)`,
        `\\bdata\\s*:\\s*\\{\\s*\\.\\.\\.(?:${alt})\\b`,
      ].join("|"),
      "g",
    );
    const m = sink.exec(body);
    if (m) {
      hit = { index: m.index, text: m[0] };
      validated = [...parsedVars].some((v) => new RegExp(`(?<![\\w$.])${escapeRe(v)}(?![\\w$])`).test(m[0]));
    }
    if (hit && /\b(?:pick|omit|only|allowlist|allowedFields|whitelist)\s*\(/.test(body)) return;
  } else {
    const RAW_SRC = /\brequest\.(?:json|form|data|POST|values)\b|\brequest\.get_json\s*\(/;
    const rawVars = new Set<string>();
    const modelVars = new Set<string>();
    for (const m of body.matchAll(/^[ \t]*([A-Za-z_]\w*)\s*(?::[^=\n]+)?=(?!=)\s*([^\n]+)/gm)) {
      if (RAW_SRC.test(m[2])) rawVars.add(m[1]);
      else if (/\.(?:dict|model_dump)\s*\(/.test(m[2]) && !/\b(?:include|exclude)\s*=/.test(m[2])) modelVars.add(m[1]);
    }
    const kind = (expr: string): "raw" | "model" | null => {
      const e = expr.trim();
      if (RAW_SRC.test(e) || rawVars.has(e)) return "raw";
      if (/\b(?:include|exclude)\s*=/.test(e)) return null;
      if (/\.(?:dict|model_dump)\s*\(/.test(e) || modelVars.has(e)) return "model";
      return null;
    };
    for (const m of body.matchAll(/\*\*\s*([\w.]+(?:\s*\([^)]*\))?)/g)) {
      const k = kind(m[1]);
      if (k) {
        hit = { index: m.index ?? 0, text: m[0] };
        validated = k === "model";
        break;
      }
    }
    if (!hit) {
      const loop = /for\s+\w+\s*,\s*\w+\s+in\s+([\w.]+(?:\s*\([^)]*\))?)\.items\s*\(\s*\)\s*:[\s\S]{0,300}?\bsetattr\s*\(/.exec(body);
      const k = loop ? kind(loop[1]) : null;
      if (loop && k) {
        hit = { index: loop.index, text: loop[0].split("\n")[0] };
        validated = k === "model";
      }
    }
    if (!hit) {
      const m = /\.update\s*\(\s*request\.(?:json|form|data|POST)\b|\b\w+Serializer\s*\([^)]*\bdata\s*=\s*request\.data/.exec(body);
      if (m && (!/Serializer/.test(m[0]) || /fields\s*=\s*['"]__all__['"]/.test(fileTextForRules))) hit = { index: m.index, text: m[0] };
    }
    if (validated) {
      for (const m of route.guards.matchAll(/\b\w+\s*:\s*([A-Z]\w*)/g)) schemaNames.push(m[1]);
    }
  }
  if (!hit) {
    // Explicit field lists that still let the caller set privileged fields,
    // e.g. const fields = ["name", "role", "is_admin"] copied from req.body.
    const reqBody = route.lang === "js" ? /\b(?:req|request|ctx\.request)\.body\b|\.json\s*\(\s*\)/ : /\brequest\.(?:json|form|data|POST|get_json)\b|\bpayload\b|\bbody\b/;
    if (reqBody.test(body)) {
      for (const m of body.matchAll(/[[(]\s*(['"][\w-]+['"](?:\s*,\s*['"][\w-]+['"])+)\s*,?\s*[\])]/g)) {
        const names = [...m[1].matchAll(/['"]([\w-]+)['"]/g)].map((x) => x[1]);
        const priv = names.filter((n) => PRIVILEGED_FIELD_NAME.test(n));
        if (priv.length && priv.length < names.length) {
          hit = { index: m.index ?? 0, text: m[0] };
          const idx = route.bodyOffset + hit.index;
          const f = makeFinding(
            "mass_assignment",
            route,
            file,
            0,
            "high",
            `${routeLabel(route)} copies caller-supplied fields from an allowlist that includes privileged fields (${priv.slice(0, 4).map(safeIdent).join(", ")}).`,
            "Remove privileged fields from caller-editable allowlists; change roles, plans and tenant membership only through separate, authorised operations.",
            hit.text,
          );
          f.line = lineAtOffset(idx);
          out.push(f);
          return;
        }
      }
    }
    return;
  }
  let privileged: boolean;
  if (validated) {
    // Validated input is only risky if its schema (visible in this file) names a privileged field.
    const bodies = schemaNames.map((n) => schemaBody(fileTextForRules, n, route.lang)).filter((b): b is string => b !== null);
    if (!bodies.length) return;
    privileged = bodies.some((b) => PRIVILEGED_FIELDS.test(b));
    if (!privileged) return;
  } else {
    privileged = PRIVILEGED_FIELDS.test(fileTextForRules);
  }
  const idx = route.bodyOffset + hit.index;
  const f = makeFinding(
    "mass_assignment",
    route,
    file,
    0,
    privileged ? "high" : "medium",
    `${routeLabel(route)} writes the request body (or a model built from it) directly to storage${privileged ? "; the file references privileged fields such as role, admin, owner or tenant" : ""}.`,
    "Copy only the fields the caller may change (explicit allowlist or a dedicated input schema without role, isAdmin, ownerId, tenantId, plan, credits) and set server-owned fields on the server.",
    hit.text,
  );
  f.line = lineAtOffset(idx);
  out.push(f);
}

/** Source of a schema/model definition in the same file (pydantic/dataclass class or zod object). */
function schemaBody(text: string, name: string, lang: Lang): string | null {
  if (lang === "py") {
    const m = new RegExp(`^class\\s+${escapeRe(name)}\\b[^\\n]*:\\s*\\n`, "m").exec(text);
    if (!m) return null;
    const rest = text.slice(m.index + m[0].length);
    const end = rest.search(/^\S/m);
    return end < 0 ? rest : rest.slice(0, end);
  }
  const m = new RegExp(`\\b(?:const|let|var)\\s+${escapeRe(name)}\\s*=\\s*`).exec(text);
  if (!m) return null;
  const start = m.index + m[0].length;
  const open = text.slice(start).search(/[({]/);
  if (open < 0) return null;
  return text.slice(start, matchBracket(text, start + open, "js"));
}

const SSRF_SINK_JS =
  /\b(?:fetch|axios|got|ky|needle|undici\.request|superagent\.(?:get|post)|axios\.(?:get|post|put|patch|delete|head|request)|got\.(?:get|post)|https?\.(?:get|request))\s*\(/g;
const SSRF_SINK_PY =
  /\b(?:requests|httpx|session|client)\.(?:get|post|put|patch|delete|head|request)\s*\(|\b(?:urllib\.request\.)?urlopen\s*\(|\burllib3\.request\s*\(/g;
const SSRF_GUARD =
  /\b(?:allow_?list|allowList|allowlist|whitelist|ALLOWED_HOSTS|allowed_?hosts|allowedHosts|allowedDomains|isAllowedUrl|is_allowed_url|isSafeUrl|is_safe_url|validateUrl|validate_url|isPrivateIp|is_private|ipaddress|ssrf)\b|\.hostname\s*(?:===|!==|==|!=|in\b)|\.netloc\s*(?:==|!=|in\b|not in\b)|\bhost(?:name)?\s+(?:not\s+)?in\s+[A-Z_]+/;

function ruleSsrf(route: RouteHandler, file: string, out: Finding[], tainted: Set<string>) {
  if (!route.body || SSRF_GUARD.test(route.body)) return;
  const sink = route.lang === "js" ? SSRF_SINK_JS : SSRF_SINK_PY;
  // Only names/inputs that look like URLs or hosts, to avoid flagging fetch(`/api/${id}`).
  const urlish = new Set([...tainted].filter((n) => /url|uri|link|href|host|endpoint|target|callback|webhook|src|source|image|avatar|feed|proxy|redirect|domain|site|remote/i.test(n)));
  const hits = findSinks(route, sink, urlish);
  const direct = findSinks(route, sink, new Set()).filter((h) => /url|uri|link|host|endpoint|target|callback|webhook|src|feed|domain/i.test(h.arg));
  const hit = hits[0] ?? direct[0];
  if (!hit) return;
  // Relative URLs built on our own origin are not SSRF.
  if (/^\s*[`'"]\//.test(hit.arg)) return;
  const f = makeFinding(
    "ssrf",
    route,
    file,
    0,
    "high",
    `${routeLabel(route)} makes an outbound request whose URL comes from user input ("${inputLabel(hit)}") with no visible host allowlist.`,
    "Parse the URL, allow only https and an explicit host allowlist, resolve DNS and reject private, loopback and link-local addresses, and disable redirects to unvetted hosts.",
    route.body.slice(hit.index, hit.index + 120).split("\n")[0],
    hit.param ?? undefined,
  );
  f.line = lineAtOffset(route.bodyOffset + hit.index);
  out.push(f);
}

const REDIRECT_SINK_JS =
  /\b(?:res|reply|response|ctx)\.redirect\s*\(|\b(?:NextResponse|Response)\.redirect\s*\(|(?<![.\w])redirect\s*\(|\bc\.redirect\s*\(/g;
const REDIRECT_SINK_PY = /(?<![.\w])redirect\s*\(|\bRedirectResponse\s*\(|\bHttpResponseRedirect\s*\(|\bHttpResponsePermanentRedirect\s*\(/g;
const REDIRECT_GUARD =
  /\b(?:url_has_allowed_host_and_scheme|is_safe_url|isSafeRedirect|safeRedirect|isRelativeUrl|isLocalUrl|allowedRedirects?|allow_?list|allowlist|whitelist|ALLOWED_REDIRECT\w*)\b|\.startsWith\s*\(\s*['"]\/['"]\s*\)|\.startswith\s*\(\s*['"]\/['"]\s*\)|\.origin\s*(?:===|!==)|\.netloc\s*(?:==|!=|in\b)|\.hostname\s*(?:===|!==|==|!=|in\b)/;

function ruleRedirect(route: RouteHandler, file: string, out: Finding[], tainted: Set<string>) {
  if (!route.body || REDIRECT_GUARD.test(route.body)) return;
  const sink = route.lang === "js" ? REDIRECT_SINK_JS : REDIRECT_SINK_PY;
  // Express res.redirect(status, url): look at all args.
  const hits = findSinks(route, sink, tainted, false).filter((h) => !/^\s*[`'"]\/[^/]/.test(h.arg) || /\$\{|\+|\bf['"]/.test(h.arg));
  const hit = hits.find((h) => !/^\s*(?:url_for|reverse)\s*\(/.test(h.arg));
  if (!hit) return;
  const f = makeFinding(
    "open_redirect",
    route,
    file,
    0,
    "medium",
    `${routeLabel(route)} redirects to a location taken from user input ("${inputLabel(hit)}") with no visible same-site or allowlist check.`,
    "Redirect only to relative paths that start with a single '/' (reject '//' and '/\\'), or to an explicit allowlist of hosts.",
    route.body.slice(hit.index, hit.index + 120).split("\n")[0],
    hit.param ?? undefined,
  );
  f.line = lineAtOffset(route.bodyOffset + hit.index);
  out.push(f);
}

const PATH_SINK_JS =
  /\b(?:fs(?:\.promises)?|fsp|fse)\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|unlink|unlinkSync|rm|rmSync|readdir|stat|access|open)\s*\(|(?<![.\w])(?:readFile|writeFile|createReadStream|unlink)\s*\(|\b(?:res|reply)\.(?:sendFile|download|sendfile)\s*\(/g;
const PATH_SINK_PY =
  /(?<![.\w])open\s*\(|\bsend_file\s*\(|\bFileResponse\s*\(|\bos\.(?:remove|unlink|listdir|rmdir)\s*\(|\bshutil\.(?:rmtree|copy|copyfile|move)\s*\(|\bPath\s*\([^)]*\)\s*\.(?:read_text|read_bytes|write_text|write_bytes|unlink)\s*\(/g;
const PATH_GUARD =
  /\b(?:basename|secure_filename|safe_join|is_relative_to|commonpath|sanitize(?:Filename|_filename)?|isSafePath|is_safe_path)\b|\.startsWith\s*\(\s*(?:path\.resolve|resolve|root|base|dir|ROOT|BASE|UPLOAD)|\.startswith\s*\(\s*(?:os\.path\.(?:realpath|abspath)|root|base|ROOT|BASE|UPLOAD)|\.includes\s*\(\s*['"]\.\.['"]\s*\)|['"]\.\.['"]\s+in\b|\{\s*root\s*:/;

function rulePath(route: RouteHandler, file: string, out: Finding[], tainted: Set<string>) {
  if (!route.body || PATH_GUARD.test(route.body)) return;
  const sink = route.lang === "js" ? PATH_SINK_JS : PATH_SINK_PY;
  const hit = findSinks(route, sink, tainted)[0];
  if (!hit) return;
  const f = makeFinding(
    "path_traversal",
    route,
    file,
    0,
    "high",
    `${routeLabel(route)} reads, writes or serves a file whose path comes from user input ("${inputLabel(hit)}") with no visible containment check.`,
    "Resolve the final path and verify it stays inside the intended base directory (or use basename / secure_filename / an id-to-file lookup) before touching the file system.",
    route.body.slice(hit.index, hit.index + 120).split("\n")[0],
    hit.param ?? undefined,
  );
  f.line = lineAtOffset(route.bodyOffset + hit.index);
  out.push(f);
}

const PUBLIC_WRITE_PATH =
  /(?:^|\/|_|-)(?:login|logout|signin|sign-in|signup|sign-up|register|auth|oauth|sso|callback|webhooks?|hooks?|forgot|reset|password|verify|confirm|activate|token|refresh|session|sessions|health|healthz|ping|status|contact|subscribe|unsubscribe|newsletter|feedback|csp-report|report-uri|public|track|events?|telemetry|graphql)(?:$|\/|_|-|\.|\?)/i;

const AUTH_GUARD_JS =
  /\b(?:auth\w*|authenticate\w*|authorize\w*|requireAuth\w*|requireUser|requireLogin|requireSession|requireRole|requireAdmin|isAuthenticated|isAuth|isLoggedIn|ensureAuth\w*|ensureLoggedIn|loggedIn|protect\w*|verifyToken|verifyJwt|verifyJWT|verifySession|validateToken|checkJwt|checkAuth|jwtAuth|jwt|passport|guard\w*|withAuth|withSession|withApiAuth\w*|hasRole|checkRole|permit|admin\w*|session\w*|clerkMiddleware|requireAuth)\b/i;

const AUTH_BODY_JS =
  /\b(?:getServerSession|getSession|getToken|auth|currentUser|getCurrentUser|getUser|requireUser|requireAuth|verifyToken|validateSession|getAuth|withAuth)\s*\(|\bjwt\.verify\s*\(|\bsupabase\.auth\.getUser\b|\b(?:req|request|ctx)\.(?:user|auth|session)\b|\bsession\.user\b|\breq\.isAuthenticated\b|\bheaders\.(?:get\s*\(\s*['"]authorization|authorization)\b|\bauthorization\b|\b401\b|\bUnauthorized\b|cookies\(\)\.get\(/i;

const AUTH_FILE_JS =
  /\.use\s*\(\s*(?:['"`][^'"`]*['"`]\s*,\s*)?(?:[\w$.]*(?:auth|Auth|jwt|Jwt|JWT|passport|session|Session|protect|guard|Guard|verify|requireUser|clerk)[\w$.]*)/;

const AUTH_GUARD_PY =
  /@(?:\w+\.)?(?:login_required|jwt_required|auth_required|requires_auth|token_required|permission_required|permission_classes|user_passes_test|authenticated|admin_required|roles_required|roles_accepted|auth\.login_required|fresh_jwt_required|staff_member_required|superuser_required|require_auth\w*)|\bDepends\s*\(\s*(?:\w+\.)?\w*(?:auth|user|token|login|current|verify|admin|permission|scope|jwt|session|api_key|apikey|oauth2_scheme|security|org|tenant|member|principal|identity|claims|context|account)\w*|\bSecurity\s*\(/i;

const AUTH_BODY_PY =
  /\bcurrent_user\b|\brequest\.user\.is_authenticated\b|\bget_current_user\b|\bverify_(?:token|jwt|session)\s*\(|\bstatus_code\s*=\s*401\b|\babort\(\s*401\b|HTTP_401|\bNotAuthenticated\b|\bjwt\.decode\s*\(|\bAuthorization\b|\bget_jwt_identity\s*\(/;

const AUTH_FILE_PY =
  /(?:APIRouter|FastAPI)\s*\([^)]*dependencies\s*=|\.before_request\b|\bbefore_app_request\b|LoginRequiredMixin|\bDEFAULT_PERMISSION_CLASSES\b/;

function ruleMissingAuth(route: RouteHandler, file: string, out: Finding[], fileText: string, ctx: ProjectContext) {
  if (!route.body) return;
  const writes = route.methods.filter((m) => WRITE.has(m));
  if (!writes.length) return;
  if (PUBLIC_WRITE_PATH.test(route.path)) return;
  // Capability URLs (/{token}, /:signature) are public by design.
  if (route.pathParams.some((p) => /^(?:token|code|signature|sig|hash|secret|nonce|key)$/i.test(p))) return;
  // Files dedicated to public or authentication flows.
  if (/(?:^|[/\\])(?:public[\w-]*|[\w-]*(?:auth|login|logout|signup|register|session|oauth|sso|passkeys?|webauthn|webhooks?|callback)[\w-]*)\.(?:[cm]?[jt]sx?|py)$/i.test(file)) return;
  if (route.framework.startsWith("nextjs") && ctx.hasNextMiddleware) return;
  if (route.lang === "js") {
    if (AUTH_GUARD_JS.test(route.guards) || AUTH_BODY_JS.test(route.body) || AUTH_FILE_JS.test(fileText)) return;
  } else {
    if (AUTH_GUARD_PY.test(route.guards) || AUTH_BODY_PY.test(route.body) || AUTH_FILE_PY.test(fileText)) return;
    if (route.framework === "django" && /@api_view/.test(route.guards) && !/AllowAny/.test(route.guards)) {
      // DRF falls back to DEFAULT_PERMISSION_CLASSES from settings; unknown here.
      return;
    }
  }
  const f = makeFinding(
    "missing_auth",
    route,
    file,
    route.line,
    route.methods.includes("DELETE") ? "high" : "medium",
    `${routeLabel(route)} changes state and no authentication middleware, dependency, decorator or session check is visible for it in this file.`,
    "Require an authenticated principal for this route (middleware, FastAPI Depends, decorator or a session check at the top of the handler). If authentication is applied where the router is mounted, suppress with absec-ignore: ABSEC-AUTH-001.",
    route.guards ? `guards: ${route.guards}` : undefined,
  );
  out.push(f);
}

// Rules that need file-wide context read it from here (set per analyzeRoutes call).
let fileTextForRules = "";

export interface RouteAnalysis {
  routes: number;
  findings: Finding[];
}

/** Run all proof-candidate rules over one file. */
export function analyzeRoutes(text: string, file: string, ctx: ProjectContext = {}): RouteAnalysis {
  let routes: RouteHandler[];
  try {
    routes = extractRoutes(text, file, ctx);
  } catch {
    return { routes: 0, findings: [] };
  }
  if (!routes.length) return { routes: 0, findings: [] };
  // Precompute line starts once for fast offset -> line lookups.
  const starts: number[] = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  lineAtOffset = (off: number) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= off) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
  fileTextForRules = text;
  const findings: Finding[] = [];
  for (const route of routes) {
    const tainted = taintedNames(route);
    ruleBola(route, file, findings);
    ruleMassAssignment(route, file, findings);
    ruleSsrf(route, file, findings, tainted);
    ruleRedirect(route, file, findings, tainted);
    rulePath(route, file, findings, tainted);
    ruleMissingAuth(route, file, findings, text, ctx);
  }
  fileTextForRules = "";
  // One finding per rule per route label + line.
  const seen = new Set<string>();
  return {
    routes: routes.length,
    findings: findings.filter((f) => {
      const k = `${f.ruleId}|${f.proof?.route}|${f.line}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    }),
  };
}
