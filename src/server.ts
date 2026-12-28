import express, { type NextFunction, type Request, type Response } from "express";
import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { call, identity, tracker } from "./grpc.js";
import { refreshKeys, verifyToken, type Auth } from "./keys.js";

// ---------- small helpers ----------

// gRPC error codes -> HTTP status codes
const HTTP_STATUS: Record<number, number> = {
  3: 400, // invalid argument
  4: 504, // deadline exceeded
  5: 404, // not found
  6: 409, // already exists
  7: 403, // permission denied
  8: 429, // resource exhausted
  9: 409, // failed precondition
  12: 501, // unimplemented
  14: 503, // unavailable
  16: 401, // unauthenticated
};

class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

function toHttp(err: any): { status: number; message: string } {
  if (err instanceof HttpError) return { status: err.status, message: err.message };
  if (err instanceof z.ZodError) {
    return { status: 400, message: err.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ") };
  }
  const status = HTTP_STATUS[err?.code as number];
  if (status && status < 500) return { status, message: err.details || "Request failed" };
  if (status) {
    console.error("upstream problem:", err?.details); // the detail stays in our log
    return { status, message: "A service is not available right now. Please try again in a moment." };
  }
  console.error("unexpected error", err); // never show internals to the caller
  return { status: 500, message: "Internal error" };
}

const strip = (v: string | undefined, prefix: string) => (v && v.startsWith(prefix) ? v.slice(prefix.length) : v ?? "");
const iso = (t: any) => (t?.seconds ? new Date(Number(t.seconds) * 1000).toISOString() : undefined);

const person = (m: any) => (m ? { id: m.id, name: m.full_name, avatar_url: m.avatar_url || undefined } : undefined);

const taskView = (t: any) => ({
  key: t.task_key,
  title: t.title,
  description: t.description || undefined,
  acceptance_criteria: t.acceptance_criteria || undefined,
  state: strip(t.state, "TASK_STATE_"),
  priority: strip(t.priority, "PRIORITY_"),
  type: strip(t.type, "TASK_TYPE_"),
  assignee: t.assignee_id ? { ...person(t.assignee), id: t.assignee_id } : null,
  reviewer: t.reviewer_id ? { ...person(t.reviewer), id: t.reviewer_id } : null,
  due_date: iso(t.due_date)?.slice(0, 10),
  created_at: iso(t.created_at),
  updated_at: iso(t.updated_at),
});

const projectView = (p: any) => ({
  key: p.key,
  name: p.name,
  description: p.description || undefined,
  status: p.status,
  repo: p.github_repo || undefined,
  lead: p.lead_member_id ? { ...person(p.lead), id: p.lead_member_id } : null,
});

const STATES = ["BACKLOG", "TODO", "IN_PROGRESS", "IN_REVIEW", "BLOCKED", "DONE", "CANCELLED"] as const;
const PRIORITIES = ["URGENT", "HIGH", "MEDIUM", "LOW"] as const;
const TYPES = ["FEATURE", "BUG", "CHORE", "DOCS"] as const;
const TASK_KEY = z.string().regex(/^[A-Z]{2,10}-[0-9]+$/, "must look like CHK-142");
const PROJECT_KEY = z.string().regex(/^[A-Z]{2,10}$/, "must look like CHK");

// Turn "a request handler that may throw" into one that always answers.
const h =
  (fn: (req: Request, res: Response) => Promise<unknown>) => (req: Request, res: Response) => {
    fn(req, res).catch((err) => {
      const { status, message } = toHttp(err);
      res.status(status).json({ error: message, correlation_id: res.locals.cid });
    });
  };

// ---------- the app ----------

const app = express();
app.disable("x-powered-by");
app.use((req, res, next) =>
  req.path.startsWith("/webhooks/") ? next() : express.json({ limit: "100kb" })(req, res, next)
);

// 1. Every request gets a correlation id and a log line.
app.use((req, res, next) => {
  const cid = req.header("x-correlation-id") || randomUUID();
  res.locals.cid = cid;
  res.setHeader("x-correlation-id", cid);
  const started = Date.now();
  res.on("finish", () => console.log(`[${cid}] ${req.method} ${req.path} -> ${res.statusCode} (${Date.now() - started}ms)`));
  next();
});

// What we send along to the services: the user's token and the same correlation id.
const meta = (res: Response, auth?: Auth) => ({
  "x-correlation-id": res.locals.cid as string,
  ...(auth ? { authorization: `Bearer ${auth.token}` } : {}),
});

// 2. Routes that need a signed-in user come after this.
async function requireAuth(req: Request, res: Response, next: NextFunction) {
  const header = req.header("authorization") ?? "";
  const token = header.toLowerCase().startsWith("bearer ") ? header.slice(7).trim() : "";
  const auth = token ? await verifyToken(token) : null;
  if (!auth) {
    res.status(401).json({ error: "Sign in required", correlation_id: res.locals.cid });
    return;
  }
  res.locals.auth = auth;
  next();
}
const who = (res: Response) => res.locals.auth as Auth;

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

// ---------- login routes (no token needed) ----------

const tokenReply = (p: any) => ({
  access_token: p.access_token,
  refresh_token: p.refresh_token,
  expires_at: iso(p.access_expires_at),
  member: {
    id: p.member.id,
    email: p.member.email,
    name: p.member.full_name,
    avatar_url: p.member.avatar_url || undefined,
    is_admin: (p.member.roles ?? []).includes("ROLE_ADMIN"),
  },
});

app.post("/api/auth/register", h(async (req, res) => {
  const b = z.object({ email: z.string().email(), password: z.string().min(8).max(72), full_name: z.string().min(1).max(150) }).parse(req.body);
  await call(identity, "RegisterWithEmail", b, meta(res));
  res.status(202).json({ message: "Check your email for a verification code." });
}));

app.post("/api/auth/verify", h(async (req, res) => {
  const b = z.object({ email: z.string().email(), otp: z.string().regex(/^[0-9]{6}$/) }).parse(req.body);
  res.json(tokenReply(await call(identity, "VerifyOtp", b, meta(res))));
}));

app.post("/api/auth/login", h(async (req, res) => {
  const b = z.object({ email: z.string().email(), password: z.string().min(1).max(200) }).parse(req.body);
  res.json(tokenReply(await call(identity, "LoginWithPassword", b, meta(res))));
}));

app.post("/api/auth/refresh", h(async (req, res) => {
  const b = z.object({ refresh_token: z.string().min(1) }).parse(req.body);
  res.json(tokenReply(await call(identity, "RefreshToken", b, meta(res))));
}));

app.post("/api/auth/logout", h(async (req, res) => {
  const b = z.object({ refresh_token: z.string().min(1) }).parse(req.body);
  await call(identity, "Logout", b, meta(res));
  res.status(204).end();
}));

// ---------- GitHub webhooks (no user token: GitHub proves itself with a signature) ----------

const WEBHOOK_SECRET = process.env.GITHUB_WEBHOOK_SECRET ?? "";
const PIPELINE_SECRET = process.env.PIPELINE_SECRET ?? "";
const CI_WORKFLOW = process.env.CI_WORKFLOW_NAME ?? "CI";
const AGENT_LOGIN = (process.env.AGENT_REVIEW_LOGIN ?? "github-actions[bot]").toLowerCase();
const NOTES_MARKER = /<!--\s*forge-notes:(\d{1,4})\s*-->/;
const CI_RESULT: Record<string, string> = {
  success: "CI_CONCLUSION_PASSED",
  failure: "CI_CONCLUSION_FAILED",
  timed_out: "CI_CONCLUSION_FAILED",
  cancelled: "CI_CONCLUSION_CANCELLED",
};

// Did GitHub really send this? Recompute the signature over the exact bytes we received.
function validSignature(raw: Buffer, header: string | undefined): boolean {
  if (!WEBHOOK_SECRET || !header?.startsWith("sha256=")) return false; // no secret set: reject everything
  const expected = createHmac("sha256", WEBHOOK_SECRET).update(raw).digest();
  const given = Buffer.from(header.slice(7), "hex");
  return given.length === expected.length && timingSafeEqual(given, expected);
}

// Finds CHK-142 in a branch name like chk-142-fix-login, or in a PR title.
function firstKey(...texts: (string | undefined)[]): string | null {
  for (const t of texts) {
    const m = (t ?? "").match(/(?<![A-Za-z0-9])([A-Za-z]{2,10})-([0-9]{1,9})(?![A-Za-z0-9])/);
    if (m) return `${m[1].toUpperCase()}-${Number(m[2])}`;
  }
  return null;
}

// A short-lived token for the github-bot, kept until shortly before it expires.
let pipe: { token: string; expiresAt: number } | null = null;
async function pipelineToken(cid: string): Promise<string> {
  if (pipe && pipe.expiresAt > Date.now() + 30_000) return pipe.token;
  const r: any = await call(identity, "IssuePipelineToken", {}, {
    "x-pipeline-secret": PIPELINE_SECRET,
    "x-correlation-id": cid,
  });
  pipe = { token: r.access_token, expiresAt: Number(r.expires_at.seconds) * 1000 };
  return pipe.token;
}

app.post("/webhooks/github", express.raw({ type: "application/json", limit: "1mb" }), h(async (req, res) => {
  const raw = req.body as Buffer;
  if (!Buffer.isBuffer(raw) || !validSignature(raw, req.header("x-hub-signature-256"))) {
    res.status(401).json({ error: "Invalid signature" });
    return;
  }
  const event = req.header("x-github-event") ?? "";
  const p = JSON.parse(raw.toString("utf8"));
  const cid = res.locals.cid as string;
  const toTracker = async (method: string, request: object) =>
    (await call<any>(tracker, method, request, {
      authorization: `Bearer ${await pipelineToken(cid)}`,
      "x-correlation-id": cid,
    })).recorded === true;
  const repo = p.repository?.full_name as string | undefined;

  if (event === "ping") {
    res.json({ pong: true });
    return;
  }

  // A pull request was opened, retitled or updated: link it to its task.
  if (event === "pull_request" && repo &&
      ["opened", "reopened", "edited", "synchronize", "ready_for_review"].includes(p.action)) {
    const pr = p.pull_request;
    const recorded = await toTracker("RecordPullRequest", {
      repo, pr_number: pr.number, url: pr.html_url, title: pr.title ?? "", branch: pr.head?.ref ?? "",
    });
    res.json({ event, recorded });
    return;
  }

  // The CI workflow finished.
  if (event === "workflow_run" && repo && p.action === "completed" && p.workflow_run?.name === CI_WORKFLOW) {
    const run = p.workflow_run;
    const conclusion = CI_RESULT[run.conclusion];
    const key = firstKey(run.head_branch);
    const prNumber = run.pull_requests?.[0]?.number;
    if (conclusion && key && prNumber) {
      const recorded = await toTracker("RecordCiResult", {
        task_key: key, repo, pr_number: prNumber, conclusion, run_url: run.html_url,
        summary: `${run.name}: ${run.conclusion}`,
      });
      res.json({ event, recorded });
      return;
    }
  }

  // The review job posted its review. Only the agent's own account counts, and only with our marker.
  if (event === "pull_request_review" && repo && p.action === "submitted" &&
      String(p.review?.user?.login ?? "").toLowerCase() === AGENT_LOGIN) {
    const body: string = p.review.body ?? "";
    const marker = body.match(NOTES_MARKER);
    const key = firstKey(p.pull_request?.head?.ref, p.pull_request?.title);
    if (marker && key) {
      const recorded = await toTracker("RecordAgentReview", {
        task_key: key, repo, pr_number: p.pull_request.number,
        summary: body.replace(NOTES_MARKER, "").trim().slice(0, 9000),
        notes_count: Number(marker[1]), review_url: p.review.html_url,
      });
      res.json({ event, recorded });
      return;
    }
  }

  res.json({ ignored: event }); // a valid delivery we have no use for: answer 200 so GitHub is happy
}));

// ---------- everything below needs a signed-in user ----------

app.use("/api", requireAuth);

app.get("/api/me", h(async (_req, res) => {
  const a = who(res);
  const m: any = await call(identity, "GetMember", { member_id: a.sub }, meta(res));
  res.json({ id: m.id, email: m.email, name: m.full_name, avatar_url: m.avatar_url || undefined, is_admin: a.isAdmin });
}));

app.get("/api/projects", h(async (_req, res) => {
  const r: any = await call(tracker, "ListProjects", {}, meta(res, who(res)));
  res.json({ projects: r.projects.map(projectView) });
}));

app.get("/api/projects/:key/members", h(async (req, res) => {
  const key = PROJECT_KEY.parse(req.params.key);
  const r: any = await call(tracker, "ListProjectMembers", { project_key: key }, meta(res, who(res)));
  res.json({ members: r.members.map((m: any) => ({ id: m.member_id, name: m.member?.full_name, role: strip(m.role, "PROJECT_ROLE_") })) });
}));

const listTasks = async (res: Response, request: object) => {
  const r: any = await call(tracker, "ListTasks", request, meta(res, who(res)));
  return { tasks: r.tasks.map(taskView), next_page: r.next_page_token || null };
};

app.get("/api/projects/:key/tasks", h(async (req, res) => {
  const q = z.object({ state: z.enum(STATES).optional(), assignee: z.string().uuid().optional(), page: z.string().optional() }).parse(req.query);
  res.json(await listTasks(res, {
    project_key: PROJECT_KEY.parse(req.params.key),
    assignee_id: q.assignee ?? "",
    page_token: q.page ?? "",
    ...(q.state ? { state: `TASK_STATE_${q.state}` } : {}),
  }));
}));

app.get("/api/my/tasks", h(async (_req, res) => {
  res.json(await listTasks(res, { mine_only: true }));
}));

// A composed answer: two services' worth of data in one trip, fetched in parallel.
app.get("/api/dashboard", h(async (_req, res) => {
  const a = who(res);
  const [me, projects, mine] = await Promise.all([
    call<any>(identity, "GetMember", { member_id: a.sub }, meta(res)).catch(() => null), // nice to have, not essential
    call<any>(tracker, "ListProjects", {}, meta(res, a)),
    call<any>(tracker, "ListTasks", { mine_only: true }, meta(res, a)),
  ]);
  res.json({
    me: me ? { id: me.id, name: me.full_name } : { id: a.sub },
    projects: projects.projects.map(projectView),
    my_tasks: mine.tasks.map(taskView),
  });
}));

app.get("/api/tasks/:key", h(async (req, res) => {
  const r: any = await call(tracker, "GetTask", { task_key: TASK_KEY.parse(req.params.key) }, meta(res, who(res)));
  res.json({
    ...taskView(r.task),
    pull_request: r.pull_request_url || undefined,
    comments: r.comments.map((c: any) => ({
      id: c.id,
      author: person(c.author),
      text: c.body_md,
      visibility: strip(c.visibility, "VISIBILITY_"),
      created_at: iso(c.created_at),
    })),
    timeline: r.timeline.map((e: any) => ({
      kind: e.kind,
      actor_id: e.actor_id || undefined,
      details: (() => { try { return JSON.parse(e.payload_json); } catch { return {}; } })(),
      link: e.link_url || undefined,
      at: iso(e.created_at),
    })),
  });
}));

app.post("/api/projects/:key/tasks", h(async (req, res) => {
  const b = z.object({
    title: z.string().min(1).max(255),
    type: z.enum(TYPES),
    priority: z.enum(PRIORITIES).optional(),
    description: z.string().max(20000).optional(),
    acceptance_criteria: z.string().max(20000).optional(),
  }).parse(req.body);
  const t: any = await call(tracker, "CreateTask", {
    project_key: PROJECT_KEY.parse(req.params.key),
    title: b.title,
    type: `TASK_TYPE_${b.type}`,
    description: b.description ?? "",
    acceptance_criteria: b.acceptance_criteria ?? "",
    ...(b.priority ? { priority: `PRIORITY_${b.priority}` } : {}),
  }, meta(res, who(res)));
  res.status(201).json(taskView(t));
}));

app.patch("/api/tasks/:key", h(async (req, res) => {
  const b = z.object({
    state: z.enum(STATES).optional(),
    priority: z.enum(PRIORITIES).optional(),
    title: z.string().min(1).max(255).optional(),
    description: z.string().max(20000).optional(),
    acceptance_criteria: z.string().max(20000).optional(),
    assignee_id: z.string().uuid().optional(),
  }).strict().parse(req.body);

  const mask: string[] = [];
  const task: any = {};
  if (b.state) { mask.push("state"); task.state = `TASK_STATE_${b.state}`; }
  if (b.priority) { mask.push("priority"); task.priority = `PRIORITY_${b.priority}`; }
  for (const f of ["title", "description", "acceptance_criteria", "assignee_id"] as const) {
    if (b[f] !== undefined) { mask.push(f); task[f] = b[f]; }
  }
  if (mask.length === 0) throw new HttpError(400, "Nothing to update");
  const t: any = await call(tracker, "UpdateTask", { task_key: TASK_KEY.parse(req.params.key), update_mask: mask, task }, meta(res, who(res)));
  res.json(taskView(t));
}));

app.post("/api/tasks/:key/comments", h(async (req, res) => {
  const b = z.object({ text: z.string().min(1).max(10000), visibility: z.enum(["PUBLIC", "INTERNAL"]).default("PUBLIC") }).parse(req.body);
  const c: any = await call(tracker, "AddComment", {
    task_key: TASK_KEY.parse(req.params.key),
    body_md: b.text,
    visibility: `VISIBILITY_${b.visibility}`,
  }, meta(res, who(res)));
  res.status(201).json({ id: c.id, visibility: strip(c.visibility, "VISIBILITY_"), created_at: iso(c.created_at) });
}));

app.post("/api/tasks/:key/handoff", h(async (req, res) => {
  const b = z.object({ developer_id: z.string().uuid(), note: z.string().min(1).max(5000) }).parse(req.body);
  const t: any = await call(tracker, "Handoff", {
    task_key: TASK_KEY.parse(req.params.key),
    to_member_id: b.developer_id,
    note: b.note,
  }, meta(res, who(res)));
  res.json(taskView(t));
}));


app.post("/api/projects", h(async (req, res) => {
  const b = z.object({
    key: PROJECT_KEY,
    name: z.string().min(1).max(150),
    description: z.string().max(5000).optional(),
    github_repo: z.string().max(255).optional(),
    lead_member_id: z.string().uuid(),
  }).strict().parse(req.body);
  const p: any = await call(tracker, "CreateProject", b, meta(res, who(res)));
  res.status(201).json(projectView(p));
}));

app.post("/api/projects/:key/members", h(async (req, res) => {
  const b = z.object({
    member_id: z.string().uuid(),
    role: z.enum(["MENTOR", "DEVELOPER"]),
  }).strict().parse(req.body);
  const m: any = await call(tracker, "AddProjectMember", {
    project_key: PROJECT_KEY.parse(req.params.key),
    member_id: b.member_id,
    role: `PROJECT_ROLE_${b.role}`,
  }, meta(res, who(res)));
  res.status(201).json({ id: m.member_id, name: m.member?.full_name, role: strip(m.role, "PROJECT_ROLE_") });
}));

app.delete("/api/projects/:key/members/:member_id", h(async (req, res) => {
  const role = z.enum(["MENTOR", "DEVELOPER"]).parse(req.query.role);
  await call(tracker, "RemoveProjectMember", {
    project_key: PROJECT_KEY.parse(req.params.key),
    member_id: z.string().uuid().parse(req.params.member_id),
    role: `PROJECT_ROLE_${role}`,
  }, meta(res, who(res)));
  res.status(204).end();
}));

app.post("/api/tasks/:key/approve", h(async (req, res) => {
  const t: any = await call(tracker, "ApproveTask", { task_key: TASK_KEY.parse(req.params.key) }, meta(res, who(res)));
  res.json(taskView(t));
}));


// ---------- MCP access tokens (the MCP service owns them; the gateway only passes the request on) ----------

const AI_URL = (process.env.AI_URL ?? "http://localhost:3000").replace(/\/+$/, "");

async function toMcpService(res: Response, method: string, path: string, body?: unknown) {
  let r: Awaited<ReturnType<typeof fetch>>;
  try {
    r = await fetch(`${AI_URL}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${who(res).token}`, // the user's own token: the MCP service checks it again itself
        "x-correlation-id": res.locals.cid as string,
        "Content-Type": "application/json",
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(8000),
    });
  } catch {
    throw new HttpError(503, "The MCP service is not available right now");
  }
  res.setHeader("Cache-Control", "no-store");
  if (r.status === 204) {
    res.status(204).end();
    return;
  }
  const data = await r.json().catch(() => ({ error: "Unexpected answer from the MCP service" }));
  res.status(r.status).json(data);
}

app.get("/api/mcp/tokens", h(async (_req, res) => toMcpService(res, "GET", "/api/tokens")));
app.get("/api/agent-runs", h(async (_req, res) => toMcpService(res, "GET", "/api/agent-runs")));
app.post("/api/mcp/tokens", h(async (req, res) => {
  const b = z.object({
    name: z.string().trim().min(1).max(100),
    days: z.number().int().min(1).max(365),
    scopes: z.array(z.enum(["tasks:read", "tasks:write"])).min(1).max(2),
  }).strict().parse(req.body);
  await toMcpService(res, "POST", "/api/tokens", b);
}));
app.post("/api/agents/run", h(async (req, res) => {
  const b = z.object({
    agent: z.enum(["STANDUP", "NUDGE"]),
    stale_days: z.number().int().min(0).max(30).optional(),
  }).strict().parse(req.body);
  await toMcpService(res, "POST", "/api/agents/run", b);
}));
app.delete("/api/mcp/tokens/:id", h(async (req, res) => {
  await toMcpService(res, "DELETE", `/api/tokens/${z.string().uuid().parse(req.params.id)}`);
}));


// ---------- Chat's REST calls: the gateway passes them on, Chat checks the token itself ----------

const CHAT_URL = (process.env.CHAT_URL ?? "http://localhost:8085").replace(/\/+$/, "");

app.use("/api/chat", h(async (req, res) => {
  if (!["GET", "POST"].includes(req.method)) throw new HttpError(405, "Method not allowed");
  if (req.url.includes("..") || req.url.includes("//")) throw new HttpError(400, "Bad path");
  let r: Awaited<ReturnType<typeof fetch>>;
  try {
    r = await fetch(`${CHAT_URL}/api/chat${req.url === "/" ? "" : req.url}`, {
      method: req.method,
      headers: {
        Authorization: `Bearer ${who(res).token}`,
        "x-correlation-id": res.locals.cid as string,
        "Content-Type": "application/json",
      },
      body: req.method === "POST" ? JSON.stringify(req.body ?? {}) : undefined,
      signal: AbortSignal.timeout(8000),
    });
  } catch {
    throw new HttpError(503, "Chat is not available right now");
  }
  const data = await r.json().catch(() => ({ error: "Unexpected answer from Chat" }));
  res.status(r.status).json(data);
}));

app.patch("/api/projects/:key", h(async (req, res) => {
  const b = z.object({
    name: z.string().trim().min(1).max(150).optional(),
    description: z.string().max(5000).optional(),
    github_repo: z.string().max(255).optional(), // owner/name, or "" to unlink
  }).strict().parse(req.body);
  const mask = Object.keys(b);
  if (mask.length === 0) throw new HttpError(400, "Nothing to update");
  const p: any = await call(tracker, "UpdateProject", {
    project_key: PROJECT_KEY.parse(req.params.key),
    update_mask: mask,
    ...b,
  }, meta(res, who(res)));
  res.json(projectView(p));
}));


// ---------- labels, sub-tasks, dependencies and milestones (Tracker decides who may do what) ----------

const extrasView = (e: any) => ({
  labels: e.labels ?? [],
  subtasks: (e.subtasks ?? []).map((s: any) => ({ id: s.id, title: s.title, done: !!s.is_done })),
  blocks: (e.blocks ?? []).map((l: any) => ({ key: l.task_key, title: l.title, state: l.state })),
  blocked_by: (e.blocked_by ?? []).map((l: any) => ({ key: l.task_key, title: l.title, state: l.state })),
  milestone: e.milestone ? { id: e.milestone.id, name: e.milestone.name, due_date: e.milestone.due_date } : null,
});
const callExtras = async (res: Response, method: string, request: object) =>
  extrasView(await call(tracker, method, request, meta(res, who(res))));

app.get("/api/tasks/:key/extras", h(async (req, res) => {
  res.json(await callExtras(res, "GetTaskExtras", { task_key: TASK_KEY.parse(req.params.key) }));
}));

app.put("/api/tasks/:key/labels", h(async (req, res) => {
  const b = z.object({ labels: z.array(z.string().max(25)).max(8) }).strict().parse(req.body);
  res.json(await callExtras(res, "SetTaskLabels", { task_key: TASK_KEY.parse(req.params.key), labels: b.labels }));
}));

app.post("/api/tasks/:key/blocked-by", h(async (req, res) => {
  const b = z.object({ task_key: TASK_KEY }).strict().parse(req.body);
  res.json(await callExtras(res, "AddDependency", { task_key: TASK_KEY.parse(req.params.key), blocked_by_key: b.task_key }));
}));

app.delete("/api/tasks/:key/blocked-by/:other", h(async (req, res) => {
  res.json(await callExtras(res, "RemoveDependency", { task_key: TASK_KEY.parse(req.params.key), blocked_by_key: TASK_KEY.parse(req.params.other) }));
}));

app.put("/api/tasks/:key/milestone", h(async (req, res) => {
  const b = z.object({ milestone_id: z.string().uuid().nullable() }).strict().parse(req.body);
  res.json(await callExtras(res, "SetTaskMilestone", { task_key: TASK_KEY.parse(req.params.key), milestone_id: b.milestone_id ?? "" }));
}));

app.post("/api/tasks/:key/subtasks", h(async (req, res) => {
  const b = z.object({ title: z.string().trim().min(1).max(255) }).strict().parse(req.body);
  res.json(await callExtras(res, "AddSubtask", { task_key: TASK_KEY.parse(req.params.key), title: b.title }));
}));

app.patch("/api/tasks/:key/subtasks/:id", h(async (req, res) => {
  const b = z.object({ done: z.boolean() }).strict().parse(req.body);
  res.json(await callExtras(res, "SetSubtaskDone", { task_key: TASK_KEY.parse(req.params.key), subtask_id: z.string().uuid().parse(req.params.id), is_done: b.done }));
}));

app.delete("/api/tasks/:key/subtasks/:id", h(async (req, res) => {
  res.json(await callExtras(res, "RemoveSubtask", { task_key: TASK_KEY.parse(req.params.key), subtask_id: z.string().uuid().parse(req.params.id) }));
}));

app.get("/api/projects/:key/milestones", h(async (req, res) => {
  const r: any = await call(tracker, "ListMilestones", { project_key: PROJECT_KEY.parse(req.params.key) }, meta(res, who(res)));
  res.json({ milestones: r.milestones.map((m: any) => ({ id: m.id, name: m.name, due_date: m.due_date })) });
}));

app.post("/api/projects/:key/milestones", h(async (req, res) => {
  const b = z.object({ name: z.string().trim().min(1).max(150), due_date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/) }).strict().parse(req.body);
  const m: any = await call(tracker, "CreateMilestone", { project_key: PROJECT_KEY.parse(req.params.key), ...b }, meta(res, who(res)));
  res.status(201).json({ id: m.id, name: m.name, due_date: m.due_date });
}));

app.use((_req, res) => {
  res.status(404).json({ error: "Not found" });
});

// ---------- a second, tiny door for the review job ----------
// The GitHub Actions review job runs on GitHub's servers and must read a task's acceptance criteria.
// It gets its own small server with exactly ONE route, so the public tunnel never exposes login or tasks.

const REVIEW_SECRET = process.env.REVIEW_SECRET ?? "";
const digest = (s: string) => createHash("sha256").update(s).digest(); // equal length, so timingSafeEqual works

const reviewer = express();
reviewer.disable("x-powered-by");

reviewer.get(
  "/api/pipeline/tasks/:key/criteria",
  (_req, res, next) => {
    res.locals.cid = randomUUID();
    next();
  },
  h(async (req, res) => {
    const given = req.header("x-review-secret") ?? "";
    if (!REVIEW_SECRET || !timingSafeEqual(digest(given), digest(REVIEW_SECRET))) {
      res.status(401).json({ error: "Not allowed" });
      return;
    }
    const cid = res.locals.cid as string;
    const key = TASK_KEY.parse(req.params.key);
    console.log(`[${cid}] review job asked for the criteria of ${key}`);
    const r: any = await call(tracker, "GetAcceptanceCriteria", { task_key: key }, {
      authorization: `Bearer ${await pipelineToken(cid)}`,
      "x-correlation-id": cid,
    });
    res.json({ task_key: r.task_key, title: r.title, acceptance_criteria: r.acceptance_criteria });
  })
);

reviewer.use((_req, res) => {
  res.status(404).json({ error: "Not found" });
});

reviewer.listen(Number(process.env.REVIEW_PORT ?? 8081), () => console.log("review door listening on :8081"));

const port = Number(process.env.PORT ?? 8080);
await refreshKeys(); // fine if Identity is down: the file cache is used
app.listen(port, () => console.log(`gateway listening on http://localhost:${port}`));