import express, { type NextFunction, type Request, type Response } from "express";
import { randomUUID } from "node:crypto";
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
  if (status) return { status, message: err.details || "Request failed" };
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
app.use(express.json({ limit: "100kb" }));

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

app.use((_req, res) => {
  res.status(404).json({ error: "Not found" });
});

const port = Number(process.env.PORT ?? 8080);
await refreshKeys(); // fine if Identity is down: the file cache is used
app.listen(port, () => console.log(`gateway listening on http://localhost:${port}`));