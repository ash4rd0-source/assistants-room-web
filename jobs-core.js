// Notice-style work items: pure logic, shared by the UI and node tests.
// Core rules from the Notice examination, adapted to our room:
// - «مستني ردك» (waiting_reply) always sorts first.
// - Reported done is NOT verified done: an assistant saying «خلصت» only
//   moves a job to done_reported until Ashraf/Mira verify it.
// - Silence is not done: a doing job with no update for >24h is flagged
//   stale («واقفة؟») instead of disappearing.
// - Recording a decision is not execution (decision updates are just text).
export const JOB_STATUSES = {
  new: "جديدة",
  doing: "شغالة",
  waiting_reply: "مستني ردك",
  blocked: "واقفة",
  done_reported: "اتقال خلصت — مش متحقق",
  done_verified: "خلصت واتحقق منها",
};
export const STEP_STATUSES = {
  todo: "لسه",
  doing: "شغالة",
  waiting_reply: "مستنية ردك",
  blocked: "واقفة",
  done_reported: "اتقال خلصت",
  done_verified: "خلصت ✓",
};
export const ACCESS_LEVELS = { read: "قراءة بس", edit: "قراءة وتعديل", full: "وصول كامل" };
export const PLAN_CHANGE = { ask: "يغيّر الخطة بإذن", allow: "يغيّر الخطة بنفسه", forbidden: "ممنوع يغيّر الخطة" };

const RANK = { waiting_reply: 0, blocked: 1, doing: 2, new: 3, done_reported: 4, done_verified: 5 };
export function sortJobs(jobs) {
  return [...jobs].sort((a, b) =>
    (RANK[a.status] ?? 9) - (RANK[b.status] ?? 9) ||
    String(b.updated_at || b.created_at || "").localeCompare(String(a.updated_at || a.created_at || "")));
}
export const waitingJobs = (jobs) => sortJobs(jobs.filter((j) => j.status === "waiting_reply"));
export const isOpen = (j) => j.status !== "done_verified";
export function isStale(job, now = Date.now(), staleMs = 24 * 3600e3) {
  if (!["doing", "new"].includes(job.status)) return false;
  const t = Date.parse(job.updated_at || job.created_at || "");
  return Number.isFinite(t) && now - t > staleMs;
}
// Only owner/leader verify; the reporter never verifies their own report.
export function canVerify(job, me) {
  return job.status === "done_reported" && !!me &&
    (me.is_owner || me.role === "leader") && job.reported_by !== me.user_id;
}
export function canEditJob(job, me, perm) {
  if (!me || me.disabled) return false;
  if (me.is_owner || me.role === "leader") return true;
  if (me.role === "viewer") return false;
  const level = perm?.access_level || "read";
  if (level === "read") return false;
  if (perm?.scope === "assigned") return job.assignee_id === me.user_id || job.created_by === me.user_id;
  return true;
}
export function canChangePlan(me, perm) {
  if (!me || me.disabled) return false;
  if (me.is_owner || me.role === "leader") return true;
  return (perm?.plan_change || "ask") === "allow";
}
// Daily summary inside the room (no external email): what waits for Ashraf,
// what is running/stale/blocked, what was reported vs verified today.
export function dailySummary(jobs, now = Date.now()) {
  const day = new Date(now); day.setHours(0, 0, 0, 0);
  const today = (iso) => { const t = Date.parse(iso || ""); return Number.isFinite(t) && t >= day.getTime(); };
  return {
    waiting: jobs.filter((j) => j.status === "waiting_reply").length,
    doing: jobs.filter((j) => j.status === "doing").length,
    blocked: jobs.filter((j) => j.status === "blocked").length,
    stale: jobs.filter((j) => isStale(j, now)).length,
    reportedUnverified: jobs.filter((j) => j.status === "done_reported").length,
    verifiedToday: jobs.filter((j) => j.status === "done_verified" && today(j.verified_at || j.updated_at)).length,
    open: jobs.filter(isOpen).length,
  };
}
export function summaryLine(s) {
  const parts = [];
  if (s.waiting) parts.push(`${s.waiting} مستني ردك`);
  if (s.doing) parts.push(`${s.doing} شغالة`);
  if (s.blocked) parts.push(`${s.blocked} واقفة`);
  if (s.stale) parts.push(`${s.stale} ساكتة من يوم (مش معناها خلصت)`);
  if (s.reportedUnverified) parts.push(`${s.reportedUnverified} اتقال خلصت ومستنية تحقق`);
  if (s.verifiedToday) parts.push(`${s.verifiedToday} خلصت واتحقق منها النهاردة`);
  return parts.length ? parts.join(" · ") : "مفيش شغل مفتوح النهاردة";
}

// Shape A: live task card above the conversation (not instead of it).
// Picks the one job that needs a decision first (waiting, then blocked,
// doing, new, reported-unverified); verified-done never shows.
export function liveTaskModel(jobs, steps = []) {
  const open = sortJobs((jobs || []).filter(isOpen));
  const job = open[0] || null;
  if (!job) return null;
  const mine = (steps || []).filter((x) => !x.item_id || x.item_id === job.id);
  const done = mine.filter((x) => String(x.status).startsWith("done")).length;
  return {
    job,
    statusLabel: JOB_STATUSES[job.status] || job.status,
    waiting: job.status === "waiting_reply",
    waitingCount: waitingJobs(jobs || []).length,
    stale: isStale(job),
    stepsTotal: mine.length,
    stepsDone: done,
    progressPct: mine.length ? Math.round(done / mine.length * 100) : null,
    actions: job.status === "waiting_reply"
      ? ["approve", "edit", "open"]
      : job.status === "done_reported" ? ["verify", "open"] : ["open"],
  };
}
