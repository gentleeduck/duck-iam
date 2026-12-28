import { IamEngine } from "@gentleduck/iam";
import { IamMemoryAdapter } from "@gentleduck/iam/adapters/memory";
import { iamCreateFlowRecorder } from "@gentleduck/iam/dt";
import { iamCreateMetricsAggregator } from "@gentleduck/iam/observability/metrics";
import { mockBackend } from "./mock-backend";
import { POLICIES } from "./policies";
import { ROLES } from "./roles";
import type { AppAction, AppResource, AppRole, AppScope } from "./types";

/**
 * Seed assignments. Maps mock user IDs to RBAC roles.
 */
const ASSIGNMENTS: Record<string, AppRole[]> = {
	"u-alice": ["admin"],
	"u-bob": ["author"],
	"u-cara": ["editor"],
	"u-dan": ["reader"],
};

// SECURITY: the engine, its store and its admin writes run in the browser only because this backend is a mock in
// the page. A real store belongs in server code: see "Swap the mock backend" in the README.
export const adapter = new IamMemoryAdapter<
	AppAction,
	AppResource,
	AppRole,
	AppScope
>({
	policies: POLICIES,
	roles: ROLES,
	assignments: ASSIGNMENTS,
});

export const metrics = iamCreateMetricsAggregator({ sampleSize: 500 });
export const flow = iamCreateFlowRecorder({ bufferSize: 300 });

export const engine = new IamEngine<
	AppAction,
	AppResource,
	AppRole,
	AppScope,
	"development"
>({
	adapter,
	mode: "development",
	hooks: {
		/**
		 * Enrich every request with mock environment: current hour for the
		 * `publish-window` rule + a fake IP. Real backends fill this from the
		 * incoming request.
		 */
		beforeEvaluate: (req) => ({
			...req,
			environment: {
				...req.environment,
				now: Date.now(),
				hour: new Date().getHours(),
				ip: "127.0.0.1",
			},
		}),
		onMetrics: (event) => {
			metrics.record(event);
		},
		/**
		 * The devtools flow entry, made whole from this check's own request and decision. The engine calls
		 * afterEvaluate before onDeny and onMetrics, so an entry recorded in onMetrics and filled in here
		 * took the detail of the check before it.
		 */
		afterEvaluate: (req, decision) => {
			flow.record({
				subjectId: req.subject?.id ?? "",
				action: req.action,
				resource: req.resource.type,
				resourceId: req.resource.id,
				scope: req.scope,
				allowed: decision.allowed,
				durationMs: decision.duration,
				reason: decision.reason,
				decidingPolicy: decision.policy,
				decidingRule: decision.rule?.id,
				environment: req.environment,
			});
		},
		onDeny: (req, decision) => {
			// eslint-disable-next-line no-console
			console.warn("[iam] denied", {
				subjectId: req.subject?.id,
				action: req.action,
				reason: decision.reason,
			});
		},
		onError: (err) => {
			// eslint-disable-next-line no-console
			console.error("[iam] error", err);
		},
	},
});

/**
 * Seed user attributes into the engine on startup so condition `.attr('tier', ...)`
 * has data to evaluate against. Runs once per page load.
 * SECURITY: it writes every user's attributes from the browser, safe only over the mock store in the page.
 */
let seedPromise: Promise<void> | null = null;
export function seedSubjectAttributes(): Promise<void> {
	if (seedPromise) return seedPromise;
	seedPromise = (async () => {
		const users = await mockBackend.listUsers();
		await Promise.all(
			users.map((u) =>
				engine.admin.setAttributes(u.id, {
					tier: u.tier,
					workspaceId: u.workspaceId,
					email: u.email,
				}),
			),
		);
	})();
	return seedPromise;
}
