import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { engine, flow, seedSubjectAttributes } from "./engine";

// The devtools panel lists `flow`, one entry per check, newest first.
describe("the devtools flow recorder", () => {
	beforeEach(async () => {
		// The engine's development-mode notice and the example's onDeny log are not under test.
		vi.spyOn(console, "warn").mockImplementation(() => {});
		await seedSubjectAttributes();
		flow.clear();
	});
	afterEach(() => {
		vi.restoreAllMocks();
	});

	test("records each check with its own verdict and detail", async () => {
		const published = await engine.check("u-dan", "read", {
			type: "post",
			id: "p-1",
			attributes: {
				ownerId: "u-alice",
				published: true,
				workspaceId: "workspace-alpha",
			},
		});
		const draft = await engine.check("u-dan", "read", {
			type: "post",
			id: "p-2",
			attributes: {
				ownerId: "u-bob",
				published: false,
				workspaceId: "workspace-alpha",
			},
		});
		expect(published.allowed).toBe(true);
		expect(draft.allowed).toBe(false);

		const [second, first] = flow.list();
		expect(first).toMatchObject({
			subjectId: "u-dan",
			resourceId: "p-1",
			allowed: true,
			reason: published.reason,
			decidingRule: published.rule?.id,
		});
		expect(second).toMatchObject({
			subjectId: "u-dan",
			resourceId: "p-2",
			allowed: false,
			reason: draft.reason,
			decidingRule: draft.rule?.id,
		});
		expect(flow.list()).toHaveLength(2);
	});
});
