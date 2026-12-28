import { IamEngine } from "@gentleduck/iam";
import { IamMemoryAdapter } from "@gentleduck/iam/adapters/memory";
import { describe, expect, test } from "vitest";
import { POLICIES } from "./policies";
import { ROLES } from "./roles";
import type { AppAction, AppResource, AppRole, AppScope } from "./types";

// The roles are assigned without a scope, as the example seeds them, so they hold in every workspace. Only the
// blog policy keeps a user to their own workspace.
const engine = new IamEngine<AppAction, AppResource, AppRole, AppScope>({
	adapter: new IamMemoryAdapter<AppAction, AppResource, AppRole, AppScope>({
		roles: ROLES,
		policies: POLICIES,
		assignments: { "u-alice": ["admin"], "u-cara": ["editor"] },
		attributes: {
			"u-alice": { workspaceId: "workspace-alpha", tier: "pro" },
			"u-cara": { workspaceId: "workspace-beta", tier: "pro" },
		},
	}),
});

const comment = (workspaceId: AppScope) => ({
	type: "comment" as const,
	id: `c-${workspaceId}`,
	attributes: { workspaceId, ownerId: "u-cara", postId: "p-3" },
});

describe("the blog policy's workspace rules", () => {
	test("keep even an admin from writing a comment of another workspace", async () => {
		for (const action of ["create", "update", "delete"] as const) {
			const allowed = await engine.can(
				"u-alice",
				action,
				comment("workspace-beta"),
				{ hour: 12 },
				"workspace-beta",
			);
			expect(allowed, `admin ${action}s a comment of workspace-beta`).toBe(
				false,
			);
		}
	});

	test("let an admin write a comment of their own workspace", async () => {
		for (const action of ["create", "update", "delete"] as const) {
			const allowed = await engine.can(
				"u-alice",
				action,
				comment("workspace-alpha"),
				{ hour: 12 },
				"workspace-alpha",
			);
			expect(allowed, `admin ${action}s a comment of workspace-alpha`).toBe(
				true,
			);
		}
	});
});
