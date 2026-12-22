import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, renderHook, waitFor } from "@testing-library/react";
import type React from "react";
import {
	afterAll,
	afterEach,
	beforeAll,
	describe,
	expect,
	test,
	vi,
} from "vitest";
import { Provider } from "./auth-context";
import { engine } from "./engine";
import { type ICanInput, useCan, useExplain } from "./hooks";
import type { AppScope } from "./types";

// Dan is a reader. Here he is also an editor in workspace-alpha alone, as the
// users page can make him, which lets him create posts there and nowhere else.
// So only a check that reaches the engine with that scope allows it.
const DAN = "u-dan";

beforeAll(async () => {
	window.localStorage.setItem("iam-demo:current-user", DAN);
	await engine.admin.assignRole(DAN, "editor", "workspace-alpha");
});

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
});

afterAll(async () => {
	await engine.admin.revokeRole(DAN, "editor", "workspace-alpha");
	window.localStorage.clear();
});

/** The providers the app wraps every page in, with a cache of its own. */
function app() {
	const client = new QueryClient({
		defaultOptions: { queries: { retry: false } },
	});
	return ({ children }: { children: React.ReactNode }) => (
		<QueryClientProvider client={client}>
			<Provider>{children}</Provider>
		</QueryClientProvider>
	);
}

function createPost(scope?: AppScope): ICanInput {
	return { action: "create", resource: { type: "post" }, scope };
}

describe("useCan", () => {
	test("checks in the scope it is given", async () => {
		const can = vi.spyOn(engine, "can");
		const { result } = renderHook(() => useCan(createPost("workspace-alpha")), {
			wrapper: app(),
		});

		await waitFor(() => expect(result.current.loading).toBe(false));
		// The scope is the engine's fifth argument. The fourth is the environment.
		expect(can).toHaveBeenCalledWith(
			DAN,
			"create",
			expect.objectContaining({ type: "post" }),
			undefined,
			"workspace-alpha",
		);
		expect(result.current.allowed).toBe(true);
	});

	test.each([
		["in workspace-beta", "workspace-beta"],
		["without a scope", undefined],
	] as const)(
		"the role in workspace-alpha grants nothing %s",
		async (_, scope) => {
			const can = vi.spyOn(engine, "can");
			const { result } = renderHook(() => useCan(createPost(scope)), {
				wrapper: app(),
			});

			await waitFor(() => {
				expect(can).toHaveBeenCalled();
				expect(result.current.loading).toBe(false);
			});
			expect(result.current.allowed).toBe(false);
		},
	);
});

describe("useExplain", () => {
	test("explains the check in the scope it is given", async () => {
		const { result } = renderHook(
			() => useExplain(createPost("workspace-alpha")),
			{ wrapper: app() },
		);

		await waitFor(() => expect(result.current.isSuccess).toBe(true));
		expect(result.current.data?.request.scope).toBe("workspace-alpha");
		expect(result.current.data?.subject.scopedRolesApplied).toContain("editor");
		expect(result.current.data?.decision.allowed).toBe(true);
	});
});
