import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
	cleanup,
	fireEvent,
	render,
	renderHook,
	screen,
	waitFor,
	within,
} from "@testing-library/react";
import type React from "react";
import {
	afterAll,
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	test,
	vi,
} from "vitest";
import { Route as PostsRoute } from "../routes/posts";
import { Route as PostRoute } from "../routes/posts.$postId";
import { Route as UsersRoute } from "../routes/users";
import { Provider } from "./auth-context";
import { engine, seedSubjectAttributes } from "./engine";
import { type ICanInput, useCan, useExplain } from "./hooks";
import { mockBackend } from "./mock-backend";
import type { AppScope } from "./types";

// The pages link with the router's <Link>, which needs a router around it.
// A plain anchor does here.
vi.mock("@tanstack/react-router", async (importOriginal) => ({
	...(await importOriginal<typeof import("@tanstack/react-router")>()),
	Link: ({ children }: { children: React.ReactNode }) => (
		<a href="/">{children}</a>
	),
}));

const UsersPage = UsersRoute.options.component as React.ComponentType;
const PostsPage = PostsRoute.options.component as React.ComponentType;
const PostPage = PostRoute.options.component as React.ComponentType;

// Dan is a reader. Here he is also an editor in workspace-alpha alone, as the
// users page can make him, which lets him create posts there and nowhere else.
// So only a check that reaches the engine with that scope allows it.
const DAN = "u-dan";

beforeAll(async () => {
	window.localStorage.setItem("iam-demo:current-user", DAN);
	// The workspace gate compares the post with Dan's workspace attribute, so
	// it must be there before the first check.
	await seedSubjectAttributes();
	await engine.admin.assignRole(DAN, "editor", "workspace-alpha");
});

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	vi.useRealTimers();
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

/** Creating a post in `workspace`, which the new post names as its own. */
function createPost(workspace?: AppScope): ICanInput {
	return {
		action: "create",
		resource: { type: "post", attributes: { workspaceId: workspace } },
	};
}

describe("useCan", () => {
	test("checks in the workspace the resource names", async () => {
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
		["on a post of workspace-beta", "workspace-beta"],
		["on a post that names no workspace", undefined],
	] as const)(
		"the role in workspace-alpha grants nothing %s",
		async (_, workspace) => {
			const can = vi.spyOn(engine, "can");
			const { result } = renderHook(() => useCan(createPost(workspace)), {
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
	test("explains the check in the workspace the resource names", async () => {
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

// A role assigned in a workspace is for that workspace's resources alone. The
// users page assigns every role in the user's own workspace, so Dan's roles
// here are all in workspace-alpha, and none may open a workspace-beta gate.
describe("the pages check in the resource's workspace", () => {
	test("Dan, admin in workspace-alpha, manages the roles of alpha's users, not beta's", async () => {
		await engine.admin.assignRole(DAN, "admin", "workspace-alpha");
		try {
			const can = vi.spyOn(engine, "can");
			render(<UsersPage />, { wrapper: app() });

			fireEvent.click(await screen.findByText("Bob"));
			await screen.findByText("Role assignment · Bob");

			fireEvent.click(screen.getByText("Cara"));
			await screen.findByText("no permission to manage roles");
			// Cara is in workspace-beta, so her gate is checked there.
			expect(can).toHaveBeenCalledWith(
				DAN,
				"update",
				expect.objectContaining({ type: "user", id: "u-cara" }),
				undefined,
				"workspace-beta",
			);
			expect(screen.queryByText("Role assignment · Cara")).toBeNull();
		} finally {
			await engine.admin.revokeRole(DAN, "admin", "workspace-alpha");
		}
	});

	test("Dan, editor in workspace-alpha, deletes comments under alpha's posts, not beta's", async () => {
		const can = vi.spyOn(engine, "can");
		const params = vi.spyOn(PostRoute, "useParams");

		params.mockReturnValue({ postId: "p-1" } as never);
		const alpha = render(<PostPage />, { wrapper: app() });
		const underAlpha = (await screen.findByText("Nice intro!")).closest("li");
		await within(underAlpha as HTMLElement).findByRole("button", {
			name: "delete",
		});
		alpha.unmount();

		params.mockReturnValue({ postId: "p-3" } as never);
		render(<PostPage />, { wrapper: app() });
		await screen.findByText("Beta gating works.");
		// A comment is in its post's workspace, so this one is checked in
		// workspace-beta, where Dan holds no role.
		const onBeta = [
			DAN,
			"delete",
			expect.objectContaining({ type: "comment", id: "c-3" }),
			undefined,
			"workspace-beta",
		] as const;
		await waitFor(() => expect(can).toHaveBeenCalledWith(...onBeta));
		const call = can.mock.calls.findIndex(
			([, , resource]) => (resource as { id?: string }).id === "c-3",
		);
		expect(await can.mock.results[call]?.value).toBe(false);
	});
});

// The publish and delete buttons on the posts page check when they are
// clicked. The click must give the answer the gates and the trace give.
describe("the publish button on the posts page", () => {
	beforeEach(() => {
		// The publish window reads the hour, so these run at noon.
		vi.setSystemTime(new Date(2026, 11, 22, 12));
	});

	test("publishes for Dan, editor in workspace-alpha, an alpha post, as the Why publish? trace allows", async () => {
		vi.spyOn(PostRoute, "useParams").mockReturnValue({
			postId: "p-1",
		} as never);
		const trace = render(<PostPage />, { wrapper: app() });
		await screen.findByText("ALLOW");
		trace.unmount();

		const update = vi.spyOn(mockBackend, "updatePost").mockResolvedValue(null);
		render(<PostsPage />, { wrapper: app() });
		const row = (await screen.findByText("Welcome to duck-iam")).closest("li");
		fireEvent.click(
			within(row as HTMLElement).getByRole("button", { name: "unpublish" }),
		);
		await waitFor(() =>
			expect(update).toHaveBeenCalledWith("p-1", { published: false }),
		);
	});

	test("refuses Dan's click on a beta post", async () => {
		const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
		const update = vi.spyOn(mockBackend, "updatePost").mockResolvedValue(null);
		render(<PostsPage />, { wrapper: app() });
		const row = (await screen.findByText("Beta workspace post")).closest("li");
		fireEvent.click(
			within(row as HTMLElement).getByRole("button", { name: "unpublish" }),
		);
		await waitFor(() =>
			expect(warn).toHaveBeenCalledWith(
				"[gate] blocked",
				expect.objectContaining({ action: "publish" }),
			),
		);
		expect(update).not.toHaveBeenCalled();
	});
});

// policies.ts promises that the workspace gate holds for every rule, and that
// an editor publishes only from 09:00 while an admin may at any hour. These
// check the engine against those promises, as the pages call it.
describe("the blog policy keeps what its comments promise", () => {
	const post = (id: string, workspaceId: AppScope, ownerId: string) => ({
		type: "post" as const,
		id,
		attributes: { ownerId, published: false, workspaceId, tagCount: 1 },
	});
	const comment = (id: string, workspaceId: AppScope, ownerId: string) => ({
		type: "comment" as const,
		id,
		attributes: { ownerId, postId: "p-1", workspaceId },
	});
	const at = (hour: number) => vi.setSystemTime(new Date(2026, 11, 22, hour));

	test("Cara, an editor of workspace-beta, cannot publish a post of workspace-alpha", async () => {
		at(12);
		const p2 = post("p-2", "workspace-alpha", "u-bob");
		expect(
			await engine.can("u-cara", "publish", p2, undefined, "workspace-alpha"),
		).toBe(false);
	});

	test("Cara cannot delete a comment of workspace-alpha", async () => {
		at(12);
		const c1 = comment("c-1", "workspace-alpha", "u-bob");
		expect(
			await engine.can("u-cara", "delete", c1, undefined, "workspace-alpha"),
		).toBe(false);
	});

	test("an editor publishes in her own workspace from 09:00, not at 03:00", async () => {
		const p3 = post("p-3", "workspace-beta", "u-cara");
		at(3);
		expect(
			await engine.can("u-cara", "publish", p3, undefined, "workspace-beta"),
		).toBe(false);
		at(12);
		expect(
			await engine.can("u-cara", "publish", p3, undefined, "workspace-beta"),
		).toBe(true);
	});

	test("an admin publishes in her own workspace at 03:00, and not in another at noon", async () => {
		at(3);
		const p1 = post("p-1", "workspace-alpha", "u-alice");
		expect(
			await engine.can("u-alice", "publish", p1, undefined, "workspace-alpha"),
		).toBe(true);
		at(12);
		const p3 = post("p-3", "workspace-beta", "u-cara");
		expect(
			await engine.can("u-alice", "publish", p3, undefined, "workspace-beta"),
		).toBe(false);
	});

	test("Cara deletes a comment under her own workspace's post", async () => {
		at(12);
		const c3 = comment("c-3", "workspace-beta", "u-cara");
		expect(
			await engine.can("u-cara", "delete", c3, undefined, "workspace-beta"),
		).toBe(true);
	});
});
