import { useQuery } from "@tanstack/react-query";
import type React from "react";
import { useAuth } from "./auth-context";
import { engine } from "./engine";
import {
	APP_SCOPES,
	type AppAction,
	type AppResource,
	type AppScope,
} from "./types";

export interface ICanInput {
	action: AppAction;
	resource: {
		type: AppResource;
		id?: string;
		/** `workspaceId` names the workspace the resource belongs to. */
		attributes?: Record<string, unknown>;
	};
}

/**
 * The scope a check runs in: the workspace the resource names in
 * `attributes.workspaceId`. A comment names its post's.
 * SECURITY: a role assigned in a workspace is for that workspace's resources
 * alone, so the scope comes from the resource and never from the viewer.
 * Checked in the viewer's workspace, a role there would open another
 * workspace's users and comments. A resource that names no workspace is
 * checked without a scope, where only roles assigned without one count.
 */
export function scopeOf(resource: ICanInput["resource"]): AppScope | undefined {
	const workspaceId = resource.attributes?.workspaceId;
	return APP_SCOPES.find((scope) => scope === workspaceId);
}

/** The resource as `engine.can` and `engine.explain` take it. */
function engineResource(resource: ICanInput["resource"]) {
	return {
		type: resource.type,
		id: resource.id,
		attributes: resource.attributes ?? {},
	} as never;
}

/** One check for `subjectId`, in the resource's workspace. */
function isAllowed(
	subjectId: string,
	{ action, resource }: ICanInput,
): Promise<boolean> {
	// WARN: the engine takes the scope from the fifth argument only. In the
	// fourth, the environment, it is just another value, so a role assigned
	// in a workspace would not count.
	return engine.can(
		subjectId,
		action,
		engineResource(resource),
		undefined,
		scopeOf(resource),
	);
}

/**
 * Checks once, when a button is clicked, and runs `run` only on an allow. It
 * checks as `useCan` does, in the resource's workspace, so a click gets the
 * answer the gates and the trace on the page give.
 */
export async function gateAction(
	subjectId: string,
	action: AppAction,
	resource: ICanInput["resource"],
	run: () => void,
): Promise<void> {
	if (await isAllowed(subjectId, { action, resource })) run();
	else console.warn("[gate] blocked", { subjectId, action, resource });
}

/**
 * Live ABAC/RBAC decision hook, checked in the resource's workspace. Cached
 * per (subjectId, action, resource, scope) so render-time gating is cheap.
 * Auto-invalidates on subject switch.
 */
export function useCan(input: ICanInput | null) {
	const { currentUserId } = useAuth();
	const attrFingerprint = input?.resource.attributes
		? JSON.stringify(input.resource.attributes)
		: "";

	const enabled = Boolean(currentUserId && input);
	const query = useQuery({
		queryKey: [
			"iam",
			"can",
			currentUserId,
			input?.action,
			input?.resource.type,
			input?.resource.id,
			input ? scopeOf(input.resource) : undefined,
			attrFingerprint,
		],
		enabled,
		staleTime: 5_000,
		queryFn: async () => {
			if (!currentUserId || !input) return false;
			return isAllowed(currentUserId, input);
		},
	});

	return {
		allowed: query.data === true,
		loading: query.isLoading,
		refetch: query.refetch,
	};
}

/**
 * Conditional render based on `useCan`, so it checks in the resource's
 * workspace too. Renders nothing while loading; pass `fallback` for explicit
 * deny UI.
 */
export function Authorize({
	action,
	resource,
	fallback = null,
	loading = null,
	children,
}: {
	action: AppAction;
	resource: ICanInput["resource"];
	fallback?: React.ReactNode;
	loading?: React.ReactNode;
	children: React.ReactNode;
}) {
	const can = useCan({ action, resource });
	if (can.loading) return <>{loading}</>;
	if (!can.allowed) return <>{fallback}</>;
	return <>{children}</>;
}

/**
 * Resolve a trace for the current subject + request, in the resource's
 * workspace as `useCan` checks it. Used by the live UI to surface "why denied"
 * hints next to disabled buttons.
 */
export function useExplain(input: ICanInput | null) {
	const { currentUserId } = useAuth();
	const enabled = Boolean(currentUserId && input);
	return useQuery({
		queryKey: ["iam", "explain", currentUserId, input],
		enabled,
		staleTime: 5_000,
		queryFn: async () => {
			if (!currentUserId || !input) return null;
			// WARN: the scope is the fifth argument here too, as in `isAllowed`.
			return engine.explain(
				currentUserId,
				input.action,
				engineResource(input.resource),
				undefined,
				scopeOf(input.resource),
			);
		},
	});
}
