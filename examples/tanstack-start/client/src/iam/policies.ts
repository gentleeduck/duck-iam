import { access } from "./config";

/**
 * Per-workspace gate: allows reading, updating, deleting and commenting on a
 * post of the requester's own workspace. Demonstrates `resourceAttr`
 * per-resource narrowing on the post shape.
 *
 * The rules of this policy are allows under `deny-overrides`, so any one that
 * matches allows on its own. A rule that left out the workspace would let a
 * user act on another workspace's posts. So every rule here, publishing and
 * writing a comment too, checks the workspace itself, and a request no rule
 * allows is denied. Creating a post, reading a comment and the user resource
 * have no rule here, so only the roles decide them.
 */
const workspaceGate = access
	.defineRule("workspace-gate")
	.allow()
	.on("read", "update", "delete", "comment")
	.of("post")
	.when((w) =>
		w.resourceAttr("workspaceId", "eq", "$subject.attributes.workspaceId"),
	)
	.priority(100)
	.build();

/**
 * Draft posts visible only to owner or editor+.
 */
const denyDraftRead = access
	.defineRule("post.deny-draft-read")
	.deny()
	.on("read")
	.of("post")
	.when((w) =>
		w
			.resourceAttr("published", "eq", false)
			.not((n) => n.resourceAttr("ownerId", "eq", "$subject.id"))
			.not((n) => n.roles("editor", "admin")),
	)
	.priority(80)
	.build();

/**
 * Publishing window: editors can only publish a post of their own workspace
 * between 09:00 and 23:59 (business hours). Admins bypass the hours, not the
 * workspace. A request with no hour is outside the window. Demonstrates env()
 * + or().
 */
const publishWindow = access
	.defineRule("post.publish-window")
	.allow()
	.on("publish")
	.of("post")
	.when((w) =>
		w
			.resourceAttr("workspaceId", "eq", "$subject.attributes.workspaceId")
			.or((o) => o.env("hour", "gte", 9).role("admin")),
	)
	.priority(50)
	.build();

/**
 * Comments of the requester's own workspace are deletable by their owner OR
 * by editor+. The roles decide too, and only editor and admin grant deleting a
 * comment, so an owner below editor still cannot. A comment's `workspaceId` is
 * its post's. Demonstrates nested `or` + role() check.
 */
const commentDelete = access
	.defineRule("comment.delete")
	.allow()
	.on("delete")
	.of("comment")
	.when((w) =>
		w
			.resourceAttr("workspaceId", "eq", "$subject.attributes.workspaceId")
			.or((o) =>
				o
					.resourceAttr("ownerId", "eq", "$subject.id")
					.role("editor")
					.role("admin"),
			),
	)
	.build();

/**
 * Creating or updating a comment of the requester's own workspace. Without a
 * rule for these pairs the policy had nothing to say about them, so the roles
 * alone decided, and an admin, whose role holds in every workspace, could
 * write comments in another workspace. The roles decide too: only author and
 * up comment on a post, and only admin grants creating or updating a comment
 * itself.
 */
const commentWrite = access
	.defineRule("comment.write")
	.allow()
	.on("create", "update")
	.of("comment")
	.when((w) =>
		w.resourceAttr("workspaceId", "eq", "$subject.attributes.workspaceId"),
	)
	.build();

export const blogPolicy = access
	.definePolicy("blog")
	.addRule(workspaceGate)
	.addRule(denyDraftRead)
	.addRule(publishWindow)
	.addRule(commentDelete)
	.addRule(commentWrite)
	.build();

export const POLICIES = [blogPolicy];
