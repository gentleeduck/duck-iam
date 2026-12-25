---
'@gentleduck/iam': patch
---

**The course's chapter 6 server checks the path in any case, and checks archive on every route that sets a status.**
The Express middleware compared the path's `documents` segment as written. Express routes `/DOCUMENTS` to the same
handler, so a member of one team read another team's document by changing the case, and a path it did not know was
checked as the team. It now compares the segment in lower case and refuses an unknown one. The create and update
handlers set the status from the body without the `archive` check, so a member who may only update archived a
document by sending `{ "status": "archived" }`. A status that was not text, such as `7`, was stored and then denied
every read of the document, and a body that was not JSON answered 500. The samples now check `archive` whenever
the status changes, refuse a status that is not one of the known values with 400 before any check, and answer 400 to a
body that is not JSON. If you built on chapter 6, take the new middleware and handlers.

**The layering samples no longer grant pairs no role grants.** A policy with a catch-all allow votes allow on every
pair it covers, and the role policy abstains where no role grants one. The cross-policy page's samples let a subject
read billing and delete a team with no role that grants either. The business-hours samples on the targets, layered
example and cross-policy pages allowed a write in a check with no hour. The samples now cover only the pairs they
mean, allow inside the hours, and so deny a check with no hour. The nesting page's in-hours rule now ends at 17:00,
where it allowed every hour from 9. The combining algorithms and building pages narrow their star rules the same way,
so they abstain where they mean nothing. They used to deny an editor's create, and the break-glass rule let a
commander delete a post.

**Other samples now do what their text says.**

- The course's chapter 3 suspension rule sat in a policy that never sees a create or an archive, so a suspended user
  could still do both. It now sits in the lifecycle policy.
- The clearance sample on the dollar variables page denied only a clearance below the level, so a subject with no
  clearance read classified documents. It now denies unless the clearance reaches the level.
- The adapter migration recipe replayed grants from reads that return only the grants active now, with no window.
  From Drizzle, a grant lost the attributes a deny read, one that should end became permanent, and one not yet started
  was lost. The recipe now reads Drizzle grants from `iam_assignments` and replays each with its window and
  attributes, and says the other adapters refuse both.
- The skill's weekend policy denied every write on every day. It now allows writes on weekdays only, so it denies the
  weekend and a check with no day.
- The conditions page said to convert database numbers with `Number()`, which makes a `NULL` into `0` and rounds a
  `bigint` past 2^53. It now shows a conversion that keeps `NULL` as missing and refuses such a number. The course and
  the changelog say the same.
- The validation mixing sample saved a policy other than the one it validated. It now saves that one and refuses a
  field no request can fill.
- The Express nested route under `iamGuard` now type-checks.

**Reference fixes.** The scoped roles page calls a scope from the path a claim. The core schema reference says
`'__rbac__'` is refused as a policy id and that a stored row with it denies every check. The 6.0.0 changelog now says an
`undefined` in a role list denies in both modes. The explain page says `validatePolicy` checks the root of a field, not
the names below it. The typed config pages say a typo in a deny's action or resource allows the request, and how to
catch it. The reference index counts 25 validation codes, and the course index lists all that chapter 8 teaches.

**Check after you upgrade.** No code changes. If you copied the chapter 6 server, the layering or star-rule samples,
the clearance sample or the skill's weekend policy, compare your copy with the new one. If you moved grants between
adapters with the old recipe, compare the grants' windows and attributes with the old store.
