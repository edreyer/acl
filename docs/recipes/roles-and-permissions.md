# Roles and permissions

> Compiled: every example here is run by
> [`RolesAndPermissionsRecipeTest`](../../src/test/kotlin/io/liquidsoftware/acl/recipes/roles/RolesAndPermissionsRecipeTest.kt)
> and, for [Roles as data](#roles-as-data), by
> [`RolesAsDataRecipeTest`](../../src/test/kotlin/io/liquidsoftware/acl/recipes/roles/RolesAsDataRecipeTest.kt).

The library has no idea of a role, by design. Your app probably does: roles stored in a
database, granted by an admin screen. Keep that machinery where it is, and hand the
catalog a subject that already knows what it may do.

## Put permissions on the subject

Resolve roles to a set of permissions when you load the user (at login, or per request),
and let rules read the permissions:

```kotlin
enum class Permission { ViewAllInvoices, ApproveInvoices, ExportInvoices }

data class User(val id: String, val permissions: Set<Permission>) {
    fun has(permission: Permission) = permission in permissions
}

data class Invoice(val id: String, val ownerId: String)

data object Approve : Operation
data object Export : Operation

val acl = aclCatalog<User> {
    policy<Invoice> {
        allow(Read) { user -> user.has(Permission.ViewAllInvoices) }
        allow(Read, Write) { user, invoice -> user.id == invoice.ownerId }
        allow(Approve) { user, invoice -> user.has(Permission.ApproveInvoices) && user.id != invoice.ownerId }
        allow(Export) { user -> user.has(Permission.ExportInvoices) }
    }
}
```

A permission says what a user may do; a rule says when. "Accountants approve invoices"
is a permission, "but never their own" is the rule.

## Map roles to permissions in one place

```kotlin
enum class Role(val permissions: Set<Permission>) {
    Clerk(emptySet()),
    Accountant(setOf(Permission.ViewAllInvoices, Permission.ApproveInvoices)),
    Auditor(setOf(Permission.ViewAllInvoices, Permission.ExportInvoices)),
}

fun userWithRoles(id: String, roles: Set<Role>): User =
    User(id, roles.flatMapTo(mutableSetOf()) { it.permissions })
```

If roles live in a database table instead of an enum, the shape is the same: one query
turns the user's roles into a `Set<Permission>` before the first check.

```kotlin
val clara = userWithRoles("clara", setOf(Role.Clerk))
val ann = userWithRoles("ann", setOf(Role.Accountant))
val olga = userWithRoles("olga", setOf(Role.Auditor))
val invoice = Invoice("inv-1", ownerId = "clara")

acl.canRead(clara, invoice)                              // true, she owns it
acl.canRead(olga, invoice)                               // true, ViewAllInvoices
acl.canWrite(olga, invoice)                              // false, auditors only look
acl.can(ann, Approve, invoice)                           // true
acl.can(clara, Approve, invoice)                         // false, clerks can't approve
acl.can(ann, Approve, Invoice("inv-2", ownerId = "ann")) // false, nobody approves their own invoice
acl.can(olga, Export, invoice)                           // true
```

## Why not check roles in the rules?

`allow(Approve) { it.role == Role.Accountant }` works, but it ties every policy to today's
org chart. With permissions in between:

- adding a role, or giving an existing one more power, changes the `Role` table and no policy
- tests build exactly the user they mean, without knowing which role grants what:

```kotlin
val approver = User("ann", setOf(Permission.ApproveInvoices))
acl.can(approver, Approve, invoice)  // true
```

Keep `Permission` coarse ("may approve invoices"), and leave the fine print (whose
invoice, what state it is in) to the rules, where it can see the resource.

## Roles as data

The `Role` enum above is fixed at compile time. When admins should be able to create
roles, or change what a role may do, without a deploy, store the role table as rows (a
database table, a config file) and make the permission itself data: a resource name plus
an operation.

```kotlin
data object Publish : Operation

data class Grant(val resource: String, val operation: Operation)

val operationsByName = mapOf("read" to Read, "write" to Write, "manage" to Manage, "publish" to Publish)

fun parseGrant(text: String): Grant {
    val (resource, operation) = text.split(":")
    return Grant(resource, requireNotNull(operationsByName[operation]) { "Unknown operation in '$text'" })
}

class RoleTable(rows: Map<String, List<String>>) {
    private val grants: Map<String, Set<Grant>> = rows.mapValues { (_, row) -> row.mapTo(mutableSetOf(), ::parseGrant) }

    fun grantsFor(roles: Set<String>): Set<Grant> = roles.flatMapTo(mutableSetOf()) { grants[it].orEmpty() }
}

data class Member(val id: String, val teamId: String, val grants: Set<Grant>) {
    fun may(resource: String, operation: Operation): Boolean =
        grants.any { it.resource == resource && it.operation.covers(operation) }
}
```

`may` asks `covers`, so a `report:manage` row grants read and write on reports, the same
way `allow(Manage)` does in a policy. Parsing fails on a typo when the table is loaded,
not as a silent denial later.

A rule only sees the subject and the resource, not the operation being checked, so write
one rule per operation. A small extension on the policy builder does that for you:

```kotlin
fun <R : Any> AclPolicyBuilder<Member, R>.allowByRole(resource: String, vararg operations: Operation) {
    for (operation in operations) {
        allow(operation) { member -> member.may(resource, operation) }
    }
}

data class Document(val id: String, val teamId: String)
data class Report(val id: String)

val acl = aclCatalog<Member> {
    policy<Document> {
        allowByRole("document", Read, Publish)
        allow(Write) { member, doc -> member.may("document", Write) && member.teamId == doc.teamId }
    }
    policy<Report> {
        allowByRole("report", Read, Write)
    }
}
```

The policies say which operations a role can unlock at all; the table says which roles
unlock them. `Write` on documents mixes the two: the role must grant it, and only on the
member's own team. Rules are combined with "or", so don't also list `Write` in
`allowByRole("document", ...)`, or editors could write to every team's documents.

```kotlin
val roleTable = RoleTable(
    mapOf(
        "viewer" to listOf("document:read", "report:read"),
        "editor" to listOf("document:read", "document:write"),
        "publisher" to listOf("document:publish"),
        "analyst" to listOf("report:manage"),
    ),
)

fun member(id: String, teamId: String, vararg roles: String) =
    Member(id, teamId, roleTable.grantsFor(roles.toSet()))

val vic = member("vic", "red", "viewer")
val eve = member("eve", "red", "editor")
val pat = member("pat", "blue", "editor", "publisher")
val ana = member("ana", "blue", "analyst")
val doc = Document("doc-1", teamId = "red")
val report = Report("q4")

acl.canRead(vic, doc)                                   // true
acl.canWrite(vic, doc)                                  // false, viewers only read
acl.can(pat, Publish, doc)                              // true, publisher role
acl.can(eve, Publish, doc)                              // false
acl.canRead(ana, doc)                                   // false, analysts only see reports
acl.canWrite(ana, report)                               // true, report:manage covers write
acl.canWrite(eve, doc)                                  // true, editor on team red
acl.canWrite(pat, doc)                                  // false, editor but on team blue
acl.canWrite(pat, Document("doc-2", teamId = "blue"))   // true
```

The catalog is built once at startup and never changes. When an admin edits the table,
members pick up the new grants the next time you resolve them (per request, or at the
next login if you cache grants in the session):

```kotlin
val updated = RoleTable(mapOf("viewer" to listOf("document:read", "document:publish")))
val vicTomorrow = Member("vic", "red", updated.grantsFor(setOf("viewer")))
acl.can(vicTomorrow, Publish, doc)  // true, no new catalog needed
```

Two things to keep in mind:

- The resource names in the table (`"document"`, `"report"`) and in `allowByRole` have to
  match. A test that loads your real table and checks every name against the ones your
  policies use catches a renamed resource before an admin does.
- An operation a policy never lists can't be granted by the table. That's the point: the
  table can hand out what the code allows, but not invent new powers.
