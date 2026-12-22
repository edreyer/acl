# Roles and permissions

> Compiled: every example here is run by
> [`RolesAndPermissionsRecipeTest`](../../src/test/kotlin/io/liquidsoftware/acl/recipes/roles/RolesAndPermissionsRecipeTest.kt).

Role-based access control (RBAC) says what each role may do: viewers read documents,
editors also write them, admins manage them. Declare that once as a role table with
`aclRoles`, and let policies consult it.

## Declare the roles

```kotlin
enum class Role { Viewer, Editor, Publisher, Admin, Analyst }

data class User(val id: String, val teamId: String, val roles: Set<Role>)

data class Document(val id: String, val teamId: String)
data class Report(val id: String)

data object Publish : Operation

val roles = aclRoles<Role> {
    role(Role.Viewer) {
        grant<Document>(Read)
        grant<Report>(Read)
    }
    role(Role.Editor) {
        inherits(Role.Viewer)
        grant<Document>(Write)
    }
    role(Role.Publisher) { grant<Document>(Publish) }
    role(Role.Admin) {
        inherits(Role.Editor, Role.Publisher)
        grant<Document>(Manage)
    }
    role(Role.Analyst) { grant<Report>(Manage) }
}
```

`inherits(Role.Viewer)` gives `Editor` everything `Viewer` grants; a role can inherit from
several, and inherited roles must be declared above it, so a cycle can't be written.
A grant on a type covers its subtypes, and `Manage` covers `Read` and `Write` but not
`Publish`, the same as in a policy.

The table is checked when it is built: declaring a role twice, inheriting from a role not
declared yet, or granting on `Any` throws.

## Use them in policies

```kotlin
val acl = aclCatalog<User> {
    policy<Document> { allowByRole(roles) { it.roles } }
    policy<Report> { allowByRole(roles) { it.roles } }
}

val vic = User("vic", "red", setOf(Role.Viewer))
val eve = User("eve", "red", setOf(Role.Editor))
val pia = User("pia", "blue", setOf(Role.Admin))
val ana = User("ana", "blue", setOf(Role.Analyst))
val doc = Document("doc-1", teamId = "red")
val report = Report("q4")

acl.canRead(vic, doc)        // true
acl.canWrite(vic, doc)       // false, viewers only read
acl.canWrite(eve, doc)       // true
acl.canRead(eve, report)     // true, inherited from Viewer
acl.can(pia, Publish, doc)   // true, inherited from Publisher
acl.canManage(pia, doc)      // true
acl.canRead(ana, doc)        // false, analysts only see reports
acl.canWrite(ana, report)    // true, Manage covers Write
```

`allowByRole(roles) { it.roles }` is one more `allow` rule: it allows whatever the user's roles
grant on the resource. When a user has different roles in different projects or tenants, use
the two-argument form; see [Multi-tenancy](multi-tenancy.md#a-role-per-tenant). Anything the table doesn't grant is denied as usual, with
`NoMatchingAllowRule`. A resource still needs a policy to be checked at all, so a grant on
a type with no policy grants nothing.

## Add conditions

Roles say what someone may do; attributes say where. "Editors write documents, but only
their own team's" needs both. `roles.allows(user.roles, operation, resource)` is a plain check you
can use in any rule:

```kotlin
val teamAcl = aclCatalog<User> {
    policy<Document> {
        allow(Read) { user, doc -> roles.allows(user.roles, Read, doc) }
        allow(Write) { user, doc -> roles.allows(user.roles, Write, doc) && user.teamId == doc.teamId }
    }
}

teamAcl.canRead(pia, doc)                                  // true, Manage covers Read anywhere
teamAcl.canWrite(eve, doc)                                 // true, editor on team red
teamAcl.canWrite(pia, doc)                                 // false, admin but on team blue
teamAcl.canWrite(pia, Document("doc-2", teamId = "blue"))  // true
```

Here the policy doesn't use `allowByRole`: rules are combined with "or", so
`allowByRole(roles) { it.roles }` would let every editor write to every team's documents and the team
condition would never matter. When an operation needs a condition, check the role in the
rule that adds the condition.

## Roles stored in a database

When admins create roles in an admin screen, the role table is rows, and the roles are
strings. Build the table from them:

```kotlin
data class Member(val id: String, val roles: Set<String>)

val operationsByName = mapOf("read" to Read, "write" to Write, "manage" to Manage, "publish" to Publish)

// As loaded from a roles table: role name -> "resource:operation" grants.
val rows = mapOf(
    "viewer" to listOf("document:read"),
    "publisher" to listOf("document:read", "document:publish"),
)

fun loadRoles(rows: Map<String, List<String>>) = aclRoles<String> {
    for ((name, grants) in rows) {
        role(name) {
            for (text in grants) {
                val (resource, operation) = text.split(":")
                val op = requireNotNull(operationsByName[operation]) { "Unknown operation in '$text'" }
                when (resource) {
                    "document" -> grant<Document>(op)
                    "report" -> grant<Report>(op)
                    else -> error("Unknown resource in '$text'")
                }
            }
        }
    }
}

fun catalogFor(roles: AclRoles<String>) = aclCatalog<Member> {
    policy<Document> { allowByRole(roles) { it.roles } }
}

val memberAcl = catalogFor(loadRoles(rows))
val mo = Member("mo", setOf("publisher"))

memberAcl.can(mo, Publish, doc)                         // true
memberAcl.canRead(Member("ivy", setOf("intern")), doc)  // false, undeclared roles grant nothing
```

A typo in a row fails when the table is loaded, not as a silent denial later. Tables and
catalogs are immutable, so when an admin edits a role, build a new table and catalog and
swap the reference your app checks against. Both are cheap to build.

The table can hand out only operations on types that have a policy with `allowByRole`: it
can grant what the code allows, but it can't invent new powers.

## Test with the roles you mean

Tests build a user with exactly the roles they need. To test a policy without the role
table, build a table with only the grant under test:

```kotlin
val publishOnly = aclRoles<Role> { role(Role.Publisher) { grant<Document>(Publish) } }
val publishAcl = aclCatalog<User> { policy<Document> { allowByRole(publishOnly) { it.roles } } }

publishAcl.can(User("p", "red", setOf(Role.Publisher)), Publish, doc)  // true
publishAcl.canRead(User("p", "red", setOf(Role.Publisher)), doc)      // false
```

Keep roles coarse ("editors write documents"), and leave the fine print (whose document,
what state it is in) to the rules, where they can see the resource.
