# acl

Authorization for Kotlin. `acl` answers one question: may this user do this to that?

You write the rules in Kotlin, over your own types. Anything no rule allows is denied.

```kotlin
implementation("io.liquidsoftware:acl:0.7.0")
```

It needs JDK 17 and Kotlin 2.4 or newer, and brings in nothing but the Kotlin standard library.

## Quick start

**Write the rules**

```kotlin
import io.liquidsoftware.acl.*
import io.liquidsoftware.acl.Operation.Manage
import io.liquidsoftware.acl.Operation.Read
import io.liquidsoftware.acl.Operation.Write

data class User(val id: String, val isAdmin: Boolean = false)
data class Note(val ownerId: String, val isPublic: Boolean = false)

val acl = aclCatalog<User> {
    policy<Note> {
        allow(Read, Write) { user, note -> user.id == note.ownerId }
        allow(Read) { _, note -> note.isPublic }
        allow(Manage) { user -> user.isAdmin }
    }
}
```

**Check them**

```kotlin
val ann = User("ann")
val bob = User("bob")
val note = Note(ownerId = "ann")

acl.canRead(ann, note)                            // true
acl.canRead(bob, note)                            // false
acl.canWrite(User("root", isAdmin = true), note)  // true, Manage includes Read and Write
```

**Guard an action**

```kotlin
fun save(user: User, note: Note) {
    acl.decide(user, Write, note).ifDenied { throw Forbidden(it.message) }
    // write to the database
}

save(bob, note)  // throws Forbidden: "No rule allows Write on com.example.Note"
```

The `ifDenied` block has to throw or return, so the code after it only runs when access was granted. `Forbidden` is an exception of your own.

**Filter a list**

```kotlin
val access = acl.forSubject(ann)
notes.filter(access::canRead)
```

## Roles

Say once what each role may do. Then let a policy say which roles the user has.

```kotlin
enum class Role { Viewer, Editor }
data class Member(val id: String, val roles: Set<Role>)

val roles = aclRoles<Role> {
    role(Role.Viewer) { grant<Note>(Read) }
    role(Role.Editor) {
        inherits(Role.Viewer)
        grant<Note>(Write)
    }
}

val teamAcl = aclCatalog<Member> {
    policy<Note> { allowByRole(roles) { it.roles } }
}

teamAcl.canWrite(Member("cat", setOf(Role.Editor)), note)  // true
```

If people have different roles in different projects, use both arguments: `allowByRole(roles) { user, note -> user.rolesIn(note.projectId) }`.

## Your own operations

`Read`, `Write` and `Manage` are built in. Add your own as an enum:

```kotlin
enum class NoteOp : Operation { Share, Archive }

policy<Note> {
    allow(NoteOp.Share) { user, note -> user.id == note.ownerId }
}

acl.can(ann, NoteOp.Share, note)  // true
```

`Manage` never includes your own operations. To give them to admins too, name them: `allow(Manage, NoteOp.Archive) { it.isAdmin }`.

## Good to know

- **Rules add up.** One matching rule is enough, and their order doesn't matter. There is no "deny" rule.
- **Policies don't add up.** A resource uses one policy: the one for its own type, or else its closest supertype.
- **A type with no policy is denied.** Catch a forgotten one in a test with `acl.hasPolicyFor(Note::class)`.
- **Setup mistakes fail at startup.** Building the catalog throws for two policies on one type, and for types that match too much: `policy<Any>` and `policy<List<Note>>`.
- **Checks don't throw,** unless one of your rules does.
- **Rules can't suspend.** Load the data they need before you check.
- **Build the catalog once and share it.** Catalogs and role tables never change and are safe across threads.

## More

- [Tutorial](docs/tutorial.md): build the rules for a small app in seven steps.
- [Recipes](docs/recipes.md): tenants, roles in a database, list queries, audit logs, Spring, Ktor and more.
- [Changelog](CHANGELOG.md): what changed, and how to upgrade.
