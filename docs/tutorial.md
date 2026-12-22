# Tutorial

Build the access rules for a small notes app, one idea at a time.

The examples use these imports:

```kotlin
import io.liquidsoftware.acl.*
import io.liquidsoftware.acl.Operation.Manage
import io.liquidsoftware.acl.Operation.Read
import io.liquidsoftware.acl.Operation.Write
```

## 1. Write a rule

Users and notes are your own classes. They don't need to implement anything.

```kotlin
data class User(val id: String, val isAdmin: Boolean = false)

data class Note(
    val ownerId: String,
    val text: String,
    val sharedWith: Set<String> = emptySet(),
    val isPublic: Boolean = false,
)

val acl = aclCatalog<User> {
    policy<Note> {
        allow(Read, Write) { user, note -> user.id == note.ownerId }
    }
}
```

A **catalog** holds one **policy** for each type, and a policy is a list of rules. Read this rule aloud: "allow reading and writing when the user owns the note."

```kotlin
val ann = User("ann")
val bob = User("bob")
val plan = Note(ownerId = "ann", text = "Plan")

acl.canRead(ann, plan)  // true
acl.canRead(bob, plan)  // false
```

No rule allows Bob, so he is denied. You never write a "deny" rule.

## 2. Add more rules

Notes can also be shared or public, and admins can do everything:

```kotlin
val acl = aclCatalog<User> {
    policy<Note> {
        allow(Read, Write) { user, note -> user.id == note.ownerId }
        allow(Read) { user, note -> user.id in note.sharedWith }
        allow(Read) { _, note -> note.isPublic }
        allow(Manage) { user -> user.isAdmin }
    }
}

val admin = User("root", isAdmin = true)
val draft = Note(ownerId = "ann", text = "Draft", sharedWith = setOf("bob"))

acl.canRead(bob, draft)     // true, Ann shared it with him
acl.canWrite(bob, draft)    // false, sharing only allows reading
acl.canWrite(admin, draft)  // true, Manage includes Read and Write
```

One matching rule is enough, and the order doesn't matter. A rule with one argument looks only at the user.

## 3. Guard an action

`can` answers yes or no. To stop someone, use `decide` with `ifDenied`:

```kotlin
class Forbidden(message: String) : RuntimeException(message)

fun edit(user: User, note: Note, text: String): Note {
    acl.decide(user, Write, note).ifDenied { throw Forbidden(it.message) }
    return note.copy(text = text)
}

edit(ann, draft, "Final")  // returns the edited note
edit(bob, draft, "Mine")   // throws Forbidden: "No rule allows Write on com.example.Note"
```

The block has to throw or return. If it only logged, the code after it would still run, so that doesn't compile.

The block receives the reason. There are three:

| Reason | What it means |
| --- | --- |
| `NoMatchingAllowRule` | A normal "no". |
| `NoPolicyRegistered` | This type has no policy. You probably forgot one. |
| `AmbiguousPolicy` | Two unrelated policies match, such as two interfaces. Add a policy for the type itself. |

## 4. Show only what's allowed

Bind the user once, then use Kotlin's own collection functions:

```kotlin
data class NoteRow(val note: Note, val canEdit: Boolean)

val access = acl.forSubject(bob)

val visible = listOf(plan, draft).filter(access::canRead)      // only the draft
val rows = visible.map { NoteRow(it, access.canWrite(it)) }    // canEdit is false
```

## 5. Add your own operations

Sharing and archiving are not quite "write", so give them names:

```kotlin
enum class NoteOp : Operation { Share, Archive }

val acl = aclCatalog<User> {
    policy<Note> {
        // the rules from step 2, and:
        allow(NoteOp.Share, NoteOp.Archive) { user, note -> user.id == note.ownerId }
    }
}

acl.can(ann, NoteOp.Share, draft)    // true
acl.can(admin, NoteOp.Share, draft)  // false
```

The last line is on purpose. `Manage` never includes your own operations, so adding one doesn't quietly give it to every admin. If admins should have it, say so: `allow(Manage, NoteOp.Archive) { it.isAdmin }`.

An enum can also build a menu:

```kotlin
NoteOp.entries.filter { acl.can(ann, it, draft) }  // [Share, Archive]
```

## 6. Add roles

Now notes belong to projects, and people have a role in each project. A role table says what each role may do:

```kotlin
enum class Role { Viewer, Editor }

data class User(val id: String, val roles: Map<String, Set<Role>> = emptyMap()) {
    fun rolesIn(projectId: String) = roles[projectId].orEmpty()
}

data class Note(val ownerId: String, val projectId: String)

val roles = aclRoles<Role> {
    role(Role.Viewer) { grant<Note>(Read) }
    role(Role.Editor) {
        inherits(Role.Viewer)
        grant<Note>(Write, NoteOp.Archive)
    }
}
```

The policy says which roles the user has for this note:

```kotlin
val acl = aclCatalog<User> {
    policy<Note> {
        allowByRole(roles) { user, note -> user.rolesIn(note.projectId) }
        allow(Read, Write) { user, note -> user.id == note.ownerId }
    }
}

val eve = User("eve", mapOf("red" to setOf(Role.Editor), "blue" to setOf(Role.Viewer)))

acl.canWrite(eve, Note("ann", projectId = "red"))   // true, she is an editor there
acl.canWrite(eve, Note("ann", projectId = "blue"))  // false, only a viewer
acl.canRead(eve, Note("ann", projectId = "green"))  // false, no role there
acl.canWrite(eve, Note("eve", projectId = "green")) // true, it's her own note
```

`allowByRole` is one more rule, so it works next to the others. If your roles apply everywhere, use one argument: `allowByRole(roles) { it.roles }`.

## 7. Test the rules

Build the catalog and ask it questions:

```kotlin
@Test
fun viewers_can_only_read() {
    val vic = User("vic", mapOf("red" to setOf(Role.Viewer)))
    val note = Note("ann", projectId = "red")

    assertTrue(acl.canRead(vic, note))
    assertFalse(acl.canWrite(vic, note))
}

@Test
fun every_type_has_a_policy() {
    assertTrue(acl.hasPolicyFor(Note::class))
}
```

The second test matters because a forgotten policy looks like any other "no". List every type you check.

That's the whole library. The [recipes](recipes.md) show how to solve common problems with it.
