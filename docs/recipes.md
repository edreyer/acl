# Recipes

Short answers to common problems. New to the library? Start with the [tutorial](tutorial.md).

**Rules**
[Creating things](#creating-things) ·
[Access from a parent](#access-from-a-parent) ·
[Operations that include others](#operations-that-include-others) ·
[Different kinds of users](#different-kinds-of-users) ·
[One file per policy](#one-file-per-policy)

**Roles and tenants**
[Tenants](#tenants) ·
[Roles with a condition](#roles-with-a-condition) ·
[Roles in a database](#roles-in-a-database)

**In your app**
[Lists from a database](#lists-from-a-database) ·
[404 or 403](#404-or-403) ·
[Checks outside the method](#checks-outside-the-method) ·
[Audit log](#audit-log) ·
[Testing every combination](#testing-every-combination) ·
[Testing every grant](#testing-every-grant) ·
[Spring](#spring) ·
[Ktor](#ktor) ·
[Arrow](#arrow)

## Creating things

There is no note to check yet, so check the place it goes into:

```kotlin
enum class FolderOp : Operation { AddNote }

policy<Folder> {
    allow(FolderOp.AddNote) { user, folder -> user.id in folder.members }
}

acl.can(user, FolderOp.AddNote, folder)
```

If it has no parent, check the draft you are about to save, such as `acl.canWrite(user, Note(ownerId = user.id))`.

For a page or feature that isn't a thing in your data, declare an object:

```kotlin
data object AdminPage

policy<AdminPage> { allow(Read) { it.isAdmin } }

acl.canRead(user, AdminPage)
```

Don't pass the class. `acl.canWrite(user, Note::class)` compiles, but it is always denied.

## Access from a parent

A rule can ask the catalog about another resource. Here, whoever can read a folder can read its files:

```kotlin
val acl: AclCatalog<User> = aclCatalog {
    policy<Folder> { allow(Read) { user, folder -> user.id in folder.members } }
    policy<File> { allow(Read) { user, file -> acl.canRead(user, file.folder) } }
}
```

Write out the type `AclCatalog<User>`, or Kotlin reports a "recursive problem". The catalog has to be a top-level or class property, not a local variable.

## Operations that include others

`Manage` includes `Read` and `Write`. To do the same with your own operation, override `covers`:

```kotlin
data object Comment : Operation

data object Review : Operation {
    override fun covers(requested: Operation) = requested in setOf(Review, Read, Comment)
}

policy<Note> { allow(Review) { user, note -> user.id in note.reviewers } }

acl.can(reviewer, Comment, note)  // true
acl.canRead(reviewer, note)       // true
acl.canWrite(reviewer, note)      // false
```

List every operation it includes. Including `Manage` would not bring `Read` and `Write` along with it.

## Different kinds of users

Services and anonymous visitors can use the same catalog. Make the user type a sealed interface:

```kotlin
sealed interface Caller
data class Person(val id: String) : Caller
data class Service(val scopes: Set<String>) : Caller
data object Anonymous : Caller

val acl = aclCatalog<Caller> {
    policy<Note> {
        allow(Read, Write) { caller, note -> caller is Person && caller.id == note.ownerId }
        allow(Read) { caller -> caller is Service && "notes:read" in caller.scopes }
        allow(Read) { _, note -> note.isPublic }
    }
}
```

## One file per policy

Keep each policy next to the type it protects, and register them all in one place:

```kotlin
// Note.kt
val notePolicy = aclPolicy<User, Note> {
    allow(Read, Write) { user, note -> user.id == note.ownerId }
}

// Acl.kt
val acl = aclCatalog<User> {
    register(notePolicy)
    register(folderPolicy)
}
```

## Tenants

Give people roles per tenant, and use the ones for the resource's tenant. Someone with no role there gets nothing:

```kotlin
data class User(val id: String, val rolesByTenant: Map<String, Set<Role>>) {
    fun rolesIn(tenantId: String) = rolesByTenant[tenantId].orEmpty()
    fun isIn(tenantId: String) = tenantId in rolesByTenant
}

policy<Project> {
    allowByRole(roles) { user, project -> user.rolesIn(project.tenantId) }
    allow(Read) { user, project -> user.isIn(project.tenantId) && project.isPublished }
}
```

Every rule needs the tenant check, because one matching rule is enough. Test it with an outsider who would pass every other check:

```kotlin
val outsider = owner.copy(rolesByTenant = mapOf("other" to setOf(Role.Editor)))

for (operation in listOf(Read, Write, Manage)) {
    assertFalse(acl.can(outsider, operation, project))
}
```

A `policy<TenantOwned>` for a shared interface won't help. A resource uses one policy, so `policy<Project>` would replace it.

## Roles with a condition

To make a role count only sometimes, return no roles when it doesn't. Here, editors work on their own team's documents:

```kotlin
allowByRole(roles) { user, doc -> if (user.teamId == doc.teamId) user.roles else emptySet() }
```

If the condition is about one operation, check the role inside a rule. Here, editors can read a locked document but not write it:

```kotlin
policy<Doc> {
    allow(Read) { user, doc -> roles.allows(user.roles, Read, doc) }
    allow(Write) { user, doc -> roles.allows(user.roles, Write, doc) && !doc.isLocked }
}
```

Don't also add `allowByRole(roles) { it.roles }` to that policy. Rules add up, so it would ignore the lock.

## Roles in a database

Role names can be strings, so you can build the table from rows:

```kotlin
data class GrantRow(val role: String, val resource: String, val operation: String)

val operations = listOf(Read, Write, Manage).associateBy { it.toString() }

fun loadRoles(rows: List<GrantRow>): AclRoles<String> = aclRoles {
    for ((name, grants) in rows.groupBy { it.role }) {
        role(name) {
            for (row in grants) {
                val operation = operations.getValue(row.operation)
                when (row.resource) {
                    "Doc" -> grant<Doc>(operation)
                    "Report" -> grant<Report>(operation)
                    else -> error("Unknown resource ${row.resource}")
                }
            }
        }
    }
}
```

A typo in a row fails here, not later as a mysterious "no". A table can't change once built. When the rows change, build a new table and catalog, and swap them in.

## Lists from a database

Don't load a whole table to filter it. Let the query narrow it down, and let the catalog decide:

```kotlin
fun visibleNotes(user: User, pageSize: Int): List<Note> =
    repository.notesPossiblyVisibleTo(user)  // a Sequence that fetches in batches
        .filter(acl.forSubject(user)::canRead)
        .take(pageSize)
        .toList()
```

The query may return too much, because the catalog drops the extras. It must not return too little. Filtering before `take` keeps every page full.

Load what the rules read, such as the sharing list, in the same query. Rules run once per row.

## 404 or 403

"Forbidden" tells people that the note exists. Answer "not found" to anyone who can't even read it:

```kotlin
sealed interface EditResult {
    data class Edited(val note: Note) : EditResult
    data object Forbidden : EditResult
    data object NotFound : EditResult
}

fun edit(user: User, id: String, text: String): EditResult {
    val note = repository.find(id) ?: return EditResult.NotFound
    acl.decide(user, Write, note).ifDenied {
        return if (acl.canRead(user, note)) EditResult.Forbidden else EditResult.NotFound
    }
    return EditResult.Edited(repository.save(note.copy(text = text)))
}
```

Keep `reason.message` for your logs. It contains your class names.

## Checks outside the method

To keep checks out of your business code, have a method ask for a `Permit` instead of a note. The only way to get one is to pass the check:

```kotlin
class Forbidden(message: String) : RuntimeException(message)

class Permit<out O : Operation, out R : Any> private constructor(val resource: R) {
    companion object {
        context(access: SubjectAccess<User>)
        fun <O : Operation, R : Any> permit(operation: O, resource: R): Permit<O, R> {
            access.decide(operation, resource).ifDenied { throw Forbidden(it.message) }
            return Permit(resource)
        }
    }
}

fun edit(note: Permit<Write, Note>, text: String): Note =
    note.resource.copy(text = text)
```

The user is a [context parameter](https://kotlinlang.org/docs/context-parameters.html), so you name them once, where the request comes in:

```kotlin
// import Permit.Companion.permit
context(acl.forSubject(user)) {
    edit(permit(Write, note), "Hello")
}
```

Passing a plain note, or a permit for `Read`, doesn't compile.

A permit covers only the note inside it, so use `note.resource`. Get it just before you need it, because it isn't checked again. Declare your own operations as `data object`s here, since Kotlin can't use an enum entry as a type.

## Audit log

Record the decision where people act on something:

```kotlin
fun decideAndRecord(user: User, operation: Operation, note: Note): AccessDecision =
    acl.decide(user, operation, note).also { decision ->
        audit.record(user.id, operation.toString(), note.id, decision.granted)
    }
```

Log ids, not whole objects, so personal data stays out. Skip the checks that only filter lists or hide buttons.

A denial with `NoPolicyRegistered` or `AmbiguousPolicy` is a bug in your catalog, so log it as an error.

## Testing every combination

A table shows who may do what. Anything not listed must be denied:

```kotlin
val operations = listOf(Read, Write, Manage) + NoteOp.entries

val expected = mapOf(
    owner to setOf(Read, Write, NoteOp.Share),
    admin to setOf(Read, Write, Manage),
    stranger to emptySet(),
)

@Test
fun permissions() {
    for ((user, allowed) in expected) {
        assertEquals(allowed, operations.filter { acl.can(user, it, note) }.toSet(), user.id)
    }
}
```

A new `NoteOp` is denied for everyone until you add it to the table.

## Testing every grant

A grant does nothing if its type has no policy, or if the policy forgets `allowByRole`. The check is just denied. To catch that, try every grant on a sample of each type:

```kotlin
val samples = listOf(Project("acme"), Doc())
val operations = listOf(Read, Write, Manage)

@Test
fun every_granted_type_has_a_sample() {
    for (type in roles.resourceTypes) {
        assertTrue(samples.any { type.isInstance(it) }, "Add a sample $type")
    }
}

@Test
fun every_grant_works() {
    for (role in Role.entries) for (operation in operations) for (sample in samples) {
        if (roles.allows(setOf(role), operation, sample)) {
            assertTrue(acl.can(userWith(role), operation, sample), "$role can't $operation $sample")
        }
    }
}
```

- `userWith(role)` is a user with only that role, who owns none of the samples. Otherwise another rule could hide the mistake.
- Pick samples that meet your rules' other conditions, such as an unlocked document.
- Add a sample for each subtype that has its own policy, and add your own operations to `operations`.
- If several catalogs share the table, run the second test on each catalog with its own samples.

## Spring

Make the catalog a bean, check in the service, and handle denials in one place:

```kotlin
@Configuration
class AclConfig {
    @Bean
    fun acl(): AclCatalog<User> = aclCatalog { register(notePolicy) }
}

class ForbiddenException(val reason: DenialReason) : RuntimeException(reason.message)

@Service
class NoteService(private val acl: AclCatalog<User>, private val notes: NoteRepository) {
    @Transactional
    fun edit(user: User, id: String, text: String) {
        val note = notes.findByIdOrNull(id)
            ?: throw ResponseStatusException(HttpStatus.NOT_FOUND)
        acl.decide(user, Write, note).ifDenied { throw ForbiddenException(it) }
        note.text = text
    }
}

@RestControllerAdvice
class ForbiddenHandler {
    private val log = LoggerFactory.getLogger(javaClass)

    @ExceptionHandler
    @ResponseStatus(HttpStatus.FORBIDDEN)
    fun forbidden(exception: ForbiddenException) = log.info(exception.message)
}
```

Put your `User` on the principal at login, and controllers can pass it in with `@AuthenticationPrincipal`. Checking inside the transaction lets rules read lazy relations.

## Ktor

Load your user when the request is authenticated, check in the route, and handle denials in one place:

```kotlin
class ForbiddenException(val reason: DenialReason) : RuntimeException(reason.message)

fun Application.notes(acl: AclCatalog<User>, users: UserRepository, notes: NoteRepository) {
    install(Authentication) {
        bearer { authenticate { token -> users.findByToken(token.token) } }
    }
    install(StatusPages) {
        exception<ForbiddenException> { call, cause ->
            call.application.log.info(cause.message)
            call.respond(HttpStatusCode.Forbidden)
        }
    }
    routing {
        authenticate {
            get("/notes/{id}") {
                val user = call.principal<User>()!!
                val note = notes.find(call.parameters["id"]!!)
                    ?: return@get call.respond(HttpStatusCode.NotFound)
                acl.decide(user, Read, note).ifDenied { throw ForbiddenException(it) }
                call.respondText(note.text)
            }
        }
    }
}
```

## Arrow

`raise` leaves the block, so it fits `ifDenied`:

```kotlin
data class Forbidden(val reason: DenialReason)

fun edit(user: User, note: Note, text: String): Either<Forbidden, Note> = either {
    acl.decide(user, Write, note).ifDenied { raise(Forbidden(it)) }
    note.copy(text = text)
}
```
