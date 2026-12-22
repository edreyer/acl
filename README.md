# ACL

`acl` is a small Kotlin library that answers one question well:

> Can subject `A` perform operation `X` on resource `B`?

Rules are plain Kotlin over your own types, roles are a few lines, there are no framework dependencies, and anything no rule allows is denied.

## Quick Start

**1. Add the dependency**

```kotlin
dependencies {
    implementation("io.liquidsoftware:acl:0.6.0")
}
```

**2. Write rules over your own types**

```kotlin
import io.liquidsoftware.acl.AccessDecision
import io.liquidsoftware.acl.Operation.Manage
import io.liquidsoftware.acl.Operation.Read
import io.liquidsoftware.acl.Operation.Write
import io.liquidsoftware.acl.aclCatalog

data class User(val id: String, val isSystemAdmin: Boolean)
data class Book(val userId: String)

val acl = aclCatalog<User> {
    policy<Book> {
        allow(Manage) { user -> user.isSystemAdmin }
        allow(Read, Write) { user, book -> user.id == book.userId }
    }
}

val bob = User(id = "bob", isSystemAdmin = false)
val admin = User(id = "root", isSystemAdmin = true)
val book = Book(userId = "bob")

acl.canRead(bob, book)      // true
acl.canWrite(bob, book)     // true
acl.canManage(admin, book)  // true

when (val decision = acl.decide(bob, Read, Book(userId = "alice"))) {
    AccessDecision.Granted -> println("granted")
    is AccessDecision.Denied -> println(decision.reason.message)  // "No rule allows Read on com.example.Book"
}
```

To guard an action, use `ifDenied`. Its block has to throw or return, so the code after it only runs when access was granted:

```kotlin
fun rename(user: User, book: Book, title: String) {
    acl.decide(user, Write, book).ifDenied { throw ForbiddenException(it.message) }  // your own exception
    // rename the book
}
```

The catalog is typed on the subject, so `acl.canRead("bob", book)` does not compile.

**3. Or grant by role (RBAC)**

Declare what each role may do once, and let a policy allow whatever a user's roles grant. Roles are your own type: an enum, strings from a database, anything with `equals`.

```kotlin
import io.liquidsoftware.acl.aclRoles

enum class Role { Reader, Librarian, Admin }
data class Patron(val id: String, val roles: Set<Role>)

val roles = aclRoles<Role> {
    role(Role.Reader) { grant<Book>(Read) }
    role(Role.Librarian) {
        inherits(Role.Reader)
        grant<Book>(Write)
    }
    role(Role.Admin) {
        inherits(Role.Librarian)
        grant<Book>(Manage)
    }
}

val library = aclCatalog<Patron> {
    policy<Book> { allowByRole(roles) { it.roles } }
}

val rae = Patron("rae", setOf(Role.Reader))
val lee = Patron("lee", setOf(Role.Librarian))

library.canRead(rae, book)    // true
library.canWrite(rae, book)   // false
library.canWrite(lee, book)   // true, Librarian adds Write to what Reader grants
```

Roles and rules mix freely in one policy; see [Roles](#roles) below.

**Next:** the [tutorial](docs/tutorial.md) builds up a full set of rules step by step. The [recipes](docs/recipes/README.md) cover roles stored in a database, multi-tenancy, list screens, audit logging, Spring and Ktor. Upgrading from 0.3 or 0.4? Follow the [migration guide](docs/migrating-to-0.5.md). Upgrading from 0.5 needs no code changes, but your project must compile with Kotlin 2.4 or newer, and on Kotlin 2.5 an ignored check result is now a compiler warning (see the [changelog](CHANGELOG.md)).

## Installation

Gradle:

```kotlin
dependencies {
    implementation("io.liquidsoftware:acl:0.6.0")
}
```

Maven:

```xml
<dependency>
    <groupId>io.liquidsoftware</groupId>
    <artifactId>acl</artifactId>
    <version>0.6.0</version>
</dependency>
```

Requires JDK 17 or newer (0.4.0 required JDK 21; use 0.4.1 or later on JDK 17) and Kotlin 2.4 or newer, since 0.6 is built with Kotlin 2.5.

What you get:

- pure Kotlin, no framework dependencies
- one policy per resource type, written as a small DSL over your own domain types
- allow-only rules with default deny
- role tables with inheritance, which mix with attribute rules
- built-in `Read`, `Write` and `Manage` operations, plus your own; `Manage` implies `Read` and `Write`
- denials are values with a reason, not exceptions

## Writing Rules

A rule names one or more operations and a predicate. Use a one-argument lambda (or `it`) when only the subject matters, and a two-argument lambda when the rule depends on the resource too:

```kotlin
policy<Book> {
    allow(Manage) { user -> user.isSystemAdmin }                 // subject only
    allow(Read, Write) { user, book -> user.id == book.userId }  // subject and resource
}
```

Any matching rule grants access. If no rule matches, the decision is `Denied(NoMatchingAllowRule(operation, resourceType))`. A rule for `Manage` also grants `Read` and `Write`.

Policies can be declared inline with `policy<R> { ... }` or built separately with `aclPolicy<User, Book> { ... }` and added with `register(policy)`, which is useful when a policy lives next to the resource it protects.

## Roles

A role table says what each role may do; the policy says which roles count. `inherits(Role.Reader)` adds everything `Reader` grants; a role can inherit from several, and inherited roles must be declared first, so cycles can't be written. A grant covers the type's subtypes, and a `Manage` grant covers `Read` and `Write` but none of your own operations, as in a policy. Declaring a role twice, inheriting from an undeclared role, or granting on `Any` throws when the table is built. A role the table doesn't declare grants nothing.

`allowByRole` is an ordinary `allow` rule, so it sits beside attribute rules in a policy, and role grants only apply in policies that use it. Its lambda returns the subject's roles. When those depend on the resource, such as a role per project, take both arguments:

```kotlin
policy<Task> { allowByRole(roles) { user, task -> user.rolesIn(task.projectId) } }
```

When a role should only count under a condition, check it inside the rule with `roles.allows`:

```kotlin
val ownBooksOnly = aclCatalog<Patron> {
    policy<Book> {
        allow(Read) { patron, book -> roles.allows(patron.roles, Read, book) }
        allow(Write) { patron, book -> roles.allows(patron.roles, Write, book) && patron.id == book.userId }
    }
}
```

Don't also add `allowByRole(roles) { it.roles }` to that policy: rules are combined with "or", so it would allow every librarian to write every book. A role table is immutable; to change roles at runtime, build a new table and catalog. The [roles recipe](docs/recipes/roles-and-permissions.md) covers tables loaded from a database, conditions and testing.

## Custom Operations

`Read`, `Write` and `Manage` are built in. Declare your own operations as objects:

```kotlin
import io.liquidsoftware.acl.Operation

data object Approve : Operation
data object Share : Operation

val acl = aclCatalog<User> {
    policy<Invoice> {
        allow(Manage) { user -> user.isSystemAdmin }
        allow(Approve) { user, invoice -> user.id == invoice.approverId }
    }
}

acl.can(bob, Approve, invoice)            // true
acl.can(admin, Approve, invoice)          // false, Manage does not cover custom operations
acl.forSubject(bob).can(Share, invoice)   // false, no rule for Share
```

A custom operation is granted only by rules that name it, so adding one never widens what `Manage` grants. That keeps separation-of-duties rules like "admins can't approve invoices" intact. If a role should get both, name both:

```kotlin
allow(Manage, Approve) { user -> user.isSystemAdmin }
```

A custom operation covers only itself. To make one operation grant others, override `covers`:

```kotlin
data object Edit : Operation {
    override fun covers(requested: Operation) = requested == Edit || requested == Read || requested == Write
}
```

`covers` is not transitive. If `Super` covers `Edit` and `Edit` covers `Read`, a rule for `Super` grants `Read` only if `Super.covers(Read)` is itself true.

Operations are compared with `==`, so declare them as objects or data classes. An instance of a plain class only equals itself, so a check with a new instance is denied.

### Exhaustive `when` over your operations

`Operation` is open so you can add operations, which means a `when` over `Operation` needs an `else` branch. For exhaustive matching, declare your operations as a sealed interface that extends `Operation`:

```kotlin
sealed interface InvoiceOperation : Operation {
    data object Approve : InvoiceOperation
    data object Share : InvoiceOperation
}

val acl = aclCatalog<User> {
    policy<Invoice> {
        allow(InvoiceOperation.Approve) { user, invoice -> user.id == invoice.approverId }
        allow(InvoiceOperation.Share) { user -> user.isSystemAdmin }
    }
}

fun auditLabel(operation: InvoiceOperation): String = when (operation) {
    InvoiceOperation.Approve -> "approved"
    InvoiceOperation.Share -> "shared"
}  // no else: adding an operation to InvoiceOperation is a compile error here until it is handled

fun perform(user: User, operation: InvoiceOperation, invoice: Invoice) {
    if (acl.can(user, operation, invoice)) {
        audit.record(user, auditLabel(operation), invoice)
    }
}
```

They are ordinary operations everywhere else: rules and checks take them like any other `Operation`. The built-in `Read`, `Write` and `Manage` can't join your sealed set, so a `when` that also matches them still needs an `else`.

## Checking Many Resources

Bind the subject once with `forSubject`, then use Kotlin's collection functions:

```kotlin
val access = acl.forSubject(bob)

access.canRead(book)
books.filter(access::canRead)
val (editable, readOnly) = books.partition(access::canWrite)
books.all(access::canManage)
books.associateWith { access.decide(Read, it) }
```

## Type Hierarchies

Subjects can be any subtype of the catalog's subject type, so a sealed principal works as-is. Resources are routed to the policy registered for their most specific type, so subclasses and proxies fall back to their parent's policy unless they have their own:

```kotlin
sealed interface Principal { val id: String }
data class Member(override val id: String) : Principal
data class Admin(override val id: String) : Principal

open class Document(val ownerId: String)
class Contract(ownerId: String) : Document(ownerId)
class SecretDocument(ownerId: String) : Document(ownerId)

val acl = aclCatalog<Principal> {
    policy<Document> {
        allow(Manage) { it is Admin }
        allow(Read) { principal, doc -> principal.id == doc.ownerId }
    }
    policy<SecretDocument> {
        allow(Manage) { it is Admin }
    }
}

acl.canRead(Member("bob"), Contract("bob"))        // true, uses the Document policy
acl.canRead(Member("bob"), SecretDocument("bob"))  // false, SecretDocument has its own policy
```

If a resource matches two registered types and neither is a subtype of the other (for example, two interfaces it implements), it is denied with `AmbiguousPolicy`, which names both types. Register a policy for the concrete type to resolve it. A resource with no matching policy is denied with `NoPolicyRegistered`. Through `can*` that looks like any other denial, so assert your wiring in tests with `hasPolicyFor`:

```kotlin
assertTrue(acl.hasPolicyFor(Contract::class))  // routes to the Document policy
```

`policy<Any>` is rejected when the catalog is built, because it would apply to every resource without its own policy and quietly replace default deny. A type with type arguments, such as `policy<Page<Memo>>` or `grant<Page<Memo>>`, is rejected too: they are erased at run time, so it would apply to every `Page`. Use `Page<*>` or a type of your own.

## Behavior

The following behavior is covered by tests:

- the catalog's subject type is checked at compile time
- subjects may be any subtype of the catalog's subject type
- resources route to the policy for their most specific registered type
- ambiguous routing is denied with `AmbiguousPolicy`; duplicate registration for one type and `policy<Any>` are rejected when the catalog is built
- one `allow` rule can grant several operations
- `Manage` implies `Read` and `Write` but not custom operations; other operations imply only themselves unless they override `covers`
- empty policies deny all access; resources with no policy are denied
- `hasPolicyFor` is true only when a type routes to exactly one policy
- denied decisions carry a structured reason with a human-readable message

A catalog is immutable once built and safe to share between threads; it caches routing per resource class. Rules run on the calling thread, and the library does not catch exceptions they throw: a rule that throws (for example, by touching a lazy ORM relation outside its session) makes the check throw. Denials are never exceptions.

## Using a Local Build

To try unreleased changes from another Gradle project, either publish to your local Maven repository:

```bash
./gradlew publishToMavenLocal
```

and add `mavenLocal()` to the consuming project's repositories, or include this checkout as a composite build in the consumer's `settings.gradle.kts`:

```kotlin
includeBuild("../acl")
```

## More

- [docs/tutorial.md](docs/tutorial.md) walks through the library step by step.
- [docs/recipes](docs/recipes/README.md) has short recipes for common problems and frameworks.
- [docs/migrating-to-0.5.md](docs/migrating-to-0.5.md) explains how to upgrade from 0.3 or 0.4.
- [CHANGELOG.md](CHANGELOG.md) lists changes by release.
- [RELEASING.md](RELEASING.md) covers publishing to Maven Central.
- [docs/limitations-and-future-work.md](docs/limitations-and-future-work.md) tracks known limitations and ideas.
