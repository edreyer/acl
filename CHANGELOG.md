# Changelog

What changed in each release. To upgrade, read "Breaking Changes" and "Changed" for every version after yours.

## [Unreleased]

### Added

- `AclRoles.resourceTypes` lists the types a role table grants on, so a test can catch a grant that no policy uses. See [Testing every grant](docs/recipes.md#testing-every-grant).

## [0.7.0] - 2026-12-22

If you don't use roles, or generic types as resources, there is nothing to change.

### Breaking Changes

- Role tables no longer read roles from the subject, and inheritance is spelled out. The table says what each role may do, and each policy says which roles count. Every old call fails to compile until it is updated:

  | 0.6 | 0.7 |
  | --- | --- |
  | `aclRoles(User::roles) { ... }` | `aclRoles<Role> { ... }` |
  | `role(Editor, Viewer) { grant<Doc>(Write) }` | `role(Editor) { inherits(Viewer); grant<Doc>(Write) }` |
  | `allowByRole(roles)` | `allowByRole(roles) { it.roles }` |
  | `roles.allows(user, Write, doc)` | `roles.allows(user.roles, Write, doc)` |
  | `AclRoles<User, Role>` | `AclRoles<Role>` |

  Check each table as you update it. `role(Viewer, Editor) { ... }` looks like "both roles", but it made `Viewer` inherit everything `Editor` grants. If you meant both, declare each role with its own grants.

- A policy or grant on a type with type arguments, such as `policy<List<Memo>>` or `grant<Page<Memo>>`, throws when the catalog or role table is built. Type arguments are erased at run time, so it applied to every `List` or `Page`. Use `Page<*>`, or declare a type of your own.

### Added

- Roles can depend on the resource, such as a role per project or tenant: `allowByRole(roles) { user, doc -> user.rolesIn(doc.projectId) }`.
- `ifDenied` guards an action: `acl.decide(user, Write, note).ifDenied { throw Forbidden(it.message) }`. Its block gets the `DenialReason` and has to throw or return, so code after the check can't run when access was denied.

### Documentation

- A shorter README and tutorial, and one page of recipes in place of eight. The migration guide from 0.3 to 0.5 stays available [at v0.6.0](https://github.com/edreyer/acl/blob/v0.6.0/docs/migrating-to-0.5.md).
- A recipe that moves checks out of your methods, using context parameters: [Checks outside the method](docs/recipes.md#checks-outside-the-method).

## [0.6.0] - 2026-12-14

No breaking API changes. Upgrading from 0.5 needs only the Kotlin version below, and may surface new compiler warnings where a check result is ignored.

### Changed

- Built with Kotlin 2.5 and depends on `kotlin-stdlib` 2.5. Consuming projects need Kotlin 2.4 or newer (0.5 accepted Kotlin 2.3).

### Added

- Role-based access control: `aclRoles(User::roles) { role(Editor, Viewer) { grant<Document>(Write) } }` declares a role table with inheritance, `allowByRole(roles)` in a policy allows whatever a subject's roles grant, and `roles.allows(subject, operation, resource)` checks a role inside any rule to add conditions. Roles are your own type (an enum, strings from a database). Declaring a role twice, inheriting from an undeclared role or granting on `Any` throws when the table is built. See the README and the rewritten [roles recipe](https://github.com/edreyer/acl/blob/v0.6.0/docs/recipes/roles-and-permissions.md).
- Check results are marked `@MustUseReturnValues`. On Kotlin 2.5 and newer, calling `can`, `canRead`, `decide` and the other checks without using the result is a compiler warning, since an ignored check usually means a missing guard. Code that called a check only for its side effects, or discarded the result on purpose, will see new warnings after upgrading; use the result, or write `val _ = check(...)` where discarding it is intended. Builds with `allWarningsAsErrors` will fail until those call sites are fixed.
- A step-by-step [tutorial](https://github.com/edreyer/acl/blob/v0.6.0/docs/tutorial.md), with every example backed by a test.
- [Recipes](https://github.com/edreyer/acl/blob/v0.6.0/docs/recipes/README.md) for roles and permissions, multi-tenancy, lists and queries, denials as results, audit logging, permission matrix tests, Spring and Ktor. The framework-neutral ones are backed by tests.

## [0.5.0] - 2026-10-20

See [the migration guide](https://github.com/edreyer/acl/blob/v0.6.0/docs/migrating-to-0.5.md) for before-and-after upgrade examples from 0.3 or 0.4.

### Breaking Changes

- `NoMatchingAllowRule` is now a data class carrying the requested `operation` and the resource's `resourceType`, and its message names both, for example "No rule allows Read on com.example.Book". Replace `Denied(NoMatchingAllowRule)` comparisons with `reason is NoMatchingAllowRule`, or construct it with the operation and type.

### Changed

- Built with Kotlin 2.4 and depends on `kotlin-stdlib` 2.4. Consuming projects need Kotlin 2.3 or newer.

### Added

- `AclCatalog.hasPolicyFor(resourceType)` reports whether a resource type routes to exactly one policy, so tests can catch a missing or ambiguous policy that `can*` would report as an ordinary denial.

## [0.4.1] - 2026-10-20

### Changed

- `AmbiguousPolicy.candidates` (and its message) now lists only the conflicting types, not every matching supertype.
- The per-class routing cache no longer keeps resource classes or their classloaders reachable, which matters for apps that reload classes.

### Fixed

- The library runs on JDK 17. 0.4.0 was compiled for JDK 21, so projects on JDK 17 could not resolve or load it.
- The published javadoc jar contains the generated documentation. In 0.4.0 it was empty.

### Documentation

- KDoc on every public class and function, enforced by detekt.
- README and KDoc state that catalogs are immutable and thread-safe, that exceptions thrown by rules propagate out of checks, and that `covers` is not transitive. README adds a Maven install snippet.
- Removed `docs/requirements.md`, the pre-implementation spec; `AGENTS.md` and the README describe the current design.

### Build

- Publishing uses nmcp 1.6.2 through its settings plugin. The release command is now `./gradlew publishAggregationToCentralPortal` (see `RELEASING.md`).
- Detekt 2.0.0-alpha.6. Dependabot opens monthly grouped updates for Gradle dependencies and GitHub Actions.

## [0.4.0] - 2026-10-12

### Added

- `aclCatalog<S> { ... }` returns an `AclCatalog<S>`, so passing the wrong subject type is a compile error.
- `AclCatalog.forSubject(subject)` returns a `SubjectAccess<S>` whose `canRead`/`canWrite`/`canManage`/`can`/`decide` compose with Kotlin collection functions, for example `books.filter(access::canRead)`.
- `allow(...)` accepts several operations, for example `allow(Read, Write) { user, book -> ... }`.
- The build now uses Kotlin explicit API mode.
- Applications can declare their own operations (`data object Approve : Operation`). A custom operation is granted only by rules that name it (`Manage` does not cover it), and an operation can grant others by overriding `covers`.

### Changed

- Rewrote `AGENTS.md`, the README and the docs for the single-module, single-package API. Publishing instructions now live only in `RELEASING.md`.

### Fixed

- `./gradlew publishToMavenLocal` no longer requires a GPG key; artifacts are only required to be signed when publishing to Maven Central.
- Subjects that are subtypes of a policy's subject type (for example, members of a sealed hierarchy) are now accepted instead of failing with `IllegalArgumentException`.
- Resources whose runtime type is a subtype of a registered resource type (subclasses, interface implementations, ORM proxies) now route to the most specific matching policy instead of being denied with `NoPolicyRegistered`.
- A resource that matches two unrelated registered types is denied with the new `AmbiguousPolicy` reason, which names the types, instead of throwing during the check.
- Registering a policy for `Any` is rejected when the catalog is built, since with subtype routing it would replace default deny for every unregistered type.

### Breaking Changes

See [the migration guide](https://github.com/edreyer/acl/blob/v0.6.0/docs/migrating-to-0.5.md) for step-by-step upgrade instructions.

- All public types moved to the single package `io.liquidsoftware.acl`. The `catalog`, `decision` and `policy` subpackages are gone.
- `aclCatalog { policy<User, Book> { ... } }` is now `aclCatalog<User> { policy<Book> { ... } }`.
- `AclCatalog` methods take `resource: Any` and a subject of the catalog's type instead of free type parameters. The runtime "Expected subject of type" check is gone because the compiler enforces it.
- Removed the collection helpers `canAll`, `canReadAll`, `canWriteAll`, `canManageAll`, `filterBy`, `filterReadableBy`, `filterWritableBy`, `filterManageableBy`, `partitionBy`, `partitionReadableBy`, `partitionWritableBy`, `partitionManageableBy` and `decideAll`, along with `BatchAccessDecision`, `ItemAccessDecision` and `AccessPartition`. Use `forSubject` with `filter`, `partition`, `all` or `associateWith`.
- `AclRule` is no longer public, and `AclPolicy.resourceType` is internal.
- `Operation` is now an interface instead of an enum. `Operation.Read`, `Operation.Write` and `Operation.Manage` keep their names, but `Operation.entries`, `values()`, `valueOf()` and exhaustive `when` over operations are gone.

## [0.3.0] - 2026-04-14

### Added

- Added a new single-module Gradle build as part of the project reset.
- Added the `io.liquidsoftware.acl` package namespace for the reset ACL core.

### Changed

- Reset the project from the previous framework-heavy Maven multi-module layout to a single Gradle ACL core.
- Replaced the previous `io.liquidsoftware.common.security.*` implementation with the `acl2` core model under `io.liquidsoftware.acl.*`.
- Updated the README and project docs to match the new core-first library shape.

### Breaking Changes

- This is a full project reset, not a compatible evolution of the previous codebase.
- Removed the old Maven `acl-*` modules and root `pom.xml`.
- Renamed the public package namespace from `io.liquidsoftware.common.security.*` to `io.liquidsoftware.acl.*`.
- Removed the Ktor and Spring Security adapter modules during the reset.

## [0.2.0] - 2026-03-30

### Added

- Added a domain-facing `Authorizer<S, R>` API to `acl-core`.
- Added the `authorizer { ... }` DSL and `RuleScope<S, R>` for expressing authorization rules directly in domain terms.
- Added authorizer-first Arrow helpers in `acl-arrow`, including `ensureHasAccess`, `ensureCanRead`, `ensureCanWrite`, and `ensureCanManage`.
- Added `DenialContext` so access denials can carry structured context without splitting the error type.
- Added current-subject/current-call authorizer helpers to `acl-ktor`, `acl-spring-security`, and `acl-spring-security-arrow`.

### Changed

- Reworked the README to lead with the authorizer-first API and move the lower-level ACL engine to an advanced section.

### Breaking Changes

- `AuthorizationError` now uses a single denial type: `AccessDenied`.
- The old `PermissionDenied` subtype has been removed.
- Low-level ACL failures now attach `DenialContext.Acl(resourceId, subjectId)` to `AccessDenied`.
- Generic authorizer failures now use `AccessDenied(permission, DenialContext.Unknown)`.
- Code that previously matched on `PermissionDenied` must now inspect `AccessDenied.context`.
