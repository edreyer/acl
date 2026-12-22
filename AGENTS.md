# AGENTS.md

Guidance for anyone, human or AI, changing this repository.

`acl` is a small Kotlin authorization library. It answers: may this subject do this operation to this resource? Keep it small, free of frameworks, and readable to someone who didn't build it. When in doubt, choose the smaller public API.

## Layout

- One Gradle module, one package: `io.liquidsoftware.acl`.
- `AclCatalog.kt` holds the catalog and its checks, `AclPolicy.kt` the `allow` rules, `AclRoles.kt` the role table, `AccessDecision.kt` and `DenialReason.kt` the results, `Operation.kt` the operations.
- `AclPolicyRegistry.kt` (internal) picks the policy for a resource's most specific type and caches the choice per class.
- It builds with JDK 21 and targets JDK 17.

## Design rules

- **Know nothing about apps.** No tenants, storage, HTTP or framework dependencies. Subjects, resources and roles are the caller's own types. Glue for a framework is a recipe, not a module.
- **Denial is data.** Checks return `false` or `Denied(reason)` and never throw. Throw only for setup mistakes, while the catalog or role table is built. Exceptions from a caller's rule pass through.
- **Rules only allow.** Anything not allowed is denied. Don't add a "deny" rule without a real need and a clear order of precedence.
- **Roles stay small.** A role table says what each role may do, and a policy opts in with `allowByRole`. No storage, admin API, catalog-wide grants or live reloading.
- **`Manage` never covers custom operations,** so adding one never widens what admins can do.
- **Let the compiler help.** Keep the catalog typed on its subject, prefer sealed types, and offer one way to do each thing.
- **Use the standard library.** Collections go through `forSubject` with `filter`, `partition` or `all`. Don't add helpers for them.

## Checks

Run `./gradlew check` before pushing. It runs the tests, detekt and the API check, as CI does.

- Every public behavior has a direct test, and every public declaration has KDoc.
- Files with checks in them start with `@file:MustUseReturnValues`, so ignoring a result is a warning.
- `api/acl.api` records the public API. After an intended change, run `./gradlew updateKotlinAbi` on its own and commit the result.

## Docs

- `README.md` is the quick start, `docs/tutorial.md` teaches, `docs/recipes.md` solves specific problems, `CHANGELOG.md` says how to upgrade.
- Say each thing once, in the place a reader would look for it. Use short sentences and plain words, and show code before explaining it.
- The tests in `src/test/.../docs` run the examples. Change an example and its test together. The Spring, Ktor and Arrow recipes have no test here, so compile them by hand when you change them.
- Record user-visible changes in `CHANGELOG.md` under `Unreleased`. Release steps are in `RELEASING.md`.
