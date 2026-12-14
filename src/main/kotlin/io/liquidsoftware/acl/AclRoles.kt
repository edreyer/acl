@file:MustUseReturnValues

package io.liquidsoftware.acl

import kotlin.reflect.KClass

/**
 * A role table: which operations each role grants on which resource types, for subjects of type [S] whose roles are
 * of type [Role]. Build one with [aclRoles] and use it in a policy with [AclPolicyBuilder.allowByRole], or in any
 * rule with [allows].
 *
 * A table is immutable once built and safe to share between threads. Roles it doesn't declare grant nothing.
 */
public class AclRoles<in S : Any, Role : Any> internal constructor(
    private val rolesOf: (S) -> Iterable<Role>,
    private val grantsByRole: Map<Role, List<Grant>>,
) {
    /**
     * Whether one of [subject]'s roles, or a role it inherits, grants an operation that covers [operation] on a type
     * that [resource] is an instance of.
     */
    public fun allows(subject: S, operation: Operation, resource: Any): Boolean =
        rolesOf(subject).any { role ->
            grantsByRole[role].orEmpty().any { it.operation.covers(operation) && it.resourceType.isInstance(resource) }
        }

    internal class Grant(val resourceType: KClass<*>, val operation: Operation)
}

/**
 * Declares the roles of an [AclRoles] table. Declaring a role twice, inheriting from a role not declared above, or
 * granting on `Any` throws while the table is built.
 */
@AclDsl
public class AclRolesBuilder<Role : Any> internal constructor() {
    private val grantsByRole = linkedMapOf<Role, List<AclRoles.Grant>>()

    /**
     * Declares [role] with the grants in [block], plus everything the roles it [inherits] grant. Inherited roles must
     * be declared before this one.
     */
    public fun role(role: Role, vararg inherits: Role, block: AclRoleBuilder.() -> Unit = {}) {
        require(role !in grantsByRole) { "Role $role is declared twice" }
        val inherited = inherits.flatMap { parent ->
            requireNotNull(grantsByRole[parent]) { "Role $role inherits $parent, which must be declared before it" }
        }
        grantsByRole[role] = inherited + AclRoleBuilder().apply(block).grants
    }

    internal fun build(): Map<Role, List<AclRoles.Grant>> = grantsByRole.toMap()
}

/** Collects the grants of one role in [AclRolesBuilder.role]. */
@AclDsl
public class AclRoleBuilder internal constructor() {
    internal val grants = mutableListOf<AclRoles.Grant>()

    /** Grants [operation] (and any [more] operations) on resources of type [R] and its subtypes. */
    public inline fun <reified R : Any> grant(operation: Operation, vararg more: Operation) {
        grant(R::class, listOf(operation, *more))
    }

    @PublishedApi
    internal fun grant(resourceType: KClass<*>, operations: List<Operation>) {
        require(resourceType != Any::class) {
            "A grant on Any would apply to every resource. Grant on specific resource types instead."
        }
        operations.mapTo(grants) { AclRoles.Grant(resourceType, it) }
    }
}

/**
 * Builds a role table for subjects of type [S]. [rolesOf] reads a subject's roles; it runs on every check that
 * consults the table, so keep it cheap.
 *
 * ```kotlin
 * val roles = aclRoles(User::roles) {
 *     role(Role.Viewer) { grant<Document>(Read) }
 *     role(Role.Editor, Role.Viewer) { grant<Document>(Write) }
 * }
 * ```
 */
public fun <S : Any, Role : Any> aclRoles(
    rolesOf: (S) -> Iterable<Role>,
    block: AclRolesBuilder<Role>.() -> Unit,
): AclRoles<S, Role> = AclRoles(rolesOf, AclRolesBuilder<Role>().apply(block).build())
