@file:MustUseReturnValues

package io.liquidsoftware.acl

import kotlin.reflect.KClass
import kotlin.reflect.typeOf

/**
 * A role table: which operations each [Role] grants on which resource types. Build one with [aclRoles], and use it in
 * a policy with [AclPolicyBuilder.allowByRole] or in any rule with [allows].
 *
 * The table doesn't know who holds a role; the policy says that. It is immutable once built and safe to share between
 * threads. Roles it doesn't declare grant nothing.
 */
public class AclRoles<Role : Any> internal constructor(
    private val grantsByRole: Map<Role, List<Grant>>,
) {
    /**
     * The types this table grants on, as named in [AclRoleBuilder.grant]. Each is listed once, however many roles
     * grant on it. Meant for tests: a grant does nothing unless a policy uses the table, so check that every type
     * listed here has a resource your tests try.
     */
    public val resourceTypes: Set<KClass<*>> = grantsByRole.values.flatten().map { it.resourceType }.toSet()

    /**
     * Whether one of the [held] roles, or a role it inherits, grants an operation that covers [operation] on a type
     * that [resource] is an instance of.
     */
    public fun allows(held: Iterable<Role>, operation: Operation, resource: Any): Boolean =
        held.any { role ->
            grantsByRole[role].orEmpty().any { it.operation.covers(operation) && it.resourceType.isInstance(resource) }
        }

    internal class Grant(val resourceType: KClass<*>, val operation: Operation)
}

/**
 * Declares the roles of an [AclRoles] table. Declaring a role twice, inheriting from a role not declared above, or
 * granting on `Any` or on a type with type arguments throws while the table is built.
 */
@AclDsl
public class AclRolesBuilder<Role : Any> internal constructor() {
    private val grantsByRole = linkedMapOf<Role, List<AclRoles.Grant>>()

    /** Declares [role] with the grants in [block]. */
    public fun role(role: Role, block: AclRoleBuilder<Role>.() -> Unit = {}) {
        require(role !in grantsByRole) { "Role $role is declared twice" }
        val builder = AclRoleBuilder<Role> { parent ->
            requireNotNull(grantsByRole[parent]) { "Role $role inherits $parent, which must be declared before it" }
        }
        grantsByRole[role] = builder.apply(block).grants.toList()
    }

    internal fun build(): AclRoles<Role> = AclRoles(grantsByRole.toMap())
}

/** Collects what one role grants, in [AclRolesBuilder.role]. */
@AclDsl
public class AclRoleBuilder<Role : Any> internal constructor(
    private val grantsOf: (Role) -> List<AclRoles.Grant>,
) {
    internal val grants = mutableListOf<AclRoles.Grant>()

    /** Adds everything [role] (and any [more] roles) grants. Those roles must be declared before this one. */
    public fun inherits(role: Role, vararg more: Role) {
        listOf(role, *more).flatMapTo(grants, grantsOf)
    }

    /** Grants [operation] (and any [more] operations) on resources of type [R] and its subtypes. */
    public inline fun <reified R : Any> grant(operation: Operation, vararg more: Operation) {
        grant(R::class.requireNoTypeArguments(typeOf<R>()), listOf(operation, *more))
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
 * Builds a role table: what each role may do. The role type is your own, such as an enum, or strings from a database.
 *
 * ```kotlin
 * val roles = aclRoles<Role> {
 *     role(Role.Viewer) { grant<Document>(Read) }
 *     role(Role.Editor) {
 *         inherits(Role.Viewer)
 *         grant<Document>(Write)
 *     }
 * }
 * ```
 */
public fun <Role : Any> aclRoles(block: AclRolesBuilder<Role>.() -> Unit): AclRoles<Role> =
    AclRolesBuilder<Role>().apply(block).build()
