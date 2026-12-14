package io.liquidsoftware.acl

internal class AclRule<in S : Any, in R : Any>(
    private val test: (subject: S, operation: Operation, resource: R) -> Boolean,
) {
    fun matches(subject: S, operation: Operation, resource: R): Boolean = test(subject, operation, resource)

    companion object {
        /** A rule for a fixed set of operations: one of them must cover the requested operation, then [predicate] decides. */
        fun <S : Any, R : Any> forOperations(operations: Set<Operation>, predicate: (S, R) -> Boolean): AclRule<S, R> =
            AclRule { subject, operation, resource -> operations.any { it.covers(operation) } && predicate(subject, resource) }
    }
}
