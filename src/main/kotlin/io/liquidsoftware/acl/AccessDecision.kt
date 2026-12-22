package io.liquidsoftware.acl

/** The result of an access check: [Granted], or [Denied] with the [DenialReason]. */
public sealed interface AccessDecision {
    /** Whether access was granted. */
    public val granted: Boolean

    /** A rule allowed the operation. */
    public data object Granted : AccessDecision {
        override val granted: Boolean = true
    }

    /** No rule allowed the operation, or the resource could not be routed to a policy. See [reason]. */
    public data class Denied(val reason: DenialReason) : AccessDecision {
        override val granted: Boolean = false
    }
}

/**
 * Leaves the calling code when access was denied. [leave] gets the reason and must throw, return, or skip to the next
 * item, so the code after the check runs only when access was granted:
 *
 * ```kotlin
 * acl.decide(user, Write, note).ifDenied { throw Forbidden(it.message) }
 * ```
 *
 * A block that only logs doesn't compile, because the code after it would still run.
 */
public inline fun AccessDecision.ifDenied(leave: (DenialReason) -> Nothing) {
    if (this is AccessDecision.Denied) leave(reason)
}
