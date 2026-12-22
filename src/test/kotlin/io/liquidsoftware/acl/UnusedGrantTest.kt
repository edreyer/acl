package io.liquidsoftware.acl

import io.liquidsoftware.acl.Operation.Read
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

private enum class Team { Support }

private data class Agent(val id: String, val roles: Set<Team>)

private data class Report(val ownerId: String)

/** A grant only takes effect through a policy that uses the table. Without one, checks are plain denials. */
class UnusedGrantTest {
    private val roles = aclRoles<Team> {
        role(Team.Support) { grant<Report>(Read) }
    }
    private val agent = Agent("a", setOf(Team.Support))
    private val report = Report(ownerId = "someone else")

    @Test
    fun a_grant_without_a_policy_is_denied() {
        val acl = aclCatalog<Agent> {}

        assertTrue(roles.allows(agent.roles, Read, report))
        assertEquals(AccessDecision.Denied(NoPolicyRegistered(Report::class)), acl.decide(agent, Read, report))
    }

    @Test
    fun a_grant_whose_policy_ignores_the_table_is_denied() {
        val acl = aclCatalog<Agent> {
            policy<Report> { allow(Read) { agent, report -> agent.id == report.ownerId } }
        }

        assertTrue(roles.allows(agent.roles, Read, report))
        assertEquals(AccessDecision.Denied(NoMatchingAllowRule(Read, Report::class)), acl.decide(agent, Read, report))
    }
}
