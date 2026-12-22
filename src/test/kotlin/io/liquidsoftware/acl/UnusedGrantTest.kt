package io.liquidsoftware.acl

import io.liquidsoftware.acl.Operation.Manage
import io.liquidsoftware.acl.Operation.Read
import io.liquidsoftware.acl.Operation.Write
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

private enum class Team { Support }

private data class Agent(val id: String, val roles: Set<Team>)

private open class Article(val isLocked: Boolean = false)

private class Guide : Article()

private class Secret : Article()

private data class Report(val ownerId: String = "someone else")

/**
 * A grant only takes effect through a policy that uses the table. Without one, checks are plain denials. These tests
 * show what the "Testing every grant" recipe in docs/recipes.md catches.
 */
class UnusedGrantTest {
    private val roles = aclRoles<Team> {
        role(Team.Support) { grant<Report>(Read) }
    }
    private val articleRoles = aclRoles<Team> {
        role(Team.Support) { grant<Article>(Read, Write) }
    }
    private val agent = Agent("a", setOf(Team.Support))

    /** The recipe's comparison: what the table grants on [samples] but the catalog denies. */
    private fun AclCatalog<Agent>.unusedGrants(table: AclRoles<Team>, vararg samples: Any): List<DenialReason> =
        samples.flatMap { sample ->
            listOf(Read, Write, Manage)
                .filter { table.allows(agent.roles, it, sample) }
                .mapNotNull { (decide(agent, it, sample) as? AccessDecision.Denied)?.reason }
        }

    @Test
    fun a_grant_without_a_policy_is_unused() {
        val acl = aclCatalog<Agent> {}

        assertEquals(listOf(NoPolicyRegistered(Report::class)), acl.unusedGrants(roles, Report()))
    }

    @Test
    fun a_grant_whose_policy_ignores_the_table_is_unused() {
        val acl = aclCatalog<Agent> {
            policy<Report> { allow(Read) { agent, report -> agent.id == report.ownerId } }
        }

        assertEquals(listOf(NoMatchingAllowRule(Read, Report::class)), acl.unusedGrants(roles, Report()))
    }

    @Test
    fun a_grant_on_a_supertype_is_used_when_only_a_subtype_has_a_policy() {
        val acl = aclCatalog<Agent> {
            policy<Guide> { allowByRole(articleRoles) { it.roles } }
        }

        assertFalse(acl.hasPolicyFor(Article::class))
        assertEquals(emptyList(), acl.unusedGrants(articleRoles, Guide()))
    }

    @Test
    fun a_subtype_policy_that_ignores_the_table_is_caught_by_its_own_sample() {
        val acl = aclCatalog<Agent> {
            policy<Article> { allowByRole(articleRoles) { it.roles } }
            policy<Secret> { allow(Read) { it.id == "root" } }
        }

        assertEquals(emptyList(), acl.unusedGrants(articleRoles, Article()))
        assertEquals(
            listOf(NoMatchingAllowRule(Read, Secret::class), NoMatchingAllowRule(Write, Secret::class)),
            acl.unusedGrants(articleRoles, Secret()),
        )
    }

    @Test
    fun a_grant_checked_inside_a_rule_is_used() {
        val acl = aclCatalog<Agent> {
            policy<Article> {
                allow(Read) { agent, article -> articleRoles.allows(agent.roles, Read, article) }
                allow(Write) { agent, article -> articleRoles.allows(agent.roles, Write, article) && !article.isLocked }
            }
        }

        assertEquals(emptyList(), acl.unusedGrants(articleRoles, Article()))
    }

    @Test
    fun catalogs_that_share_a_table_are_checked_with_their_own_samples() {
        val shared = aclRoles<Team> {
            role(Team.Support) { grant<Article>(Read); grant<Report>(Read) }
        }
        val articles = aclCatalog<Agent> { policy<Article> { allowByRole(shared) { it.roles } } }
        val reports = aclCatalog<Agent> { policy<Report> { allowByRole(shared) { it.roles } } }

        assertEquals(emptyList(), articles.unusedGrants(shared, Article()))
        assertEquals(emptyList(), reports.unusedGrants(shared, Report()))
    }
}
