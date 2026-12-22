package io.liquidsoftware.acl.recipes.roles

import io.liquidsoftware.acl.AclRoles
import io.liquidsoftware.acl.Operation
import io.liquidsoftware.acl.Operation.Manage
import io.liquidsoftware.acl.Operation.Read
import io.liquidsoftware.acl.Operation.Write
import io.liquidsoftware.acl.aclCatalog
import io.liquidsoftware.acl.aclRoles
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// Mirrors docs/recipes/roles-and-permissions.md. If you change an example there, change it here too.

private enum class Role { Viewer, Editor, Publisher, Admin, Analyst }

private data class User(val id: String, val teamId: String, val roles: Set<Role>)

private data class Document(val id: String, val teamId: String)

private data class Report(val id: String)

private data object Publish : Operation

private val roles = aclRoles<Role> {
    role(Role.Viewer) {
        grant<Document>(Read)
        grant<Report>(Read)
    }
    role(Role.Editor) {
        inherits(Role.Viewer)
        grant<Document>(Write)
    }
    role(Role.Publisher) { grant<Document>(Publish) }
    role(Role.Admin) {
        inherits(Role.Editor, Role.Publisher)
        grant<Document>(Manage)
    }
    role(Role.Analyst) { grant<Report>(Manage) }
}

private val acl = aclCatalog<User> {
    policy<Document> { allowByRole(roles) { it.roles } }
    policy<Report> { allowByRole(roles) { it.roles } }
}

private val teamAcl = aclCatalog<User> {
    policy<Document> {
        allow(Read) { user, doc -> roles.allows(user.roles, Read, doc) }
        allow(Write) { user, doc -> roles.allows(user.roles, Write, doc) && user.teamId == doc.teamId }
    }
}

private data class Member(val id: String, val roles: Set<String>)

private val operationsByName = mapOf("read" to Read, "write" to Write, "manage" to Manage, "publish" to Publish)

private val rows = mapOf(
    "viewer" to listOf("document:read"),
    "publisher" to listOf("document:read", "document:publish"),
)

private fun loadRoles(rows: Map<String, List<String>>) = aclRoles<String> {
    for ((name, grants) in rows) {
        role(name) {
            for (text in grants) {
                val (resource, operation) = text.split(":")
                val op = requireNotNull(operationsByName[operation]) { "Unknown operation in '$text'" }
                when (resource) {
                    "document" -> grant<Document>(op)
                    "report" -> grant<Report>(op)
                    else -> error("Unknown resource in '$text'")
                }
            }
        }
    }
}

private fun catalogFor(roles: AclRoles<String>) = aclCatalog<Member> {
    policy<Document> { allowByRole(roles) { it.roles } }
}

class RolesAndPermissionsRecipeTest {
    private val vic = User("vic", "red", setOf(Role.Viewer))
    private val eve = User("eve", "red", setOf(Role.Editor))
    private val pia = User("pia", "blue", setOf(Role.Admin))
    private val ana = User("ana", "blue", setOf(Role.Analyst))
    private val doc = Document("doc-1", teamId = "red")
    private val report = Report("q4")

    @Test
    fun policies_allow_what_roles_grant() {
        assertTrue(acl.canRead(vic, doc))
        assertFalse(acl.canWrite(vic, doc))
        assertTrue(acl.canWrite(eve, doc))
        assertTrue(acl.canRead(eve, report))
        assertTrue(acl.can(pia, Publish, doc))
        assertTrue(acl.canManage(pia, doc))
        assertFalse(acl.canRead(ana, doc))
        assertTrue(acl.canWrite(ana, report))
    }

    @Test
    fun conditions_combine_roles_with_attributes() {
        assertTrue(teamAcl.canRead(pia, doc))
        assertTrue(teamAcl.canWrite(eve, doc))
        assertFalse(teamAcl.canWrite(pia, doc))
        assertTrue(teamAcl.canWrite(pia, Document("doc-2", teamId = "blue")))
    }

    @Test
    fun roles_load_from_rows() {
        val memberAcl = catalogFor(loadRoles(rows))
        val mo = Member("mo", setOf("publisher"))

        assertTrue(memberAcl.can(mo, Publish, doc))
        assertFalse(memberAcl.canRead(Member("ivy", setOf("intern")), doc))
    }

    @Test
    fun a_typo_in_the_rows_fails_at_load() {
        val error = assertFailsWith<IllegalArgumentException> { loadRoles(mapOf("viewer" to listOf("document:raed"))) }
        assertEquals("Unknown operation in 'document:raed'", error.message)
    }

    @Test
    fun tests_build_a_table_with_only_the_grant_under_test() {
        val publishOnly = aclRoles<Role> { role(Role.Publisher) { grant<Document>(Publish) } }
        val publishAcl = aclCatalog<User> { policy<Document> { allowByRole(publishOnly) { it.roles } } }

        assertTrue(publishAcl.can(User("p", "red", setOf(Role.Publisher)), Publish, doc))
        assertFalse(publishAcl.canRead(User("p", "red", setOf(Role.Publisher)), doc))
    }
}
