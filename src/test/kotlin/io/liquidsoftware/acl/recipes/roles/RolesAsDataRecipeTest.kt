package io.liquidsoftware.acl.recipes.roles

import io.liquidsoftware.acl.AclPolicyBuilder
import io.liquidsoftware.acl.Operation
import io.liquidsoftware.acl.Operation.Manage
import io.liquidsoftware.acl.Operation.Read
import io.liquidsoftware.acl.Operation.Write
import io.liquidsoftware.acl.aclCatalog
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// Mirrors the "Roles as data" section of docs/recipes/roles-and-permissions.md.
// If you change an example there, change it here too.

private data object Publish : Operation

private data class Grant(val resource: String, val operation: Operation)

private val operationsByName = mapOf("read" to Read, "write" to Write, "manage" to Manage, "publish" to Publish)

private fun parseGrant(text: String): Grant {
    val (resource, operation) = text.split(":")
    return Grant(resource, requireNotNull(operationsByName[operation]) { "Unknown operation in '$text'" })
}

private class RoleTable(rows: Map<String, List<String>>) {
    private val grants: Map<String, Set<Grant>> = rows.mapValues { (_, row) -> row.mapTo(mutableSetOf(), ::parseGrant) }

    fun grantsFor(roles: Set<String>): Set<Grant> = roles.flatMapTo(mutableSetOf()) { grants[it].orEmpty() }
}

private data class Member(val id: String, val teamId: String, val grants: Set<Grant>) {
    fun may(resource: String, operation: Operation): Boolean =
        grants.any { it.resource == resource && it.operation.covers(operation) }
}

private fun <R : Any> AclPolicyBuilder<Member, R>.allowByRole(resource: String, vararg operations: Operation) {
    for (operation in operations) {
        allow(operation) { member -> member.may(resource, operation) }
    }
}

private data class Document(val id: String, val teamId: String)

private data class Report(val id: String)

private val acl = aclCatalog<Member> {
    policy<Document> {
        allowByRole("document", Read, Publish)
        allow(Write) { member, doc -> member.may("document", Write) && member.teamId == doc.teamId }
    }
    policy<Report> {
        allowByRole("report", Read, Write)
    }
}

class RolesAsDataRecipeTest {
    // Rows as they might come from a roles table or a config file.
    private val roleTable = RoleTable(
        mapOf(
            "viewer" to listOf("document:read", "report:read"),
            "editor" to listOf("document:read", "document:write"),
            "publisher" to listOf("document:publish"),
            "analyst" to listOf("report:manage"),
        ),
    )

    private fun member(id: String, teamId: String, vararg roles: String) =
        Member(id, teamId, roleTable.grantsFor(roles.toSet()))

    private val vic = member("vic", "red", "viewer")
    private val eve = member("eve", "red", "editor")
    private val pat = member("pat", "blue", "editor", "publisher")
    private val ana = member("ana", "blue", "analyst")
    private val doc = Document("doc-1", teamId = "red")
    private val report = Report("q4")

    @Test
    fun grants_come_from_the_role_table() {
        assertTrue(acl.canRead(vic, doc))
        assertFalse(acl.canWrite(vic, doc))
        assertTrue(acl.canRead(vic, report))
        assertFalse(acl.can(eve, Publish, doc))
        assertTrue(acl.can(pat, Publish, doc))
        assertFalse(acl.canRead(ana, doc))
    }

    @Test
    fun manage_in_the_table_covers_read_and_write() {
        assertTrue(acl.canRead(ana, report))
        assertTrue(acl.canWrite(ana, report))
    }

    @Test
    fun roles_and_attributes_mix() {
        assertTrue(acl.canWrite(eve, doc))
        assertFalse(acl.canWrite(pat, doc))
        assertTrue(acl.canWrite(pat, Document("doc-2", teamId = "blue")))
    }

    @Test
    fun changing_the_table_needs_no_new_catalog() {
        val updated = RoleTable(mapOf("viewer" to listOf("document:read", "document:publish")))
        val vicTomorrow = Member("vic", "red", updated.grantsFor(setOf("viewer")))
        assertTrue(acl.can(vicTomorrow, Publish, doc))
    }

    @Test
    fun a_typo_in_the_table_fails_at_load() {
        val error = assertFailsWith<IllegalArgumentException> { RoleTable(mapOf("viewer" to listOf("document:raed"))) }
        assertEquals("Unknown operation in 'document:raed'", error.message)
    }
}
