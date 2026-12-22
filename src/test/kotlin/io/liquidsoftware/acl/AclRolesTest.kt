package io.liquidsoftware.acl

import io.liquidsoftware.acl.Operation.Manage
import io.liquidsoftware.acl.Operation.Read
import io.liquidsoftware.acl.Operation.Write
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

private enum class Role { Viewer, Editor, Admin, Auditor }

private data class Staff(val id: String, val roles: Set<Role>, val rolesByTeam: Map<String, Set<Role>> = emptyMap()) {
    fun rolesIn(teamId: String): Set<Role> = rolesByTeam[teamId].orEmpty()
}

private open class Doc(val teamId: String)

private class Memo(teamId: String) : Doc(teamId)

private data object Archive : Operation

class AclRolesTest {
    private val roles = aclRoles<Role> {
        role(Role.Viewer) { grant<Doc>(Read) }
        role(Role.Editor) {
            inherits(Role.Viewer)
            grant<Doc>(Write)
        }
        role(Role.Admin) {
            inherits(Role.Editor)
            grant<Doc>(Manage, Archive)
        }
        role(Role.Auditor) { grant<Invoice>(Read) }
    }

    private fun staff(vararg roles: Role) = Staff("s", roles.toSet())

    private val doc = Doc("red")

    @Test
    fun a_role_allows_what_it_grants_and_nothing_else() {
        assertTrue(roles.allows(setOf(Role.Viewer), Read, doc))
        assertFalse(roles.allows(setOf(Role.Viewer), Write, doc))
        assertFalse(roles.allows(setOf(Role.Viewer), Read, Invoice("o")))
    }

    @Test
    fun inherited_grants_apply_transitively() {
        assertTrue(roles.allows(setOf(Role.Editor), Read, doc))
        assertTrue(roles.allows(setOf(Role.Admin), Read, doc))
        assertTrue(roles.allows(setOf(Role.Admin), Write, doc))
        assertTrue(roles.allows(setOf(Role.Admin), Archive, doc))
    }

    @Test
    fun inheritance_does_not_give_the_inherited_role_anything() {
        assertFalse(roles.allows(setOf(Role.Viewer), Write, doc))
        assertFalse(roles.allows(setOf(Role.Editor), Archive, doc))
    }

    @Test
    fun a_role_can_inherit_several_roles_in_one_call() {
        val table = aclRoles<Role> {
            role(Role.Viewer) { grant<Doc>(Read) }
            role(Role.Auditor) { grant<Invoice>(Read) }
            role(Role.Admin) { inherits(Role.Viewer, Role.Auditor) }
        }
        assertTrue(table.allows(setOf(Role.Admin), Read, doc))
        assertTrue(table.allows(setOf(Role.Admin), Read, Invoice("o")))
        assertFalse(table.allows(setOf(Role.Admin), Write, doc))
    }

    @Test
    fun manage_grant_covers_read_and_write_but_not_custom_operations() {
        val manageOnly = aclRoles<Role> { role(Role.Admin) { grant<Doc>(Manage) } }
        assertTrue(manageOnly.allows(setOf(Role.Admin), Write, doc))
        assertFalse(manageOnly.allows(setOf(Role.Admin), Archive, doc))
    }

    @Test
    fun grants_apply_to_subtypes() {
        assertTrue(roles.allows(setOf(Role.Viewer), Read, Memo("red")))
    }

    @Test
    fun resource_types_lists_each_granted_type_once() {
        assertEquals(setOf(Doc::class, Invoice::class), roles.resourceTypes)
        assertEquals(emptySet(), aclRoles<Role> { role(Role.Viewer) }.resourceTypes)
    }

    @Test
    fun several_roles_combine() {
        val both = setOf(Role.Viewer, Role.Auditor)
        assertTrue(roles.allows(both, Read, doc))
        assertTrue(roles.allows(both, Read, Invoice("o")))
    }

    @Test
    fun no_roles_or_undeclared_roles_grant_nothing() {
        assertFalse(roles.allows(emptySet(), Read, doc))
        val partial = aclRoles<Role> { role(Role.Viewer) { grant<Doc>(Read) } }
        assertFalse(partial.allows(setOf(Role.Admin), Read, doc))
    }

    @Test
    fun role_names_can_be_strings_loaded_at_runtime() {
        val rows = mapOf("viewer" to listOf(Read), "editor" to listOf(Read, Write))
        val table = aclRoles<String> {
            for ((name, operations) in rows) {
                role(name) { operations.forEach { grant<Doc>(it) } }
            }
        }
        assertTrue(table.allows(setOf("editor"), Write, doc))
        assertFalse(table.allows(setOf("viewer"), Write, doc))
    }

    @Test
    fun allow_by_role_grants_the_subjects_roles_on_every_resource() {
        val acl = aclCatalog<Staff> {
            policy<Doc> { allowByRole(roles) { it.roles } }
        }
        assertTrue(acl.canWrite(staff(Role.Editor), Doc("red")))
        assertTrue(acl.canWrite(staff(Role.Editor), Doc("blue")))
        assertEquals(
            AccessDecision.Denied(NoMatchingAllowRule(Write, Doc::class)),
            acl.decide(staff(Role.Viewer), Write, doc),
        )
    }

    @Test
    fun allow_by_role_can_depend_on_the_resource() {
        val acl = aclCatalog<Staff> {
            policy<Doc> { allowByRole(roles) { staff, doc -> staff.rolesIn(doc.teamId) } }
        }
        val ann = Staff("ann", emptySet(), mapOf("red" to setOf(Role.Editor), "blue" to setOf(Role.Viewer)))

        assertTrue(acl.canWrite(ann, Doc("red")))
        assertTrue(acl.canRead(ann, Doc("blue")))
        assertFalse(acl.canWrite(ann, Doc("blue")))
        assertFalse(acl.canRead(ann, Doc("green")))
    }

    @Test
    fun allow_by_role_adds_to_the_policys_other_rules() {
        val acl = aclCatalog<Staff> {
            policy<Doc> {
                allowByRole(roles) { it.roles }
                allow(Write) { staff, doc -> staff.id == "owner" && doc.teamId == "red" }
            }
        }
        assertTrue(acl.canRead(staff(Role.Viewer), doc))
        assertTrue(acl.canWrite(Staff("owner", emptySet()), doc))
    }

    @Test
    fun declaring_a_role_twice_fails() {
        val error = assertFailsWith<IllegalArgumentException> {
            aclRoles<Role> {
                role(Role.Viewer)
                role(Role.Viewer)
            }
        }
        assertEquals("Role Viewer is declared twice", error.message)
    }

    @Test
    fun inheriting_an_undeclared_role_fails() {
        val error = assertFailsWith<IllegalArgumentException> {
            aclRoles<Role> {
                role(Role.Editor) { inherits(Role.Viewer) }
            }
        }
        assertEquals("Role Editor inherits Viewer, which must be declared before it", error.message)
    }

    @Test
    fun a_role_inheriting_itself_fails() {
        assertFailsWith<IllegalArgumentException> {
            aclRoles<Role> {
                role(Role.Editor) { inherits(Role.Editor) }
            }
        }
    }

    @Test
    fun granting_on_any_fails() {
        assertFailsWith<IllegalArgumentException> {
            aclRoles<Role> {
                role(Role.Admin) { grant<Any>(Manage) }
            }
        }
    }
}
