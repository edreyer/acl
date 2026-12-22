package io.liquidsoftware.acl.docs

import io.liquidsoftware.acl.Operation
import io.liquidsoftware.acl.Operation.Manage
import io.liquidsoftware.acl.Operation.Read
import io.liquidsoftware.acl.Operation.Write
import io.liquidsoftware.acl.aclCatalog
import io.liquidsoftware.acl.aclRoles
import io.liquidsoftware.acl.ifDenied
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Runs steps 1 to 5 of docs/tutorial.md. If you change an example there, change it here too. */
class TutorialTest {
    private data class User(val id: String, val isAdmin: Boolean = false)

    private data class Note(
        val ownerId: String,
        val text: String,
        val sharedWith: Set<String> = emptySet(),
        val isPublic: Boolean = false,
    )

    private val ann = User("ann")
    private val bob = User("bob")
    private val admin = User("root", isAdmin = true)
    private val plan = Note(ownerId = "ann", text = "Plan")
    private val draft = Note(ownerId = "ann", text = "Draft", sharedWith = setOf("bob"))

    @Test
    fun step1_write_a_rule() {
        val acl = aclCatalog<User> {
            policy<Note> {
                allow(Read, Write) { user, note -> user.id == note.ownerId }
            }
        }
        assertTrue(acl.canRead(ann, plan))
        assertFalse(acl.canRead(bob, plan))
    }

    private val acl = aclCatalog<User> {
        policy<Note> {
            allow(Read, Write) { user, note -> user.id == note.ownerId }
            allow(Read) { user, note -> user.id in note.sharedWith }
            allow(Read) { _, note -> note.isPublic }
            allow(Manage) { user -> user.isAdmin }
        }
    }

    @Test
    fun step2_add_more_rules() {
        assertTrue(acl.canRead(bob, draft))
        assertFalse(acl.canWrite(bob, draft))
        assertTrue(acl.canWrite(admin, draft))
        assertTrue(acl.canRead(bob, plan.copy(isPublic = true)))
    }

    private class Forbidden(message: String) : RuntimeException(message)

    @Test
    fun step3_guard_an_action() {
        fun edit(user: User, note: Note, text: String): Note {
            acl.decide(user, Write, note).ifDenied { throw Forbidden(it.message) }
            return note.copy(text = text)
        }

        assertEquals("Final", edit(ann, draft, "Final").text)
        val error = assertFailsWith<Forbidden> { edit(bob, draft, "Mine") }
        assertEquals("No rule allows Write on ${Note::class.qualifiedName}", error.message)
    }

    private data class NoteRow(val note: Note, val canEdit: Boolean)

    @Test
    fun step4_show_only_whats_allowed() {
        val access = acl.forSubject(bob)

        val visible = listOf(plan, draft).filter(access::canRead)
        val rows = visible.map { NoteRow(it, access.canWrite(it)) }

        assertEquals(listOf(NoteRow(draft, canEdit = false)), rows)
    }

    private enum class NoteOp : Operation { Share, Archive }

    @Test
    fun step5_add_your_own_operations() {
        val acl = aclCatalog<User> {
            policy<Note> {
                allow(Manage) { user -> user.isAdmin }
                allow(NoteOp.Share, NoteOp.Archive) { user, note -> user.id == note.ownerId }
            }
        }
        assertTrue(acl.can(ann, NoteOp.Share, draft))
        assertFalse(acl.can(admin, NoteOp.Share, draft))
        assertEquals(listOf(NoteOp.Share, NoteOp.Archive), NoteOp.entries.filter { acl.can(ann, it, draft) })
    }
}

/** Runs steps 6 and 7 of docs/tutorial.md, where users get roles and notes belong to projects. */
class TutorialRolesTest {
    private enum class NoteOp : Operation { Archive }
    private enum class Role { Viewer, Editor }

    private data class User(val id: String, val roles: Map<String, Set<Role>> = emptyMap()) {
        fun rolesIn(projectId: String) = roles[projectId].orEmpty()
    }

    private data class Note(val ownerId: String, val projectId: String)

    private val roles = aclRoles<Role> {
        role(Role.Viewer) { grant<Note>(Read) }
        role(Role.Editor) {
            inherits(Role.Viewer)
            grant<Note>(Write, NoteOp.Archive)
        }
    }

    private val acl = aclCatalog<User> {
        policy<Note> {
            allowByRole(roles) { user, note -> user.rolesIn(note.projectId) }
            allow(Read, Write) { user, note -> user.id == note.ownerId }
        }
    }

    @Test
    fun step6_add_roles() {
        val eve = User("eve", mapOf("red" to setOf(Role.Editor), "blue" to setOf(Role.Viewer)))

        assertTrue(acl.canWrite(eve, Note("ann", projectId = "red")))
        assertFalse(acl.canWrite(eve, Note("ann", projectId = "blue")))
        assertFalse(acl.canRead(eve, Note("ann", projectId = "green")))
        assertTrue(acl.canWrite(eve, Note("eve", projectId = "green")))
    }

    @Test
    fun step7_viewers_can_only_read() {
        val vic = User("vic", mapOf("red" to setOf(Role.Viewer)))
        val note = Note("ann", projectId = "red")

        assertTrue(acl.canRead(vic, note))
        assertFalse(acl.canWrite(vic, note))
    }

    @Test
    fun step7_every_type_has_a_policy() {
        assertTrue(acl.hasPolicyFor(Note::class))
    }
}
