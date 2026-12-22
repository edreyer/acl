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

/** Runs the examples in README.md. If you change an example there, change it here too. */
class ReadmeTest {
    private data class User(val id: String, val isAdmin: Boolean = false)
    private data class Note(val ownerId: String, val isPublic: Boolean = false)

    private val acl = aclCatalog<User> {
        policy<Note> {
            allow(Read, Write) { user, note -> user.id == note.ownerId }
            allow(Read) { _, note -> note.isPublic }
            allow(Manage) { user -> user.isAdmin }
        }
    }

    private val ann = User("ann")
    private val bob = User("bob")
    private val note = Note(ownerId = "ann")

    @Test
    fun check() {
        assertTrue(acl.canRead(ann, note))
        assertFalse(acl.canRead(bob, note))
        assertTrue(acl.canRead(bob, Note(ownerId = "ann", isPublic = true)))
        assertTrue(acl.canWrite(User("root", isAdmin = true), note))
    }

    private class Forbidden(message: String) : RuntimeException(message)

    @Test
    fun guard_an_action() {
        fun save(user: User, note: Note) {
            acl.decide(user, Write, note).ifDenied { throw Forbidden(it.message) }
        }

        save(ann, note)
        val error = assertFailsWith<Forbidden> { save(bob, note) }
        assertEquals("No rule allows Write on ${Note::class.qualifiedName}", error.message)
    }

    @Test
    fun filter_a_list() {
        val notes = listOf(note, Note(ownerId = "bob"))
        val access = acl.forSubject(ann)
        assertEquals(listOf(note), notes.filter(access::canRead))
    }

    private enum class Role { Viewer, Editor }
    private data class Member(val id: String, val roles: Set<Role>)

    @Test
    fun roles() {
        val roles = aclRoles<Role> {
            role(Role.Viewer) { grant<Note>(Read) }
            role(Role.Editor) {
                inherits(Role.Viewer)
                grant<Note>(Write)
            }
        }
        val teamAcl = aclCatalog<Member> {
            policy<Note> { allowByRole(roles) { it.roles } }
        }

        assertTrue(teamAcl.canWrite(Member("cat", setOf(Role.Editor)), note))
        assertFalse(teamAcl.canWrite(Member("vic", setOf(Role.Viewer)), note))
    }

    private enum class NoteOp : Operation { Share, Archive }

    @Test
    fun your_own_operations() {
        val acl = aclCatalog<User> {
            policy<Note> {
                allow(NoteOp.Share) { user, note -> user.id == note.ownerId }
                allow(Manage, NoteOp.Archive) { it.isAdmin }
            }
        }
        val admin = User("root", isAdmin = true)

        assertTrue(acl.can(ann, NoteOp.Share, note))
        assertFalse(acl.can(admin, NoteOp.Share, note))
        assertTrue(acl.can(admin, NoteOp.Archive, note))
    }
}
