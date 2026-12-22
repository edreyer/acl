package io.liquidsoftware.acl.docs

import io.liquidsoftware.acl.AccessDecision
import io.liquidsoftware.acl.AclCatalog
import io.liquidsoftware.acl.AclRoles
import io.liquidsoftware.acl.Operation
import io.liquidsoftware.acl.Operation.Manage
import io.liquidsoftware.acl.Operation.Read
import io.liquidsoftware.acl.Operation.Write
import io.liquidsoftware.acl.SubjectAccess
import io.liquidsoftware.acl.aclCatalog
import io.liquidsoftware.acl.aclPolicy
import io.liquidsoftware.acl.aclRoles
import io.liquidsoftware.acl.docs.Permit.Companion.permit
import io.liquidsoftware.acl.ifDenied
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

private data class User(val id: String, val isAdmin: Boolean = false)
private data class Note(val ownerId: String, val id: String = "n1", val text: String = "", val sharedWith: Set<String> = emptySet())

private val notePolicy = aclPolicy<User, Note> {
    allow(Read, Write) { user, note -> user.id == note.ownerId }
    allow(Read) { user, note -> user.id in note.sharedWith }
}

private val noteAcl = aclCatalog<User> { register(notePolicy) }

private class Forbidden(message: String) : RuntimeException(message)

private class Permit<out O : Operation, out R : Any> private constructor(val resource: R) {
    companion object {
        context(access: SubjectAccess<User>)
        fun <O : Operation, R : Any> permit(operation: O, resource: R): Permit<O, R> {
            access.decide(operation, resource).ifDenied { throw Forbidden(it.message) }
            return Permit(resource)
        }
    }
}

private val ann = User("ann")
private val bob = User("bob")
private val cat = User("cat")

/** Runs the "Rules" recipes in docs/recipes.md. If you change an example there, change it here too. */
class RuleRecipesTest {
    private data class Folder(val members: Set<String>)
    private data class File(val folder: Folder)

    private enum class FolderOp : Operation { AddNote }
    private data object AdminPage

    @Test
    fun creating_things() {
        val acl = aclCatalog<User> {
            policy<Folder> { allow(FolderOp.AddNote) { user, folder -> user.id in folder.members } }
            policy<AdminPage> { allow(Read) { it.isAdmin } }
            register(notePolicy)
        }
        val folder = Folder(members = setOf("ann"))

        assertTrue(acl.can(ann, FolderOp.AddNote, folder))
        assertFalse(acl.can(bob, FolderOp.AddNote, folder))
        assertTrue(acl.canWrite(ann, Note(ownerId = ann.id)))
        assertFalse(acl.canWrite(ann, Note(ownerId = bob.id)))
        assertTrue(acl.canRead(User("root", isAdmin = true), AdminPage))
        assertFalse(acl.canRead(ann, AdminPage))
        assertFalse(acl.canWrite(ann, Note::class))
    }

    private val fileAcl: AclCatalog<User> = aclCatalog {
        policy<Folder> { allow(Read) { user, folder -> user.id in folder.members } }
        policy<File> { allow(Read) { user, file -> fileAcl.canRead(user, file.folder) } }
    }

    @Test
    fun access_from_a_parent() {
        assertTrue(fileAcl.canRead(ann, File(Folder(members = setOf("ann")))))
        assertFalse(fileAcl.canRead(bob, File(Folder(members = setOf("ann")))))
    }

    private data object Comment : Operation

    private data object Review : Operation {
        override fun covers(requested: Operation) = requested in setOf(Review, Read, Comment)
    }

    @Test
    fun operations_that_include_others() {
        val acl = aclCatalog<User> { policy<Folder> { allow(Review) { user, folder -> user.id in folder.members } } }
        val folder = Folder(members = setOf("ann"))

        assertTrue(acl.can(ann, Comment, folder))
        assertTrue(acl.canRead(ann, folder))
        assertFalse(acl.canWrite(ann, folder))
    }

    private sealed interface Caller
    private data class Person(val id: String) : Caller
    private data class Service(val scopes: Set<String>) : Caller
    private data object Anonymous : Caller

    private data class Article(val ownerId: String, val isPublic: Boolean = false)

    @Test
    fun different_kinds_of_users() {
        val acl = aclCatalog<Caller> {
            policy<Article> {
                allow(Read, Write) { caller, article -> caller is Person && caller.id == article.ownerId }
                allow(Read) { caller -> caller is Service && "notes:read" in caller.scopes }
                allow(Read) { _, article -> article.isPublic }
            }
        }
        assertTrue(acl.canWrite(Person("ann"), Article("ann")))
        assertTrue(acl.canRead(Service(setOf("notes:read")), Article("ann")))
        assertFalse(acl.canWrite(Service(setOf("notes:read")), Article("ann")))
        assertTrue(acl.canRead(Anonymous, Article("ann", isPublic = true)))
        assertFalse(acl.canRead(Anonymous, Article("ann")))
    }
}

/** Runs the "Roles and tenants" recipes in docs/recipes.md. */
class RoleRecipesTest {
    private enum class Role { Viewer, Editor }

    private data class TenantUser(val id: String, val rolesByTenant: Map<String, Set<Role>>) {
        fun rolesIn(tenantId: String) = rolesByTenant[tenantId].orEmpty()
        fun isIn(tenantId: String) = tenantId in rolesByTenant
    }

    private data class Member(val id: String, val teamId: String, val roles: Set<Role>)

    private data class Project(val tenantId: String, val isPublished: Boolean = false)
    private data class Doc(val teamId: String = "red", val isLocked: Boolean = false)
    private data class Report(val id: String)

    private val roles = aclRoles<Role> {
        role(Role.Viewer) {
            grant<Project>(Read)
            grant<Doc>(Read)
        }
        role(Role.Editor) {
            inherits(Role.Viewer)
            grant<Project>(Write)
            grant<Doc>(Write)
        }
    }

    @Test
    fun tenants() {
        val acl = aclCatalog<TenantUser> {
            policy<Project> {
                allowByRole(roles) { user, project -> user.rolesIn(project.tenantId) }
                allow(Read) { user, project -> user.isIn(project.tenantId) && project.isPublished }
            }
        }
        val project = Project(tenantId = "acme", isPublished = true)
        val owner = TenantUser("eve", mapOf("acme" to setOf(Role.Editor)))
        val outsider = owner.copy(rolesByTenant = mapOf("other" to setOf(Role.Editor)))

        assertTrue(acl.canWrite(owner, project))
        assertTrue(acl.canRead(TenantUser("new", mapOf("acme" to emptySet())), project))
        for (operation in listOf(Read, Write, Manage)) {
            assertFalse(acl.can(outsider, operation, project))
        }
    }

    @Test
    fun roles_that_count_only_on_your_own_team() {
        val acl = aclCatalog<Member> {
            policy<Doc> {
                allowByRole(roles) { user, doc -> if (user.teamId == doc.teamId) user.roles else emptySet() }
            }
        }
        val editor = Member("eve", teamId = "red", roles = setOf(Role.Editor))

        assertTrue(acl.canWrite(editor, Doc(teamId = "red")))
        assertFalse(acl.canRead(editor, Doc(teamId = "blue")))
    }

    @Test
    fun a_condition_on_one_operation() {
        val acl = aclCatalog<Member> {
            policy<Doc> {
                allow(Read) { user, doc -> roles.allows(user.roles, Read, doc) }
                allow(Write) { user, doc -> roles.allows(user.roles, Write, doc) && !doc.isLocked }
            }
        }
        val editor = Member("eve", teamId = "red", roles = setOf(Role.Editor))

        assertTrue(acl.canWrite(editor, Doc()))
        assertTrue(acl.canRead(editor, Doc(isLocked = true)))
        assertFalse(acl.canWrite(editor, Doc(isLocked = true)))
    }

    private val samples = listOf(Project("acme"), Doc())

    @Test
    fun every_granted_type_has_a_sample() {
        for (type in roles.resourceTypes) {
            assertTrue(samples.any { type.isInstance(it) }, "Add a sample $type")
        }
    }

    @Test
    fun every_grant_works() {
        val acl = aclCatalog<Member> {
            policy<Project> { allowByRole(roles) { it.roles } }
            policy<Doc> { allowByRole(roles) { it.roles } }
        }
        fun userWith(role: Role) = Member("tester", teamId = "red", roles = setOf(role))

        for (role in Role.entries) for (operation in listOf(Read, Write, Manage)) for (sample in samples) {
            if (roles.allows(setOf(role), operation, sample)) {
                assertTrue(acl.can(userWith(role), operation, sample), "$role can't $operation $sample")
            }
        }
    }

    private data class GrantRow(val role: String, val resource: String, val operation: String)

    private val operations = listOf(Read, Write, Manage).associateBy { it.toString() }

    private fun loadRoles(rows: List<GrantRow>): AclRoles<String> = aclRoles {
        for ((name, grants) in rows.groupBy { it.role }) {
            role(name) {
                for (row in grants) {
                    val operation = operations.getValue(row.operation)
                    when (row.resource) {
                        "Doc" -> grant<Doc>(operation)
                        "Report" -> grant<Report>(operation)
                        else -> error("Unknown resource ${row.resource}")
                    }
                }
            }
        }
    }

    @Test
    fun roles_in_a_database() {
        val table = loadRoles(
            listOf(
                GrantRow("editor", "Doc", "Read"),
                GrantRow("editor", "Doc", "Write"),
                GrantRow("analyst", "Report", "Read"),
            ),
        )

        assertTrue(table.allows(setOf("editor"), Write, Doc()))
        assertFalse(table.allows(setOf("editor"), Read, Report("q4")))
        assertTrue(table.allows(setOf("analyst"), Read, Report("q4")))
        assertFailsWith<NoSuchElementException> { loadRoles(listOf(GrantRow("editor", "Doc", "Raed"))) }
        assertFailsWith<IllegalStateException> { loadRoles(listOf(GrantRow("editor", "Dox", "Read"))) }
    }
}

/** Runs the "In your app" recipes in docs/recipes.md, except the framework ones. */
class AppRecipesTest {
    private sealed interface EditResult {
        data class Edited(val note: Note) : EditResult
        data object Forbidden : EditResult
        data object NotFound : EditResult
    }

    private class Repository(private val notes: List<Note>) {
        fun notesPossiblyVisibleTo(user: User): Sequence<Note> = notes.asSequence().filter { it.ownerId != "nobody" || user.isAdmin }
        fun find(id: String): Note? = notes.find { it.id == id }
        fun save(note: Note): Note = note
    }

    private val repository = Repository(
        listOf(
            Note("ann", "a1", sharedWith = setOf("bob")),
            Note("cat", "c1"),
            Note("ann", "a2"),
            Note("ann", "a3"),
        ),
    )

    private fun visibleNotes(user: User, pageSize: Int): List<Note> =
        repository.notesPossiblyVisibleTo(user)
            .filter(noteAcl.forSubject(user)::canRead)
            .take(pageSize)
            .toList()

    @Test
    fun lists_from_a_database() {
        assertEquals(listOf("a1", "a2"), visibleNotes(ann, pageSize = 2).map { it.id })
        assertEquals(listOf("a1"), visibleNotes(bob, pageSize = 2).map { it.id })
    }

    @Suppress("ReturnCount")
    private fun edit(user: User, id: String, text: String): EditResult {
        val note = repository.find(id) ?: return EditResult.NotFound
        noteAcl.decide(user, Write, note).ifDenied {
            return if (noteAcl.canRead(user, note)) EditResult.Forbidden else EditResult.NotFound
        }
        return EditResult.Edited(repository.save(note.copy(text = text)))
    }

    @Test
    fun not_found_or_forbidden() {
        assertEquals("hi", (edit(ann, "a1", "hi") as EditResult.Edited).note.text)
        assertEquals(EditResult.Forbidden, edit(bob, "a1", "hi"))
        assertEquals(EditResult.NotFound, edit(cat, "a1", "hi"))
        assertEquals(EditResult.NotFound, edit(ann, "missing", "hi"))
    }

    @Test
    fun audit_log() {
        val audit = mutableListOf<String>()

        fun decideAndRecord(user: User, operation: Operation, note: Note): AccessDecision =
            noteAcl.decide(user, operation, note).also { decision ->
                audit += "${user.id} $operation ${note.id} ${decision.granted}"
            }

        decideAndRecord(ann, Write, Note("ann", "a1")).ifDenied { error(it.message) }
        assertFalse(decideAndRecord(bob, Write, Note("ann", "a1")).granted)
        assertEquals(listOf("ann Write a1 true", "bob Write a1 false"), audit)
    }

    private fun edit(note: Permit<Write, Note>, text: String): Note =
        note.resource.copy(text = text)

    @Test
    fun checks_outside_the_method() {
        val note = Note("ann")

        context(noteAcl.forSubject(ann)) {
            assertEquals("hi", edit(permit(Write, note), "hi").text)
        }
        context(noteAcl.forSubject(bob)) {
            assertFailsWith<Forbidden> { edit(permit(Write, note), "hi") }
        }
    }

    private enum class NoteOp : Operation { Share }

    @Test
    fun testing_every_combination() {
        val acl = aclCatalog<User> {
            policy<Note> {
                allow(Read, Write, NoteOp.Share) { user, note -> user.id == note.ownerId }
                allow(Manage) { it.isAdmin }
            }
        }
        val note = Note("ann")
        val operations = listOf(Read, Write, Manage) + NoteOp.entries
        val expected = mapOf(
            ann to setOf(Read, Write, NoteOp.Share),
            User("root", isAdmin = true) to setOf(Read, Write, Manage),
            bob to emptySet(),
        )

        for ((user, allowed) in expected) {
            assertEquals(allowed, operations.filter { acl.can(user, it, note) }.toSet(), user.id)
        }
    }
}
