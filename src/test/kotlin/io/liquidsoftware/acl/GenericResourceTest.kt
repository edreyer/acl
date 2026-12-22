package io.liquidsoftware.acl

import io.liquidsoftware.acl.Operation.Read
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

private class Page<T>(val items: List<T>)

private class BookPage(val books: List<Book>)

/** Type arguments are erased at run time, so a policy or grant that names one would apply to every variant. */
class GenericResourceTest {
    private val bob = User("bob", isSystemAdmin = false)

    @Test
    fun a_policy_with_a_type_argument_is_rejected() {
        val error = assertFailsWith<IllegalArgumentException> {
            aclCatalog<User> { policy<Page<Book>> { allow(Read) { _ -> true } } }
        }
        assertEquals(
            "Type arguments are erased at run time, so this would apply to every Page. " +
                "Use Page<*> if you mean that, or declare a type for this resource.",
            error.message,
        )
    }

    @Test
    fun a_separately_built_policy_with_a_type_argument_is_rejected() {
        assertFailsWith<IllegalArgumentException> { aclPolicy<User, List<Book>> { allow(Read) { _ -> true } } }
    }

    @Test
    fun a_grant_with_a_type_argument_is_rejected() {
        assertFailsWith<IllegalArgumentException> {
            aclRoles<String> { role("reader") { grant<Page<Book>>(Read) } }
        }
    }

    @Test
    fun the_message_suggests_a_star_for_each_type_parameter() {
        val error = assertFailsWith<IllegalArgumentException> { aclPolicy<User, Map<String, Book>> { } }
        assertTrue("Use Map<*, *>" in error.message.orEmpty(), error.message)
    }

    @Test
    fun star_projections_are_accepted() {
        val roles = aclRoles<String> { role("reader") { grant<Page<*>>(Read) } }
        val acl = aclCatalog<User> { policy<Page<*>> { allow(Read) { user, page -> page.items.all { it == Book(user.id) } } } }

        assertTrue(roles.allows(setOf("reader"), Read, Page(listOf(Book("bob")))))
        assertTrue(acl.canRead(bob, Page(listOf(Book("bob")))))
    }

    @Test
    fun a_type_of_your_own_is_accepted() {
        val acl = aclCatalog<User> { policy<BookPage> { allow(Read) { user, page -> page.books.all { it.userId == user.id } } } }
        assertTrue(acl.canRead(bob, BookPage(listOf(Book("bob")))))
    }
}
