package io.liquidsoftware.acl

import io.liquidsoftware.acl.Operation.Write
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class IfDeniedTest {
    private val acl = aclCatalog<User> {
        policy<Book> { allow(Write) { user, book -> user.id == book.userId } }
    }

    private val bob = User("bob", isSystemAdmin = false)
    private val bobsBook = Book("bob")
    private val alicesBook = Book("alice")

    private fun edit(book: Book): String {
        acl.decide(bob, Write, book).ifDenied { return "denied: $it" }
        return "edited"
    }

    @Test
    fun granted_continues_after_the_check() {
        assertEquals("edited", edit(bobsBook))
    }

    @Test
    fun denied_can_return_with_the_reason() {
        assertEquals("denied: No rule allows Write on io.liquidsoftware.acl.Book", edit(alicesBook))
    }

    @Test
    fun denied_can_throw_the_callers_own_exception() {
        val error = assertFailsWith<IllegalStateException> {
            acl.decide(bob, Write, alicesBook).ifDenied { error(it.message) }
        }
        assertEquals("No rule allows Write on io.liquidsoftware.acl.Book", error.message)
    }

    @Test
    fun denied_can_skip_an_item_in_a_loop() {
        val edited = mutableListOf<Book>()
        for (book in listOf(alicesBook, bobsBook)) {
            acl.decide(bob, Write, book).ifDenied { continue }
            edited += book
        }
        assertEquals(listOf(bobsBook), edited)
    }
}
