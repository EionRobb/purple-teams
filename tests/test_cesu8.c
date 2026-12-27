/* Unit test for teams_cesu8.c (GLib only): make check */
#include "teams_cesu8.h"
#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(c) do { if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

/* Converts in (in_len bytes, or NUL-terminated when negative) and compares with want
 * (want_len bytes); want NULL means "left as it is". */
static void check_bytes(int line, const char *in, gssize in_len, const char *want, gsize want_len)
{
	gsize got_len = 12345;
	gchar *got = teams_cesu8_to_utf8(in, in_len, &got_len);

	if (want == NULL) {
		if (got != NULL) {
			failures++;
			fprintf(stderr, "FAIL %s:%d: changed input that needed no change\n", __FILE__, line);
		}
	} else if (got == NULL || got_len != want_len || memcmp(got, want, want_len) != 0 || got[got_len] != '\0') {
		failures++;
		fprintf(stderr, "FAIL %s:%d: wrong bytes (length %lu, want %lu)\n", __FILE__, line,
			(unsigned long) (got ? got_len : 0), (unsigned long) want_len);
	}
	g_free(got);
}
#define CHECK_BYTES(in, in_len, want, want_len) check_bytes(__LINE__, in, in_len, want, want_len)
#define CHECK_SAME(in, in_len) check_bytes(__LINE__, in, in_len, NULL, 0)

/* U+1F384 CHRISTMAS TREE is D83C DF84 in UTF-16 */
#define TREE_CESU8 "\xED\xA0\xBC\xED\xBE\x84"
#define TREE_UTF8  "\xF0\x9F\x8E\x84"
#define FFFD       "\xEF\xBF\xBD"

static void test_pairs(void)
{
	CHECK_BYTES(TREE_CESU8, -1, TREE_UTF8, 4);
	CHECK_BYTES("{\"topic\":\"" TREE_CESU8 " Event\"}", -1, "{\"topic\":\"" TREE_UTF8 " Event\"}", 22);
	CHECK_BYTES(TREE_CESU8 TREE_CESU8, -1, TREE_UTF8 TREE_UTF8, 8);
	/* the ends of the range: U+10000 (D800 DC00) and U+10FFFF (DBFF DFFF) */
	CHECK_BYTES("\xED\xA0\x80\xED\xB0\x80", -1, "\xF0\x90\x80\x80", 4);
	CHECK_BYTES("\xED\xAF\xBF\xED\xBF\xBF", -1, "\xF4\x8F\xBF\xBF", 4);
	CHECK(g_utf8_validate(TREE_UTF8, -1, NULL) && !g_utf8_validate(TREE_CESU8, -1, NULL));
}

static void test_unpaired(void)
{
	/* a high one, then text */
	CHECK_BYTES("a\xED\xA0\xBCz", -1, "a" FFFD "z", 5);
	/* a high one at the very end */
	CHECK_BYTES("a\xED\xA0\xBC", -1, "a" FFFD, 4);
	/* two high ones, then the low one: only the second is a pair */
	CHECK_BYTES("\xED\xA0\xBC" TREE_CESU8, -1, FFFD TREE_UTF8, 7);
	/* a low one on its own */
	CHECK_BYTES("\xED\xBE\x84!", -1, FFFD "!", 4);
	/* low then high: neither has its other half */
	CHECK_BYTES("\xED\xBE\x84\xED\xA0\xBC", -1, FFFD FFFD, 6);
}

static void test_left_alone(void)
{
	CHECK(teams_cesu8_to_utf8(NULL, -1, NULL) == NULL);
	CHECK(teams_cesu8_to_utf8(NULL, 5, NULL) == NULL);
	CHECK_SAME("", -1);
	CHECK_SAME("plain ASCII", -1);
	CHECK_SAME(TREE_UTF8 " already UTF-8", -1);
	/* U+D55C HANGUL SYLLABLE HAN is ED 95 9C: ED, but no surrogate */
	CHECK_SAME("\xED\x95\x9C", -1);
	/* U+D7FF, the last character before the surrogates */
	CHECK_SAME("\xED\x9F\xBF", -1);
	/* cut off after one or two bytes: not ours to mend */
	CHECK_SAME("\xED", -1);
	CHECK_SAME("\xED\xA0", -1);
}

static void test_lengths(void)
{
	static const char with_nul[] = "a\0" TREE_CESU8 "b";
	gchar *got;

	/* len stops the read: the pair's second half is past it */
	CHECK_BYTES(TREE_CESU8, 3, FFFD, 3);
	CHECK_SAME(TREE_CESU8, 2);
	CHECK_SAME(TREE_CESU8, 0);
	/* a NUL inside the data is copied when len says so */
	CHECK_BYTES(with_nul, 9, "a\0" TREE_UTF8 "b", 7);
	/* out_len may be NULL */
	got = teams_cesu8_to_utf8(TREE_CESU8, -1, NULL);
	CHECK(got != NULL && strcmp(got, TREE_UTF8) == 0);
	g_free(got);
}

int main(void)
{
	test_pairs();
	test_unpaired();
	test_left_alone();
	test_lengths();
	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	printf("test_cesu8: all passed\n");
	return 0;
}
