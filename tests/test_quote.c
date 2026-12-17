/* Unit test for teams_quote.c (GLib only): make check */
#include "teams_quote.h"
#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(c) do { if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
#define CHECK_STR(got, want) do { gchar *g_ = (got); if (g_strcmp0(g_, (want)) != 0) { failures++; \
	fprintf(stderr, "FAIL %s:%d:\n  got  %s\n  want %s\n", __FILE__, __LINE__, g_ ? g_ : "(null)", (want)); } g_free(g_); } while (0)

static gchar *
names(const gchar *mri, gpointer user_data)
{
	(void) user_data;
	if (g_strcmp0(mri, "8:orgid:ana") == 0) {
		return g_strdup("Ana & Bia");
	}
	return NULL;
}

/* The message of issue #79, with a made-up id: the placeholder author and the newline after the quote. */
static const char *PLACEHOLDER =
	"<blockquote itemscope itemtype=\"http://schema.skype.com/Reply\" itemid=\"1777952706097\">"
	"<strong itemprop=\"mri\" itemid=\"8:orgid:ana\">Display Name</strong>"
	"<span itemprop=\"time\" itemid=\"1777952706097\"></span>"
	"<p itemprop=\"preview\">I was thinking more like electric fence</p></blockquote>\n"
	"<p>This says a lot about you</p>";

static void test_placeholder_author(void)
{
	CHECK_STR(teams_format_reply_quotes(PLACEHOLDER, names, NULL),
		"<font color=\"#808080\">&gt; <b>Ana &amp; Bia</b>: I was thinking more like electric fence</font><br>"
		"<p>This says a lot about you</p>");
	/* nobody known for the MRI: no name rather than "Display Name" */
	CHECK_STR(teams_format_reply_quotes(PLACEHOLDER, NULL, NULL),
		"<font color=\"#808080\">&gt; I was thinking more like electric fence</font><br>"
		"<p>This says a lot about you</p>");
}

static void test_written_author(void)
{
	/* as the Teams web client sends it: itemscope="", the author's name written */
	CHECK_STR(teams_format_reply_quotes(
		"<blockquote itemscope=\"\" itemtype=\"http://schema.skype.com/Reply\" itemid=\"1\">"
		"<strong itemprop=\"mri\" itemid=\"8:orgid:caio\">Caio</strong><span itemprop=\"time\" itemid=\"1\"></span>"
		"<p itemprop=\"preview\">deploy &lt;today&gt;?</p></blockquote><p>after lunch</p>", names, NULL),
		"<font color=\"#808080\">&gt; <b>Caio</b>: deploy &lt;today&gt;?</font><br><p>after lunch</p>");
}

static void test_preview_shapes(void)
{
	/* no preview paragraph: the rest of the quote's text */
	CHECK_STR(teams_format_reply_quotes(
		"<blockquote itemtype=\"http://schema.skype.com/Reply\"><strong itemid=\"8:orgid:caio\">Caio</strong>"
		"<p>first</p><p>second</p></blockquote>ok", NULL, NULL),
		"<font color=\"#808080\">&gt; <b>Caio</b>: first second</font><br>ok");
	/* markup inside the preview goes, whitespace runs become one space */
	CHECK_STR(teams_format_reply_quotes(
		"<blockquote itemtype=\"http://schema.skype.com/Reply\"><strong itemid=\"8:orgid:caio\">Caio</strong>"
		"<p itemprop=\"preview\">a <b>bold</b>\r\n  move</p></blockquote>ok", NULL, NULL),
		"<font color=\"#808080\">&gt; <b>Caio</b>: a bold move</font><br>ok");
}

static void test_review_cases(void)
{
	/* inline tags don't part a word; blocks do */
	CHECK_STR(teams_format_reply_quotes(
		"<blockquote itemtype=\"http://schema.skype.com/Reply\"><strong itemid=\"8:orgid:caio\">Caio</strong>"
		"<p itemprop=\"preview\">elec<b>tric</b>ity, <span>yes</span>.<br>next</p></blockquote>ok", NULL, NULL),
		"<font color=\"#808080\">&gt; <b>Caio</b>: electricity, yes. next</font><br>ok");
	/* a reply inside a forwarded message stays as it was forwarded; a reply after it is formatted */
	CHECK_STR(teams_format_reply_quotes(
		"<blockquote itemtype=\"http://schema.skype.com/Forward\"><blockquote itemtype=\"http://schema.skype.com/Reply\">"
		"<strong itemid=\"8:orgid:ana\">Display Name</strong><p itemprop=\"preview\">in</p></blockquote>fwd</blockquote>"
		"<blockquote itemtype=\"http://schema.skype.com/Reply\"><strong itemid=\"8:orgid:ana\">Display Name</strong>"
		"<p itemprop=\"preview\">out</p></blockquote>reply", names, NULL),
		"<blockquote itemtype=\"http://schema.skype.com/Forward\"><blockquote itemtype=\"http://schema.skype.com/Reply\">"
		"<strong itemid=\"8:orgid:ana\">Display Name</strong><p itemprop=\"preview\">in</p></blockquote>fwd</blockquote>"
		"<font color=\"#808080\">&gt; <b>Ana &amp; Bia</b>: out</font><br>reply");
}

static void test_other_html_kept(void)
{
	const char *plain = "<p>no quote here</p>";
	const char *other = "<blockquote>a quote of text</blockquote><p>x</p>";
	const char *forward =
		"<blockquote itemtype=\"http://schema.skype.com/Forward\"><p>fwd</p></blockquote>";

	CHECK_STR(teams_format_reply_quotes(plain, names, NULL), plain);
	CHECK_STR(teams_format_reply_quotes(other, names, NULL), other);
	CHECK_STR(teams_format_reply_quotes(forward, names, NULL), forward);
	CHECK(teams_format_reply_quotes(NULL, names, NULL) == NULL);
	/* an unclosed quote is left as it came */
	CHECK_STR(teams_format_reply_quotes(
		"<blockquote itemtype=\"http://schema.skype.com/Reply\"><p>cut", names, NULL),
		"<blockquote itemtype=\"http://schema.skype.com/Reply\"><p>cut");
	/* text before the quote stays */
	CHECK_STR(teams_format_reply_quotes(
		"<p>hi</p><blockquote itemtype=\"http://schema.skype.com/Reply\"><strong itemid=\"8:orgid:ana\">Display Name</strong>"
		"<p itemprop=\"preview\">q</p></blockquote>a", names, NULL),
		"<p>hi</p><font color=\"#808080\">&gt; <b>Ana &amp; Bia</b>: q</font><br>a");
}

static void test_placeholder_names(void)
{
	CHECK(teams_quote_author_is_placeholder(NULL));
	CHECK(teams_quote_author_is_placeholder(""));
	CHECK(teams_quote_author_is_placeholder("  "));
	CHECK(teams_quote_author_is_placeholder("Display Name"));
	CHECK(teams_quote_author_is_placeholder("display name"));
	CHECK(!teams_quote_author_is_placeholder("Ana"));
}

int main(void)
{
	test_placeholder_author();
	test_written_author();
	test_preview_shapes();
	test_other_html_kept();
	test_review_cases();
	test_placeholder_names();
	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	printf("test_quote: all passed\n");
	return 0;
}
