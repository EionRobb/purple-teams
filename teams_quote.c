/* Reply quotes in Teams messages: see teams_quote.h. GLib only. */
#include "teams_quote.h"
#include <string.h>

#define REPLY_TYPE "schema.skype.com/Reply"

gboolean
teams_quote_author_is_placeholder(const gchar *author)
{
	gchar *trimmed;
	gboolean placeholder;

	if (author == NULL) {
		return TRUE;
	}
	trimmed = g_strstrip(g_strdup(author));
	placeholder = *trimmed == '\0' || g_ascii_strcasecmp(trimmed, "Display Name") == 0;
	g_free(trimmed);
	return placeholder;
}

/* The value of attribute name in the opening tag tag[0..len), or NULL. */
static gchar *
tag_attribute(const gchar *tag, gsize len, const gchar *name)
{
	gchar *open = g_strndup(tag, len);
	gchar *needle = g_strconcat(" ", name, "=", NULL);
	gchar *at = strstr(open, needle);
	gchar *value = NULL;

	if (at != NULL) {
		gchar *start = at + strlen(needle);
		gchar quote = *start;
		if (quote == '"' || quote == '\'') {
			gchar *end = strchr(start + 1, quote);
			if (end != NULL) {
				value = g_strndup(start + 1, end - start - 1);
			}
		}
	}
	g_free(needle);
	g_free(open);
	return value;
}

/* Whether the tag starting at tag (after its '<') parts words: a block or a <br>, not inline
 * formatting like <b> or <span>. */
static gboolean
tag_parts_words(const gchar *tag, gsize len)
{
	static const gchar *const blocks[] = {
		"br", "p", "div", "li", "ul", "ol", "tr", "td", "th", "table", "blockquote", "pre",
		"h1", "h2", "h3", "h4", "h5", "h6", "hr", NULL
	};
	gsize name_len = 0;
	int i;

	if (len > 0 && tag[0] == '/') {
		tag++;
		len--;
	}
	while (name_len < len && g_ascii_isalnum(tag[name_len])) {
		name_len++;
	}
	for (i = 0; blocks[i] != NULL; i++) {
		if (strlen(blocks[i]) == name_len && g_ascii_strncasecmp(tag, blocks[i], name_len) == 0) {
			return TRUE;
		}
	}
	return FALSE;
}

/* text[0..len) without its tags, whitespace runs made one space. Entities stay as they are, so
 * the result is still safe to put in HTML. */
static gchar *
strip_tags(const gchar *text, gsize len)
{
	GString *out = g_string_sized_new(len);
	gboolean in_tag = FALSE, space = FALSE;
	gsize i, tag_start = 0;

	for (i = 0; i < len; i++) {
		gchar c = text[i];
		if (in_tag) {
			if (c == '>') {
				in_tag = FALSE;
				/* a block or a <br> between words still parts them; <b> and friends don't */
				if (tag_parts_words(text + tag_start, i - tag_start)) {
					space = TRUE;
				}
			}
			continue;
		}
		if (c == '<') {
			in_tag = TRUE;
			tag_start = i + 1;
			continue;
		}
		if (g_ascii_isspace(c)) {
			space = TRUE;
			continue;
		}
		if (space && out->len > 0) {
			g_string_append_c(out, ' ');
		}
		space = FALSE;
		g_string_append_c(out, c);
	}
	return g_string_free(out, FALSE);
}

/* The inner HTML of the first element of the given tag whose opening tag contains marker, in
 * inner[0..len); its opening tag through *tag / *tag_len when asked. */
static gboolean
find_element(const gchar *inner, gsize len, const gchar *tag_name, const gchar *marker,
             const gchar **tag, gsize *tag_len, const gchar **body, gsize *body_len)
{
	gchar *open_needle = g_strconcat("<", tag_name, NULL);
	gchar *close_needle = g_strconcat("</", tag_name, ">", NULL);
	gchar *haystack = g_strndup(inner, len);
	gchar *at = haystack;
	gboolean found = FALSE;

	while ((at = strstr(at, open_needle)) != NULL) {
		gchar *open_end = strchr(at, '>');
		gchar after = at[strlen(open_needle)];
		if (open_end == NULL) {
			break;
		}
		if ((after == '>' || g_ascii_isspace(after)) &&
		    (marker == NULL || g_strstr_len(at, open_end - at, marker) != NULL)) {
			gchar *close = strstr(open_end, close_needle);
			if (close == NULL) {
				break;
			}
			if (tag != NULL) {
				*tag = inner + (at - haystack);
				*tag_len = open_end - at;
			}
			*body = inner + (open_end + 1 - haystack);
			*body_len = close - open_end - 1;
			found = TRUE;
			break;
		}
		at = open_end;
	}
	g_free(haystack);
	g_free(close_needle);
	g_free(open_needle);
	return found;
}

/* The line a reply quote is written as, from the quote's inner HTML. */
static gchar *
quote_line(const gchar *inner, gsize len, TeamsQuoteNameFunc name_for, gpointer user_data)
{
	const gchar *tag = NULL, *body = NULL;
	gsize tag_len = 0, body_len = 0;
	gchar *author = NULL, *preview = NULL, *line;

	if (find_element(inner, len, "strong", NULL, &tag, &tag_len, &body, &body_len)) {
		gchar *written = strip_tags(body, body_len);
		if (!teams_quote_author_is_placeholder(written)) {
			author = written;
		} else {
			gchar *mri = tag_attribute(tag, tag_len, "itemid");
			gchar *name = (mri != NULL && name_for != NULL) ? name_for(mri, user_data) : NULL;
			if (name != NULL && *name) {
				author = g_markup_escape_text(name, -1);
			}
			g_free(name);
			g_free(mri);
			g_free(written);
		}
	}

	if (find_element(inner, len, "p", "itemprop=\"preview\"", NULL, NULL, &body, &body_len)) {
		preview = strip_tags(body, body_len);
	} else {
		/* no preview paragraph: whatever text the quote has but its author */
		GString *rest = g_string_new_len(inner, len);
		if (tag != NULL) {
			const gchar *strong_end = strstr(tag, "</strong>");
			if (strong_end != NULL && strong_end < inner + len) {
				g_string_erase(rest, tag - inner, strong_end + strlen("</strong>") - tag);
			}
		}
		preview = strip_tags(rest->str, rest->len);
		g_string_free(rest, TRUE);
	}

	if (author != NULL) {
		line = g_strdup_printf("<font color=\"#808080\">&gt; <b>%s</b>: %s</font><br>", author, preview);
	} else {
		line = g_strdup_printf("<font color=\"#808080\">&gt; %s</font><br>", preview);
	}
	g_free(author);
	g_free(preview);
	return line;
}

/* The end of the element whose opening tag ends at open_end: just past its own </blockquote>,
 * blockquotes inside it counted. NULL when it is not closed. */
static const gchar *
blockquote_end(const gchar *open_end, const gchar **close)
{
	const gchar *at = open_end;
	int depth = 1;

	while (depth > 0) {
		const gchar *next_open = strstr(at, "<blockquote");
		const gchar *next_close = strstr(at, "</blockquote>");
		if (next_close == NULL) {
			return NULL;
		}
		if (next_open != NULL && next_open < next_close) {
			depth++;
			at = next_open + 1;
		} else {
			depth--;
			at = next_close + strlen("</blockquote>");
			if (depth == 0) {
				*close = next_close;
			}
		}
	}
	return at;
}

gchar *
teams_format_reply_quotes(const gchar *html, TeamsQuoteNameFunc name_for, gpointer user_data)
{
	GString *out;
	const gchar *at;

	if (html == NULL) {
		return NULL;
	}
	if (strstr(html, REPLY_TYPE) == NULL) {
		return g_strdup(html);
	}

	out = g_string_sized_new(strlen(html));
	at = html;
	while (*at) {
		const gchar *start = strstr(at, "<blockquote");
		const gchar *open_end, *close = NULL, *end;

		if (start == NULL) {
			break;
		}
		open_end = strchr(start, '>');
		if (open_end == NULL) {
			break;
		}
		end = blockquote_end(open_end + 1, &close);
		if (end == NULL) {
			break;
		}
		if (g_strstr_len(start, open_end - start, REPLY_TYPE) == NULL) {
			/* another blockquote (a forwarded message...) stays whole, with any reply in it */
			g_string_append_len(out, at, end - at);
			at = end;
			continue;
		}
		{
			gchar *line = quote_line(open_end + 1, close - open_end - 1, name_for, user_data);
			g_string_append_len(out, at, start - at);
			g_string_append(out, line);
			g_free(line);
		}
		/* the line ends in <br>: the newline Teams puts after the quote would make a second */
		while (*end == '\r' || *end == '\n') {
			end++;
		}
		at = end;
	}
	g_string_append(out, at);
	return g_string_free(out, FALSE);
}
