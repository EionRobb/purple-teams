/* CESU-8 in what Teams sends: see teams_cesu8.h. GLib only. */
#include "teams_cesu8.h"
#include <string.h>

/* Whether the bytes at s (left of them remain) start with a surrogate ED lo..hi 80..BF. */
static gboolean
is_surrogate(const guchar *s, gsize left, guchar lo, guchar hi)
{
	return left >= 3 && s[0] == 0xED && s[1] >= lo && s[1] <= hi && s[2] >= 0x80 && s[2] <= 0xBF;
}

/* The UTF-16 code unit in the three bytes at s. */
static guint32
code_unit(const guchar *s)
{
	return ((guint32) (s[0] & 0x0F) << 12) | ((guint32) (s[1] & 0x3F) << 6) | (guint32) (s[2] & 0x3F);
}

gchar *
teams_cesu8_to_utf8(const gchar *data, gssize len, gsize *out_len)
{
	const guchar *s = (const guchar *) data;
	gsize n, i;
	GString *out;

	if (data == NULL) {
		return NULL;
	}
	n = len < 0 ? strlen(data) : (gsize) len;

	/* The usual case: nothing to do, and nothing allocated */
	for (i = 0; i < n; i++) {
		if (is_surrogate(s + i, n - i, 0xA0, 0xBF)) {
			break;
		}
	}
	if (i == n) {
		return NULL;
	}

	out = g_string_sized_new(n);
	g_string_append_len(out, data, (gssize) i);
	while (i < n) {
		if (is_surrogate(s + i, n - i, 0xA0, 0xAF) && is_surrogate(s + i + 3, n - i - 3, 0xB0, 0xBF)) {
			guint32 cp = 0x10000 + ((code_unit(s + i) - 0xD800) << 10) + (code_unit(s + i + 3) - 0xDC00);

			g_string_append_c(out, (gchar) (0xF0 | (cp >> 18)));
			g_string_append_c(out, (gchar) (0x80 | ((cp >> 12) & 0x3F)));
			g_string_append_c(out, (gchar) (0x80 | ((cp >> 6) & 0x3F)));
			g_string_append_c(out, (gchar) (0x80 | (cp & 0x3F)));
			i += 6;
		} else if (is_surrogate(s + i, n - i, 0xA0, 0xBF)) {
			/* a high one with no low one after it, or a low one on its own */
			g_string_append(out, "\xEF\xBF\xBD");
			i += 3;
		} else {
			g_string_append_c(out, (gchar) s[i]);
			i++;
		}
	}

	if (out_len != NULL) {
		*out_len = out->len;
	}
	return g_string_free(out, FALSE);
}
