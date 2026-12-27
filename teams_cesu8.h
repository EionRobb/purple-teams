/* CESU-8 in what Teams sends. CESU-8 writes a character outside the Basic Multilingual Plane
 * (most emoji) as its two UTF-16 surrogates, each as a three-byte sequence of its own:
 * ED A0..AF 80..BF for the high one, then ED B0..BF 80..BF for the low one. UTF-8 has no
 * surrogates, so those six bytes are not valid UTF-8; the character is four bytes there.
 * GLib only. */
#ifndef TEAMS_CESU8_H
#define TEAMS_CESU8_H

#include <glib.h>

/* data (len bytes, or NUL-terminated when len is negative) with each CESU-8 surrogate pair
 * written as the four UTF-8 bytes of its character, and each surrogate without its other half
 * as U+FFFD. Gives NULL when data is NULL or has no surrogate in it, which is the usual case and
 * allocates nothing; otherwise a NUL-terminated copy that the caller frees, with its length in
 * *out_len (which may be NULL). Every other byte is copied as it is. */
gchar *teams_cesu8_to_utf8(const gchar *data, gssize len, gsize *out_len);

#endif
