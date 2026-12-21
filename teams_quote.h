/* Reply quotes in Teams messages. A reply starts with the quoted message:
 *
 *   <blockquote itemscope itemtype="http://schema.skype.com/Reply" itemid="1777952706097">
 *     <strong itemprop="mri" itemid="8:orgid:...">Ana</strong>
 *     <span itemprop="time" itemid="1777952706097"></span>
 *     <p itemprop="preview">the quoted text</p>
 *   </blockquote>
 *   <p>the reply</p>
 *
 * Pidgin draws neither <blockquote> nor <p>, so the author and the quote ran together
 * ("AnaThe quoted text"). Some Teams clients also send the placeholder "Display Name" as the
 * author: the person is then only in the <strong>'s itemid. GLib only. */
#ifndef TEAMS_QUOTE_H
#define TEAMS_QUOTE_H

#include <glib.h>

/* Gives the display name of a person from their MRI ("8:orgid:..."), as plain text that the
 * caller frees, or NULL when it is not known. */
typedef gchar *(*TeamsQuoteNameFunc)(const gchar *mri, gpointer user_data);

/* Whether the author written in a quote is a stand-in for the name: empty or "Display Name". */
gboolean teams_quote_author_is_placeholder(const gchar *author);

/* A copy of html with each reply quote written as one line Pidgin can show:
 * <font color="#808080">&gt; <b>Ana</b>: the quoted text</font><br>, then the reply. The
 * author comes from name_for when the message has the placeholder (and is left out when
 * name_for knows nobody either). name_for may be NULL. Other blockquotes are kept as they are. */
gchar *teams_format_reply_quotes(const gchar *html, TeamsQuoteNameFunc name_for, gpointer user_data);

#endif
