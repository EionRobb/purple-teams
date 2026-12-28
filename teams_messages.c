/*
 * Teams Plugin for libpurple/Pidgin
 * Copyright (c) 2014-2020 Eion Robb
 * 
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 * 
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 * 
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
 
#include "teams_messages.h"
#include "connection.h"
#include "glib.h"
#include "purplecompat.h"
#include "teams_util.h"
#include "teams_connection.h"
#include "teams_contacts.h"
#include "teams_trouter.h"
#include "teams_cards.h"
#include "teams_quote.h"
#include "util.h"

/* The emoji for the reactions the Teams clients offer by default. Any other
 * key is shown as ":key:", as before. */
static gchar *
teams_reaction_emoji(const gchar *key)
{
	static const struct { const gchar *key, *emoji; } known[] = {
		{"like", "\xF0\x9F\x91\x8D"},
		{"heart", "\xE2\x9D\xA4\xEF\xB8\x8F"},
		{"laugh", "\xF0\x9F\x98\x86"},
		{"surprised", "\xF0\x9F\x98\xAE"},
		{"sad", "\xF0\x9F\x98\xA2"},
		{"angry", "\xF0\x9F\x98\xA0"},
	};
	guint i;

	for (i = 0; key != NULL && i < G_N_ELEMENTS(known); i++) {
		if (g_str_equal(key, known[i].key)) {
			return g_strdup(known[i].emoji);
		}
	}
	return g_strdup_printf(":%s:", key ? key : "");
}

static GString* make_last_timestamp_setting(const gchar *convname) {
	GString *rv = g_string_new(NULL);
	g_string_printf(rv, "%s_last_message_timestamp", convname);
	return rv;
}

static gchar *
teams_meify(const gchar *message, gint skypeemoteoffset)
{
	guint len;
	len = strlen(message);
	
	if (skypeemoteoffset <= 0 || skypeemoteoffset >= len)
		return g_strdup(message);
	
	return g_strconcat("/me ", message + skypeemoteoffset, NULL);
}

static void
process_userpresence_resource(TeamsAccount *sa, JsonObject *resource)
{
	const gchar *selfLink = json_object_get_string_member(resource, "selfLink");
	const gchar *status = json_object_get_string_member(resource, "status");
	// const gchar *capabilities = json_object_get_string_member(resource, "capabilities");
	// const gchar *lastSeenAt = json_object_get_string_member(resource, "lastSeenAt");
	const gchar *from;
	// gboolean is_idle;
	
	from = teams_contact_url_to_name(selfLink);
	g_return_if_fail(from);
	
	if (!purple_blist_find_buddy(sa->account, from))
	{
		PurpleGroup *group = teams_get_blist_group(sa);
		
		if (teams_is_user_self(sa, from)) {
			return;
		}
		
		purple_blist_add_buddy(purple_buddy_new(sa->account, from, NULL), NULL, group, NULL);
		teams_get_friend_profile(sa, from);
	}

	purple_protocol_got_user_status(sa->account, from, status, NULL);

	gboolean is_idle = strstr(status, "Idle") != NULL;
	purple_prpl_got_user_idle(sa->account, from, is_idle, 0);
}

// static gboolean
// teams_clear_typing_hack(PurpleChatUser *cb)
// {
	// PurpleChatUserFlags cbflags;
	
	// cbflags = purple_chat_user_get_flags(cb);
	// cbflags &= ~PURPLE_CHAT_USER_TYPING;
	// purple_chat_user_set_flags(cb, cbflags);
	
	// return FALSE;
// }

static void
teams_find_protected_image_links(TeamsAccount *sa, PurpleConversation *conv, time_t msg_time, const gchar *msg_who, gchar **msg_content)
{
    const gchar *scan;
    const gchar *copy;
    const gchar *start;
    const gchar *end;
    GData *attributes;
    GString *newmsg = NULL;

    if (msg_content == NULL || *msg_content == NULL)
        return;

    scan = copy = *msg_content;
    while (purple_markup_find_tag("a", scan, &start, &end, &attributes)) {
        const gchar *href = g_datalist_get_data(&attributes, "href");

        if (href != NULL && teams_uri_is_protected_image(href)) {
            const gchar *closing = NULL;
            const gchar *after;
            const gchar *candidate = end + 1;
            while ((candidate = strchr(candidate, '<')) != NULL) {
                if (g_ascii_strncasecmp(candidate, "</a>", 4) == 0) {
                    closing = candidate;
                    break;
                }
                candidate++;
            }
            if (closing == NULL) {
                scan = end + 1;
                g_datalist_clear(&attributes);
                continue;
            }
            after = closing + 4;
            gint cached_id = teams_image_cache_lookup(href);
            if (cached_id == 0 && !teams_download_uri_to_conv(sa, href, conv, msg_time, msg_who)) {
                scan = after;
                g_datalist_clear(&attributes);
                continue;
            }

            if (newmsg == NULL)
                newmsg = g_string_new(NULL);
            if (copy < start)
                g_string_append_len(newmsg, copy, start - copy);
            if (cached_id > 0)
                g_string_append_printf(newmsg, "<img id=\"%d\">", cached_id);

            copy = after;
            scan = after;
        } else {
            scan = end + 1;
        }

        g_datalist_clear(&attributes);
    }

    if (newmsg != NULL) {
        g_string_append(newmsg, copy);
        g_free(*msg_content);
        *msg_content = g_string_free(newmsg, FALSE);
    }
}

static void
teams_find_incoming_img(TeamsAccount *sa, PurpleConversation *conv, time_t msg_time, const gchar *msg_who, gchar **msg_content)
{
	const char *tmp;
	const char *start;
	const char *end;
	GData *attributes;
	GString *newmsg = NULL;

    teams_find_protected_image_links(sa, conv, msg_time, msg_who, msg_content);

	tmp = *msg_content;
	
	while (purple_markup_find_tag("img", tmp, &start, &end, &attributes)) {
		const char *srcstr = NULL;
		const char *itemtype = NULL;

		if (newmsg == NULL)
			newmsg = g_string_new("");

		//copy any text before the img tag
		if (tmp < start)
			g_string_append_len(newmsg, tmp, start - tmp);
		
		itemtype = g_datalist_get_data(&attributes, "itemtype");
		srcstr = g_datalist_get_data(&attributes, "src");
		if (srcstr != NULL && !purple_strequal(itemtype, "http://schema.skype.com/Emoji") &&
		    teams_image_cache_lookup(srcstr) > 0) {
			/* Downloaded with its history: show it in place */
			g_string_append_printf(newmsg, "<img id=\"%d\">", teams_image_cache_lookup(srcstr));
			
		} else if (purple_strequal(itemtype, "http://schema.skype.com/AMSImage")) {
			if (srcstr != NULL) {
				teams_download_uri_to_conv(sa, srcstr, conv, msg_time, msg_who);
			}
			
		} else if (purple_strequal(itemtype, "http://schema.skype.com/Emoji")) {
			const gchar *alt = g_datalist_get_data(&attributes, "alt");
			g_string_append(newmsg, alt);
			
		} else {
			srcstr = g_datalist_get_data(&attributes, "src");
			if (srcstr != NULL) {
				teams_download_uri_to_conv(sa, srcstr, conv, msg_time, msg_who);
				g_string_append(newmsg, srcstr);
			}
		}
		
		g_datalist_clear(&attributes);
		// Continue from the end of the tag 
		tmp = end + 1;
	}

	if (newmsg != NULL)
	{
		// Append any remaining message data
		g_string_append(newmsg, tmp);
		
		g_free(*msg_content);
		*msg_content = g_string_free(newmsg, FALSE);
	}
}

static gchar *
teams_process_files_in_properties(JsonObject *properties, gchar **html)
{
	if (html == NULL) {
		return NULL;
	}

	if (json_object_has_member(properties, "files")) {
		const gchar *files_str = json_object_get_string_member(properties, "files");
		JsonArray *files = json_decode_array(files_str, -1);
		GString *files_string = g_string_new(NULL);
		guint i, len = json_array_get_length(files);

		if (len > 0) {
			g_string_append(files_string, "<br>");
			g_string_append(files_string, _("Files sent"));
			g_string_append(files_string, "</b>: <br>");
		}
		for(i = 0; i < len; i++) {
			JsonObject *file = json_array_get_object_element(files, i);
			g_string_append(files_string, "* <a href=\"");
			g_string_append(files_string, json_object_get_string_member(file, "objectUrl"));
			g_string_append(files_string, "\">");
			g_string_append(files_string, json_object_get_string_member(file, "fileName"));
			g_string_append(files_string, "</a><br>");
			
			//Potentially use the preview image in  file.filePreview.previewUrl
		}

		if (files) json_array_unref(files); /* NULL when "files" is missing */

		gchar *temp = g_strconcat(*html ? *html : "", files_string->str, NULL);
		g_free(*html);
		*html = temp;
		
		g_string_free(files_string, TRUE);
	}
	
	return *html;
}

static gchar *
teams_process_cards_in_properties(JsonObject *properties, gchar **html)
{
	if (html == NULL) {
		return NULL;
	}

	if (json_object_has_member(properties, "cards")) {
		const gchar *cards_str = json_object_get_string_member(properties, "cards");
		JsonArray *cards = json_decode_array(cards_str, -1);
		GString *cards_string = g_string_new(NULL);
		guint i, len = json_array_get_length(cards);

		for(i = 0; i < len; i++) {
			JsonObject *card = json_array_get_object_element(cards, i);
			JsonObject *content = json_object_get_object_member(card, "content");
			const gchar *contentType = json_object_get_string_member(card, "contentType");

			gchar *card_html = teams_convert_card_to_html(content, contentType);
			if (card_html == NULL) {
				// Couldn't process or unknown content type, dump the raw data
				card_html = teams_jsonobj_to_string(card);
			}
			g_string_append(cards_string, card_html);
			g_string_append(cards_string, "<br>");
			g_free(card_html);
		}
		
		json_array_unref(cards);
		
		gchar *temp = g_strconcat(*html ? *html : "", cards_string->str, NULL);
		g_free(*html);
		*html = temp;
		
		g_string_free(cards_string, TRUE);
	}
	
	return *html;

}

static gchar *
teams_clean_chat_name(TeamsAccount *sa, gchar *chatname)
{
	PurpleAccount *account = sa->account;
	gboolean should_collapse_threads = TRUE;
	
	should_collapse_threads = purple_account_get_bool(account, "should_collapse_threads", should_collapse_threads);
	
	//TODO allow a per-chat setting to not collapse
	if (should_collapse_threads) {
		gchar *qmark = strchr(chatname, ';');
		if (qmark != NULL) {
			*qmark = '\0';
		}
	}
	
	return chatname;
}

static gboolean
teams_message_mentions_self(TeamsAccount *sa, JsonObject *properties)
{
	if (properties == NULL || !json_object_has_member(properties, "mentions"))
		return FALSE;

	const gchar *encoded = json_object_get_string_member(properties, "mentions");
	if (encoded == NULL || *encoded == '\0')
		return FALSE;

	JsonParser *parser = json_parser_new();
	gboolean mentioned = FALSE;
	if (json_parser_load_from_data(parser, encoded, -1, NULL)) {
		JsonNode *root = json_parser_get_root(parser);
		if (root == NULL || !JSON_NODE_HOLDS_ARRAY(root)) {
			g_object_unref(parser);
			return FALSE;
		}

		JsonArray *mentions = json_node_get_array(root);
		for (guint i = 0; i < json_array_get_length(mentions); i++) {
			JsonNode *entry = json_array_get_element(mentions, i);
			if (!JSON_NODE_HOLDS_OBJECT(entry))
				continue;

			JsonObject *mention = json_node_get_object(entry);
			const gchar *type = json_object_get_string_member(mention, "mentionType");
			const gchar *mri = json_object_get_string_member(mention, "mri");
			if (purple_strequal(type, "everyone") || teams_is_user_self(sa, teams_strip_user_prefix(mri))) {
				mentioned = TRUE;
				break;
			}
		}
	}
	g_object_unref(parser);

	return mentioned;
}

static gboolean
teams_message_check_whisper(JsonObject *resource, JsonObject *properties)
{
	if (properties != NULL) {
		if (json_object_has_member(properties, "targetedMessageInfo") ||
			json_object_has_member(properties, "targetedmessageinfo") ||
			json_object_has_member(properties, "targetedMessage") ||
			json_object_has_member(properties, "targetedmessage"))
		{
			return TRUE;
		}

		if (json_object_has_member(properties, "isTargeted")) {
			if (json_object_get_boolean_member(properties, "isTargeted"))
				return TRUE;
		} else if (json_object_has_member(properties, "istargeted")) {
			if (json_object_get_boolean_member(properties, "istargeted"))
				return TRUE;
		}

		if (json_object_has_member(properties, "entities")) {
			JsonNode *entities_node = json_object_get_member(properties, "entities");
			if (entities_node && json_node_get_node_type(entities_node) == JSON_NODE_ARRAY) {
				JsonArray *entities = json_node_get_array(entities_node);
				guint i, len = json_array_get_length(entities);
				for (i = 0; i < len; i++) {
					JsonObject *entity = json_array_get_object_element(entities, i);
					if (entity && json_object_has_member(entity, "type")) {
						const gchar *type = json_object_get_string_member(entity, "type");
						if (type && g_ascii_strcasecmp(type, "targetedMessageInfo") == 0) {
							return TRUE;
						}
					}
				}
			}
		}
	}

	if (resource != NULL) {
		if (json_object_has_member(resource, "targetedMessageInfo") ||
			json_object_has_member(resource, "targetedmessageinfo") ||
			json_object_has_member(resource, "targetedMessage") ||
			json_object_has_member(resource, "targetedmessage"))
		{
			return TRUE;
		}

		if (json_object_has_member(resource, "isTargeted")) {
			if (json_object_get_boolean_member(resource, "isTargeted"))
				return TRUE;
		} else if (json_object_has_member(resource, "istargeted")) {
			if (json_object_get_boolean_member(resource, "istargeted"))
				return TRUE;
		}

		if (json_object_has_member(resource, "entities")) {
			JsonNode *entities_node = json_object_get_member(resource, "entities");
			if (entities_node && json_node_get_node_type(entities_node) == JSON_NODE_ARRAY) {
				JsonArray *entities = json_node_get_array(entities_node);
				guint i, len = json_array_get_length(entities);
				for (i = 0; i < len; i++) {
					JsonObject *entity = json_array_get_object_element(entities, i);
					if (entity && json_object_has_member(entity, "type")) {
						const gchar *type = json_object_get_string_member(entity, "type");
						if (type && g_ascii_strcasecmp(type, "targetedMessageInfo") == 0) {
							return TRUE;
						}
					}
				}
			}
		}
	}

	return FALSE;
}

static gchar *
teams_parse_media_call_recording_content(const gchar *content)
{
	PurpleXmlNode *blob;
	PurpleXmlNode *recordingStatus;
	gchar *html = NULL;

	if (content == NULL || !*content)
		return NULL;

	blob = purple_xmlnode_from_str(content, -1);
	if (blob == NULL)
		return NULL;

	recordingStatus = purple_xmlnode_get_child(blob, "RecordingStatus");
	if (recordingStatus) {
		const gchar *recordingStatusValue = purple_xmlnode_get_attrib(recordingStatus, "status");
		if (recordingStatusValue && *recordingStatusValue) {
			if (purple_strequal(recordingStatusValue, "Initial")) {
				html = g_strconcat("<b>", _("Call recording"), "</b>: ", _("Started"), NULL);
			} else if (purple_strequal(recordingStatusValue, "ChunkFinished")) {
				html = g_strconcat("<b>", _("Call recording"), "</b>: ", _("Processing"), NULL);
			} else if (purple_strequal(recordingStatusValue, "Success")) {
				PurpleXmlNode *title = purple_xmlnode_get_child(blob, "Title");
				PurpleXmlNode *link = purple_xmlnode_get_child(blob, "a");
				PurpleXmlNode *originalName = purple_xmlnode_get_child(blob, "OriginalName");
				gchar *titleValue = purple_xmlnode_get_data(title);
				const gchar *linkHref = purple_xmlnode_get_attrib(link, "href");
				const gchar *originalNameValue = purple_xmlnode_get_attrib(originalName, "v");
				const gchar *transcript_href = NULL;
				const gchar *onedrive_transcript_href = NULL;
				const gchar *ams_transcript_href = NULL;
				const gchar *other_transcript_href = NULL;
				PurpleXmlNode *recordingContent = purple_xmlnode_get_child(blob, "RecordingContent");

				if (recordingContent) {
					PurpleXmlNode *item;
					for (item = purple_xmlnode_get_child(recordingContent, "item"); item; item = purple_xmlnode_get_next_twin(item)) {
						const gchar *item_type = purple_xmlnode_get_attrib(item, "type");
						const gchar *item_uri = purple_xmlnode_get_attrib(item, "uri");

						if (item_type && item_uri && *item_uri) {
							if (purple_strequal(item_type, "onedriveForBusinessTranscript")) {
								onedrive_transcript_href = item_uri;
							} else if (purple_strequal(item_type, "amsTranscript")) {
								ams_transcript_href = item_uri;
							} else if (g_str_has_suffix(item_type, "Transcript") || strstr(item_type, "Transcript") || strstr(item_type, "transcript")) {
								other_transcript_href = item_uri;
							}
						}
					}
				}

				if (onedrive_transcript_href && *onedrive_transcript_href) {
					transcript_href = onedrive_transcript_href;
				} else if (ams_transcript_href && *ams_transcript_href) {
					transcript_href = ams_transcript_href;
				} else if (other_transcript_href && *other_transcript_href) {
					transcript_href = other_transcript_href;
				}

				if (transcript_href && *transcript_href) {
					html = g_strconcat("<h2>", titleValue ? titleValue : "", "</h2><br/><b>", _("Call recording"), "</b>: ", _("Success"), " - <a href=\"", linkHref ? linkHref : "#", "\">", originalNameValue ? originalNameValue : "Recording.mp4", "</a> - <a href=\"", transcript_href, "\">", _("Transcript"), "</a>", NULL);
				} else {
					html = g_strconcat("<h2>", titleValue ? titleValue : "", "</h2><br/><b>", _("Call recording"), "</b>: ", _("Success"), " - <a href=\"", linkHref ? linkHref : "#", "\">", originalNameValue ? originalNameValue : "Recording.mp4", "</a>", NULL);
				}

				g_free(titleValue);
			} else {
				purple_debug_error("teams", "Unknown recording status: %s\n", recordingStatusValue);
				html = g_strconcat("<b>", _("Call recording"), "</b>: ", recordingStatusValue, NULL);
			}
		}
	}

	purple_xmlnode_free(blob);
	return html;
}

/* TRUE while a live MessageUpdate is processed. A reaction comes in as one, and
 * then only the reaction is news. The same "emotions" property is also on
 * messages read from the history or the conversation poll, where the message
 * itself has to be shown. */
static gboolean teams_processing_message_update = FALSE;

/* Keeps a message's text, files and cards, and lists its reactions below it */
static gchar *
teams_append_reactions(JsonObject *properties, gchar *html, GString *emotion_text)
{
	html = teams_process_files_in_properties(properties, &html);
	html = teams_process_cards_in_properties(properties, &html);
	if (emotion_text->len > 0) {
		gchar *reactions, *temp;
		g_strchomp(emotion_text->str);
		reactions = purple_strreplace(emotion_text->str, "\n", "<br>");
		temp = g_strconcat(html, "<br><i>", reactions, "</i>", NULL);
		g_free(reactions);
		g_free(html);
		html = temp;
	}
	return html;
}

/* For teams_format_reply_quotes(): who a reply quotes, when the message only has their MRI */
typedef struct {
	TeamsAccount *sa;
	PurpleChatConversation *chatconv;
	const gchar *sender;      // who wrote the message (orgid:...), and the name it came with:
	const gchar *sender_name; // a reply often quotes its own author, maybe not known yet
} TeamsQuoteNames;

static gchar *
teams_quote_name_for(const gchar *mri, gpointer user_data)
{
	TeamsQuoteNames *names = user_data;
	TeamsAccount *sa = names->sa;
	const gchar *who = teams_strip_user_prefix(mri);
	PurpleBuddy *buddy;
	const gchar *name;

	if (who == NULL || *who == '\0') {
		return NULL;
	}
	if (teams_is_user_self(sa, who) && sa->self_display_name && *sa->self_display_name) {
		return g_strdup(sa->self_display_name);
	}
	if (names->sender_name && *names->sender_name && purple_strequal(who, names->sender)) {
		return g_strdup(names->sender_name);
	}
	if (names->chatconv != NULL) {
		PurpleChatUser *cb = purple_chat_conversation_find_user(names->chatconv, who);
		name = cb ? purple_chat_user_get_alias(cb) : NULL;
		if (name && *name && !purple_strequal(name, who)) {
			return g_strdup(name);
		}
	}
	buddy = purple_blist_find_buddy(sa->account, who);
	name = buddy ? purple_buddy_get_alias(buddy) : NULL;
	if (name && *name && !purple_strequal(name, who)) {
		return g_strdup(name);
	}
	name = g_hash_table_lookup(sa->visitor_display_names, who);
	return g_strdup(name);
}

/* Writes the reply quote at the start of a message as a line Pidgin can show (issue #79) */
static gchar *
teams_format_quotes(TeamsAccount *sa, PurpleChatConversation *chatconv, JsonObject *resource, const gchar *from, gchar *html)
{
	TeamsQuoteNames names = { sa, chatconv, from, NULL };
	const gchar *sender_name = NULL;

	if (json_object_has_member(resource, "imdisplayname")) {
		sender_name = json_object_get_string_member(resource, "imdisplayname");
	} else if (json_object_has_member(resource, "imDisplayName")) {
		sender_name = json_object_get_string_member(resource, "imDisplayName");
	}
	if (sender_name && !g_str_has_prefix(sender_name, "orgid:")) {
		names.sender_name = sender_name;
	}
	gchar *formatted = teams_format_reply_quotes(html, teams_quote_name_for, &names);

	g_free(html);
	return formatted;
}

static void
process_message_resource(TeamsAccount *sa, JsonObject *resource)
{
	// bail if this is a late handler for an account freed by a re-login flap (checked by
	// pointer, no deref) -- otherwise the dedup hash access below floods NULL-hash criticals and hangs.
	if (!teams_account_is_live(sa))
		return;

	const gchar *clientmessageid = NULL;
	const gchar *skypeeditedid = NULL;
	const gchar *messagetype = json_object_get_string_member(resource, "messagetype");
	const gchar *from = json_object_get_string_member(resource, "from");
	const gchar *content = NULL;
	const gchar *composetime = json_object_get_string_member(resource, "composetime");
	const gchar *conversationLink = json_object_get_string_member(resource, "conversationLink");
	time_t composetimestamp = purple_str_to_time(composetime, TRUE, NULL, NULL, NULL);
	gchar **messagetype_parts;
	PurpleConversation *conv = NULL;
	gchar *convname = NULL;
	const gchar *chatname = NULL;
	JsonObject *properties = NULL;
	gboolean is_whisper = FALSE;
	
	g_return_if_fail(messagetype != NULL);
	
	messagetype_parts = g_strsplit(messagetype, "/", -1);
	
	if (json_object_has_member(resource, "clientmessageid"))
		clientmessageid = json_object_get_string_member(resource, "clientmessageid");
	
	/* The edit marker: properties.edittime, or else skypeeditedid. The dedup key below and
	 * the edit handling further down both use it. */
	if (json_object_has_member(resource, "skypeeditedid")) {
		skypeeditedid = json_object_get_string_member(resource, "skypeeditedid");
	}
	if (json_object_has_member(resource, "properties")) {
		properties = json_object_get_object_member(resource, "properties");
		if (properties != NULL && json_object_has_member(properties, "edittime")) {
			skypeeditedid = json_object_get_string_member(properties, "edittime");
		}
	}

	/* Personal/TFL: dedup so the periodic message poll (and offline-history
	 * catch-up) never re-delivers a message the user has already seen. Consumer
	 * (Teams-for-Life) messages carry no usable top-level "id" — they are keyed by a
	 * numeric "sequenceId" — so we build the dedup key from sequenceId (falling back
	 * to "id"). The key includes an edit marker (skypeeditedid / properties.edittime)
	 * so genuine edits still get through as fresh updates. */
	{
		gchar *dedup_id = NULL;
		if (json_object_has_member(resource, "sequenceId")) {
			gint64 seq = json_object_get_int_member(resource, "sequenceId");
			if (seq != 0)
				dedup_id = g_strdup_printf("%" G_GINT64_FORMAT, seq);
		}
		if (dedup_id == NULL && json_object_has_member(resource, "id")) {
			const gchar *sid = json_object_get_string_member(resource, "id");
			if (sid && *sid)
				dedup_id = g_strdup(sid);
		}
		if (dedup_id != NULL) {
			/* sequenceId counts within one conversation, so the key names it. A delete or a
			 * reaction (a MessageUpdate of the same message, often with no new edittime)
			 * changes the key too, so it is not dropped as a repeat. A reaction names who
			 * reacted: a count alone would make the far side's like, after ours was added and
			 * taken back, look like the repeat of ours. The message's version, new with each
			 * update, goes in as well: without it, reactions that went back to an earlier state
			 * (a heart added, then taken off again) gave that state's key and were dropped. A
			 * poll that fetches the same update again carries the same version. */
			const gchar *dedup_conv = conversationLink ? teams_thread_url_to_name(conversationLink) : NULL;
			const gchar *version = json_object_get_string_member(resource, "version");
			GString *update = g_string_new(NULL);
			if (version != NULL)
				g_string_append_printf(update, "v%s", version);
			if (properties != NULL && json_object_has_member(properties, "deletetime"))
				g_string_append(update, "deleted");
			if (properties != NULL && json_object_has_member(properties, "emotions")) {
				JsonArray *emotions = json_object_get_array_member(properties, "emotions");
				guint e, elen = emotions ? json_array_get_length(emotions) : 0;
				for (e = 0; e < elen; e++) {
					JsonObject *emotion = json_array_get_object_element(emotions, e);
					JsonArray *users = emotion ? json_object_get_array_member(emotion, "users") : NULL;
					guint u, ulen = users ? json_array_get_length(users) : 0;
					g_string_append_printf(update, ",%s:%u",
						emotion ? json_object_get_string_member(emotion, "key") : "", ulen);
					for (u = 0; u < ulen; u++) {
						JsonObject *user = json_array_get_object_element(users, u);
						const gchar *mri = user ? json_object_get_string_member(user, "mri") : NULL;
						g_string_append_printf(update, ";%s", mri ? mri : "");
					}
				}
			}
			gchar *dedup_key = g_strdup_printf("%s|%s|%s|%s", dedup_conv ? dedup_conv : "", dedup_id,
				skypeeditedid ? skypeeditedid : "", update->str);
			g_string_free(update, TRUE);
			g_free(dedup_id);
			if (g_hash_table_contains(sa->received_messages_hash, dedup_key)) {
				g_free(dedup_key);
				g_strfreev(messagetype_parts);
				return;
			}
			/* Bound the cache: the poll advances its cursor, so keys older than the
			 * current re-fetch window are never looked up again. Once it grows past the
			 * cap, drop the lot — worst case a very old message could be re-shown once. */
			if (g_hash_table_size(sa->received_messages_hash) >= TEAMS_MAX_DEDUP_CACHE)
				g_hash_table_remove_all(sa->received_messages_hash);
			g_hash_table_insert(sa->received_messages_hash, dedup_key, dedup_key); /* not g_hash_table_add: GLib 2.28 on Win32 */
		}
	}

	/* After the dedup above, so the echo of a message we sent has its key recorded too and a
	 * later poll that fetches it again drops it there. */
	if (clientmessageid && *clientmessageid && g_hash_table_remove(sa->sent_messages_hash, clientmessageid)) {
		// We sent this message from here already
		g_strfreev(messagetype_parts);
		return;
	}
	
	if (properties != NULL) {
		//TODO use "importance" for nudges
		//purple_prpl_got_attention(pc, username, 0);
		//purple_prpl_got_attention_in_chat(pc, id, username, 0);
		
		if (json_object_has_member(properties, "deletetime")) {
			// Deleted a message
		}
		
		if (json_object_has_member(properties, "emotions")) {
			// "emotions": [{
					// "key": "heart",
					// "users": []
				// }, {
					// "key": "like",
					// "users": [{
						// "mri": "8:orgid:{...guid...}",
						// "time": 1668285027384,
						// "value": "1668285027230"
					// }]
				// }]
		}

		if (json_object_has_member(properties, "botCitations")) {
			// "botCitations": [{
				// "id": 1,
				// "title": "cited document.docx",
				// "excerpt": "this is the part of text that has been cited"
			// }]
		}

		// other properties:
		// * cards
		// * importance
		// * subject
		// * title
		// * links
		// * files
		// * botPoweredByAI true/false
		// * botFeedbackLoopEnabled true/false
	}
	
	is_whisper = teams_message_check_whisper(resource, properties);
	
	if (json_object_has_member(resource, "content")) {
		content = json_object_get_string_member(resource, "content");
	}
	
	if (conversationLink) {
		chatname = teams_thread_url_to_name(conversationLink);
		convname = g_strdup(chatname);
	}
	
	if (chatname && !g_hash_table_lookup(sa->chat_to_buddy_lookup, chatname) 
			&& !strstr(chatname, "@unq.gbl.spaces") && !strstr(chatname, "@oneToOne.skype")) {
		// This is a Thread/Group chat message
		const gchar *topic;
		PurpleChatConversation *chatconv;
		
		//Turn threaded group chats into unthreaded ones, as required
		chatname = teams_clean_chat_name(sa, convname);
		
		chatconv = purple_conversations_find_chat_with_account(chatname, sa->account);
		if (!chatconv) {
			if (properties != NULL && json_object_has_member(properties, "deletetime")) {
				g_free(convname);
				g_strfreev(messagetype_parts);
				return;
			}
			chatconv = purple_serv_got_joined_chat(sa->pc, g_str_hash(chatname), chatname);
			purple_conversation_set_data(PURPLE_CONVERSATION(chatconv), "chatname", g_strdup(chatname));

			PurpleChat *purple_chat = teams_find_chat(sa->account, chatname);
			if (purple_chat != NULL) {
				const gchar *title = purple_chat_get_alias(purple_chat);
				if (title == NULL || *title == '\0') {
					title = purple_chat_get_name(purple_chat);
				}
				if (title != NULL && *title != '\0' && !purple_strequal(title, chatname)) {
					purple_conversation_set_title(PURPLE_CONVERSATION(chatconv), title);
				}
			}

			if (json_object_has_member(resource, "threadtopic")) {
				topic = json_object_get_string_member(resource, "threadtopic");
				purple_chat_conversation_set_topic(chatconv, NULL, topic);
				if (topic != NULL && *topic != '\0') {
					purple_conversation_set_title(PURPLE_CONVERSATION(chatconv), topic);
				}
			}
			
			teams_get_conversation_history(sa, chatname);
			teams_get_thread_users(sa, chatname);
		} else if (json_object_has_member(resource, "threadtopic")) {
			topic = json_object_get_string_member(resource, "threadtopic");
			if (topic != NULL && *topic != '\0') {
				purple_chat_conversation_set_topic(chatconv, NULL, topic);
				purple_conversation_set_title(PURPLE_CONVERSATION(chatconv), topic);
			}
		}
		GString *chat_last_timestamp = make_last_timestamp_setting(convname);
		purple_account_set_int(sa->account, chat_last_timestamp->str, composetimestamp);
		g_string_free(chat_last_timestamp, TRUE);
		
		conv = PURPLE_CONVERSATION(chatconv);
		
		if (g_str_equal(messagetype_parts[0], "Control") && (g_str_equal(messagetype_parts[1], "ClearTyping") || g_str_equal(messagetype_parts[1], "Typing"))) {
			PurpleChatUserFlags cbflags;
			PurpleChatUser *cb;

			from = teams_contact_url_to_name(from);
			if (from == NULL) {
				g_free(convname);
				g_strfreev(messagetype_parts);
				g_return_if_reached();
				return;
			}
			
			cb = purple_chat_conversation_find_user(chatconv, from);
			if (cb != NULL) {
				cbflags = purple_chat_user_get_flags(cb);
				
				if (g_str_equal(messagetype_parts[1], "Typing")) {
					cbflags |= PURPLE_CHAT_USER_TYPING;
				} else {
					// ClearTyping
					cbflags &= ~PURPLE_CHAT_USER_TYPING;
				}
				
				purple_chat_user_set_flags(cb, cbflags);
				
				//TODO clear typing after 22 seconds
			}
			
		} else if (g_str_equal(messagetype_parts[0], "RichText") || g_str_equal(messagetype_parts[0], "Text")) {
			gchar *html = NULL;
			gint64 skypeemoteoffset = 0;
			PurpleChatUserFlags cbflags;
			PurpleChatUser *cb; 
			
			from = teams_contact_url_to_name(from);
			if (from == NULL) {
				g_free(convname);
				g_strfreev(messagetype_parts);
				g_return_if_reached();
				return;
			}

			PurpleMessageFlags flags = teams_is_user_self(sa, from) ? PURPLE_MESSAGE_SEND : PURPLE_MESSAGE_RECV;
			if ((flags & PURPLE_MESSAGE_RECV) && teams_message_mentions_self(sa, properties))
				flags |= PURPLE_MESSAGE_NICK;
			if (is_whisper)
				flags |= PURPLE_MESSAGE_WHISPER;

			// Hard reset cbflags even if user changed settings while someone typing message.
			cb = purple_chat_conversation_find_user(chatconv, from);
			if (cb != NULL) {
				cbflags = purple_chat_user_get_flags(cb);
				
				cbflags &= ~PURPLE_CHAT_USER_TYPING;
				
				purple_chat_user_set_flags(cb, cbflags);
			
			} else {
				purple_chat_conversation_add_user(chatconv, from, NULL, PURPLE_CHAT_USER_NONE, FALSE);
				cb = purple_chat_conversation_find_user(chatconv, from);
			}

			const gchar *displayname = NULL;
			if (json_object_has_member(resource, "imdisplayname") || json_object_has_member(resource, "imDisplayName")) {
				displayname = json_object_get_string_member(resource, "imdisplayname");
				if (displayname == NULL) {
					displayname = json_object_get_string_member(resource, "imDisplayName");
				}
			}
			if (displayname && *displayname && !g_str_has_prefix(displayname, "orgid:")) {
				if (TEAMS_BUDDY_IS_VISITOR(from)) {
					g_hash_table_insert(sa->visitor_display_names, g_strdup(from), g_strdup(displayname));
				}
			} else {
				displayname = g_hash_table_lookup(sa->visitor_display_names, from);
			}

			if (cb && displayname && *displayname && !g_str_has_prefix(displayname, "orgid:")) {
				purple_chat_user_set_alias(cb, displayname);
			}
			
			if (g_str_equal(messagetype, "RichText/UriObject")) {
				PurpleXmlNode *blob = purple_xmlnode_from_str(content, -1);
				const gchar *uri = purple_xmlnode_get_attrib(blob, "url_thumbnail");
				
				if (from && *from) {
					teams_download_uri_to_conv(sa, uri, conv, composetimestamp, from);
				}
				purple_xmlnode_free(blob);
				
				g_free(convname);
				g_strfreev(messagetype_parts);
				return;
				
			} else if (purple_strequal(messagetype, "RichText/Media_Card")) {
				gchar *card_html = teams_parse_media_card_content(content);
				if (card_html != NULL) {
					purple_serv_got_chat_in(sa->pc, g_str_hash(chatname), from, flags, card_html, composetimestamp);
					g_free(card_html);
					g_free(convname);
					g_strfreev(messagetype_parts);
					return;
				}
			} else if (purple_strequal(messagetype, "RichText/Media_CallRecording") ||
						purple_strequal(messagetype, "RichText/Media_LocalRecording")) {
				html = teams_parse_media_call_recording_content(content);
				if (html != NULL) {
					purple_serv_got_chat_in(sa->pc, g_str_hash(chatname), from, PURPLE_MESSAGE_RECV | (is_whisper ? PURPLE_MESSAGE_WHISPER : 0), html, composetimestamp);
					g_free(html);
					html = NULL;
				}

				g_free(convname);
				g_strfreev(messagetype_parts);
				return;
			} else if (purple_strequal(messagetype, "RichText/Media_CallTranscript")) {
				html = g_strdup(_("Transcript is available"));
				purple_serv_got_chat_in(sa->pc, g_str_hash(chatname), from, PURPLE_MESSAGE_RECV | (is_whisper ? PURPLE_MESSAGE_WHISPER : 0), html, composetimestamp);
				g_free(html);
				html = NULL;
			}
			
			if (json_object_has_member(resource, "skypeemoteoffset")) {
				skypeemoteoffset = g_ascii_strtoll(json_object_get_string_member(resource, "skypeemoteoffset"), NULL, 10);
			}
			
			if (content && *content) {
				if (g_str_equal(messagetype, "Text")) {
					gchar *temp = teams_meify(content, skypeemoteoffset);
					html = purple_markup_escape_text(temp, -1);
					g_free(temp);
				} else {
					html = teams_format_quotes(sa, chatconv, resource, from, teams_meify(content, skypeemoteoffset));
				}

				if (skypeeditedid && *skypeeditedid) {
					gchar *temp = g_strconcat(_("Edited: "), html, NULL);
					g_free(html);
					html = temp;
				}
			}
				
			if (properties != NULL) {
				if (json_object_has_member(properties, "deletetime")) {
					purple_conversation_write_system_message(conv, _("User deleted their message"), PURPLE_MESSAGE_NO_LOG);
					g_free(html);
					g_free(convname);
					g_strfreev(messagetype_parts);
					return;
				}
				
				if (json_object_has_member(properties, "emotions")) {
					JsonArray *emotions = json_object_get_array_member(properties, "emotions");
					guint i, len = json_array_get_length(emotions);
					GString *emotion_text = g_string_new("");
					
					for(i = 0; i < len; i++) {
						JsonObject *emotion = json_array_get_object_element(emotions, i);
						const gchar *emotion_name = json_object_get_string_member(emotion, "key");
						JsonArray *emotion_users = json_object_get_array_member(emotion, "users");
						guint emotion_users_count = json_array_get_length(emotion_users);
						//TODO include a portion of the original string (in html)
						//TODO list names of users   "users":[{"mri":"8:orgid:..."},{"mri":"..."}]
						//for (j = 0; j < emotion_users_count; j++) {
						gchar *emoji = teams_reaction_emoji(emotion_name);
						g_string_append_printf(emotion_text, _("%u users reacted with %s\n"), emotion_users_count, emoji);
						g_free(emoji);
					}
					
					if (!teams_processing_message_update && html != NULL && *html) {
						html = teams_append_reactions(properties, html, emotion_text);
					} else {
						g_free(html);
						if (emotion_text->str && *emotion_text->str) {
							html = g_strconcat("<b>", emotion_text->str, "</b>", NULL);
						} else {
							html = NULL;
						}
					}
					g_string_free(emotion_text, TRUE);
					
				} else {
					html = teams_process_files_in_properties(properties, &html);
					html = teams_process_cards_in_properties(properties, &html);

				}
			}
			
			if (html != NULL && *html) {
				teams_find_incoming_img(sa, conv, composetimestamp, from, &html);
				
				purple_serv_got_chat_in(sa->pc, g_str_hash(chatname), from, flags, html, composetimestamp);
				
				g_free(html);
			}
			
		} else if (g_str_equal(messagetype, "ThreadActivity/AddMember")) {
			PurpleXmlNode *blob = purple_xmlnode_from_str(content, -1);
			PurpleXmlNode *target;
			for(target = purple_xmlnode_get_child(blob, "target"); target;
				target = purple_xmlnode_get_next_twin(target))
			{
				gchar *user = purple_xmlnode_get_data(target);
				const gchar *username = user;
				username = teams_strip_user_prefix(username);
				
				if (!purple_chat_conversation_find_user(chatconv, username))
					purple_chat_conversation_add_user(chatconv, username, NULL, PURPLE_CHAT_USER_NONE, TRUE);
				g_free(user);
			}
			purple_xmlnode_free(blob);
		} else if (g_str_equal(messagetype, "ThreadActivity/MemberJoined")) {
			JsonObject *info = json_decode_object(content, -1);
			JsonArray *members = json_object_get_array_member(info, "members");
			guint i, len = json_array_get_length(members);
			PurpleGroup *group = teams_get_blist_group(sa);
			
			for(i = 0; i < len; i++)
			{
				JsonObject *member = json_array_get_object_element(members, i);
				const gchar *username = json_object_get_string_member(member, "id");
				username = teams_strip_user_prefix(username);
				
				const gchar *friendlyname = json_object_get_string_member(member, "friendlyname");
				const gchar *meetingMemberType = json_object_get_string_member(member, "meetingMemberType");

				if (friendlyname == NULL) {
					friendlyname = json_object_get_string_member(resource, "friendlyName");
				}
				
				if (friendlyname && *friendlyname && !g_str_has_prefix(friendlyname, "orgid:")) {
					if (TEAMS_BUDDY_IS_VISITOR(username)) {
						g_hash_table_insert(sa->visitor_display_names, g_strdup(username), g_strdup(friendlyname));
					}

					PurpleBuddy *buddy = purple_blist_find_buddy(sa->account, username);
					const gchar *local_alias;
					
					if (buddy == NULL) {
						buddy = purple_buddy_new(sa->account, username, NULL);
						if (purple_strequal(meetingMemberType, "temp") || TEAMS_BUDDY_IS_VISITOR(username)) {
							purple_blist_node_set_transient(PURPLE_BLIST_NODE(buddy), TRUE);
						}
						purple_blist_add_buddy(buddy, NULL, group, NULL);
					}
					
					local_alias = purple_buddy_get_local_alias(buddy);
					if (!local_alias || !*local_alias) {
						purple_serv_got_alias(sa->pc, username, friendlyname);
					}
				}
				
				if (!purple_chat_conversation_find_user(chatconv, username)) {
					purple_chat_conversation_add_user(chatconv, username, NULL, PURPLE_CHAT_USER_NONE, TRUE);
				}
				PurpleChatUser *cb = purple_chat_conversation_find_user(chatconv, username);
				if (cb) {
					const gchar *display = friendlyname;
					if (display == NULL || !*display) {
						display = g_hash_table_lookup(sa->visitor_display_names, username);
					}
					if (display && *display && !g_str_has_prefix(display, "orgid:")) {
						purple_chat_user_set_alias(cb, display);
					}
				}
			}
			
			json_object_unref(info);
			
		} else if (g_str_equal(messagetype, "ThreadActivity/MemberLeft")) {
			JsonObject *info = json_decode_object(content, -1);
			JsonArray *members = json_object_get_array_member(info, "members");
			guint i, len = json_array_get_length(members);
			PurpleGroup *group = teams_get_blist_group(sa);
			
			for(i = 0; i < len; i++)
			{
				JsonObject *member = json_array_get_object_element(members, i);
				const gchar *username = json_object_get_string_member(member, "id");
				username = teams_strip_user_prefix(username);
				
				// Add them to the buddy list so they have a nice 'left the room' message
				const gchar *friendlyname = json_object_get_string_member(member, "friendlyname");
				const gchar *meetingMemberType = json_object_get_string_member(member, "meetingMemberType");
				
				if (friendlyname == NULL) {
					friendlyname = json_object_get_string_member(resource, "friendlyName");
				}
				
				if (friendlyname && *friendlyname && !g_str_has_prefix(friendlyname, "orgid:")) {
					PurpleBuddy *buddy = purple_blist_find_buddy(sa->account, username);
					const gchar *local_alias;
					
					if (buddy == NULL) {
						purple_buddy_new(sa->account, username, NULL);
						if (purple_strequal(meetingMemberType, "temp")) {
							purple_blist_node_set_transient(PURPLE_BLIST_NODE(buddy), TRUE);
						}
						purple_blist_add_buddy(buddy, NULL, group, NULL);
					}
					
					local_alias = purple_buddy_get_local_alias(buddy);
					if (!local_alias || !*local_alias) {
						purple_serv_got_alias(sa->pc, username, friendlyname);
					}
				}
				
				if (teams_is_user_self(sa, username))
					purple_chat_conversation_leave(chatconv);
				purple_chat_conversation_remove_user(chatconv, username, NULL);
			}
			
			json_object_unref(info);
			
		} else if (g_str_equal(messagetype, "ThreadActivity/DeleteMember")) {
			PurpleXmlNode *blob = purple_xmlnode_from_str(content, -1);
			PurpleXmlNode *target;
			for(target = purple_xmlnode_get_child(blob, "target"); target;
				target = purple_xmlnode_get_next_twin(target))
			{
				gchar *user = purple_xmlnode_get_data(target);
				const gchar *username = user;
				username = teams_strip_user_prefix(username);
				
				if (teams_is_user_self(sa, username))
					purple_chat_conversation_leave(chatconv);
				purple_chat_conversation_remove_user(chatconv, username, NULL);
				g_free(user);
			}
			purple_xmlnode_free(blob);
		} else if (g_str_equal(messagetype, "ThreadActivity/TopicUpdate")) {
			PurpleXmlNode *blob = purple_xmlnode_from_str(content, -1);
			gchar *initiator = purple_xmlnode_get_data(purple_xmlnode_get_child(blob, "initiator"));
			const gchar *username = initiator;
			gchar *value = purple_xmlnode_get_data(purple_xmlnode_get_child(blob, "value"));
			
			username = teams_strip_user_prefix(username);
			purple_chat_conversation_set_topic(chatconv, username, value);
			if (value != NULL && *value != '\0') {
				purple_conversation_set_title(conv, value);
			}
			purple_conversation_update(conv, PURPLE_CONVERSATION_UPDATE_TOPIC);
				
			g_free(initiator);
			g_free(value);
			purple_xmlnode_free(blob);
		} else if (g_str_equal(messagetype, "ThreadActivity/RoleUpdate")) {
			PurpleXmlNode *blob = purple_xmlnode_from_str(content, -1);
			PurpleXmlNode *target;
			PurpleChatUser *cb;
			
			for(target = purple_xmlnode_get_child(blob, "target"); target;
				target = purple_xmlnode_get_next_twin(target))
			{
				gchar *user = purple_xmlnode_get_data(purple_xmlnode_get_child(target, "id"));
				gchar *role = purple_xmlnode_get_data(purple_xmlnode_get_child(target, "role"));
				PurpleChatUserFlags cbflags = PURPLE_CHAT_USER_NONE;
				const gchar *username = user;
				username = teams_strip_user_prefix(username);
				
				if (role && *role) {
					if (g_str_equal(role, "Admin") || g_str_equal(role, "admin")) {
						cbflags = PURPLE_CHAT_USER_OP;
					} else if (g_str_equal(role, "User") || g_str_equal(role, "user")) {
						cbflags = PURPLE_CHAT_USER_VOICE;
					}
				}
				#if !PURPLE_VERSION_CHECK(3, 0, 0)
					purple_conv_chat_user_set_flags(chatconv, username, cbflags);
					(void) cb;
				#else
					cb = purple_chat_conversation_find_user(chatconv, username);
					purple_chat_user_set_flags(cb, cbflags);
				#endif
				g_free(user);
				g_free(role);
			} 
			
			purple_xmlnode_free(blob);
		} else if (g_str_equal(messagetype, "Event/Call")) {
			//"content": "<ended/><partlist
			//"content": "<partlist alt =\"\"></partlist>",
			PurpleXmlNode *partlist = purple_xmlnode_from_str(content, -1);
			gchar *message = NULL;
			
			from = teams_contact_url_to_name(from);
			
			if (content == NULL || strstr(content, "<ended/>")) {
				message = g_strdup(_("Call ended"));
			} else {
				const gchar *count = purple_xmlnode_get_attrib(partlist, "count");
				if (!count) {
					// Add join link:  https://teams.microsoft.com/l/meetup-join/{convID}/0
					message = g_strconcat(_("Call started"), " - <a href=\"https://", TEAMS_BASE_ORIGIN_HOST, "/l/meetup-join/", purple_url_encode(chatname), "/0\">", _("Join Teams Meeting"), "</a>", NULL);
				} else {
					// someone left
				}
			}
			
			purple_xmlnode_free(partlist);
			
			purple_serv_got_chat_in(sa->pc, g_str_hash(chatname), from, PURPLE_MESSAGE_SYSTEM, message, composetimestamp);
		
			g_free(message);
		} else {
			purple_debug_warning("teams", "Unhandled thread message resource messagetype '%s'\n", messagetype);
		}
		
	} else {
		gchar *convbuddyname;
		// This is a One-to-one/IM message
		
		from = teams_contact_url_to_name(from);
		if (from == NULL) {
			g_free(convname);
			g_strfreev(messagetype_parts);
			g_return_if_reached();
			return;
		}
		
		if (convname && *convname) {
			convbuddyname = g_strdup(g_hash_table_lookup(sa->chat_to_buddy_lookup, convname));
		} else {
			convname = g_strdup(teams_thread_url_to_name(conversationLink));
			convbuddyname = g_strdup(teams_contact_url_to_name(conversationLink));
			from = teams_contact_url_to_name(json_object_get_string_member(resource, "from"));
		}
		
		if ((TEAMS_BUDDY_IS_NOTIFICATIONS(convbuddyname) && !purple_strequal(convbuddyname, "48:notes")) ||
		    (TEAMS_BUDDY_IS_NOTIFICATIONS(from) && !purple_strequal(from, "48:notes"))) {
			g_free(convbuddyname);
			g_free(convname);
			g_strfreev(messagetype_parts);
			return;
		}
		
		if (convbuddyname == NULL && strstr(convname, "@unq.gbl.spaces")) {
			if (teams_is_user_self(sa, from)) {
				// Try to guess the other person from the chat id
				gchar** split = g_strsplit_set(convname, ":_@", 4);
				convbuddyname = g_strconcat("orgid:", split[1], NULL);
				
				if (teams_is_user_self(sa, convbuddyname)) {
					g_free(convbuddyname);
					convbuddyname = g_strconcat("orgid:", split[2], NULL);
				}
				g_strfreev(split);
			
			} else {
				convbuddyname = g_strdup(from);
			}
			
			g_hash_table_insert(sa->buddy_to_chat_lookup, g_strdup(convbuddyname), g_strdup(convname));
			g_hash_table_insert(sa->chat_to_buddy_lookup, g_strdup(convname), g_strdup(convbuddyname));
		} else if (convbuddyname != NULL) {
			// Ensure the most recent conversation is the one we use
			g_hash_table_insert(sa->buddy_to_chat_lookup, g_strdup(convbuddyname), g_strdup(convname));
		}
		
		if (g_str_equal(messagetype_parts[0], "Control")) {
			if (g_str_equal(messagetype_parts[1], "ClearTyping")) {
				purple_serv_got_typing(sa->pc, from, 22, PURPLE_IM_NOT_TYPING);
			} else if (g_str_equal(messagetype_parts[1], "Typing")) {
				purple_serv_got_typing(sa->pc, from, 22, PURPLE_IM_TYPING);
			}
		} else if ((g_str_equal(messagetype_parts[0], "RichText") || g_str_equal(messagetype, "Text"))) {
			gchar *html = NULL;
			gint64 skypeemoteoffset = 0;
			PurpleIMConversation *imconv;
			
			if (json_object_has_member(resource, "skypeemoteoffset")) {
				skypeemoteoffset = g_ascii_strtoll(json_object_get_string_member(resource, "skypeemoteoffset"), NULL, 10);
			}
			
			if (content && *content) {
				if (purple_strequal(messagetype, "RichText/Media_Card")) {
					html = teams_parse_media_card_content(content);
				} else if (purple_strequal(messagetype, "RichText/Media_CallRecording") ||
							purple_strequal(messagetype, "RichText/Media_LocalRecording")) {
					html = teams_parse_media_call_recording_content(content);
				}
				if (html == NULL) {
					if (g_str_equal(messagetype, "Text")) {
						gchar *temp = teams_meify(content, skypeemoteoffset);
						html = purple_markup_escape_text(temp, -1);
						g_free(temp);
					} else {
						html = teams_format_quotes(sa, NULL, resource, from, teams_meify(content, skypeemoteoffset));
					}
				}

				if (skypeeditedid && *skypeeditedid) {
					gchar *temp = g_strconcat(_("Edited: "), html, NULL);
					g_free(html);
					html = temp;
				}
			}
			
			if (properties != NULL) {
				if (json_object_has_member(properties, "deletetime")) {
					g_free(html);
					html = g_strconcat("<b>", _("User deleted their message"), "</b>", NULL);
				}
				
				if (json_object_has_member(properties, "emotions")) {
					JsonArray *emotions = json_object_get_array_member(properties, "emotions");
					guint i, len = json_array_get_length(emotions);
					GString *emotion_text = g_string_new("");
					
					for(i = 0; i < len; i++) {
						JsonObject *emotion = json_array_get_object_element(emotions, i);
						const gchar *emotion_name = json_object_get_string_member(emotion, "key");
						JsonArray *emotion_users = json_object_get_array_member(emotion, "users");
						guint j, emotion_users_count = json_array_get_length(emotion_users);
						
						for (j = 0; j < emotion_users_count; j++) {
							JsonObject *emotion_user = json_array_get_object_element(emotion_users, j);
							const gchar *mri = json_object_get_string_member(emotion_user, "mri");
							const gchar *buddyid = teams_strip_user_prefix(mri);
							
							if (!teams_is_user_self(sa, buddyid)) {
								//TODO include a portion of the original string (in html)
								gchar *emoji = teams_reaction_emoji(emotion_name);
								g_string_append_printf(emotion_text, _("Reacted with %s\n"), emoji);
								g_free(emoji);
							}
						}
					}
					
					if (!teams_processing_message_update && html != NULL && *html) {
						html = teams_append_reactions(properties, html, emotion_text);
					} else {
						g_free(html);
						if (emotion_text->str && *emotion_text->str) {
							html = g_strconcat("<b>", emotion_text->str, "</b>", NULL);
						} else {
							html = NULL;
						}
					}
					g_string_free(emotion_text, TRUE);
				
				} else {
					html = teams_process_files_in_properties(properties, &html);
					html = teams_process_cards_in_properties(properties, &html);
					
				}
			}
			
			if (json_object_has_member(resource, "imdisplayname") || json_object_has_member(resource, "imDisplayName")) {
				const gchar *displayname = json_object_get_string_member(resource, "imdisplayname");
				if (displayname == NULL) {
					displayname = json_object_get_string_member(resource, "imDisplayName");
				}
				
				if (displayname && *displayname && !g_str_has_prefix(displayname, "orgid:")) {
					if (TEAMS_BUDDY_IS_VISITOR(from)) {
						g_hash_table_insert(sa->visitor_display_names, g_strdup(from), g_strdup(displayname));
					}
					//Hopefully not too expensive to do a lookup?
					PurpleBuddy *buddy = purple_blist_find_buddy(sa->account, from);
					//TODO add to buddy list if null?
					if (buddy == NULL || !purple_strequal(purple_buddy_get_local_alias(buddy), displayname)) {
						purple_serv_got_alias(sa->pc, from, displayname);
					}
				}
			}
			
			if (html != NULL && *html) {
				const gchar *modified_convbuddyname = convbuddyname;
				//Handle self-send messages
				if (purple_strequal(convbuddyname, "48:notes")) {
					if (sa->primary_member_name) {
						modified_convbuddyname = sa->primary_member_name;
					} else if (sa->username) {
						modified_convbuddyname = sa->username;
					}
				}
				
				imconv = purple_conversations_find_im_with_account(modified_convbuddyname, sa->account);
				if (properties != NULL && json_object_has_member(properties, "deletetime")) {
					if (imconv != NULL) {
						purple_conversation_write_system_message(PURPLE_CONVERSATION(imconv), _("User deleted their message"), PURPLE_MESSAGE_NO_LOG);
					}
					g_free(html);
					g_free(convbuddyname);
					g_free(convname);
					g_strfreev(messagetype_parts);
					return;
				}

				if (imconv == NULL)
				{
					imconv = purple_im_conversation_new(sa->account, modified_convbuddyname);
				}
				conv = PURPLE_CONVERSATION(imconv);
				
				teams_find_incoming_img(sa, conv, composetimestamp, from, &html);
				
				if (teams_is_user_self(sa, from)) {
					if (!g_str_has_prefix(html, "?OTR")) {
						PurpleMessage *msg;
						
						msg = purple_message_new_outgoing(modified_convbuddyname, html, PURPLE_MESSAGE_SEND | (is_whisper ? PURPLE_MESSAGE_WHISPER : 0));
						purple_message_set_time(msg, composetimestamp);
						purple_conversation_write_message(conv, msg);
						purple_message_destroy(msg);
					}
					
				} else {
					purple_serv_got_im(sa->pc, from, html, PURPLE_MESSAGE_RECV | (is_whisper ? PURPLE_MESSAGE_WHISPER : 0), composetimestamp);
				}
				g_free(html);
			}
		} else if (g_str_equal(messagetype, "RichText/UriObject")) {
			PurpleXmlNode *blob = purple_xmlnode_from_str(content, -1);
			const gchar *uri = purple_xmlnode_get_attrib(blob, "url_thumbnail");
			PurpleIMConversation *imconv;
			
			if (teams_is_user_self(sa, from)) {
				from = convbuddyname;
			}
			if (from != NULL) {
				imconv = purple_conversations_find_im_with_account(from, sa->account);
				if (imconv == NULL)
				{
					imconv = purple_im_conversation_new(sa->account, from);
				}
				
				conv = PURPLE_CONVERSATION(imconv);
				teams_download_uri_to_conv(sa, uri, conv, composetimestamp, from);
			}
			purple_xmlnode_free(blob);
		} else if (g_str_equal(messagetype, "RichText/Media_GenericFile")) {
			PurpleXmlNode *blob = purple_xmlnode_from_str(content, -1);
			const gchar *uri = purple_xmlnode_get_attrib(blob, "uri");
			
			if (!teams_is_user_self(sa, from)) {
				
				teams_present_uri_as_filetransfer(sa, uri, from);
			}
			purple_xmlnode_free(blob);
		} else if (g_str_equal(messagetype, "Event/SkypeVideoMessage")) {
			PurpleXmlNode *blob = purple_xmlnode_from_str(content, -1);
			const gchar *sid = purple_xmlnode_get_attrib(blob, "sid");
			PurpleIMConversation *imconv;
			
			if (teams_is_user_self(sa, from)) {
				from = convbuddyname;
			}
			if (from != NULL) {
				imconv = purple_conversations_find_im_with_account(from, sa->account);
				if (imconv == NULL)
				{
					imconv = purple_im_conversation_new(sa->account, from);
				}
				
				conv = PURPLE_CONVERSATION(imconv);
				//teams_download_video_message(sa, sid, conv); //TODO
				(void) sid;
				purple_serv_got_im(sa->pc, from, content, PURPLE_MESSAGE_RECV | PURPLE_MESSAGE_SYSTEM, composetimestamp);
			}
			purple_xmlnode_free(blob);
		} else if (g_str_equal(messagetype, "Event/Call")) {
			PurpleXmlNode *partlist = purple_xmlnode_from_str(content, -1);
			const gchar *partlisttype = purple_xmlnode_get_attrib(partlist, "type");
			gchar *message = NULL;
			PurpleIMConversation *imconv;
			gboolean incoming = TRUE;
			
			if (teams_is_user_self(sa, from)) {
				incoming = FALSE;
				(void) incoming;
				from = convbuddyname;
			}

			if (from != NULL) {
				imconv = purple_conversations_find_im_with_account(from, sa->account);
				if (imconv == NULL)
				{
					imconv = purple_im_conversation_new(sa->account, from);
				}
				
				conv = PURPLE_CONVERSATION(imconv);
				if (content == NULL || strstr(content, "<ended/>")) {
					message = g_strdup(_("Call ended"));
				} else if (!partlisttype || g_str_equal(partlisttype, "started")) {
					message = g_strconcat(_("Call started"), " - <a href=\"https://", TEAMS_BASE_ORIGIN_HOST, "/l/meetup-join/", purple_url_encode(chatname), "/0\">", _("Join Teams Meeting"), "</a>", NULL);

				} else if (g_str_equal(partlisttype, "ended")) {
					PurpleXmlNode *part;
					gint duration_int = -1;
					
					for(part = purple_xmlnode_get_child(partlist, "part");
						part;
						part = purple_xmlnode_get_next_twin(part))
					{
						const gchar *identity = purple_xmlnode_get_attrib(part, "identity");
						if (identity && teams_is_user_self(sa, identity)) {
							PurpleXmlNode *duration = purple_xmlnode_get_child(part, "duration");
							if (duration != NULL) {
								gchar *duration_str;
								duration_str = purple_xmlnode_get_data(duration);
								duration_int = atoi(duration_str);
								g_free(duration_str);
								break;
							}
						}
					}
					if (duration_int < 0) {
						message = g_strdup(_("Call missed"));
					} else {
						message = g_strdup_printf("%s %d:%d", _("Call ended"), duration_int / 60, duration_int % 60);
					}
				}

				purple_serv_got_im(sa->pc, from, message, PURPLE_MESSAGE_RECV | PURPLE_MESSAGE_SYSTEM, composetimestamp);
				
				g_free(message);
			}

			purple_xmlnode_free(partlist);
		} else if (g_str_equal(messagetype, "Signal/Flamingo")) {
			const gchar *message = NULL;

			if (teams_is_user_self(sa, from)) {
				from = convbuddyname;
			}

			if (from != NULL) {
				message = _("Unsupported call received");

				purple_serv_got_im(sa->pc, from, message, PURPLE_MESSAGE_RECV | PURPLE_MESSAGE_SYSTEM, composetimestamp);
			}
		} else if (g_str_equal(messagetype, "RichText/Contacts")) {
			PurpleXmlNode *contacts = purple_xmlnode_from_str(content, -1);
			PurpleXmlNode *contact;

			for(contact = purple_xmlnode_get_child(contacts, "c"); contact;
				contact = purple_xmlnode_get_next_twin(contact))
			{
				const gchar *contact_id = purple_xmlnode_get_attrib(contact, "s");
				const gchar *contact_name = purple_xmlnode_get_attrib(contact, "f");

				gchar *message = g_strdup_printf(_("The user sent a contact: %s (%s)"), contact_id, contact_name); 

				purple_serv_got_im(sa->pc, from, message, PURPLE_MESSAGE_RECV | PURPLE_MESSAGE_SYSTEM, composetimestamp);

				g_free(message);
			}

			teams_received_contacts(sa, contacts);
			purple_xmlnode_free(contacts);
		} else if (g_str_equal(messagetype, "RichText/Media_FlikMsg")) {
			
			
			PurpleXmlNode *blob = purple_xmlnode_from_str(content, -1);

			const gchar *url_thumbnail = purple_xmlnode_get_attrib(blob, "url_thumbnail");
			gchar *text = purple_markup_strip_html(content); //purple_xmlnode_get_data_unescaped doesn't work properly in this situation
			
			PurpleIMConversation *imconv;
			
			if (teams_is_user_self(sa, from)) {
				from = convbuddyname;
			}
			if (from != NULL) {
				imconv = purple_conversations_find_im_with_account(from, sa->account);
				if (imconv == NULL) {
					imconv = purple_im_conversation_new(sa->account, from);
				}
				
				conv = PURPLE_CONVERSATION(imconv);

				teams_download_moji_to_conv(sa, text, url_thumbnail, conv, composetimestamp, from);

				const gchar *message = _("The user sent a Moji");

				purple_serv_got_im(sa->pc, from, message, PURPLE_MESSAGE_NO_LOG, composetimestamp);

				g_free(text);
			}

			purple_xmlnode_free(blob);
		} else if (g_str_equal(messagetype, "RichText/Files")) {
			purple_serv_got_im(sa->pc, convbuddyname, _("The user sent files in an unsupported way"), PURPLE_MESSAGE_RECV | PURPLE_MESSAGE_SYSTEM | PURPLE_MESSAGE_ERROR, composetimestamp);
		} else {
			purple_debug_warning("teams", "Unhandled message resource messagetype '%s'\n", messagetype);
		}
		
		g_free(convbuddyname);
	}
	
	if (conv != NULL) {
		const gchar *id = json_object_get_string_member(resource, "id");
		
		g_free(purple_conversation_get_data(conv, "last_teams_id"));
		g_free(purple_conversation_get_data(conv, "last_teams_clientmessageid"));
		
		if (purple_conversation_has_focus(conv) && convname && *convname) {
			// Mark message as seen straight away
			gchar *post, *url;
			
			url = g_strdup_printf(TEAMS_CONTACTS_PATH_PREFIX "/v1/users/ME/conversations/%s/properties?name=consumptionhorizon", purple_url_encode(convname));
			// Should be [messageId];[timestampInMillis];[clientMessageId]
			post = g_strdup_printf("{\"consumptionhorizon\":\"%s;%" G_GINT64_FORMAT ";%s\"}", id ? id : "", teams_get_js_time(), clientmessageid ? clientmessageid : "");
			
			teams_post_or_get(sa, TEAMS_METHOD_PUT | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, url, post, NULL, NULL, TRUE);
			
			g_free(post);
			g_free(url);
			
			purple_conversation_set_data(conv, "last_teams_id", NULL);
			purple_conversation_set_data(conv, "last_teams_clientmessageid", NULL);
		} else {
			purple_conversation_set_data(conv, "last_teams_id", g_strdup(id));
			purple_conversation_set_data(conv, "last_teams_clientmessageid", g_strdup(clientmessageid));
		}
	}
	
	g_free(convname);
	g_strfreev(messagetype_parts);
	
	if (composetimestamp > purple_account_get_int(sa->account, "last_message_timestamp", 0))
		purple_account_set_int(sa->account, "last_message_timestamp", composetimestamp);
}

/* The thread id was shown as a group chat, by messages that came before we knew that it is a
 * one-to-one chat with buddyid. Moves what that chat showed to the IM, oldest first, and closes
 * it. Nothing is fetched again for this, so nothing can come back short or twice, and the dedup
 * keys of the thread stay as they are. A picture still being fetched for the chat follows it:
 * see teams_img_msg_context_find_conv(). */
static void
teams_close_mistaken_group_chat(TeamsAccount *sa, const gchar *id, const gchar *buddyid)
{
	PurpleChatConversation *chatconv = purple_conversations_find_chat_with_account(id, sa->account);
	PurpleIMConversation *imconv = NULL;
	GList *l;

	if (chatconv == NULL) {
		return;
	}

	/* the history has the newest message first */
	for (l = g_list_last(purple_conversation_get_message_history(PURPLE_CONVERSATION(chatconv))); l != NULL; l = l->prev) {
		PurpleMessage *msg = l->data;

		if (imconv == NULL) {
			imconv = purple_conversations_find_im_with_account(buddyid, sa->account);
		}
		if (imconv == NULL) {
			imconv = purple_im_conversation_new(sa->account, buddyid);
		}
#if PURPLE_VERSION_CHECK(3, 0, 0)
		purple_conversation_write_message(PURPLE_CONVERSATION(imconv), msg);
#else
		/* our own messages are written with the buddy's name in an IM, see process_message_resource() */
		purple_conversation_write(PURPLE_CONVERSATION(imconv), (msg->flags & PURPLE_MESSAGE_SEND) ? buddyid : msg->who,
			msg->what, msg->flags, msg->when);
#endif
	}

	purple_conversation_destroy(PURPLE_CONVERSATION(chatconv));
}

static void
process_conversation_resource(TeamsAccount *sa, JsonObject *resource)
{
	// bail on a late handler for an account freed by a re-login flap (see process_message_resource).
	if (!teams_account_is_live(sa))
		return;

	const gchar *id = json_object_get_string_member(resource, "id");
	JsonObject *threadProperties = json_object_get_object_member(resource, "threadProperties");
	JsonObject *lastMessage = json_object_get_object_member(resource, "lastMessage");
	
	if (threadProperties != NULL) {
		const gchar *uniquerosterthread = json_object_get_string_member(threadProperties, "uniquerosterthread");
		const gchar *productThreadType = json_object_get_string_member(threadProperties, "productThreadType");
		if (purple_strequal(uniquerosterthread, "true") || purple_strequal(productThreadType, "OneToOneChat")) {
			// This is a one-to-one chat
			
			if (!g_hash_table_lookup(sa->chat_to_buddy_lookup, id)) {
				// ... and we dont know about it yet
				gchar *buddyid = NULL;
				if (lastMessage != NULL) {
					const gchar *from = json_object_get_string_member(lastMessage, "from");
					buddyid = g_strdup(teams_contact_url_to_name(from));
				}
				
				if (buddyid == NULL || teams_is_user_self(sa, buddyid)) {
					if (g_str_has_prefix(id, "19:uni01_")) {
						// Not possible to guess with the uni01 prefix
						return;
					}
					// Try to guess the other person from the chat id
					gchar** split = g_strsplit_set(id, ":_@", 4);
					g_free(buddyid);
					buddyid = g_strconcat("orgid:", split[1], NULL);
					if (teams_is_user_self(sa, buddyid)) {
						g_free(buddyid);
						buddyid = g_strconcat("orgid:", split[2], NULL);
					}
					g_strfreev(split);
				}
				
				g_hash_table_insert(sa->buddy_to_chat_lookup, g_strdup(buddyid), g_strdup(id));
				g_hash_table_insert(sa->chat_to_buddy_lookup, g_strdup(id), g_strdup(buddyid));
				
				/* A message for this thread that came before we knew it was a one-to-one chat
				 * was shown as a group chat: process_message_resource() tells the two apart by
				 * chat_to_buddy_lookup, which is only filled here. Show it as an IM instead, as
				 * process_thread_resource() does. */
				teams_close_mistaken_group_chat(sa, id, buddyid);
				
				g_free(buddyid);
			}
		}
	}
}

static void
process_thread_resource(TeamsAccount *sa, JsonObject *resource)
{
	const gchar *id = json_object_get_string_member(resource, "id");
	JsonObject *properties = json_object_get_object_member(resource, "properties");
	JsonArray *members = json_object_get_array_member(resource, "members");
	
	if (properties != NULL) {
		const gchar *uniquerosterthread = json_object_get_string_member(properties, "uniquerosterthread");
		if (purple_strequal(uniquerosterthread, "true")) {
			// This is a one-to-one chat
			
			if (!g_hash_table_lookup(sa->chat_to_buddy_lookup, id)) {
				// ... and we dont know about it yet
				
				// `members` may be absent (NULL) or have <2 entries. Bound
				// the index-0/1 access with the length (raw json_array_get_object_element asserts on
				// NULL/out-of-range - the `array != NULL` critical seen next to incoming messages).
				guint mcount = members ? json_array_get_length(members) : 0;
				JsonObject *member = mcount >= 1 ? json_array_get_object_element(members, 0) : NULL;
				const gchar *mri = member ? json_object_get_string_member(member, "id") : NULL;
				const gchar *buddyid = mri ? teams_strip_user_prefix(mri) : NULL;

				if (buddyid && teams_is_user_self(sa, buddyid)) {
					// There were two in the bed and the little one said....
					// With no second member there is no peer: leave the thread unmapped rather
					// than map it to ourselves.
					member = mcount >= 2 ? json_array_get_object_element(members, 1) : NULL;
					mri = member ? json_object_get_string_member(member, "id") : NULL;
					buddyid = mri ? teams_strip_user_prefix(mri) : NULL;
				}

				if (buddyid != NULL) {
					//Fetch buddy presence
					teams_subscribe_to_single_contact_status(sa, buddyid);

					//Create an array of one to one mappings for IMs
					g_hash_table_insert(sa->buddy_to_chat_lookup, g_strdup(buddyid), g_strdup(id));
					g_hash_table_insert(sa->chat_to_buddy_lookup, g_strdup(id), g_strdup(buddyid));

					teams_close_mistaken_group_chat(sa, id, buddyid);
				}
			}
		}
	}
}

static void
process_endpointpresence_resource(TeamsAccount *sa, JsonObject *resource)
{
	JsonObject *publicInfo = json_object_get_object_member(resource, "publicInfo");
	if (publicInfo != NULL) {
		const gchar *typ_str = json_object_get_string_member(publicInfo, "typ");
		const gchar *skypeNameVersion = json_object_get_string_member(publicInfo, "skypeNameVersion");
		
		if (typ_str && *typ_str) {
			if (g_str_equal(typ_str, "website")) {
			
			} else {
				gint typ = atoi(typ_str);
				switch(typ) {
					case 17: //Android
						break;
					case 16: //iOS
						break;
					case 12: //WinRT/Metro
						break;
					case 15: //Winphone
						break;
					case 13: //OSX
						break;
					case 11: //Windows
						break;
					case 14: //Linux
						break;
					case 10: //XBox ? skypeNameVersion 11/1.8.0.1006
						break;
					case 1:  //Teams
						break;
					default:
						purple_debug_warning("teams", "Unknown typ %d: %s\n", typ, skypeNameVersion ? skypeNameVersion : "");
						break;
				}
			}
		}
	}
}

void
teams_process_event_message(TeamsAccount *sa, JsonObject *message)
{
	// bail on a late poll/trouter batch for an account freed by a re-login flap (hash-flood hang).
	if (!teams_account_is_live(sa))
		return;

	const gchar *resourceType = json_object_get_string_member(message, "resourceType");
	const gchar *time = json_object_get_string_member(message, "time");
	JsonObject *resource = json_object_get_object_member(message, "resource");

	if (time != NULL) {
		if (g_queue_find_custom(sa->processed_event_messages, time, (GCompareFunc) g_strcmp0)) {
			// Already processed this message
			return;
		}
		g_queue_push_head(sa->processed_event_messages, g_strdup(time));
		if (g_queue_get_length(sa->processed_event_messages) > TEAMS_MAX_PROCESSED_EVENT_BUFFER) {
			// Remove oldest message
			g_queue_pop_tail(sa->processed_event_messages);
		}
	}
	
	if (purple_strequal(resourceType, "NewMessage"))
	{
		process_message_resource(sa, resource);
	} else if (purple_strequal(resourceType, "UserPresence"))
	{
		process_userpresence_resource(sa, resource);
	} else if (purple_strequal(resourceType, "EndpointPresence"))
	{
		process_endpointpresence_resource(sa, resource);
	} else if (purple_strequal(resourceType, "ConversationUpdate"))
	{
		process_conversation_resource(sa, resource);
	} else if (purple_strequal(resourceType, "ThreadUpdate"))
	{
		process_thread_resource(sa, resource);
	} else if (purple_strequal(resourceType, "MessageUpdate"))
	{
		//Message edited
		teams_processing_message_update = TRUE;
		process_message_resource(sa, resource);
		teams_processing_message_update = FALSE;
	} else {
		purple_debug_info("teams", "Unknown resourceType '%s'\n", resourceType);
	}
}

void
teams_mark_conv_seen(PurpleConversation *conv, PurpleConversationUpdateType type)
{
	PurpleConnection *pc = purple_conversation_get_connection(conv);
	if (!PURPLE_CONNECTION_IS_CONNECTED(pc))
		return;
	
	if (!purple_strequal(purple_protocol_get_id(purple_connection_get_protocol(pc)), TEAMS_PLUGIN_ID))
		return;
	
	if (type == PURPLE_CONVERSATION_UPDATE_UNSEEN) {
		gchar *last_teams_id = purple_conversation_get_data(conv, "last_teams_id");
		gchar *last_teams_clientmessageid = purple_conversation_get_data(conv, "last_teams_clientmessageid");
		
		if (last_teams_id && *last_teams_id) {
			TeamsAccount *sa = purple_connection_get_protocol_data(pc);
			gchar *post, *url, *convname;
			
			if (PURPLE_IS_IM_CONVERSATION(conv)) {
				const gchar *buddyname = purple_conversation_get_name(conv);
				convname = g_strdup(g_hash_table_lookup(sa->buddy_to_chat_lookup, buddyname));
			} else {
				convname = g_strdup(purple_conversation_get_data(conv, "chatname"));
			}
			
			if (convname && *convname) {
				url = g_strdup_printf(TEAMS_CONTACTS_PATH_PREFIX "/v1/users/ME/conversations/%s/properties?name=consumptionhorizon", purple_url_encode(convname));
				// Should be [messageId];[timestampInMillis];[clientMessageId]
				post = g_strdup_printf("{\"consumptionhorizon\":\"%s;%" G_GINT64_FORMAT ";%s\"}", last_teams_id, teams_get_js_time(), last_teams_clientmessageid);
				
				teams_post_or_get(sa, TEAMS_METHOD_PUT | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, url, post, NULL, NULL, TRUE);
				
				g_free(convname);
				g_free(post);
				g_free(url);
			}
		}

		g_free(last_teams_id);
		g_free(last_teams_clientmessageid);
		purple_conversation_set_data(conv, "last_teams_id", NULL);
		purple_conversation_set_data(conv, "last_teams_clientmessageid", NULL);
	}
}

static void
teams_got_thread_users(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	PurpleChatConversation *chatconv;
	gchar *chatname = user_data;
	JsonObject *response;
	JsonArray *members;
	gint length, index;
	PurpleGroup *group = teams_get_blist_group(sa);
	GSList *users_to_fetch = NULL;
	//gboolean is_meeting_chat = g_str_has_prefix(chatname, "19:meeting_");
	
	chatconv = purple_conversations_find_chat_with_account(chatname, sa->account);
	g_free(chatname);

	if (chatconv == NULL)
		return;
	purple_chat_conversation_clear_users(chatconv);
	
	if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT)
		return;
	response = json_node_get_object(node);

	const gchar *thread_topic = json_object_get_string_member(response, "topic");
	if (thread_topic == NULL && json_object_has_member(response, "properties")) {
		JsonObject *props = json_object_get_object_member(response, "properties");
		thread_topic = json_object_get_string_member(props, "topic");
	}
	if (thread_topic != NULL && *thread_topic != '\0') {
		purple_chat_conversation_set_topic(chatconv, NULL, thread_topic);
		purple_conversation_set_title(PURPLE_CONVERSATION(chatconv), thread_topic);
	}
	
	members = json_object_get_array_member(response, "members");
	length = json_array_get_length(members);
	for(index = length - 1; index >= 0; index--)
	{
		JsonObject *member = json_array_get_object_element(members, index);
		const gchar *userLink = json_object_get_string_member(member, "userLink");
		const gchar *role = json_object_get_string_member(member, "role");
		const gchar *username = teams_contact_url_to_name(userLink);
		PurpleChatUserFlags cbflags = PURPLE_CHAT_USER_NONE;
		
		if (purple_strequal(role, "Admin") || purple_strequal(role, "admin")) {
			cbflags = PURPLE_CHAT_USER_OP;
		} else if (purple_strequal(role, "User") || purple_strequal(role, "user")) {
			cbflags = PURPLE_CHAT_USER_VOICE;
		}

		if (username == NULL && json_object_has_member(member, "linkedMri")) {
			username = teams_contact_url_to_name(json_object_get_string_member(member, "linkedMri"));
		}
		if (username != NULL) {
			const gchar *friendlyName = json_object_get_string_member(member, "friendlyName");
			PurpleBuddy *buddy;
			const gchar *local_alias;

			if (friendlyName == NULL) {
				friendlyName = json_object_get_string_member(member, "friendlyname");
			}
			
			if (friendlyName && *friendlyName && !g_str_has_prefix(friendlyName, "orgid:")) {
				if (TEAMS_BUDDY_IS_VISITOR(username)) {
					g_hash_table_insert(sa->visitor_display_names, g_strdup(username), g_strdup(friendlyName));
				}

				buddy = purple_blist_find_buddy(sa->account, username);
				if (buddy == NULL) {
					buddy = purple_buddy_new(sa->account, username, NULL);
					if (purple_strequal(role, "Anonymous") || purple_strequal(role, "anonymous") || TEAMS_BUDDY_IS_VISITOR(username)) {
						purple_blist_node_set_transient(PURPLE_BLIST_NODE(buddy), TRUE);
					}
					purple_blist_add_buddy(buddy, NULL, group, NULL);
				}
				
				local_alias = purple_buddy_get_local_alias(buddy);
				if (!local_alias || !*local_alias) {
					purple_serv_got_alias(sa->pc, username, friendlyName);
				}
			}
			
			purple_chat_conversation_add_user(chatconv, username, NULL, cbflags, FALSE);
			PurpleChatUser *cb = purple_chat_conversation_find_user(chatconv, username);
			if (cb) {
				const gchar *display = friendlyName;
				if (display == NULL || !*display) {
					display = g_hash_table_lookup(sa->visitor_display_names, username);
				}
				if (display && *display && !g_str_has_prefix(display, "orgid:")) {
					purple_chat_user_set_alias(cb, display);
				}
			}
			users_to_fetch = g_slist_prepend(users_to_fetch, g_strdup(username));
		}
	}
	
	teams_get_friend_profiles(sa, users_to_fetch);
	g_slist_free_full(users_to_fetch, g_free);
}

void
teams_get_thread_users(TeamsAccount *sa, const gchar *convname)
{
	gchar *url;
	url = g_strdup_printf(TEAMS_CONTACTS_PATH_PREFIX "/v1/threads/%s?view=msnp24Equivalent", purple_url_encode(convname));
	
	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, url, NULL, teams_got_thread_users, g_strdup(convname), TRUE);
	
	g_free(url);
}

/* The image addresses in a message: those teams_find_incoming_img(),
 * teams_find_protected_image_links() and the RichText/UriObject handling
 * download. */
static void
teams_collect_image_uris(JsonObject *message, GSList **uris)
{
	const gchar *messagetype = json_object_get_string_member(message, "messagetype");
	const gchar *content = json_object_get_string_member(message, "content");
	const gchar *scan, *start, *end;
	GData *attributes;

	if (content == NULL || *content == '\0') {
		return;
	}

	if (purple_strequal(messagetype, "RichText/UriObject")) {
		PurpleXmlNode *blob = purple_xmlnode_from_str(content, -1);
		const gchar *uri = blob ? purple_xmlnode_get_attrib(blob, "url_thumbnail") : NULL;
		if (uri != NULL) {
			*uris = g_slist_prepend(*uris, g_strdup(uri));
		}
		if (blob != NULL) {
			purple_xmlnode_free(blob);
		}
		return;
	}

	for (scan = content; purple_markup_find_tag("img", scan, &start, &end, &attributes); scan = end + 1) {
		const gchar *itemtype = g_datalist_get_data(&attributes, "itemtype");
		const gchar *src = g_datalist_get_data(&attributes, "src");
		if (src != NULL && purple_strequal(itemtype, "http://schema.skype.com/AMSImage")) {
			*uris = g_slist_prepend(*uris, g_strdup(src));
		}
		g_datalist_clear(&attributes);
	}
	for (scan = content; purple_markup_find_tag("a", scan, &start, &end, &attributes); scan = end + 1) {
		const gchar *href = g_datalist_get_data(&attributes, "href");
		if (href != NULL && teams_uri_is_protected_image(href)) {
			*uris = g_slist_prepend(*uris, g_strdup(href));
		}
		g_datalist_clear(&attributes);
	}
}

/* History messages held while their images download */
typedef struct {
	GSList *messages; /* JsonObject*, ref'd, oldest first */
} TeamsHistoryBatch;

static void
teams_history_batch_write(TeamsAccount *sa, gpointer data)
{
	TeamsHistoryBatch *batch = data;
	GSList *l;

	for (l = batch->messages; l != NULL; l = l->next) {
		if (sa != NULL) {
			process_message_resource(sa, (JsonObject *) l->data);
		}
		json_object_unref((JsonObject *) l->data);
	}
	g_slist_free(batch->messages);
	g_free(batch);
}

/* Writes history messages (ref'd, oldest first; the list is taken) once
 * their images are downloaded. Written straight away, an image only arrived
 * after the whole history and was added at the end of the conversation. */
static void
teams_history_batch_process(TeamsAccount *sa, GSList *messages)
{
	TeamsHistoryBatch *batch = g_new0(TeamsHistoryBatch, 1);
	GSList *uris = NULL, *l;

	batch->messages = messages;
	if (!purple_strequal(purple_core_get_ui(), "BitlBee")) {
		for (l = messages; l != NULL; l = l->next) {
			teams_collect_image_uris((JsonObject *) l->data, &uris);
		}
	}

	if (uris == NULL) {
		teams_history_batch_write(sa, batch);
		return;
	}
	teams_prefetch_images(sa, uris, teams_history_batch_write, batch);
	g_slist_free_full(uris, g_free);
}

static void
teams_got_conv_history(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	gint since = GPOINTER_TO_INT(user_data);
	JsonObject *obj;
	JsonArray *messages;
	gint index, length;
	
	if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT)
		return;
	obj = json_node_get_object(node);
	
	messages = json_object_get_array_member(obj, "messages");
	length = json_array_get_length(messages);
	GSList *batch = NULL;
	for(index = length - 1; index >= 0; index--)
	{
		JsonObject *message = json_array_get_object_element(messages, index);
		const gchar *composetime = json_object_get_string_member(message, "composetime");
		gint composetimestamp = (gint) purple_str_to_time(composetime, TRUE, NULL, NULL, NULL);
		
		// >=, as in teams_got_all_convs(): the cursor is in whole seconds, and the dedup in
		// process_message_resource() drops a message from that second that was already shown.
		if (composetimestamp >= since) {
			batch = g_slist_prepend(batch, json_object_ref(message));
		}
	}
	teams_history_batch_process(sa, g_slist_reverse(batch));
}

void
teams_get_conversation_history_since(TeamsAccount *sa, const gchar *convname, gint since)
{
	gchar *url;
	url = g_strdup_printf(TEAMS_CONTACTS_PATH_PREFIX "/v1/users/ME/conversations/%s/messages?startTime=%d000&pageSize=30&view=msnp24Equivalent&targetType=Passport|Skype|Lync|Thread|PSTN|Agent", purple_url_encode(convname), since);
	
	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, url, NULL, teams_got_conv_history, GINT_TO_POINTER(since), TRUE);
	
	g_free(url);
}

#define TEAMS_HISTORY_PAGE_SIZE 30
#define TEAMS_HISTORY_MAX_PAGES 20

typedef struct {
	gchar  *convname;
	gint    since;        /* original earliest timestamp (seconds) */
	gint    end_before;   /* exclusive upper bound (seconds); 0 = no limit */
	gint    page_count;   /* safety counter */
	GSList *all_messages; /* json_object_ref'd JsonObject*, accumulated across pages */
} TeamsHistoryFetchData;

static gint
compare_message_composetime(gconstpointer a, gconstpointer b)
{
	const gchar *ta = json_object_get_string_member((JsonObject *) a, "composetime");
	const gchar *tb = json_object_get_string_member((JsonObject *) b, "composetime");
	time_t tsa = purple_str_to_time(ta, TRUE, NULL, NULL, NULL);
	time_t tsb = purple_str_to_time(tb, TRUE, NULL, NULL, NULL);

	if (tsa < tsb) return -1;
	if (tsa > tsb) return  1;
	return 0;
}

// Fetch message history using paginated/batched requests to fetch the complete requested time-window
static void
teams_got_conv_history_paginated(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	TeamsHistoryFetchData *fetch = user_data;
	JsonObject *obj;
	JsonArray  *messages;
	gint index, length;
	gint oldest_ts = 0;
	gboolean fetch_next = FALSE;

	if (node != NULL && json_node_get_node_type(node) == JSON_NODE_OBJECT) {
		obj      = json_node_get_object(node);
		messages = json_object_get_array_member(obj, "messages");
		length   = json_array_get_length(messages);

		// Accumulate this page's messages (API is newest-first; index 0 = newest).
		for (index = 0; index < length; index++) {
			JsonObject  *message          = json_array_get_object_element(messages, index);
			const gchar *composetime      = json_object_get_string_member(message, "composetime");
			gint         composetimestamp = (gint) purple_str_to_time(composetime, TRUE, NULL, NULL, NULL);

			// The last element (highest index) is the oldest in a newest-first array.
			if (index == length - 1)
				oldest_ts = composetimestamp;

			if (composetimestamp > fetch->since) {
				json_object_ref(message);
				fetch->all_messages = g_slist_prepend(fetch->all_messages, message);
			}
		}

		 // Request the next (older) page when:
		 // - we received a full page (more messages likely exist)
		 // - the oldest message is still within our target window
		 // - we haven't hit the safety page limit
		 // - we're making progress (oldest_ts < end_before, so we're not stuck on
		 //    the same window. If the server ignores endTime it will return the
		 //    same page and oldest_ts won't be less than the end_before we sent,
		 //    stopping the loop cleanly)
		fetch_next = (length == TEAMS_HISTORY_PAGE_SIZE
				&& oldest_ts > fetch->since
				&& fetch->page_count < TEAMS_HISTORY_MAX_PAGES
				&& (fetch->end_before == 0 || oldest_ts < fetch->end_before));

		if (fetch_next) {
			TeamsHistoryFetchData *next = g_new0(TeamsHistoryFetchData, 1);
			gchar *url;

			next->convname     = g_strdup(fetch->convname);
			next->since        = fetch->since;
			next->end_before   = oldest_ts;
			next->page_count   = fetch->page_count + 1;
			next->all_messages = fetch->all_messages; /* transfer ownership */
			fetch->all_messages = NULL;

			url = g_strdup_printf(
				TEAMS_CONTACTS_PATH_PREFIX "/v1/users/ME/conversations/%s/messages"
				"?startTime=%d000&endTime=%d000&pageSize=%d"
				"&view=msnp24Equivalent&targetType=Passport|Skype|Lync|Thread|PSTN|Agent",
				purple_url_encode(next->convname),
				next->since,
				next->end_before - 1,
				TEAMS_HISTORY_PAGE_SIZE);

			teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL,
					TEAMS_CONTACTS_HOST, url, NULL,
					teams_got_conv_history_paginated, next, TRUE);
			g_free(url);
			g_free(fetch->convname);
			g_free(fetch);
			return;
		}
	}

	//
	// All pages received (or an error occurred). Sort the accumulated messages
	// by composetime ascending (oldest first) so they appear in the correct
	// order in the chat window, regardless of the order the pages arrived.
	//
	fetch->all_messages = g_slist_sort(fetch->all_messages, compare_message_composetime);
	teams_history_batch_process(sa, fetch->all_messages); /* takes the list */
	fetch->all_messages = NULL;

	g_free(fetch->convname);
	g_free(fetch);
}

void
teams_fetch_conv_history_paginated(TeamsAccount *sa, const gchar *convname, gint since)
{
	TeamsHistoryFetchData *fetch = g_new0(TeamsHistoryFetchData, 1);
	gchar *url;

	fetch->convname   = g_strdup(convname);
	fetch->since      = since;
	fetch->end_before = 0;
	fetch->page_count = 0;

	url = g_strdup_printf(
		TEAMS_CONTACTS_PATH_PREFIX "/v1/users/ME/conversations/%s/messages"
		"?startTime=%d000&pageSize=%d"
		"&view=msnp24Equivalent&targetType=Passport|Skype|Lync|Thread|PSTN|Agent",
		purple_url_encode(convname),
		since,
		TEAMS_HISTORY_PAGE_SIZE);

	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL,
			TEAMS_CONTACTS_HOST, url, NULL,
			teams_got_conv_history_paginated, fetch, TRUE);
	g_free(url);
}

void
teams_get_conversation_history(TeamsAccount *sa, const gchar *convname)
{
	GString *timestamp_key = make_last_timestamp_setting(convname);
	teams_get_conversation_history_since(sa, convname, purple_account_get_int(sa->account, timestamp_key->str, 0));
	g_string_free(timestamp_key, TRUE);
}

static void
teams_poll_convs_err_cb(TeamsAccount *sa, const gchar *data, gssize len, gpointer user_data)
{
	/* A failed fetch from a login already closed: its account is freed, and the write below
	 * would land in freed memory. teams_got_all_convs() checks the same way. */
	if (!teams_account_is_live(sa))
		return;

	/* Conversations fetch failed (no parseable body) — release the poll guard so the
	 * next tick can retry instead of the poll wedging forever. */
	sa->poll_in_flight = FALSE;
}

static void
teams_got_all_convs(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	gint since = GPOINTER_TO_INT(user_data);
	JsonObject *obj;
	JsonArray *conversations;
	gint index, length;
	
	// bail on a late conversation list for an account freed by a re-login flap: the loop below
	// fetches history with sa, past process_conversation_resource()'s own check. Before the
	// poll_in_flight write, which would touch the freed account too.
	if (!teams_account_is_live(sa))
		return;

	/* The (possibly poll-driven) conversations fetch has returned — release the guard. */
	sa->poll_in_flight = FALSE;

	if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT)
		return;
	obj = json_node_get_object(node);

	conversations = json_object_get_array_member(obj, "conversations");
	if (conversations == NULL)
		return;
	length = json_array_get_length(conversations);
	for(index = 0; index < length; index++) {
		JsonObject *conversation = json_array_get_object_element(conversations, index);
		const gchar *id = json_object_get_string_member(conversation, "id");
		if (TEAMS_BUDDY_IS_NOTIFICATIONS(id) && !purple_strequal(id, "48:notes")) {
			continue;
		}
		JsonObject *lastMessage = json_object_get_object_member(conversation, "lastMessage");
		
		if (lastMessage != NULL && json_object_has_member(lastMessage, "composetime")) {
			const gchar *composetime = json_object_get_string_member(lastMessage, "composetime");
			gint composetimestamp = (gint) purple_str_to_time(composetime, TRUE, NULL, NULL, NULL);
			
			// Check if it's a one-to-one before we fetch history
			process_conversation_resource(sa, conversation);
			
			// >=: the cursor is in whole seconds, so another message can share its second.
			// The history request starts at the cursor's second, and the dedup in
			// process_message_resource() drops what was already shown.
			if (composetimestamp >= since) {
				teams_get_conversation_history_since(sa, id, since);
			}
		}
	}
}

void
teams_get_all_conversations_since(TeamsAccount *sa, gint since)
{
	gchar *url;
	url = g_strdup_printf(TEAMS_CONTACTS_PATH_PREFIX "/v1/users/ME/conversations?startTime=%d000&pageSize=100&view=msnp24Equivalent&targetType=Passport|Skype|Lync|Thread|PSTN|Agent", since);
	
	teams_post_or_get_with_error(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, url, NULL, teams_got_all_convs, teams_poll_convs_err_cb, GINT_TO_POINTER(since), TRUE);

	g_free(url);
}

void
teams_get_offline_history(TeamsAccount *sa)
{
	/* The poll cursor. It MUST be seeded once to a fixed value: if we let it
	 * default to time(NULL) on every call, each poll tick asks for messages since
	 * "now", an always-forward-empty window, so a live message lands in the gap
	 * between its send time and the next tick's cursor and is never fetched (the
	 * cursor only advances when a message is received -> bootstrapping deadlock).
	 * Seed it to now on first use so subsequent polls query [seed, now] and catch
	 * new messages; process_message_resource() dedups re-fetched ones by server id. */
	gint since = purple_account_get_int(sa->account, "last_message_timestamp", 0);
	if (since == 0) {
		since = (gint) time(NULL);
		purple_account_set_int(sa->account, "last_message_timestamp", since);
	}
	teams_get_all_conversations_since(sa, since);
}


static void
teams_got_roomlist_threads(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	PurpleRoomlist *roomlist = user_data;
	JsonObject *obj;
	JsonArray *conversations;
	gint index, length;
	
	if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT)
		return;
	obj = json_node_get_object(node);
	
	conversations = json_object_get_array_member(obj, "conversations");
	length = json_array_get_length(conversations);
	for(index = 0; index < length; index++) {
		JsonObject *conversation = json_array_get_object_element(conversations, index);
		const gchar *id = json_object_get_string_member(conversation, "id");
		PurpleRoomlistRoom *room = purple_roomlist_room_new(PURPLE_ROOMLIST_ROOMTYPE_ROOM, id, NULL);
		
		purple_roomlist_room_add_field(roomlist, room, id);
		if (json_object_has_member(conversation, "threadProperties")) {
			JsonObject *threadProperties = json_object_get_object_member(conversation, "threadProperties");
			if (threadProperties != NULL) {
				const gchar *num_members = json_object_get_string_member(threadProperties, "membercount");
				purple_roomlist_room_add_field(roomlist, room, num_members);
				const gchar *topic = json_object_get_string_member(threadProperties, "topic");
				purple_roomlist_room_add_field(roomlist, room, topic);
			}
		}
		purple_roomlist_room_add(roomlist, room);
	}
	
	purple_roomlist_set_in_progress(roomlist, FALSE);
}

PurpleRoomlist *
teams_roomlist_get_list(PurpleConnection *pc)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	const gchar *url = TEAMS_CONTACTS_PATH_PREFIX "/v1/users/ME/conversations?startTime=0&pageSize=100&view=msnp24Equivalent&targetType=Thread";
	PurpleRoomlist *roomlist;
	GList *fields = NULL;
	PurpleRoomlistField *f;
	
	roomlist = purple_roomlist_new(sa->account);

	f = purple_roomlist_field_new(PURPLE_ROOMLIST_FIELD_STRING, _("ID"), "chatname", TRUE);
	fields = g_list_append(fields, f);

	f = purple_roomlist_field_new(PURPLE_ROOMLIST_FIELD_STRING, _("Users"), "users", FALSE);
	fields = g_list_append(fields, f);

	f = purple_roomlist_field_new(PURPLE_ROOMLIST_FIELD_STRING, _("Topic"), "topic", FALSE);
	fields = g_list_append(fields, f);

	purple_roomlist_set_fields(roomlist, fields);
	purple_roomlist_set_in_progress(roomlist, TRUE);

	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, url, NULL, teams_got_roomlist_threads, roomlist, TRUE);
	
	return roomlist;
}

void
teams_unsubscribe_from_contact_status(TeamsAccount *sa, const gchar *who)
{
	const gchar *contacts_url = TEAMS_CONTACTS_PATH_PREFIX "/v1/users/ME/contacts";
	gchar *url;
	
	url = g_strconcat(contacts_url, "/", teams_user_url_prefix(who), purple_url_encode(who), NULL);
	
	teams_post_or_get(sa, TEAMS_METHOD_DELETE | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, url, NULL, NULL, NULL, TRUE);
	
	g_free(url);
}

// Number of presence entries to process per idle tick before yielding to the
// GTK main loop. This keeps the UI responsive during large snapshot updates.
#define TEAMS_PRESENCE_BATCH_SIZE 20

// Whether a buddy's status of this id is what a presence says already: not active, or active
// with these attributes (up to two, a NULL name ends them). FALSE when it cannot be told.
static gboolean
teams_buddy_status_is(PurpleAccount *account, const gchar *who, const gchar *status_id, gboolean active,
	const gchar *attr1, const gchar *value1, const gchar *attr2, const gchar *value2)
{
	PurpleBuddy *buddy = purple_blist_find_buddy(account, who);
	PurpleStatus *status = buddy ? purple_presence_get_status(purple_buddy_get_presence(buddy), status_id) : NULL;

	if (status == NULL || !purple_status_is_active(status) != !active) {
		return FALSE;
	}
	if (!active) {
		return TRUE;
	}
	if (attr1 != NULL && g_strcmp0(purple_status_get_attr_string(status, attr1), value1) != 0) {
		return FALSE;
	}
	if (attr2 != NULL && g_strcmp0(purple_status_get_attr_string(status, attr2), value2) != 0) {
		return FALSE;
	}
	return TRUE;
}

// Drains up to TEAMS_PRESENCE_BATCH_SIZE entries from the shared presence queue
// per idle tick.
//
// Because all incoming responses feed into one queue there is only a single
// idle callback active at a time. Therefore, the main loop will always regain
// control after processing up to TEAMS_PRESENCE_BATCH_SIZE status updates
// regardless of how many API responses arrive concurrently.
static gboolean
teams_drain_presence_queue(gpointer user_data)
{
	TeamsAccount *sa = user_data;

	// if sa was freed by a re-login flap, bail WITHOUT touching it (pointer check first, so we
	// never deref the freed sa->pc / sa->pending_presences). The source id is gone with the old sa.
	if (!teams_account_is_live(sa))
		return G_SOURCE_REMOVE;

	if (!PURPLE_IS_CONNECTION(sa->pc)) {
		// If the connection has dropped discard all pending messages and stop.
		while (!g_queue_is_empty(sa->pending_presences)) {
			json_object_unref(g_queue_pop_head(sa->pending_presences));
		}
		sa->presence_drain_source = 0;
		return G_SOURCE_REMOVE;
	}

	PurpleGroup *group = teams_get_blist_group(sa);
	GSList *users_to_fetch = NULL;
	gint count = 0;

	// Time box the drain so that the GTK main loop always gets back control
	// within ~20 ms.  Buddy-list redraws are expensive when the list is large.
	// The time box prevents the 50 ms timer from queuing up faster than it drains.
	gint64 deadline = g_get_monotonic_time() + 20000; // 20 ms from now

	while (!g_queue_is_empty(sa->pending_presences) && count < TEAMS_PRESENCE_BATCH_SIZE) {
		JsonObject *response = g_queue_pop_head(sa->pending_presences);
		count++;

		// Remove from the deduplication index now that we are processing this entry.
		const gchar *index_mri = json_object_get_string_member(response, "mri");
		if (index_mri) {
			g_hash_table_remove(sa->presence_mri_index, index_mri);
		}

		JsonObject *presence = json_object_get_object_member(response, "presence");
		const gchar *mri = json_object_get_string_member(response, "mri");

		if (presence == NULL || mri == NULL) {
			json_object_unref(response);
			continue;
		}

		// Skip PSTN (telephone) contacts
		// MRI prefix "4:" means phone number
		// It is impossible to send or recieve IMs from these contacts, so they
		// should not be added to the buddy list.
		if (g_str_has_prefix(mri, "4:")) {
			json_object_unref(response);
			continue;
		}

		const gchar *availability = json_object_get_string_member(presence, "availability");
		const gchar *from = teams_strip_user_prefix(mri);

		if (!from || !*from || !availability) {
			json_object_unref(response);
			continue;
		}

		if (!purple_blist_find_buddy(sa->account, from)) {
			if (!teams_is_user_self(sa, from)) {
				purple_blist_add_buddy(purple_buddy_new(sa->account, from, NULL), NULL, group, NULL);
				users_to_fetch = g_slist_prepend(users_to_fetch, g_strdup(from));
			}
		}
		//TODO note/OOOnote -> status message
		/*
			"presence": {
				"sourceNetwork": "SameEnterprise",
				"note": {
					"message": "<p>hi :)</p>",
					"publishTime": "2025-12-23T08:59:24.2293971Z",
					"expiry": "2025-12-23T10:59:59.999Z"
				},
				"workLocation": {
					"location": "Office",
					"expiry": "2025-12-23T10:59:59.9999999Z",
					"isForced": true,
					"locationSource": "ForcedLocation",
					"approximateDetails": {
						"id": "12345678-1234-4321-abcd-1234567890ab",
						"name": "Building A - Floor 3",
						"idType": "Directory"
					},
					"maxShared": "Specific"
				},
				"calendarData": {
					"outOfOfficeNote": {
						"message": "I am on leave - returning 19th April",
						"publishTime": "2022-04-14T08:02:23.5053937Z",
						"expiry": "2022-04-19T07:00:00Z"
					},
					"isOutOfOffice": true
				},
				"capabilities": [],
				"availability": "Away",
				"activity": "Away",
				"lastActiveTime": "2022-04-14T04:41:35.67Z",
				"deviceType": "Desktop"
			},
			"etagMatch": false,
			"etag": "A0072086544",
			"status": 20000
		*/

		// Skip status updates whose presence hasn't changed since we last
		// processed them. Each entry carries an etag that the server increments
		// whenever the contact's presence changes.
		const gchar *etag = json_object_get_string_member(response, "etag");
		if (etag && *etag) {
			const gchar *cached_etag = g_hash_table_lookup(sa->presence_etag_cache, mri);
			if (cached_etag && g_str_equal(cached_etag, etag)) {
				json_object_unref(response);
				continue;
			}
			g_hash_table_insert(sa->presence_etag_cache, g_strdup(mri), g_strdup(etag));
		}

		// The server sends a contact's presence again and again with nothing in it that shows:
		// a new etag for a new lastActiveTime, and a whole snapshot for each subscription. Every
		// purple_protocol_got_user_status() and deactivate is a "buddy-status-changed" for the UI,
		// so each of the three below is left out when the buddy has that state already.
		JsonObject *calendarData = json_object_get_object_member(presence, "calendarData");
		if (calendarData != NULL) {
			gboolean isOutOfOffice = json_object_get_boolean_member(calendarData, "isOutOfOffice");
			if (isOutOfOffice) {
				JsonObject *outOfOfficeNote = json_object_get_object_member(calendarData, "outOfOfficeNote");
				const gchar *message = json_object_get_string_member(outOfOfficeNote, "message");
				if (!teams_buddy_status_is(sa->account, from, TEAMS_OOO_STATUS_ID, TRUE, "message", message, NULL, NULL)) {
					purple_protocol_got_user_status(sa->account, from, TEAMS_OOO_STATUS_ID, "message", message, NULL);
				}
			} else if (!teams_buddy_status_is(sa->account, from, TEAMS_OOO_STATUS_ID, FALSE, NULL, NULL, NULL, NULL)) {
				purple_protocol_deactivate_user_status(sa->account, from, TEAMS_OOO_STATUS_ID);
			}
		}

		JsonObject *workLocation = json_object_get_object_member(presence, "workLocation");
		if (workLocation != NULL) {
			const gchar *location_name = NULL;
			const gchar *location = json_object_get_string_member(workLocation, "location");
			JsonObject *approximateDetails = json_object_get_object_member(workLocation, "approximateDetails");
			if (approximateDetails != NULL) {
				const gchar *name = json_object_get_string_member(approximateDetails, "name");
				if (name != NULL && *name) {
					location_name = name;
				}
			}
			if (!teams_buddy_status_is(sa->account, from, TEAMS_WORK_LOCATION_STATUS_ID, TRUE, "location", location, "location_name", location_name)) {
				purple_protocol_got_user_status(sa->account, from, TEAMS_WORK_LOCATION_STATUS_ID, "location", location, "location_name", location_name, NULL);
			}
		} else if (!teams_buddy_status_is(sa->account, from, TEAMS_WORK_LOCATION_STATUS_ID, FALSE, NULL, NULL, NULL, NULL)) {
			purple_protocol_deactivate_user_status(sa->account, from, TEAMS_WORK_LOCATION_STATUS_ID);
		}

		JsonObject *note = json_object_get_object_member(presence, "note");
		const gchar *status_message = NULL;
		if (note != NULL) {
			status_message = json_object_get_string_member(note, "message");
		}

		// Skip the expensive purple_protocol_got_user_status() and buddy-list
		// redraw when the visible state won't change.  libpurple's
		// purple_prpl_got_user_status() always fires "buddy-status-changed" even
		// for no-op transitions (ex: offline -> offline), triggering a full GTK
		// buddy-list re-sort.  At startup with "Show Offline Buddies" enabled, this
		// could otherwise fire hundreds of times for contacts that remain offline,
		// locking the UI.
		gboolean should_update_availability = TRUE;
		PurpleBuddy *existing = purple_blist_find_buddy(sa->account, from);
		if (existing != NULL) {
			PurplePresence *epres = purple_buddy_get_presence(existing);
			gboolean currently_online = purple_presence_is_online(epres);
			gboolean new_is_offline = (purple_strequal(availability, "Offline") ||
			                          purple_strequal(availability, "PresenceUnknown"));
			if (!currently_online && new_is_offline) {
				// Both old and new are offline. Only push the update if the
				// buddy status actually changed.
				PurpleStatus *estat = purple_presence_get_active_status(epres);
				const gchar *current_msg = estat ?
				    purple_status_get_attr_string(estat, "message") : NULL;
				if (g_strcmp0(current_msg, status_message) == 0) {
					should_update_availability = FALSE;
				}
			} else {
				// Online before and after: nothing to tell when it is the same status with the
				// same message. Idle follows from the status, so that is the same too.
				PurpleStatus *estat = purple_presence_get_active_status(epres);
				if (estat != NULL && purple_strequal(purple_status_get_id(estat), availability) &&
				    g_strcmp0(purple_status_get_attr_string(estat, "message"), status_message) == 0) {
					should_update_availability = FALSE;
				}
			}
		}

		if (should_update_availability) {
			purple_protocol_got_user_status(sa->account, from, availability, "message", status_message, NULL);

			gboolean is_idle = strstr(availability, "Idle") != NULL;
			purple_prpl_got_user_idle(sa->account, from, is_idle, 0);
		}

		json_object_unref(response);

		// Yield if we have been in this callback for more than 20 ms so that
		// the GTK main loop can process paint and input events before the next
		// batch is processed.
		if (g_get_monotonic_time() > deadline)
			break;
	}

	if (users_to_fetch) {
		teams_get_friend_profiles(sa, users_to_fetch);
		g_slist_free_full(users_to_fetch, g_free);
	}

	if (g_queue_is_empty(sa->pending_presences)) {
		sa->presence_drain_source = 0;
		return G_SOURCE_REMOVE;
	}

	return G_SOURCE_CONTINUE;
}

void
teams_got_contact_statuses(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	// a presence-snapshot response that lands after a re-login flap would loop over the
	// presences inserting into the freed sa's NULL hashes (flood) and then g_queue_push into the freed
	// NULL pending_presences queue -> SIGSEGV. Bail by pointer check (no deref of the freed sa).
	if (!teams_account_is_live(sa))
		return;

	JsonArray *responses = json_node_get_array(node);

	if (responses == NULL || json_array_get_length(responses) == 0) {
		return;
	}

	// Enqueue all entries onto the shared presence queue, deduplicating by MRI.
	// If an entry for the same MRI is already waiting in the queue, overwrite
	// it with the newer payload since only the most recent status matters.
	// This caps queue depth at the number of unique contacts rather than at the
	// number of incoming API responses, preventing unbounded queue growth when
	// updates arrive faster than the drain can process them.
	guint i, len = json_array_get_length(responses);
	for (i = 0; i < len; i++) {
		JsonObject *resp = json_array_get_object_element(responses, i);
		if (resp == NULL) continue;

		const gchar *mri = json_object_get_string_member(resp, "mri");
		if (!mri || !*mri) continue;

		// PSTN (4:) contacts are telephone numbers, not IM buddies.
		if (g_str_has_prefix(mri, "4:")) continue;

		// Skip if the etag is unchanged since the last drain.
		// The server resends all subscribed contacts' presence on reconnect
		// even when nothing changed; this avoids queuing the entire buddy
		// list when there are no actual status changes.
		const gchar *etag = json_object_get_string_member(resp, "etag");
		if (etag && *etag) {
			const gchar *cached_etag = g_hash_table_lookup(sa->presence_etag_cache, mri);
			if (cached_etag && g_str_equal(cached_etag, etag)) continue;
		}

		// If an entry for this MRI is already queued, overwrite its data in-place.
		// The GList node stays at its current position in the FIFO so ordering is
		// preserved, only the payload is updated.
		GList *existing_node = g_hash_table_lookup(sa->presence_mri_index, mri);
		if (existing_node != NULL) {
			json_object_unref(existing_node->data);
			existing_node->data = json_object_ref(resp);
		} else {
			g_queue_push_tail(sa->pending_presences, json_object_ref(resp));
			// Store the tail GList node for O(1) future in-place updates.
			g_hash_table_insert(sa->presence_mri_index, g_strdup(mri),
			                    sa->pending_presences->tail);
		}
	}

	// Start the drain callback only if it isn't already running.
	// Use g_timeout_add() instead of g_idle_add() so the drain
	// makes progress even when the GLib main loop is continuously
	// occupied with I/O events (a common occurance during login),
	// which would starve an idle source indefinitely.
	if (sa->presence_drain_source == 0) {
		sa->presence_drain_source = g_timeout_add(50, teams_drain_presence_queue, sa);
	}
}

static void
teams_lookup_contact_statuses(TeamsAccount *sa, GSList *contacts)
{
	const gchar *presence_path =  "/v1/presence/getpresence/";
	gchar *post;
	GSList *cur;
	JsonArray *contacts_array;
	guint count = 0;
	
	if (contacts == NULL) {
		return;
	}
	
	cur = contacts;
	contacts_array = json_array_new();
	count = 0;
	
	do {
		JsonObject *contact;
		gchar *id;

		contact = json_object_new();
		
		id = g_strconcat(teams_user_url_prefix(cur->data), cur->data, NULL);
		json_object_set_string_member(contact, "mri", id);
		json_array_add_object_element(contacts_array, contact);
		g_free(id);
		
		if (++count >= 650) {
			// Send off the current batch and continue
			post = teams_jsonarr_to_string(contacts_array);

			teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_PRESENCE_HOST, presence_path, post, teams_got_contact_statuses, NULL, TRUE);
			
			g_free(post);
			
			json_array_unref(contacts_array);
			contacts_array = json_array_new();
			count = 0;
		}
	} while((cur = g_slist_next(cur)));
	
	if (json_array_get_length(contacts_array) > 0) {
		post = teams_jsonarr_to_string(contacts_array);

		teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_PRESENCE_HOST, presence_path, post, teams_got_contact_statuses, NULL, TRUE);
		
		g_free(post);
	}
	json_array_unref(contacts_array);
}

// Contacts we don't get realtime presence pushes for over the trouter, even
// when subscribed: cross-tenant work accounts on a personal account, or old
// skype contacts on a work account.
static gboolean
teams_contact_needs_presence_polling(const gchar *who)
{
	// PSTN (telephone) contacts have no useful presence
	if (who == NULL || *who == '\0' || g_str_has_prefix(who, "+")) {
		return FALSE;
	}
#ifdef ENABLE_TEAMS_PERSONAL
	return g_str_has_prefix(who, "orgid:");
#else
	return !g_str_has_prefix(who, "orgid:");
#endif
}

// Periodically looks up the presence of contacts that don't receive realtime
// updates. Unchanged statuses are skipped by the etag check in
// teams_got_contact_statuses().
gboolean
teams_poll_contact_statuses(gpointer user_data)
{
	TeamsAccount *sa = user_data;
	GSList *buddies, *cur;
	GSList *contacts = NULL;

	if (!PURPLE_CONNECTION_IS_VALID(sa->pc)) {
		sa->presence_poll_timeout = 0;
		return G_SOURCE_REMOVE;
	}

	buddies = purple_blist_find_buddies(sa->account, NULL);
	for (cur = buddies; cur != NULL; cur = cur->next) {
		const gchar *name = purple_buddy_get_name(cur->data);
		if (teams_contact_needs_presence_polling(name) && !teams_is_user_self(sa, name)) {
			contacts = g_slist_prepend(contacts, g_strdup(name));
		}
	}
	g_slist_free(buddies);

	if (contacts != NULL) {
		teams_lookup_contact_statuses(sa, contacts);
		g_slist_free_full(contacts, g_free);
	}

	return G_SOURCE_CONTINUE;
}

// Drains sa->pending_subscription_contacts at a rate of 100 contacts per 50 ms.
// Called by a recurring g_timeout_add timer. Returns G_SOURCE_REMOVE when the
// queue is empty and G_SOURCE_CONTINUE to reschedule for the next batch.
//
// Spacing the HTTP calls out prevents the server from receiving all
// subscription requests simultaneously, which could cause it to return the
// presence of all subscribed contacts via the Trouter WebSocket all at once.
static gboolean
teams_send_subscription_batch(gpointer user_data)
{
	TeamsAccount *sa = user_data;

	if (!PURPLE_CONNECTION_IS_VALID(sa->pc) || sa->trouter_surl == NULL ||
			g_queue_is_empty(sa->pending_subscription_contacts)) {
		sa->subscription_flush_timer = 0;
		return G_SOURCE_REMOVE;
	}

	JsonArray *subscriptionsToAdd = json_array_new();
	JsonArray *subscriptionsToRemove = json_array_new();
	gchar *trouterUri = g_strconcat(sa->trouter_surl, "/TeamsUnifiedPresenceService", NULL);
	gchar *url = g_strdup_printf("/v1/pubsub/subscriptions/%s", purple_url_encode(sa->endpoint));
	guint count = 0;

	while (!g_queue_is_empty(sa->pending_subscription_contacts) && count < 100) {
		gchar *contact_id = g_queue_pop_head(sa->pending_subscription_contacts);

		JsonObject *contact = json_object_new();
		gchar *id = g_strconcat(teams_user_url_prefix(contact_id), contact_id, NULL);
		json_object_set_string_member(contact, "mri", id);
		json_array_add_object_element(subscriptionsToAdd, contact);
		g_free(id);
		g_free(contact_id);
		count++;
	}

	JsonObject *obj = json_object_new();
	json_object_set_string_member(obj, "trouterUri", trouterUri);
	json_object_set_array_member(obj, "subscriptionsToAdd", subscriptionsToAdd);
	json_object_set_array_member(obj, "subscriptionsToRemove", subscriptionsToRemove);
	json_object_set_boolean_member(obj, "shouldPurgePreviousSubscriptions", FALSE);
	gchar *post = teams_jsonobj_to_string(obj);

	teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_PRESENCE_HOST, url, post, NULL, NULL, TRUE);

	g_free(post);
	json_object_unref(obj);
	g_free(url);
	g_free(trouterUri);

	if (g_queue_is_empty(sa->pending_subscription_contacts)) {
		sa->subscription_flush_timer = 0;
		return G_SOURCE_REMOVE;
	}

	return G_SOURCE_CONTINUE;
}

static gboolean
teams_subscribe_to_contact_status_delay(gpointer contacts_ptr)
{
	GSList *contacts = (GSList *)contacts_ptr;
	if (contacts == NULL) {
		return FALSE;
	}

	// this repeating g_timeout isn't cancelled by teams_close's purple_http_conn_cancel_all, so
	// it can fire against a freed sa after a re-login flap. teams_account_is_live() checks by pointer
	// (no deref) and must come FIRST so we never reach PURPLE_CONNECTION_IS_VALID(sa->pc) on a freed sa.
	// A live pointer can still be a newer login at the same address: compare the generation too.
	TeamsAccount *sa = g_dataset_get_data(contacts, "teams_account");
	guint generation = GPOINTER_TO_UINT(g_dataset_get_data(contacts, "generation"));
	if (!teams_account_is_live(sa) || sa->live_generation != generation || !PURPLE_CONNECTION_IS_VALID(sa->pc)) {
		g_slist_free_full(contacts, g_free);
		g_dataset_destroy(contacts);
		return FALSE;
	}

	gint attempt_count = GPOINTER_TO_INT(g_dataset_get_data(contacts, "attempt_count"));
	if (attempt_count >= 5) {
		// Websocket not ready after 5 attempts, try the old way
		teams_lookup_contact_statuses(sa, contacts);

		g_slist_free_full(contacts, g_free);
		g_dataset_destroy(contacts);
		return FALSE;
	}

	if (sa->trouter_surl != NULL) {
		teams_subscribe_to_contact_status(sa, contacts);

		g_slist_free_full(contacts, g_free);
		g_dataset_destroy(contacts);
		return FALSE;
	}
	
	g_dataset_set_data(contacts, "attempt_count", GINT_TO_POINTER(attempt_count + 1));

	return TRUE;
}

void
teams_subscribe_to_contact_status(TeamsAccount *sa, GSList *contacts)
{
	if (contacts == NULL) {
		return;
	}
	// guard against a late call for a freed account (the subscribed_contacts insert loop below
	// would otherwise flood NULL-hash criticals and hang). Pointer check, no deref of a freed sa.
	if (!teams_account_is_live(sa)) {
		return;
	}

	if (sa->trouter_surl == NULL) {
		purple_debug_info("teams", "No trouter surl yet\n");
		GSList *contacts_clone = g_slist_copy_deep(contacts, (GCopyFunc)(GCallback) g_strdup, NULL);
		g_dataset_set_data(contacts_clone, "teams_account", sa);
		g_dataset_set_data(contacts_clone, "generation", GUINT_TO_POINTER(sa->live_generation));
		g_dataset_set_data(contacts_clone, "attempt_count", GINT_TO_POINTER(0));
		g_timeout_add_seconds(2, teams_subscribe_to_contact_status_delay, contacts_clone);
		return;
	}

	GSList *fallback_contacts = NULL;
	GSList *cur = contacts;

	do {
		// Skip PSTN (telephone) contacts
		// These start with "+" after the "4:" prefix is stripped. The presence
		// service has no useful status data for them.
		if (g_str_has_prefix(cur->data, "+")) {
			continue;
		}

		// Skip contacts we've already subscribed to avoid duplicate subscriptions
		// and the server-side snapshot storm they cause.
		if (g_hash_table_lookup(sa->subscribed_contacts, (gconstpointer) cur->data) != NULL) {
			continue;
		}
		g_hash_table_insert(sa->subscribed_contacts, g_strdup(cur->data), GUINT_TO_POINTER(TRUE));

		if (teams_contact_needs_presence_polling(cur->data)) {
			fallback_contacts = g_slist_prepend(fallback_contacts, g_strdup(cur->data));
		}

		g_queue_push_tail(sa->pending_subscription_contacts, g_strdup(cur->data));

	} while ((cur = g_slist_next(cur)));

	// Start the rate-limited flush timer if it isn't already running.
	if (sa->subscription_flush_timer == 0 &&
			!g_queue_is_empty(sa->pending_subscription_contacts)) {
		sa->subscription_flush_timer = g_timeout_add(50, teams_send_subscription_batch, sa);
	}

	if (fallback_contacts != NULL) {
		// Initial lookup; teams_poll_contact_statuses() keeps them up to date
		teams_lookup_contact_statuses(sa, fallback_contacts);
		g_slist_free_full(fallback_contacts, g_free);
	}
}

// Presence subscriptions are bound to the current trouter URL, so when the
// trouter reconnects (and gets a new surl) every existing subscription points
// at a dead endpoint. Forget them all and subscribe again with the new URL.
void
teams_resubscribe_all_contact_statuses(TeamsAccount *sa)
{
	while (!g_queue_is_empty(sa->pending_subscription_contacts)) {
		g_free(g_queue_pop_head(sa->pending_subscription_contacts));
	}

	GSList *contacts = NULL;
	GHashTableIter iter;
	gpointer key;
	g_hash_table_iter_init(&iter, sa->subscribed_contacts);
	while (g_hash_table_iter_next(&iter, &key, NULL)) {
		contacts = g_slist_prepend(contacts, g_strdup(key));
	}
	g_hash_table_remove_all(sa->subscribed_contacts);

	if (contacts != NULL) {
		teams_subscribe_to_contact_status(sa, contacts);
		g_slist_free_full(contacts, g_free);
	}
}

void
teams_subscribe_to_single_contact_status(TeamsAccount *sa, const gchar *username)
{
	GSList *users_to_fetch = g_slist_prepend(NULL, (gpointer) username);
	teams_subscribe_to_contact_status(sa, users_to_fetch);
	g_slist_free(users_to_fetch);
}

static void
teams_got_vdms_token(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	const gchar *token;
	TeamsAccount *sa = user_data;
	JsonParser *parser = json_parser_new();
	const gchar *data;
	gsize len;
	
	data = purple_http_response_get_data(response, &len);

	if (json_parser_load_from_data(parser, data, len, NULL)) {
		JsonNode *root = json_parser_get_root(parser);
		JsonObject *obj = json_node_get_object(root);

		token = json_object_get_string_member(obj, "token");
		g_free(sa->vdms_token);
		sa->vdms_token = g_strdup(token); 
		sa->vdms_expiry = (int)time(NULL) + TEAMS_VDMS_TTL;
	}

	g_object_unref(parser);
	
}


void
teams_get_vdms_token(TeamsAccount *sa)
{
	const gchar *messages_url = "https://" TEAMS_STATIC_HOST "/pes/v1/petoken";
	PurpleHttpRequest *request;
	
	request = purple_http_request_new(messages_url);
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	purple_http_request_header_set(request, "Accept", "*/*");
	purple_http_request_header_set(request, "Origin", "https://web.skype.com");
	purple_http_request_header_set_printf(request, "Authorization", "skype_token %s", sa->skype_token);
	purple_http_request_header_set(request, "Content-Type", "application/x-www-form-urlencoded");
	purple_http_request_set_contents(request, "{}", -1);
	purple_http_request(sa->pc, request, teams_got_vdms_token, sa);
	purple_http_request_unref(request);
}


	
static guint
teams_conv_send_typing_to_channel(TeamsAccount *sa, const gchar *channel, PurpleIMTypingState state)
{
	gchar *post, *url;
	JsonObject *obj;

	if (state != PURPLE_IM_TYPING) {
		// Teams no longer sends "I'm not typing" events
		return 0;
	}

	// Give a 2 second buffer to first typing event
	if (sa->last_typing_channel_hash != g_str_hash(channel)) {
		sa->last_typing_channel_hash = g_str_hash(channel);
		sa->last_typing_time = 0;
		return 2;
	}
	// If we've already sent a typing event in the last 20 seconds, don't send another one
	if (sa->last_typing_time > time(NULL) - 20) {
		return sa->last_typing_time + 20 - time(NULL);
	}
	sa->last_typing_time = time(NULL);
	
	url = g_strdup_printf(TEAMS_CONTACTS_PATH_PREFIX "/v1/users/ME/conversations/%s/messages", purple_url_encode(channel));
	
	obj = json_object_new();
	json_object_set_string_member(obj, "messagetype", state == PURPLE_IM_TYPING ? "Control/Typing" : "Control/ClearTyping");
	json_object_set_string_member(obj, "contenttype", "Application/Message");
	json_object_set_string_member(obj, "content", "");
	
	post = teams_jsonobj_to_string(obj);
	
	teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, url, post, NULL, NULL, TRUE);
	
	g_free(post);
	json_object_unref(obj);
	g_free(url);
	
	return 20;
}

guint
teams_conv_send_typing(PurpleConversation *conv, PurpleIMTypingState state)
{
	PurpleConnection *pc = purple_conversation_get_connection(conv);
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	
	if (!PURPLE_CONNECTION_IS_CONNECTED(pc))
		return 0;
	
	if (!purple_strequal(purple_protocol_get_id(purple_connection_get_protocol(pc)), TEAMS_PLUGIN_ID))
		return 0;
	
	return teams_conv_send_typing_to_channel(sa, purple_conversation_get_name(conv), state);
}

guint
teams_send_typing(PurpleConnection *pc, const gchar *name, PurpleIMTypingState state)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);

	/* Personal/TFL: do NOT inject a legacy "8:<user>" mapping here. Consumer 1:1s
	 * are threads (19:uni01_...), and poisoning buddy_to_chat_lookup with "8:<user>"
	 * would also break teams_send_im (it 404s on the consumer backend). Only send a
	 * typing indicator if we already know the real thread; otherwise skip it (typing
	 * is best-effort and the thread gets learned/created on the first real send). */
	const gchar *channel = g_hash_table_lookup(sa->buddy_to_chat_lookup, name);

	if (channel) {
		return teams_conv_send_typing_to_channel(sa, channel, state);
	}

	return 0;
}


static void
teams_set_global_statusid(TeamsAccount *sa, const gchar *status)
{
	gchar *post;
	
	g_return_if_fail(status);
	
	// This sets our status everywhere, including on other clients

	post = g_strdup_printf("{\"availability\":\"%s\"}", status);
	teams_post_or_get(sa, TEAMS_METHOD_PUT | TEAMS_METHOD_SSL, TEAMS_PRESENCE_HOST, "/v1/me/forceavailability/", post, NULL, NULL, TRUE);
	g_free(post);
	

}

static void
teams_set_endpoint_statusid(TeamsAccount *sa, const gchar *status)
{
	gchar *post;
	const gchar *activity;
	
	g_return_if_fail(status);

	// Only works with Available/Available for "Transport" activity reporting type
	// TODO remove this function since we don't need to set the status on the endpoint anymore
	status = "Available";
	activity = "Available";

	// This lets the 'reportmyactivity' idle/active endpoint work
	// and sets our status only on this endpoint
	//https://presence.teams.microsoft.com/v1/me/endpoints/
	// {
	// 	"id": "... endpoint id ...",
	// 	"availability": "Available",
	// 	"activity": "Available",
	// 	"activityReporting": "Transport",
	//	"capabilities": ["Audio", "Video"],
	// 	"deviceType": "Desktop"
	// }
	post = g_strdup_printf("{\"id\":\"%s\",\"availability\":\"%s\",\"activity\":\"%s\",\"activityReporting\":\"Transport\",\"deviceType\":\"Desktop\"}", sa->endpoint, status, activity);
	teams_post_or_get(sa, TEAMS_METHOD_PUT | TEAMS_METHOD_SSL, TEAMS_PRESENCE_HOST, "/v1/me/endpoints/", post, NULL, NULL, TRUE);
	g_free(post);
}

void
teams_set_status(PurpleAccount *account, PurpleStatus *status)
{
	PurpleConnection *pc = purple_account_get_connection(account);
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	const gchar *statusid = purple_status_get_id(status);

	teams_set_endpoint_statusid(sa, statusid);
	
	if (!purple_account_get_bool(account, "set-global-status", TRUE)) {
		return;
	}
	
	teams_set_global_statusid(sa, statusid);
	teams_set_mood_message(sa, purple_status_get_attr_string(status, "message"));
}

void
teams_set_idle(PurpleConnection *pc, int time)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	gboolean is_active = FALSE;
	gchar *post;
	
	if (time < 30) {
		is_active = TRUE;
	}
	
	post = g_strdup_printf("{\"endpointId\":\"%s\",\"isActive\":%s}", sa->endpoint, is_active ? "true" : "false");
	//TODO check if it's a 404 response and recreate the endpoint (by resetting the availability) if it's gone
	teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_PRESENCE_HOST, "/v1/me/reportmyactivity/", post, NULL, NULL, TRUE);
	g_free(post);

	// send isactive on trouter if it's connected
	teams_trouter_send_active(sa, is_active);
}

gboolean
teams_idle_update(TeamsAccount *sa)
{
	PurplePresence *presence;
	gboolean is_idle;

	if (sa == NULL) {
		return FALSE;
	}

	if (!PURPLE_IS_CONNECTION(sa->pc) || purple_connection_get_state(sa->pc) != PURPLE_CONNECTED) {
		return FALSE;
	}

	presence = purple_account_get_presence(sa->account);
	is_idle = purple_presence_is_idle(presence);
	teams_set_idle(sa->pc, is_idle ? 30 : 0);

	return TRUE;
}


static void
teams_sent_message_cb(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	gchar *convname = user_data;
	JsonObject *obj = NULL;
	
	if (node != NULL && json_node_get_node_type(node) == JSON_NODE_OBJECT)
		obj = json_node_get_object(node);
	
	if (obj != NULL) {
		if (json_object_has_member(obj, "errorCode")) {
			PurpleChatConversation *chatconv = purple_conversations_find_chat_with_account(convname, sa->account);
			if (chatconv == NULL) {
				purple_conversation_present_error(teams_strip_user_prefix(convname), sa->account, json_object_get_string_member(obj, "message"));
			} else {
				PurpleMessage *msg = purple_message_new_system(json_object_get_string_member(obj, "message"), PURPLE_MESSAGE_ERROR);
				purple_conversation_write_message(PURPLE_CONVERSATION(chatconv), msg);
				purple_message_destroy(msg);
			}
		}
	}
	
	g_free(convname);
}

static void teams_conversation_check_message_for_images(TeamsAccount *sa, const gchar *convname, gchar *message);

static void
teams_send_message(TeamsAccount *sa, const gchar *convname, const gchar *message)
{
	gchar *post, *url;
	JsonObject *obj;
	gint64 clientmessageid;
	gchar *clientmessageid_str;
	gchar *stripped;
	static GRegex *font_strip_regex = NULL;
	gchar *font_stripped;
	
	
	url = g_strdup_printf(TEAMS_CONTACTS_PATH_PREFIX "/v1/users/ME/conversations/%s/messages", purple_url_encode(convname));
	
	clientmessageid = teams_get_js_time();
	clientmessageid_str = g_strdup_printf("%" G_GINT64_FORMAT "", clientmessageid);
	
	// Some clients don't receive messages with <br>'s in them
	//stripped = purple_strreplace(message, "<br>", "\r\n");
	stripped = g_strdup(message);
	
	teams_conversation_check_message_for_images(sa, convname, stripped);
	if (!stripped || !*stripped) {
		// Nothing to send
		g_free(url);
		g_free(clientmessageid_str);
		return;
	}
	
	// Pidgin has a nasty habit of sending <font size="3"> when copy-pasting text
	if (font_strip_regex == NULL) {
		font_strip_regex = g_regex_new("(<font [^>]*)size=\"[0-9]+\"([^>]*>)", G_REGEX_CASELESS | G_REGEX_RAW | G_REGEX_OPTIMIZE, 0, NULL);
	}
	font_stripped = g_regex_replace(font_strip_regex, stripped, -1, 0, "\\1\\2", 0, NULL);
	if (font_stripped != NULL) {
		g_free(stripped);
		stripped = font_stripped;
	}
	
	obj = json_object_new();
	json_object_set_string_member(obj, "clientmessageid", clientmessageid_str);
	json_object_set_string_member(obj, "content", stripped);
	if (G_UNLIKELY(g_str_has_prefix(message, "<URIObject "))) {
		json_object_set_string_member(obj, "messagetype", "RichText/Media_GenericFile"); //hax!
	} else {
		json_object_set_string_member(obj, "messagetype", "RichText/Html");
	}
	json_object_set_string_member(obj, "contenttype", "text");
	json_object_set_string_member(obj, "imdisplayname", sa->self_display_name ? sa->self_display_name : sa->username);
	
	if (g_str_has_prefix(message, "/me ")) {
		json_object_set_string_member(obj, "skypeemoteoffset", "4"); //Why is this a string :(
	}
	
	post = teams_jsonobj_to_string(obj);
	
	teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, url, post, teams_sent_message_cb, g_strdup(convname), TRUE);
	
	g_free(post);
	json_object_unref(obj);
	g_free(url);
	g_free(stripped);
	
	g_hash_table_insert(sa->sent_messages_hash, clientmessageid_str, clientmessageid_str);
}


gint
teams_chat_send(PurpleConnection *pc, gint id, 
#if PURPLE_VERSION_CHECK(3, 0, 0)
PurpleMessage *msg)
{
	const gchar *message = purple_message_get_contents(msg);
#else
const gchar *message, PurpleMessageFlags flags)
{
#endif
	
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	
	PurpleChatConversation *chatconv;
	const gchar* chatname;
	
	chatconv = purple_conversations_find_chat(pc, id);
	chatname = purple_conversation_get_data(PURPLE_CONVERSATION(chatconv), "chatname");
	if (!chatname) {
		// Fix for a condition around the chat data and serv_got_joined_chat()
		chatname = purple_conversation_get_name(PURPLE_CONVERSATION(chatconv));
		if (!chatname)
			return -1;
		}

	teams_send_message(sa, chatname, message);

	purple_serv_got_chat_in(pc, id, sa->username, PURPLE_MESSAGE_SEND, message, time(NULL));

	return 1;
}

gint
teams_send_im(PurpleConnection *pc, 
#if PURPLE_VERSION_CHECK(3, 0, 0)
PurpleMessage *msg)
{
	const gchar *who = purple_message_get_recipient(msg);
	const gchar *message = purple_message_get_contents(msg);
#else
const gchar *who, const gchar *message, PurpleMessageFlags flags)
{
#endif

	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	const gchar *convname;

	if (teams_is_user_self(sa, who)) {
		// Fake internal app for self-messages
		who = "48:notes";
	}
	
	if (TEAMS_BUDDY_IS_NOTIFICATIONS(who)) {
		convname = who;
	} else {
		/* Personal/TFL: consumer/TFL 1:1 chats flow through the Teams THREAD model
		 * (19:uni01_...@thread.v2), same as corporate — NOT the legacy Skype peer-to-peer
		 * "8:<user>" form, which the consumer backend (chatsvc/consumer) 404s. Resolve the
		 * buddy to its known 1:1 thread; if we haven't learned it yet, fall through to
		 * teams_initiate_chat() below, which creates/redirects to the uniquerosterthread. */
		convname = g_hash_table_lookup(sa->buddy_to_chat_lookup, who);
	}

	//convname should be like
	//19:{guid of user1}_{guid of user2}@unq.gpl.spaces

	if (!convname) {
		teams_initiate_chat(sa, who, TRUE, message);
		return 0;
	}
	
	teams_send_message(sa, convname, message);
	
	return 1;
}


void
teams_chat_invite(PurpleConnection *pc, int id, const char *message, const char *who)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	PurpleChatConversation *chatconv;
	gchar *chatname;
	gchar *post;
	GString *url;

	chatconv = purple_conversations_find_chat(pc, id);
	chatname = purple_conversation_get_data(PURPLE_CONVERSATION(chatconv), "chatname");
	
	url = g_string_new(TEAMS_CONTACTS_PATH_PREFIX "/v1/threads/");
	g_string_append_printf(url, "%s", purple_url_encode(chatname));
	g_string_append(url, "/members/");
	g_string_append_printf(url, "%s%s", teams_user_url_prefix(who), purple_url_encode(who));
	
	post = "{\"role\":\"User\"}";
	
	teams_post_or_get(sa, TEAMS_METHOD_PUT | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, url->str, post, NULL, NULL, TRUE);
	
	g_string_free(url, TRUE);
}

void
teams_chat_kick(PurpleConnection *pc, int id, const char *who)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	PurpleChatConversation *chatconv;
	gchar *chatname;
	gchar *post;
	GString *url;

	chatconv = purple_conversations_find_chat(pc, id);
	chatname = purple_conversation_get_data(PURPLE_CONVERSATION(chatconv), "chatname");
	
	url = g_string_new(TEAMS_CONTACTS_PATH_PREFIX "/v1/threads/");
	g_string_append_printf(url, "%s", purple_url_encode(chatname));
	g_string_append(url, "/members/");
	g_string_append_printf(url, "%s%s", teams_user_url_prefix(who), purple_url_encode(who));
	
	post = "";
	
	teams_post_or_get(sa, TEAMS_METHOD_DELETE | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, url->str, post, NULL, NULL, TRUE);
	
	g_string_free(url, TRUE);
}

static void
teams_created_chat(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	JsonObject *obj = json_node_get_object(node);
	gchar *initial_message_copy = user_data;
	const gchar *convname = json_object_get_string_member(obj, "id");
	gint64 errorCode = json_object_get_int_member(obj, "errorCode");
	
	if (!errorCode && convname != NULL && initial_message_copy && *initial_message_copy) {
		process_thread_resource(sa, obj);
		
		teams_send_message(sa, convname, initial_message_copy);
		
		const gchar *convbuddyname = g_hash_table_lookup(sa->chat_to_buddy_lookup, convname);
		if (convbuddyname != NULL) {
			PurpleMessage *msg;
			PurpleIMConversation *conv = purple_conversations_find_im_with_account(convbuddyname, sa->account);
			
			msg = purple_message_new_outgoing(convbuddyname, initial_message_copy, PURPLE_MESSAGE_SEND);
			purple_message_set_time(msg, time(NULL));
			purple_conversation_write_message(PURPLE_CONVERSATION(conv), msg);
			purple_message_destroy(msg);
		}
		
	} else if (errorCode) {
		const gchar *message = json_object_get_string_member(obj, "message");
		
		//TODO present the error somehow... popup?
		(void) message;
	}
	
	g_free(initial_message_copy);
}

void
teams_initiate_chat(TeamsAccount *sa, const gchar *who, gboolean one_to_one, const gchar *initial_message)
{
	JsonObject *obj, *contact, *properties;
	JsonArray *members;
	gchar *id, *post, *initial_message_copy;
	TeamsConnection *conn;
	
	obj = json_object_new();
	members = json_array_new();
	
	contact = json_object_new();
	id = g_strconcat(teams_user_url_prefix(who), who, NULL);
	json_object_set_string_member(contact, "id", id);
	json_object_set_string_member(contact, "role", "User");
	json_array_add_object_element(members, contact);
	g_free(id);
	
	contact = json_object_new();
	id = g_strconcat(teams_user_url_prefix(sa->username), sa->username, NULL);
	json_object_set_string_member(contact, "id", id);
	json_object_set_string_member(contact, "role", "Admin");
	json_array_add_object_element(members, contact);
	g_free(id);
	
	json_object_set_array_member(obj, "members", members);
	
	properties = json_object_new();
	json_object_set_string_member(properties, "threadType", "chat");
	json_object_set_string_member(properties, "chatFilesIndexId", "2");
	if (one_to_one) {
		json_object_set_string_member(properties, "fixedRoster", "true");
		json_object_set_string_member(properties, "uniquerosterthread", "true");
	}
	json_object_set_object_member(obj, "properties", properties);
	
	post = teams_jsonobj_to_string(obj);
	
	if (initial_message && *initial_message) {
		initial_message_copy = g_strdup(initial_message);
	} else {
		initial_message_copy = NULL;
	}
	
	conn = teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, TEAMS_CONTACTS_PATH_PREFIX "/v1/threads", post, teams_created_chat, initial_message_copy, TRUE);
	
	// Enable redirects
	if (conn != NULL) {
		PurpleHttpRequest *request = purple_http_conn_get_request(conn->http_conn);
		purple_http_request_set_max_redirects(request, 1);
	}

	g_free(post);
	json_object_unref(obj);
}

void
teams_initiate_chat_from_node(PurpleBlistNode *node, gpointer userdata)
{
	if(PURPLE_IS_BUDDY(node))
	{
		PurpleBuddy *buddy = (PurpleBuddy *) node;
		TeamsAccount *sa;
		
		if (userdata) {
			sa = userdata;
		} else {
			PurpleConnection *pc = purple_account_get_connection(purple_buddy_get_account(buddy));
			sa = purple_connection_get_protocol_data(pc);
		}
		
		teams_initiate_chat(sa, purple_buddy_get_name(buddy), FALSE, NULL);
	}
}

void
teams_chat_set_topic(PurpleConnection *pc, int id, const char *topic)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	PurpleChatConversation *chatconv;
	JsonObject *obj;
	gchar *chatname;
	gchar *post;
	GString *url;

	chatconv = purple_conversations_find_chat(pc, id);
	if (chatconv != NULL && topic != NULL && *topic != '\0') {
		purple_conversation_set_title(PURPLE_CONVERSATION(chatconv), topic);
	}
	chatname = purple_conversation_get_data(PURPLE_CONVERSATION(chatconv), "chatname");
	
	url = g_string_new(TEAMS_CONTACTS_PATH_PREFIX "/v1/threads/");
	g_string_append_printf(url, "%s", purple_url_encode(chatname));
	g_string_append(url, "/properties?name=topic");
	
	obj = json_object_new();
	json_object_set_string_member(obj, "topic", topic);
	post = teams_jsonobj_to_string(obj);
	
	teams_post_or_get(sa, TEAMS_METHOD_PUT | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, url->str, post, NULL, NULL, TRUE);
	
	g_string_free(url, TRUE);
	g_free(post);
	json_object_unref(obj);
}

void
teams_get_thread_url(TeamsAccount *sa, const gchar *thread)
{
	//POST https://api.scheduler.skype.com/threads
	//{"baseDomain":"https://join.skype.com/launch/","threadId":"%s"}
	
	// {"Id":"MeMxigEAAAAxOTo5NDZkMjExMGQ4YmU0ZjQzODc3NjMxNDQ3ZTgxYWNmNkB0aHJlYWQuc2t5cGU","Blob":null,"JoinUrl":"https://join.skype.com/ALXsHZ2RFQnk","ThreadId":"19:946d2110d8be4f43877631447e81acf6@thread.skype"}
}

static void
teams_conversation_send_image_part2_cb(PurpleHttpConnection *connection, PurpleHttpResponse *response, gpointer user_data)
{
	PurpleConnection *pc = purple_http_conn_get_purple_connection(connection);
	TeamsAccount *sa;
	gchar *convname;
	gchar *image_id;
	gchar *image_url;
	gchar *html;
	
	if (purple_http_response_get_error(response) != NULL) {
		purple_notify_error(pc, _("Image Send Error"), _("There was an error sending the image"), purple_http_response_get_error(response), purple_request_cpar_from_connection(pc));
		g_dataset_destroy(connection);
		return;
	}
	
	sa = user_data;
	convname = g_dataset_get_data(connection, "convname");
	image_id = g_dataset_get_data(connection, "image_id");
	
	image_url = g_strdup_printf("https://as-api.asm.skype.com/v1/objects/%s/views/imgo", purple_url_encode(image_id));
	html = g_strdup_printf("<p><img itemscope=\"image\" style=\"vertical-align:bottom\" src=\"%s\" alt=\"image\" itemtype=\"http://schema.skype.com/AMSImage\" height=\"250\" id=\"%s\" itemid=\"%s\" href=\"%s\" target-src=\"%s\"></p>", image_url, image_id, image_id, image_url, image_url);
	
	teams_send_message(sa, convname, html);
	
	g_free(html);
	g_free(image_url);
}

static void
teams_conversation_send_image_cb(PurpleHttpConnection *connection, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsAccount *sa;
	gchar *convname;
	PurpleImage *image;
	PurpleHttpRequest *request;
	PurpleHttpConnection *new_connection;
	PurpleConnection *pc = purple_http_conn_get_purple_connection(connection);
	JsonObject *obj;
	const gchar *data;
	gsize len;
	const gchar *id;
	gchar *upload_url;
	
	sa = user_data;
	convname = g_dataset_get_data(connection, "convname");
	image = g_dataset_get_data(connection, "image");
	
	if (purple_http_response_get_error(response) != NULL) {
		purple_notify_error(pc, _("Image Send Error"), _("There was an error sending the image"), purple_http_response_get_error(response), purple_request_cpar_from_connection(pc));
		purple_image_unref(image);
		g_dataset_destroy(connection);
		return;
	}
	
	data = purple_http_response_get_data(response, &len);
	obj = json_decode_object(data, len);
	if (obj == NULL || !json_object_has_member(obj, "id")) {
		purple_image_unref(image);
		g_dataset_destroy(connection);
		if (obj != NULL) {
			json_object_unref(obj);
		}
		return;
	}
	
	id = json_object_get_string_member(obj, "id");
	
	upload_url = g_strdup_printf("https://as-prod.asyncgw." TEAMS_BASE_ORIGIN_HOST "/v1/objects/%s/content/imgpsh", purple_url_encode(id));
	
	request = purple_http_request_new(upload_url);
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	purple_http_request_header_set(request, "Content-Type", "application/octet-stream");
	purple_http_request_header_set_printf(request, "Authorization", "skype_token %s", sa->skype_token);
	purple_http_request_header_set(request, "Referer", "https://" TEAMS_BASE_ORIGIN_HOST "/");
	purple_http_request_header_set(request, "Accept", "*/*");
	purple_http_request_set_method(request, "PUT");
	purple_http_request_set_contents(request, purple_image_get_data(image), purple_image_get_data_size(image));
	purple_http_request_set_max_redirects(request, 0);
	purple_http_request_set_timeout(request, 120);

	new_connection = purple_http_request(sa->pc, request, teams_conversation_send_image_part2_cb, sa);
	purple_http_request_unref(request);
	
	g_dataset_set_data_full(new_connection, "convname", g_strdup(convname), g_free);
	g_dataset_set_data_full(new_connection, "image_id", g_strdup(id), g_free);
	
	g_dataset_destroy(connection);
	g_free(upload_url);
	purple_image_unref(image);
	json_object_unref(obj);
}

static void
teams_conversation_send_image(TeamsAccount *sa, const gchar *convname, PurpleImage *image)
{
	PurpleHttpRequest *request;
	PurpleHttpConnection *connection;
	gchar *filename;
	gchar *postdata;
	JsonObject *obj, *permissions;
	JsonArray *permissions_array;
	
	filename = (gchar *)purple_image_get_path(image);
	if (filename != NULL) {
		filename = g_path_get_basename(filename);
	} else {
		filename = g_strdup_printf("MicrosoftTeams-image.%s", purple_image_get_extension(image));
	}
	
	permissions_array = json_array_new();
	json_array_add_string_element(permissions_array, "read");
	
	permissions = json_object_new();
	json_object_set_array_member(permissions, convname, permissions_array);
	
	obj = json_object_new();
	json_object_set_string_member(obj, "type", "pish/image");
	json_object_set_object_member(obj, "permissions", permissions);
	json_object_set_string_member(obj, "filename", filename);
	json_object_set_string_member(obj, "sharingMode", "Inline");
	postdata = teams_jsonobj_to_string(obj);
	
	request = purple_http_request_new("https://as-prod.asyncgw." TEAMS_BASE_ORIGIN_HOST "/v1/objects/");
	purple_http_request_set_method(request, "POST");
	purple_http_request_header_set(request, "content-type", "application/json");
	purple_http_request_header_set_printf(request, "Authorization", "skype_token %s", sa->skype_token);
	purple_http_request_header_set(request, "x-ms-client-version", TEAMS_CLIENTINFO_VERSION);
	purple_http_request_header_set(request, "Accept", "application/json");
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	purple_http_request_set_contents(request, postdata, strlen(postdata));
	purple_http_request_set_max_redirects(request, 0);
	purple_http_request_set_timeout(request, 120);
	
	connection = purple_http_request(sa->pc, request, teams_conversation_send_image_cb, sa);
	purple_http_request_unref(request);
	
	g_dataset_set_data_full(connection, "convname", g_strdup(convname), g_free);
	purple_image_ref(image);
	g_dataset_set_data_full(connection, "image", image, NULL);
	
	g_free(filename);
}


static void
teams_conversation_check_message_for_images(TeamsAccount *sa, const gchar *convname, gchar *message)
{
	int imgid;
	gchar *img;
	PurpleImage *image;
	
	if ((img = strstr(message, "<img ")) || (img = strstr(message, "<IMG "))) {
		const gchar *id, *src;
		const gchar *close = strchr(img, '>');
		imgid = 0;

		if (close == NULL)
			return;
		
		if (((id = strstr(img, "ID=\"")) || (id = strstr(img, "id=\""))) &&
				id < close) {
			imgid = atoi(id + 4);
			image = purple_image_store_get(imgid);
			
			if (image != NULL) {
				teams_conversation_send_image(sa, convname, image);
			}
		} else if (((src = strstr(img, "SRC=\"")) || (src = strstr(img, "src=\""))) &&
				src < close) {
			// purple3 embeds images using src="purple-image:1"
			if (strncmp(src + 5, "purple-image:", 13) == 0) {
				imgid = atoi(src + 5 + 13);
				image = purple_image_store_get(imgid);
				
				if (image != NULL) {
					teams_conversation_send_image(sa, convname, image);
				}
			}
		}
		
		if (imgid && image != NULL && close != NULL) {
			memmove(img, close + 1, strlen(close) + 1);
		}
	}
}

