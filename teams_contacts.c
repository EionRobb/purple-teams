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
 

#include "teams_contacts.h"
#include "connection.h"
#include "glib.h"
#include "glibcompat.h"
#include "libteams.h"
#include "purplecompat.h"
#include "teams_connection.h"
#include "teams_messages.h"
#include "teams_util.h"

#include "http.h"
#include "util.h"
#include "xfer.h"
#include "image-store.h"
#include "teams_onedrive.h"

#include <glib/gstdio.h>
#include <stdio.h>

static void purple_conversation_write_system_message_ts(
		PurpleConversation *conv, const gchar *msg, PurpleMessageFlags flags,
		time_t ts) {
	PurpleMessage *pmsg = purple_message_new_system(msg, flags);
	purple_message_set_time(pmsg, ts);
	purple_conversation_write_message(conv, pmsg);
	purple_message_destroy(pmsg);
}
static void purple_conversation_write_img_message(
		PurpleConversation *conv, const char* who, const gchar *msg,
		PurpleMessageFlags flags, time_t ts) {
	PurpleMessage *pmsg;

	// A NULL conv reaches purple_conversation_write_message -> purple_conversation_get_im_data
	// which asserts conv != NULL and then derefs it -> SIGSEGV that takes the whole libpurple process down
	// (seen on Teams image send/receive when no PurpleConversation exists yet for `who`). Guard it.
	if (conv == NULL) {
		purple_debug_warning("teams", "write_img_message: no conversation for %s, dropping inline image\n", who ? who : "(null)");
		return;
	}

	if (flags & PURPLE_MESSAGE_SEND) {
		pmsg = purple_message_new_outgoing(who, msg, flags);
		purple_message_set_time(pmsg, ts);
	} else {
		pmsg = purple_message_new_incoming(who, msg, flags, ts);
	}
		
	purple_conversation_write_message(conv, pmsg);
	purple_message_destroy(pmsg);
}

// Check that the conversation hasn't been closed
static gboolean G_GNUC_UNUSED
purple_conversation_is_valid(PurpleConversation *conv)
{
	GList *convs = purple_conversations_get_all();
	
	return (g_list_find(convs, conv) != NULL);
}


typedef struct {
	PurpleXfer *xfer;
	JsonObject *info;
	gchar *from;
	gchar *url;
	gchar *id;
	TeamsAccount *sa;
	gboolean is_image; // send as an inline AMSImage picture, not a File.1 attachment
	/* sending a file through OneDrive (teams_onedrive_send) */
	PurpleHttpConnection *conn; // the request running for it, cancelled with the transfer
	gboolean cancelled;
	FILE *fp;
	gchar *folder;              // the chat files folder's id
	gchar *upload_url;          // the upload session, for files past TEAMS_ONEDRIVE_SIMPLE_MAX
	goffset chunk_start;        // the part being uploaded
	gsize chunk_len;
	JsonObject *item;           // the uploaded driveItem
	JsonObject *link;           // its sharing link
	gboolean folder_retried;    // the folder was made meanwhile by another transfer: listed again
	guint resumes;              // times the upload session was asked where to go on
} TeamsFileTransfer;

/* Seeks to an offset that may be past 2 GiB. */
static int
teams_fseek(FILE *fp, goffset offset)
{
#ifdef _WIN32
	return _fseeki64(fp, offset, SEEK_SET);
#else
	return fseeko(fp, offset, SEEK_SET);
#endif
}

static guint active_icon_downloads = 0;

static void teams_get_icon_now(PurpleBuddy *buddy);

static GHashTable *icon_queue_set = NULL;
static GQueue *icon_download_queue = NULL;
static guint   icon_queue_timer_id = 0;

static gboolean
teams_process_icon_queue(gpointer data)
{
	if (icon_download_queue == NULL || g_queue_is_empty(icon_download_queue)) {
		icon_queue_timer_id = 0;
		return G_SOURCE_REMOVE;
	}

	// Respect the concurrent download cap and try again next tick.
	if (active_icon_downloads > 4) {
		return G_SOURCE_CONTINUE;
	}

	PurpleBuddy *buddy = g_queue_pop_head(icon_download_queue);
	if (buddy) {
		// Remove from the deduplication set now that it is being processed.
		if (icon_queue_set != NULL) {
			g_hash_table_remove(icon_queue_set, buddy);
		}
		teams_get_icon_now(buddy);
	}

	if (g_queue_is_empty(icon_download_queue)) {
		icon_queue_timer_id = 0;
		return G_SOURCE_REMOVE;
	}
	return G_SOURCE_CONTINUE;
}

static void
teams_get_icon_cb(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	PurpleHttpRequest *request = purple_http_conn_get_request(http_conn);
	PurpleBuddy *buddy = user_data;
	const gchar *url = purple_http_request_get_url(request);
	const gchar *data;
	gsize len;
	
	active_icon_downloads--;

	if (!buddy || !purple_http_response_is_successful(response)) {
		return;
	}
	
	data = purple_http_response_get_data(response, &len);
	
	if (!len || !*data) {
		return;
	}

	// Reject responses that are too small to contain a valid image header,
	// or that don't begin with a recognised image magic sequence.
	// The Teams API returns short JSON bodies (e.g. "{}") for users with no
	// avatar. Storing these 2-byte blobs via purple_buddy_icons_set_for_user()
	// corrupts the icon store and ultimately the heap.
	if (len < 8 ||
	    (memcmp(data, "\x89PNG",     4) != 0 &&   /* PNG  */
	     memcmp(data, "\xff\xd8\xff", 3) != 0 &&   /* JPEG */
	     memcmp(data, "GIF8",        4) != 0 &&   /* GIF  */
	     memcmp(data, "BM",          2) != 0 &&   /* BMP  */
	     memcmp(data, "RIFF",        4) != 0)) {  /* WebP */
		purple_debug_warning("teams", "Ignoring non-image response (%" G_GSIZE_FORMAT " bytes) for %s\n",
		                     len, purple_buddy_get_name(buddy));
		return;
	}

	// A buddy icon should never be larger than 10 MB. A garbage size probably
	// indicates heap corruption. It is better to skip the icon since that will
	// prevent propagation of a potentially corrupt icon into the icon store.
	if (len > 10 * 1024 * 1024) {
		purple_debug_warning("teams", "Ignoring suspiciously large icon response (%" G_GSIZE_FORMAT " bytes) for %s\n",
		                     len, purple_buddy_get_name(buddy));
		return;
	}
	
	purple_buddy_icons_set_for_user(purple_buddy_get_account(buddy), purple_buddy_get_name(buddy), g_memdup2(data, len), len, url);
	
}

static void
teams_get_icon_now(PurpleBuddy *buddy)
{
	TeamsBuddy *sbuddy;
	TeamsAccount *sa;
	gchar *url;
	PurpleHttpRequest *request;
	
	purple_debug_info("teams", "getting new buddy icon for %s\n", purple_buddy_get_name(buddy));
	
	sbuddy = purple_buddy_get_protocol_data(buddy);
	
	if (!sbuddy || !sbuddy->sa || !sbuddy->sa->pc)
		return;

	sa = sbuddy->sa;

	const gchar *buddy_name = purple_buddy_get_name(buddy);
	if (!buddy_name || !*buddy_name)
		return;

	if (sbuddy->avatar_url && sbuddy->avatar_url[0]) {
		url = g_strdup(sbuddy->avatar_url);
	} else {
		const gchar *self = teams_strip_user_prefix(sa->username);
		const gchar *self_guid = g_str_has_prefix(self, "orgid:") ? self + 6 : self;

		gchar *self_guid_escaped = g_strdup(purple_url_encode(self_guid));
		//https://teams.microsoft.com/api/mt/apac/beta/users/.../profilepicturev2?displayname=Eion%20Robb&size=HR96x96
		//https://teams.microsoft.com/api/mt/part/au-01/beta/users/...myid.../profilepicturev2/8:orgid:userid?displayname=Eion%20Robb&size=HR196x196&ETag=1704940983743
		url = g_strdup_printf("https://" TEAMS_BASE_ORIGIN_HOST TEAMS_PROFILES_PREFIX "users/%s/profilepicturev2/%s%s?size=HR128x128", self_guid_escaped, teams_user_url_prefix(buddy_name), purple_url_encode(buddy_name));

		g_free(self_guid_escaped);

		// alternative
		//https://aus.loki.delve.office.com/api/v2/personaphoto?AadObjectId=12345678-abcd-4321-1234-123456789abc&AuthToken=eyJ...&ClientType=MicrosoftStream
	}

	if (purple_strequal(url, purple_buddy_icons_get_checksum_for_user(buddy))) {
		g_free(url);
		return;
	}
	
	request = purple_http_request_new(url);
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	purple_http_request_set_max_redirects(request, 0);
	purple_http_request_set_timeout(request, 30);
	
	// Uses a cookie instead of the Authorization header cos a browser wouldn't request an image with an auth header
	if (g_str_has_prefix(url, "https://" TEAMS_BASE_ORIGIN_HOST "/api/mt/") && strstr(url, "/profilepicturev2")) {
		purple_http_request_header_set(request, "Referer", "https://" TEAMS_BASE_ORIGIN_HOST "/");
		purple_http_request_header_set_printf(request, "Cookie", "authtoken=Bearer%%3D%s%%26Origin%%3Dhttps%%3A%%2F%%2F" TEAMS_BASE_ORIGIN_HOST, sa->id_token);
	}
	
	purple_http_request(sa->pc, request, teams_get_icon_cb, buddy);
	
	purple_http_request_unref(request);
	g_free(url);

	active_icon_downloads++;
}

void
teams_get_icon(PurpleBuddy *buddy)
{
	if (!buddy) return;
	if (purple_strequal(purple_core_get_ui(), "BitlBee"))
		return;

	if (icon_download_queue == NULL) {
		icon_download_queue = g_queue_new();
	}
	if (icon_queue_set == NULL) {
		icon_queue_set = g_hash_table_new(g_direct_hash, g_direct_equal);
	}

	// Don't queue the same buddy more than once. Many API callbacks (searchV2,
	// fetchShortProfile, fetchFederated, fetchTflConsumers, contactsv3, ...)
	// call teams_get_icon() for the same buddy. This can produce several
	// concurrent HTTP downloads that race to overwrite the same PurpleBuddyIcon
	// slot, which corrupts the icon-store metadata.
	if (g_hash_table_lookup(icon_queue_set, buddy)) {
		return;
	}

	g_queue_push_tail(icon_download_queue, buddy);
	g_hash_table_insert(icon_queue_set, buddy, GUINT_TO_POINTER(TRUE));

	// Start the single queue-processing timer if it isn't already running.
	if (icon_queue_timer_id == 0) {
		icon_queue_timer_id = g_timeout_add(100, teams_process_icon_queue, NULL);
	}
}

void
teams_flush_icon_queue_for_account(PurpleAccount *account)
{
	if (icon_download_queue == NULL) {
		return;
	}

	// Walk the queue and remove every entry that belongs to this account
	GList *entry = icon_download_queue->head;
	while (entry != NULL) {
		GList *next = entry->next;
		PurpleBuddy *b = entry->data;
		if (b && purple_buddy_get_account(b) == account) {
			if (icon_queue_set != NULL) {
				g_hash_table_remove(icon_queue_set, b);
			}
			g_queue_delete_link(icon_download_queue, entry);
		}
		entry = next;
	}

	// If the queue is now empty, stop the timer so it does not fire
	// with an empty queue (which would be safe but wasteful).
	if (g_queue_is_empty(icon_download_queue) && icon_queue_timer_id != 0) {
		g_source_remove(icon_queue_timer_id);
		icon_queue_timer_id = 0;
	}
}

typedef struct SkypeImgMsgContext_ {
	/* The conversation is looked up again by name when the image arrives.
	 * A pointer kept over the download can be freed meanwhile, and a new
	 * conversation can get the same address back. */
	PurpleAccount *account;
	gchar *conv_name;
	gboolean conv_is_chat;
	time_t composetimestamp;
	gchar* from;
	gchar *fallback_url;
} SkypeImgMsgContext;

static SkypeImgMsgContext *
teams_img_msg_context_new(PurpleConversation *conv, time_t ts, const gchar *from, const gchar *fallback_url)
{
	SkypeImgMsgContext *ctx = g_new0(SkypeImgMsgContext, 1);
	/* conv is NULL for the echo of an image we sent: nothing is written then */
	if (conv != NULL) {
		ctx->account = purple_conversation_get_account(conv);
		ctx->conv_name = g_strdup(purple_conversation_get_name(conv));
		ctx->conv_is_chat = PURPLE_IS_CHAT_CONVERSATION(conv);
	}
	ctx->composetimestamp = ts;
	ctx->from = g_strdup(from);
	ctx->fallback_url = g_strdup(fallback_url);
	return ctx;
}

static PurpleConversation *
teams_img_msg_context_find_conv(SkypeImgMsgContext *ctx)
{
	if (ctx->conv_name == NULL)
		return NULL;
	if (ctx->conv_is_chat)
		return PURPLE_CONVERSATION(purple_conversations_find_chat_with_account(ctx->conv_name, ctx->account));
	return PURPLE_CONVERSATION(purple_conversations_find_im_with_account(ctx->conv_name, ctx->account));
}

/* Limit authenticated images to 20 MiB. */
#define TEAMS_PROTECTED_IMAGE_MAX_SIZE (20 * 1024 * 1024)

static gboolean
teams_is_supported_image(const gchar *data, gsize len)
{
	const guchar *p = (const guchar *)data;
	return (len >= 8 && memcmp(p, "\x89PNG\r\n\x1a\n", 8) == 0) ||
	       (len >= 3 && p[0] == 0xff && p[1] == 0xd8 && p[2] == 0xff) ||
	       (len >= 6 && (memcmp(p, "GIF87a", 6) == 0 || memcmp(p, "GIF89a", 6) == 0)) ||
	       (len >= 12 && memcmp(p, "RIFF", 4) == 0 && memcmp(p + 8, "WEBP", 4) == 0);
}

static void
teams_got_imagemessage(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	gint icon_id;
	gchar *msg_tmp;
	const gchar *url_text;
	gsize len;
	PurpleImage *image;
	PurpleMessageFlags flags = PURPLE_MESSAGE_NO_LOG | PURPLE_MESSAGE_IMAGES;
	
	SkypeImgMsgContext *ctx = user_data;
	PurpleConversation *conv = teams_img_msg_context_find_conv(ctx);
	PurpleConnection *pc;
	TeamsAccount *sa;
	
	time_t ts = ctx->composetimestamp;
	gchar* ctx_from = ctx->from;
	gchar *fallback_url = ctx->fallback_url;
	g_free(ctx->conv_name);
	g_free(ctx);
	
	// Conversation could have been closed before we retrieved the image
	if (conv == NULL) {
		g_free(fallback_url);
		g_free(ctx_from);
		return;
	}
	pc = purple_conversation_get_connection(conv);
	sa = pc ? purple_connection_get_protocol_data(pc) : NULL;
	
	url_text = purple_http_response_get_data(response, &len);
	
	if (!url_text || !len || url_text[0] == '{' || url_text[0] == '<' ||
		!purple_http_response_is_successful(response) ||
		(fallback_url != NULL && (len >= TEAMS_PROTECTED_IMAGE_MAX_SIZE ||
		 !teams_is_supported_image(url_text, len)))) {
		if (fallback_url != NULL)
			purple_conversation_write_system_message_ts(conv, fallback_url, PURPLE_MESSAGE_SYSTEM, ts);
		g_free(fallback_url);
		g_free(ctx_from);
		return;
	}
	
	image = purple_image_new_from_data(g_memdup2(url_text, len), len);
	icon_id = purple_image_store_add(image);
	msg_tmp = g_strdup_printf("<img id='%d'>", icon_id);
	
	if (sa && teams_is_user_self(sa, ctx_from)) {
		flags |= PURPLE_MESSAGE_SEND;
	} else {
		flags |= PURPLE_MESSAGE_RECV;
	}
	
	purple_conversation_write_img_message(conv, ctx_from, msg_tmp, flags, ts);
	
	g_free(msg_tmp);
	g_free(fallback_url);
	g_free(ctx_from);
}

gboolean
teams_uri_is_protected_image(const gchar *uri)
{
    PurpleHttpURL *parsed;
    const gchar *host;
    const gchar *path;
    gboolean valid = FALSE;

    if (uri == NULL)
        return FALSE;

    parsed = purple_http_url_parse(uri);
    if (parsed == NULL)
        return FALSE;

    host = purple_http_url_get_host(parsed);
    path = purple_http_url_get_path(parsed);
    if (g_strcmp0(purple_http_url_get_protocol(parsed), "https") == 0 &&
        purple_http_url_get_username(parsed) == NULL &&
        purple_http_url_get_password(parsed) == NULL &&
        host != NULL && path != NULL &&
        (g_str_equal(host, "api.asm.skype.com") ||
         g_str_has_suffix(host, "-api.asm.skype.com") ||
         g_str_has_suffix(host, ".asyncgw.teams.microsoft.com"))) {
        gchar *path_only = g_strndup(path, strcspn(path, "?#"));
        valid = strstr(path_only, "/views/imgpsh_fullsize") != NULL ||
                strstr(path_only, "/views/imgt1") != NULL ||
                strstr(path_only, "/views/imgo") != NULL;
        g_free(path_only);
    }

    purple_http_url_free(parsed);
    return valid;
}

static gboolean
teams_download_protected_image(TeamsAccount *sa, const gchar *uri, PurpleConversation *conv, time_t ts, const gchar *from)
{
    PurpleHttpRequest *request;
    SkypeImgMsgContext *ctx;

    if (sa == NULL || sa->skype_token == NULL || *sa->skype_token == '\0') {
        purple_debug_warning("teams", "No skype token available for protected image download\n");
        return FALSE;
    }

    /* Revalidate the parsed destination before attaching credentials. */
    if (!teams_uri_is_protected_image(uri))
        return FALSE;

    request = purple_http_request_new(uri);
    purple_http_request_set_max_len(request, TEAMS_PROTECTED_IMAGE_MAX_SIZE);
    purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
    purple_http_request_set_max_redirects(request, 0);
    purple_http_request_header_set_printf(request, "Cookie", "skypetoken_asm=%s", sa->skype_token);
    purple_http_request_header_set(request, "Accept", "image/*");

    ctx = teams_img_msg_context_new(conv, ts, from, uri);
    purple_http_request(sa->pc, request, teams_got_imagemessage, ctx);
    purple_http_request_unref(request);
    return TRUE;
}

/* Images downloaded ahead of the history they belong to, so the history can
 * show each one inside its own message (teams_prefetch_images()). */
#define TEAMS_IMAGE_CACHE_MAX 300
#define TEAMS_PREFETCH_TIMEOUT_SECONDS 20

static GHashTable *teams_image_cache = NULL; /* uri -> image store id */

gint
teams_image_cache_lookup(const gchar *uri)
{
	if (teams_image_cache == NULL || uri == NULL) {
		return 0;
	}
	return GPOINTER_TO_INT(g_hash_table_lookup(teams_image_cache, uri));
}

static void
teams_image_cache_store(const gchar *uri, const gchar *data, gsize len)
{
	PurpleImage *image;
	gint id;

	if (teams_image_cache == NULL) {
		teams_image_cache = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	}
	if (g_hash_table_contains(teams_image_cache, uri)) {
		return;
	}
	/* The ids stay valid in the image store, only the lookup is forgotten */
	if (g_hash_table_size(teams_image_cache) >= TEAMS_IMAGE_CACHE_MAX) {
		g_hash_table_remove_all(teams_image_cache);
	}

	image = purple_image_new_from_data(g_memdup2(data, len), len);
	id = purple_image_store_add(image);
	if (id > 0) {
		g_hash_table_insert(teams_image_cache, g_strdup(uri), GINT_TO_POINTER(id));
	}
}

typedef struct {
	TeamsAccount *sa;
	guint pending;
	guint timeout;
	gboolean finished;
	TeamsPrefetchDone done;
	gpointer data;
} TeamsPrefetch;

typedef struct {
	TeamsPrefetch *prefetch;
	gchar *uri;
	gboolean is_protected;
} TeamsPrefetchItem;

static void
teams_prefetch_finish(TeamsPrefetch *prefetch)
{
	if (prefetch->finished) {
		return;
	}
	prefetch->finished = TRUE;
	if (prefetch->timeout) {
		g_source_remove(prefetch->timeout);
		prefetch->timeout = 0;
	}
	/* The account may have gone away while the images were downloading */
	prefetch->done(teams_account_is_live(prefetch->sa) ? prefetch->sa : NULL, prefetch->data);
}

static gboolean
teams_prefetch_timeout_cb(gpointer user_data)
{
	TeamsPrefetch *prefetch = user_data;

	prefetch->timeout = 0;
	/* Show the history anyway: an image still downloading is added when it
	 * arrives, as before */
	teams_prefetch_finish(prefetch);
	if (prefetch->pending == 0) {
		g_free(prefetch);
	}
	return G_SOURCE_REMOVE;
}

static void
teams_prefetch_got_image(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsPrefetchItem *item = user_data;
	TeamsPrefetch *prefetch = item->prefetch;
	const gchar *data;
	gsize len = 0;

	data = purple_http_response_get_data(response, &len);
	if (data != NULL && len > 0 && purple_http_response_is_successful(response) &&
	    teams_is_supported_image(data, len) &&
	    (!item->is_protected || len < TEAMS_PROTECTED_IMAGE_MAX_SIZE)) {
		teams_image_cache_store(item->uri, data, len);
	}

	g_free(item->uri);
	g_free(item);

	prefetch->pending--;
	if (prefetch->pending == 0) {
		teams_prefetch_finish(prefetch);
		g_free(prefetch);
	}
}

/* Downloads the images at uris, the same way teams_download_uri_to_conv()
 * and teams_download_protected_image() do, into teams_image_cache. Calls done
 * once all of them have arrived or failed, or after
 * TEAMS_PREFETCH_TIMEOUT_SECONDS; with a NULL account if the account was
 * closed meanwhile. */
void
teams_prefetch_images(TeamsAccount *sa, GSList *uris, TeamsPrefetchDone done, gpointer data)
{
	static GRegex *token_uri_regex = NULL;
	TeamsPrefetch *prefetch = g_new0(TeamsPrefetch, 1);
	GSList *l;

	prefetch->sa = sa;
	prefetch->done = done;
	prefetch->data = data;

	if (token_uri_regex == NULL) {
		/* The hosts teams_download_uri_to_conv() sends the token to */
		token_uri_regex = g_regex_new("^https://[^/]*\\.asm\\.skype\\.com/|^https://[^\\.]*\\.asyncgw\\.teams\\.microsoft\\.com/", G_REGEX_OPTIMIZE, 0, NULL);
	}

	for (l = uris; l != NULL; l = l->next) {
		const gchar *uri = l->data;
		gboolean is_protected;
		PurpleHttpRequest *request;
		TeamsPrefetchItem *item;

		if (uri == NULL || teams_image_cache_lookup(uri) > 0) {
			continue;
		}
		is_protected = teams_uri_is_protected_image(uri);
		if (is_protected && (sa->skype_token == NULL || *sa->skype_token == '\0')) {
			continue;
		}

		request = purple_http_request_new(uri);
		purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
		if (is_protected) {
			purple_http_request_set_max_len(request, TEAMS_PROTECTED_IMAGE_MAX_SIZE);
			purple_http_request_set_max_redirects(request, 0);
		}
		if (is_protected || (token_uri_regex != NULL && g_regex_match(token_uri_regex, uri, 0, NULL))) {
			purple_http_request_header_set_printf(request, "Cookie", "skypetoken_asm=%s", sa->skype_token);
		}
		purple_http_request_header_set(request, "Accept", "image/*");

		item = g_new0(TeamsPrefetchItem, 1);
		item->prefetch = prefetch;
		item->uri = g_strdup(uri);
		item->is_protected = is_protected;
		prefetch->pending++;
		purple_http_request(sa->pc, request, teams_prefetch_got_image, item);
		purple_http_request_unref(request);
	}

	if (prefetch->pending == 0) {
		teams_prefetch_finish(prefetch);
		g_free(prefetch);
		return;
	}
	prefetch->timeout = g_timeout_add_seconds(TEAMS_PREFETCH_TIMEOUT_SECONDS, teams_prefetch_timeout_cb, prefetch);
}

gboolean
teams_download_uri_to_conv(TeamsAccount *sa, const gchar *uri, PurpleConversation *conv, time_t ts, const gchar* from)
{
	gchar *url, *text;
	PurpleHttpRequest *request;
	PurpleMessageFlags flags = 0;
	
	/* Downloaded with its history: write it now, in order */
	if (conv != NULL && teams_image_cache_lookup(uri) > 0) {
		text = g_strdup_printf("<img id=\"%d\">", teams_image_cache_lookup(uri));
		flags = PURPLE_MESSAGE_NO_LOG | PURPLE_MESSAGE_IMAGES |
			(teams_is_user_self(sa, from) ? PURPLE_MESSAGE_SEND : PURPLE_MESSAGE_RECV);
		purple_conversation_write_img_message(conv, from, text, flags, ts);
		g_free(text);
		return TRUE;
	}
	
	text = purple_strreplace(uri, "/imgt1", "/imgpsh_fullsize");
	url = purple_strreplace(text, "/imgo", "/imgpsh_fullsize");
	g_free(text);

    if (teams_uri_is_protected_image(uri) && !purple_strequal(purple_core_get_ui(), "BitlBee")) {
        gboolean queued = teams_download_protected_image(sa, uri, conv, ts, from);
        g_free(url);
        return queued;
    }

	if (purple_strequal(purple_core_get_ui(), "BitlBee")) {
		// Bitlbee doesn't support images, so just plop a url to the image instead
		
		purple_conversation_write_system_message_ts(conv, url, PURPLE_MESSAGE_SYSTEM, ts);
		g_free(url);
		
		return TRUE;
	}
	
	request = purple_http_request_new(uri);
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	
	static GRegex *skype_token_uri_regex = NULL;
	if (skype_token_uri_regex == NULL) {
		// match ANY *.asm.skype.com host, not just bare "api.asm.skype.com". Consumer/personal
		// Teams serves media from region-prefixed hosts (us-api.asm.skype.com, nus1-api.asm.skype.com,
		// ...); the old exact-match failed those, so the image download went out WITHOUT the skype_token
		// cookie -> 401 -> an HTML/JSON body -> teams_got_imagemessage bailed -> empty bubble, no image.
		skype_token_uri_regex = g_regex_new("^https://[^/]*\\.asm\\.skype\\.com/|^https://[^\\.]*\\.asyncgw\\.teams\\.microsoft\\.com/", G_REGEX_OPTIMIZE, 0, NULL);
	}

	//Only for skype domains
	if (skype_token_uri_regex != NULL && g_regex_match(skype_token_uri_regex, uri, 0, NULL)) {
		purple_http_request_header_set_printf(request, "Cookie", "skypetoken_asm=%s", sa->skype_token);
	}
	
	purple_http_request_header_set(request, "Accept", "image/*");
	SkypeImgMsgContext *ctx = teams_img_msg_context_new(conv, ts, from, NULL);
	purple_http_request(sa->pc, request, teams_got_imagemessage, ctx);
	purple_http_request_unref(request);
	
	if (teams_is_user_self(sa, from)) {
		flags |= PURPLE_MESSAGE_SEND;
	} else {
		flags |= PURPLE_MESSAGE_RECV;
	}

	text = g_strdup_printf("<a href=\"%s\">Click here to view full version</a>", url);
	purple_conversation_write_img_message(conv, from, text, flags, ts);
	
	g_free(url);
	g_free(text);
	return TRUE;
}

void
teams_download_moji_to_conv(TeamsAccount *sa, const gchar *text, const gchar *url_thumbnail, PurpleConversation *conv, time_t ts, const gchar* from)
{
	gchar *cdn_url_thumbnail;
	PurpleHttpURL *httpurl;
	PurpleHttpRequest *request;
	PurpleMessageFlags flags = 0;

	httpurl = purple_http_url_parse(url_thumbnail);

	cdn_url_thumbnail = g_strdup_printf("https://%s/%s", TEAMS_STATIC_CDN_HOST, purple_http_url_get_path(httpurl));
	
	request = purple_http_request_new(cdn_url_thumbnail);
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	purple_http_request_header_set_printf(request, "Cookie", "vdms-skype-token=%s", sa->vdms_token);
	purple_http_request_header_set(request, "Accept", "image/*");
	SkypeImgMsgContext *ctx = teams_img_msg_context_new(conv, ts, from, NULL);
	purple_http_request(sa->pc, request, teams_got_imagemessage, ctx);
	purple_http_request_unref(request);
	
	if (teams_is_user_self(sa, from)) {
		flags |= PURPLE_MESSAGE_SEND;
	} else {
		flags |= PURPLE_MESSAGE_RECV;
	}
	
	purple_conversation_write_img_message(conv, from, text, flags, ts);

	g_free(cdn_url_thumbnail);
	purple_http_url_free(httpurl);
}

static void
teams_got_vm_file(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	PurpleXfer *xfer = user_data;
	const gchar *data;
	gsize len;
	
	data = purple_http_response_get_data(response, &len);
	purple_xfer_write(xfer, (guchar *)data, len);
}

static void
teams_init_vm_download(PurpleXfer *xfer)
{
	TeamsAccount *sa;
	JsonObject *file = purple_xfer_get_protocol_data(xfer);
	gint64 fileSize;
	const gchar *url;
	PurpleHttpRequest *request;

	fileSize = json_object_get_int_member(file, "fileSize");
	url = json_object_get_string_member(file, "url");
	
	purple_xfer_set_completed(xfer, FALSE);
	sa = purple_connection_get_protocol_data(purple_account_get_connection(purple_xfer_get_account(xfer)));
	
	request = purple_http_request_new(url);
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	purple_http_request_set_max_len(request, fileSize);
	purple_http_request(sa->pc, request, teams_got_vm_file, xfer);
	purple_http_request_unref(request);
	
	json_object_unref(file);
}

static void
teams_cancel_vm_download(PurpleXfer *xfer)
{
	JsonObject *file = purple_xfer_get_protocol_data(xfer);
	json_object_unref(file);
}

static void
teams_got_vm_download_info(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	PurpleConversation *conv = user_data;
	PurpleXfer *xfer;
	JsonObject *obj, *file;
	JsonArray *files;
	gint64 fileSize;
	const gchar *url, *assetId, *status;
	gchar *filename;
	
	if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT)
		return;
	obj = json_node_get_object(node);
	
	files = json_object_get_array_member(obj, "files");
	/* "files" may be absent or empty */
	file = (json_array_get_length(files) >= 1) ? json_array_get_object_element(files, 0) : NULL;
	if (file != NULL) {
		status = json_object_get_string_member(file, "status");
		if (status && g_str_equal(status, "ok")) {
			assetId = json_object_get_string_member(obj, "assetId");
			fileSize = json_object_get_int_member(file, "fileSize");
			url = json_object_get_string_member(file, "url");
			(void) url;
			
			filename = g_strconcat(assetId, ".mp4", NULL);
			
			xfer = purple_xfer_new(sa->account, PURPLE_XFER_TYPE_RECEIVE, purple_conversation_get_name(conv));
			purple_xfer_set_size(xfer, fileSize);
			purple_xfer_set_filename(xfer, filename);
			json_object_ref(file);
			purple_xfer_set_protocol_data(xfer, file);
			purple_xfer_set_init_fnc(xfer, teams_init_vm_download);
			purple_xfer_set_cancel_recv_fnc(xfer, teams_cancel_vm_download);
			purple_xfer_add(xfer);
			
			g_free(filename);
		} else if (status && g_str_equal(status, "running")) {
			//teams_download_video_message(sa, sid??????, conv);
		}
	}
}

static void
teams_got_vm_info(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	PurpleConversation *conv = user_data;
	JsonObject *obj, *response, *media_stream;
	const gchar *filename;
	
	if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT)
		return;
	obj = json_node_get_object(node);
	
	response = json_object_get_object_member(obj, "response");
	media_stream = json_object_get_object_member(response, "media_stream");
	filename = json_object_get_string_member(media_stream, "filename");
	
	if (filename != NULL) {
		// Need to keep retrying this url until it comes back with status:ok
		gchar *url = g_strdup_printf("/vod/api-create?assetId=%s&profile=mp4-vm", purple_url_encode(filename));
		teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, "media.vm.skype.com", url, NULL, teams_got_vm_download_info, conv, TRUE);
		g_free(url);
	}

}

void
teams_download_video_message(TeamsAccount *sa, const gchar *sid, PurpleConversation *conv)
{
	gchar *url, *username_encoded;
	
	username_encoded = g_strdup(purple_url_encode(sa->username));
	url = g_strdup_printf("/users/%s/video_mails/%s", username_encoded, purple_url_encode(sid));
	
	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_VIDEOMAIL_HOST, url, NULL, teams_got_vm_info, conv, TRUE);
	
	g_free(url);
	g_free(username_encoded);
	
}


static void
teams_free_xfer(PurpleXfer *xfer)
{
	TeamsFileTransfer *swft;
	
	swft = purple_xfer_get_protocol_data(xfer);
	g_return_if_fail(swft != NULL);
	
	if (swft->conn != NULL) {
		// its callback is run by the cancel, and sees the transfer is going
		PurpleHttpConnection *conn = swft->conn;
		swft->conn = NULL;
		swft->cancelled = TRUE;
		purple_http_conn_cancel(conn);
	}
	if (swft->fp != NULL)
		fclose(swft->fp);
	if (swft->item != NULL)
		json_object_unref(swft->item);
	if (swft->link != NULL)
		json_object_unref(swft->link);
	g_free(swft->folder);
	g_free(swft->upload_url);
	if (swft->info != NULL)
		json_object_unref(swft->info);
	g_free(swft->url);
	g_free(swft->id);
	g_free(swft->from);
	g_free(swft);
	
	purple_xfer_set_protocol_data(xfer, NULL);
}

static void
teams_got_file(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	PurpleXfer *xfer = swft->xfer;
	TeamsAccount *sa = swft->sa;
	const gchar *data;
	gsize len;
	
	
	if (!purple_http_response_is_successful(response)) {
		purple_xfer_error(purple_xfer_get_xfer_type(xfer), sa->account, swft->from, purple_http_response_get_error(response));
		purple_xfer_cancel_local(xfer);
	} else {
		data = purple_http_response_get_data(response, &len);
		purple_xfer_write_file(xfer, (guchar *)data, len);
		purple_xfer_set_completed(xfer, TRUE);
	}
	
	//cleanup
	teams_free_xfer(xfer);
	purple_xfer_end(xfer);
}

static void
teams_init_file_download(PurpleXfer *xfer)
{
	TeamsAccount *sa;
	TeamsFileTransfer *swft;
	const gchar *view_location;
	gint64 content_full_length;
	PurpleHttpRequest *request;
	
	swft = purple_xfer_get_protocol_data(xfer);
	sa = swft->sa;
	
	view_location = json_object_get_string_member(swft->info, "view_location");
	content_full_length = json_object_get_int_member(swft->info, "content_full_length");
	
	purple_xfer_start(xfer, -1, NULL, 0);
	
	request = purple_http_request_new(view_location);
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	purple_http_request_header_set_printf(request, "Cookie", "skypetoken_asm=%s", sa->skype_token);
	purple_http_request_header_set(request, "Accept", "*/*");
	purple_http_request_set_max_len(request, content_full_length);
	purple_http_request(sa->pc, request, teams_got_file, swft);
	purple_http_request_unref(request);
}

static void
teams_got_file_info(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	JsonObject *obj;
	PurpleXfer *xfer;
	TeamsFileTransfer *swft = user_data;
	TeamsAccount *sa = swft->sa;
	const gchar *data;
	gsize len;
	
	data = purple_http_response_get_data(response, &len);
	obj = json_decode_object(data, len);

	if (obj == NULL) {
		g_free(swft->url);
		g_free(swft->from);
		g_free(swft);
		return;
	}
	
	/* 
	{
		"content_length": 40708,
		"content_full_length": 40708,
		"view_length": 40708,
		"content_state": "ready",
		"view_state": "ready",
		"view_location": "uri/views/original",
		"status_location": "uri/views/original/status",
		"scan": {
			"status": "passed"
		},
		"original_filename": "filename"
	} */
	purple_debug_info("teams", "File info: %s\n", data);
	
	if (!json_object_has_member(obj, "content_state") || !purple_strequal(json_object_get_string_member(obj, "content_state"), "ready")) {
		teams_present_uri_as_filetransfer(sa, json_object_get_string_member(obj, "status_location"), swft->from);
		g_free(swft->url);
		g_free(swft->from);
		g_free(swft);
		json_object_unref(obj);
		return;
	}
	
	swft->info = obj;
	
	xfer = purple_xfer_new(sa->account, PURPLE_XFER_TYPE_RECEIVE, swft->from);
	purple_xfer_set_size(xfer, json_object_get_int_member(obj, "content_full_length"));
	purple_xfer_set_filename(xfer, json_object_get_string_member(obj, "original_filename"));
	purple_xfer_set_init_fnc(xfer, teams_init_file_download);
	purple_xfer_set_cancel_recv_fnc(xfer, teams_free_xfer);
	
	swft->xfer = xfer;
	purple_xfer_set_protocol_data(xfer, swft);
	
	purple_xfer_request(xfer);
}

void
teams_present_uri_as_filetransfer(TeamsAccount *sa, const gchar *uri, const gchar *from)
{
	TeamsFileTransfer *swft;
	PurpleHttpRequest *request;
	
	swft = g_new0(TeamsFileTransfer, 1);
	swft->sa = sa;
	swft->url = g_strdup(uri);
	swft->from = g_strdup(from);
	
	request = purple_http_request_new(uri);
	if (!g_str_has_suffix(uri, "/views/original/status")) {
		purple_http_request_set_url_printf(request, "%s%s", uri, "/views/original/status");
	}
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	purple_http_request_header_set_printf(request, "Cookie", "skypetoken_asm=%s", sa->skype_token);
	purple_http_request_header_set(request, "Accept", "*/*");
	purple_http_request(sa->pc, request, teams_got_file_info, swft);
	purple_http_request_unref(request);
}

static void
got_file_send_progress(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	PurpleXfer *xfer = swft->xfer;
	TeamsAccount *sa = swft->sa;
	JsonObject *obj;
	const gchar *data;
	gsize len;
	
	data = purple_http_response_get_data(response, &len);
	obj = json_decode_object(data, len);
	if (obj == NULL) {
		return;
	}

	//{"content_length":0,"content_full_length":0,"view_length":0,"content_state":"no content","view_state":"none","view_location":"https://nus1-api.asm.skype.com/v1/objects/0-cus-d1-61121cfae8cf601944627a66afdb77ad/views/original","status_location":"https://nus1-api.asm.skype.com/v1/objects/0-cus-d1-61121cfae8cf601944627a66afdb77ad/views/original/status"}
	
	if (json_object_has_member(obj, "status_location")) {
		g_free(swft->url);
		swft->url = g_strdup(json_object_get_string_member(obj, "status_location"));
	}
	
	if (json_object_has_member(obj, "content_state") && purple_strequal(json_object_get_string_member(obj, "content_state"), "ready")) {
		PurpleXmlNode *uriobject = purple_xmlnode_new("URIObject");
		PurpleXmlNode *title = purple_xmlnode_new_child(uriobject, "Title");
		PurpleXmlNode *description = purple_xmlnode_new_child(uriobject, "Description");
		PurpleXmlNode *anchor = purple_xmlnode_new_child(uriobject, "a");
		PurpleXmlNode *originalname = purple_xmlnode_new_child(uriobject, "OriginalName");
		PurpleXmlNode *filesize = purple_xmlnode_new_child(uriobject, "FileSize");
		gchar *message, *temp;
		//We finally did it!
		// May the peasants rejoice
		purple_xfer_set_completed(xfer, TRUE);
		
		// Don't forget to let the other end know about it
		
		purple_xmlnode_set_attrib(uriobject, "type", "File.1");
		temp = g_strconcat("https://" TEAMS_XFER_HOST "/v1/objects/", purple_url_encode(swft->id), NULL);
		purple_xmlnode_set_attrib(uriobject, "uri", temp);
		g_free(temp);
		temp = g_strconcat("https://" TEAMS_XFER_HOST "/v1/objects/", purple_url_encode(swft->id), "/views/thumbnail", NULL);
		purple_xmlnode_set_attrib(uriobject, "url_thumbnail", temp);
		g_free(temp);
		purple_xmlnode_insert_data(title, purple_xfer_get_filename(xfer), -1);
		purple_xmlnode_insert_data(description, "Description: ", -1);
		temp = g_strconcat("https://login.skype.com/login/sso?go=webclient.xmm&docid=", purple_url_encode(swft->id), NULL);
		purple_xmlnode_set_attrib(anchor, "href", temp);
		purple_xmlnode_insert_data(anchor, temp, -1);
		g_free(temp);
		purple_xmlnode_set_attrib(originalname, "v", purple_xfer_get_filename(xfer));
		temp = g_strdup_printf("%" G_GSIZE_FORMAT, (gsize) purple_xfer_get_size(xfer));
		purple_xmlnode_set_attrib(filesize, "v", temp);
		g_free(temp);
		
		temp = purple_xmlnode_to_str(uriobject, NULL);
		message = purple_strreplace(temp, "'", "\"");
		g_free(temp);
#if PURPLE_VERSION_CHECK(3, 0, 0)
		PurpleMessage *msg = purple_message_new_outgoing(swft->from, message, PURPLE_MESSAGE_SEND);
		teams_send_im(sa->pc, msg);
		purple_message_destroy(msg);
#else
		teams_send_im(sa->pc, swft->from, message, PURPLE_MESSAGE_SEND);
#endif
		g_free(message);
		
		teams_free_xfer(xfer);
		purple_xfer_unref(xfer);
		
		purple_xmlnode_free(uriobject);
	}
	
	json_object_unref(obj);
	
	// probably good
}

static gboolean
poll_file_send_progress(gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	TeamsAccount *sa = swft->sa;
	PurpleHttpRequest *request;
	
	request = purple_http_request_new(swft->url);
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	purple_http_request_header_set_printf(request, "Cookie", "skypetoken_asm=%s", sa->skype_token);
	purple_http_request_header_set(request, "Accept", "*/*");
	purple_http_request(sa->pc, request, got_file_send_progress, swft);
	purple_http_request_unref(request);
	
	return FALSE;
}

static void
teams_xfer_send_contents_reader(PurpleHttpConnection *con, gchar *buf, size_t offset, size_t len, gpointer user_data, PurpleHttpContentReaderCb cb)
{
	TeamsFileTransfer *swft = user_data;
	PurpleXfer *xfer = swft->xfer;
	gsize read;
	
	purple_debug_info("teams", "Asked %" G_GSIZE_FORMAT " bytes from offset %" G_GSIZE_FORMAT "\n", len, offset);
	purple_xfer_set_bytes_sent(xfer, offset);
	read = purple_xfer_read_file(xfer, (guchar *)buf, len);
	purple_debug_info("teams", "Read %" G_GSIZE_FORMAT " bytes\n", read);
	
	cb(con, TRUE, read != len, read);
}

static void
teams_xfer_send_done(PurpleHttpConnection *conn, PurpleHttpResponse *resp, gpointer user_data)
{
	gsize len;
	const gchar *data = purple_http_response_get_data(resp, &len);
	const gchar *error = purple_http_response_get_error(resp);
	int code = purple_http_response_get_code(resp);
	TeamsFileTransfer *swft = user_data;
	purple_debug_info("teams", "Finished [%d]: %s\n", code, error);
	purple_debug_info("teams", "Server message: %s\n", data);

	if (swft->is_image && !purple_http_response_is_successful(resp)) {
		// the upload failed: there is nothing for the recipient to fetch, so don't send the
		// picture. purple_xfer_cancel_local() frees swft through the cancel_send callback
		// (teams_free_xfer); then drop our reference as the success path below does.
		PurpleXfer *xfer = swft->xfer;
		purple_xfer_error(purple_xfer_get_xfer_type(xfer), swft->sa->account, swft->from,
			error ? error : _("Failed to upload the image"));
		purple_xfer_cancel_local(xfer);
		purple_xfer_unref(xfer);
		return;
	}

	if (swft->is_image) {
		// the image content is uploaded -> send it as an inline AMSImage <img> now, exactly like
		// the paste-an-image path (teams_conversation_send_image_part2_cb) -- no status poll. The
		// recipient fetches /views/imgo and renders it inline (a File.1 URIObject shows "Unsupported
		// Content" instead). teams_send_message tags a non-<URIObject> body as RichText/Html.
		TeamsAccount *sa = swft->sa;
		PurpleXfer *xfer = swft->xfer;
		gchar *image_url = g_strdup_printf("https://%s/v1/objects/%s/views/imgo", TEAMS_XFER_HOST, purple_url_encode(swft->id));
		gchar *html = g_strdup_printf(
			"<p><img itemscope=\"image\" style=\"vertical-align:bottom\" src=\"%s\" alt=\"image\" "
			"itemtype=\"http://schema.skype.com/AMSImage\" height=\"250\" id=\"%s\" itemid=\"%s\" "
			"href=\"%s\" target-src=\"%s\"></p>",
			image_url, swft->id, swft->id, image_url, image_url);
		purple_xfer_set_completed(xfer, TRUE);
#if PURPLE_VERSION_CHECK(3, 0, 0)
		PurpleMessage *m = purple_message_new_outgoing(swft->from, html, PURPLE_MESSAGE_SEND);
		teams_send_im(sa->pc, m);
		purple_message_destroy(m);
#else
		teams_send_im(sa->pc, swft->from, html, PURPLE_MESSAGE_SEND);
#endif
		g_free(html);
		g_free(image_url);
		teams_free_xfer(xfer);
		purple_xfer_unref(xfer);
		return;
	}

	g_timeout_add_seconds(1, poll_file_send_progress, user_data);
}

static void
teams_xfer_send_watcher(PurpleHttpConnection *http_conn, gboolean state, int processed, int total, gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	PurpleXfer *xfer = swft->xfer;
	if (!state) purple_xfer_update_progress(xfer);
}

static void
teams_xfer_send_begin(gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	PurpleXfer *xfer = swft->xfer;
	TeamsAccount *sa = swft->sa;
	PurpleHttpConnection *http_conn;

	PurpleHttpRequest *request = purple_http_request_new("");
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	// images upload to the image content view (imgpsh) as octet-stream; generic files to the
	// original view as multipart/form-data (the recipient renders the former inline, see is_image).
	purple_http_request_set_url_printf(request, "https://%s/v1/objects/%s/content/%s", TEAMS_XFER_HOST, purple_url_encode(swft->id), swft->is_image ? "imgpsh" : "original");
	purple_http_request_set_method(request, "PUT");
	purple_http_request_header_set(request, "Host", TEAMS_XFER_HOST);
	purple_http_request_header_set(request, "Content-Type", swft->is_image ? "application/octet-stream" : "multipart/form-data");
	purple_http_request_header_set_printf(request, "Content-Length", "%" G_GSIZE_FORMAT, (gsize) purple_xfer_get_size(xfer));
	purple_http_request_header_set_printf(request, "Authorization", "skype_token %s", sa->skype_token);
	purple_http_request_set_contents_reader(request, teams_xfer_send_contents_reader, purple_xfer_get_size(xfer), user_data);
	purple_http_request_set_http11(request, TRUE);
	purple_xfer_start(xfer, -1, NULL, 0);
	http_conn = purple_http_request(sa->pc, request, teams_xfer_send_done, user_data);
	purple_http_conn_set_progress_watcher(http_conn, teams_xfer_send_watcher, user_data, 1);

	purple_http_request_unref(request);
}

static void
teams_got_object_for_file(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	PurpleXfer *xfer = swft->xfer;
	JsonObject *obj;
	const gchar *data;
	gsize len;
	
	data = purple_http_response_get_data(response, &len);
	obj = json_decode_object(data, len);

	//Get back {"id": "0-cus-d3-deadbeefdeadbeef012345678"}
	if (obj == NULL || !json_object_has_member(obj, "id")) {
		// swft is still the xfer's protocol data, and purple_xfer_cancel_local() fires the
		// cancel_send_fnc (teams_free_xfer), which frees swft->from + swft a SECOND time -> a
		// double-free that aborts the whole libpurple process whenever a Teams image/file object-creation
		// POST comes back without an id. NULL the protocol data first so teams_free_xfer's
		// g_return_if_fail(swft != NULL) bails instead of re-freeing what we free here.
		g_free(swft->from);
		g_free(swft);
		purple_xfer_set_protocol_data(xfer, NULL);
		purple_xfer_cancel_local(xfer);
		if (obj != NULL) {
			json_object_unref(obj);
		}
		return;
	}
	
	swft->id = g_strdup(json_object_get_string_member(obj, "id"));
	swft->url = g_strconcat("https://" TEAMS_XFER_HOST "/v1/objects/", purple_url_encode(swft->id), "/views/original/status", NULL);
	
	json_object_unref(obj);
	
	//Send the data
	
	//can't use fetch_url_request because it doesn't handle binary data
	teams_xfer_send_begin(user_data);
	
}

#ifndef ENABLE_TEAMS_PERSONAL
/* Files other than pictures go through OneDrive, as Teams sends them (see teams_onedrive.h):
 *   1. find the chat files folder at the top of the OneDrive, or make it;
 *   2. upload the file there, in one request up to 4 MB, else in an upload session in chunks;
 *   3. read the item's SharePoint ids, let the people in the chat read it (invite), read the
 *      drive's address for its site;
 *   4. send a message whose properties.files holds the entry for it. */

static void teams_onedrive_upload(TeamsFileTransfer *swft);

/* Whom a file sent to who is shared with: the other person, or ourselves in Notes. */
static const gchar *
teams_onedrive_member(TeamsAccount *sa, const gchar *who)
{
	if (teams_is_user_self(sa, who) || purple_strequal(who, "48:notes")) {
		return sa->username;
	}
	return who;
}

static void teams_onedrive_send_chunk(TeamsFileTransfer *swft);
static void teams_onedrive_send(TeamsFileTransfer *swft);

static void
teams_onedrive_fail(TeamsFileTransfer *swft, const gchar *what, PurpleHttpResponse *resp)
{
	PurpleXfer *xfer = swft->xfer;
	gchar *message;
	const gchar *detail = NULL;
	JsonObject *obj = NULL;

	if (resp != NULL) {
		gsize len;
		const gchar *data = purple_http_response_get_data(resp, &len);
		obj = json_decode_object(data, len);
		if (obj != NULL && json_object_has_member(obj, "error")) {
			JsonObject *error = json_object_get_object_member(obj, "error");
			if (error != NULL && json_object_has_member(error, "message")) {
				detail = json_object_get_string_member(error, "message");
			}
		}
		if (detail == NULL) {
			detail = purple_http_response_get_error(resp);
		}
	}
	if (detail != NULL && *detail) {
		message = g_strdup_printf("%s: %s", what, detail);
	} else if (resp != NULL) {
		message = g_strdup_printf("%s: HTTP %d", what, purple_http_response_get_code(resp));
	} else {
		message = g_strdup(what);
	}
	if (obj != NULL) {
		json_object_unref(obj);
	}

	purple_debug_error("teams", "Sending %s through OneDrive: %s\n", purple_xfer_get_filename(xfer), message);
	purple_xfer_error(purple_xfer_get_xfer_type(xfer), swft->sa->account, swft->from, message);
	g_free(message);
	// frees swft through the cancel_send callback (teams_free_xfer); then drop the reference
	// teams_xfer_send_init took, as the other ends of a transfer do
	purple_xfer_cancel_local(xfer);
	purple_xfer_unref(xfer);
}

/* The start of each OneDrive callback: the JSON of a successful answer (unref it), or NULL when
 * the transfer was cancelled or has just been failed with what. */
static JsonObject *
teams_onedrive_answer(TeamsFileTransfer *swft, PurpleHttpResponse *resp, const gchar *what)
{
	const gchar *data;
	gsize len;
	JsonObject *obj;

	swft->conn = NULL;
	if (swft->cancelled) {
		return NULL;
	}
	if (!purple_http_response_is_successful(resp)) {
		teams_onedrive_fail(swft, what, resp);
		return NULL;
	}
	data = purple_http_response_get_data(resp, &len);
	obj = json_decode_object(data, len);
	if (obj == NULL) {
		teams_onedrive_fail(swft, what, resp);
	}
	return obj;
}

/* Starts request for swft. The HTTP code may run the callback before it returns (an address it
 * can't use), and the callback may end the transfer: only a transfer still going keeps conn. */
static void
teams_onedrive_start(TeamsFileTransfer *swft, PurpleHttpRequest *request, PurpleHttpCallback callback)
{
	PurpleXfer *xfer = swft->xfer;
	PurpleHttpConnection *conn;

	purple_xfer_ref(xfer);
	conn = purple_http_request(swft->sa->pc, request, callback, swft);
	if (purple_xfer_get_protocol_data(xfer) == swft && !swft->cancelled && purple_http_conn_is_running(conn)) {
		swft->conn = conn;
	}
	purple_xfer_unref(xfer);
	purple_http_request_unref(request);
}

/* Whether url is one the Graph token may go to: an https address on Graph itself. */
static gboolean
teams_onedrive_is_graph_url(const gchar *url)
{
	return url != NULL && g_str_has_prefix(url, TEAMS_GRAPH_URL "/");
}

/* Whether url is an https address with a host (an upload session's). */
static gboolean
teams_onedrive_is_https_url(const gchar *url)
{
	return url != NULL && g_str_has_prefix(url, "https://") && url[8] != '\0' && url[8] != '/';
}

static void
teams_onedrive_request_prefer(TeamsFileTransfer *swft, const gchar *method, const gchar *url, JsonObject *body, const gchar *prefer, PurpleHttpCallback callback)
{
	TeamsAccount *sa = swft->sa;
	PurpleHttpRequest *request;

	if (!teams_onedrive_is_graph_url(url)) {
		teams_onedrive_fail(swft, _("Failed to read your OneDrive"), NULL);
		return;
	}
	request = purple_http_request_new(url);
	purple_http_request_set_method(request, method);
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	// the token goes to Graph only, not where a redirect points
	purple_http_request_set_max_redirects(request, 0);
	purple_http_request_header_set_printf(request, "Authorization", "Bearer %s", sa->graph_access_token);
	purple_http_request_header_set(request, "Accept", "application/json");
	if (prefer != NULL) {
		purple_http_request_header_set(request, "Prefer", prefer);
	}
	if (body != NULL) {
		gchar *post = teams_jsonobj_to_string(body);
		purple_http_request_header_set(request, "Content-Type", "application/json");
		purple_http_request_set_contents(request, post, -1);
		g_free(post);
	}
	teams_onedrive_start(swft, request, callback);
}

static void
teams_onedrive_request(TeamsFileTransfer *swft, const gchar *method, const gchar *url, JsonObject *body, PurpleHttpCallback callback)
{
	teams_onedrive_request_prefer(swft, method, url, body, NULL, callback);
}

static const gchar *
teams_onedrive_string(JsonObject *obj, const gchar *name)
{
	if (obj == NULL || !json_object_has_member(obj, name)) {
		return NULL;
	}
	return json_object_get_string_member(obj, name);
}

static void
teams_onedrive_got_drive(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	PurpleXfer *xfer = swft->xfer;
	JsonObject *drive = teams_onedrive_answer(swft, response, _("Failed to share the file"));
	JsonObject *entry;
	JsonArray *files;
	gchar *site, *files_str;

	if (drive == NULL) {
		return;
	}
	site = teams_onedrive_site_url(teams_onedrive_string(drive, "webUrl"));
	entry = teams_onedrive_file_entry(swft->item, swft->link, site);
	files = json_array_new();
	json_array_add_object_element(files, entry);
	files_str = teams_jsonarr_to_string(files);

	if (teams_send_im_files(swft->sa, swft->from, files_str)) {
		purple_xfer_set_bytes_sent(xfer, purple_xfer_get_size(xfer));
		purple_xfer_set_completed(xfer, TRUE);
		teams_free_xfer(xfer);
		purple_xfer_unref(xfer);
	} else {
		teams_onedrive_fail(swft, _("There is no chat with this person yet: send them a message first"), NULL);
	}

	g_free(files_str);
	json_array_unref(files);
	g_free(site);
	json_object_unref(drive);
}

static void
teams_onedrive_shared(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	JsonObject *answer = teams_onedrive_answer(swft, response, _("Failed to share the file"));

	if (answer == NULL) {
		return;
	}
	swft->link = teams_onedrive_invite_permission(answer);
	json_object_unref(answer);
	if (swft->link == NULL) {
		teams_onedrive_fail(swft, _("Failed to share the file"), response);
		return;
	}
	teams_onedrive_request(swft, "GET", TEAMS_GRAPH_URL "/me/drive?$select=webUrl", NULL, teams_onedrive_got_drive);
}

static void
teams_onedrive_got_item(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	JsonObject *item = teams_onedrive_answer(swft, response, _("Failed to share the file"));
	JsonObject *body;
	gchar *url;
	const gchar *member;

	if (item == NULL) {
		return;
	}
	if (swft->item != NULL) {
		json_object_unref(swft->item);
	}
	swft->item = item;

	/* the people in the chat can read it, and nobody else: what Teams does, with a "specific
	 * people" link for the message. In Notes that is ourselves (we get the link all the same). */
	member = teams_onedrive_member(swft->sa, swft->from);
	body = teams_onedrive_invite_body(teams_onedrive_object_id(member));
	url = g_strdup_printf(TEAMS_GRAPH_URL "/me/drive/items/%s/invite", purple_url_encode(teams_onedrive_string(item, "id")));
	teams_onedrive_request_prefer(swft, "POST", url, body, "getDefaultLink", teams_onedrive_shared);
	g_free(url);
	json_object_unref(body);
}

/* The upload is done: item is the new driveItem. */
static void
teams_onedrive_uploaded(TeamsFileTransfer *swft, JsonObject *item)
{
	const gchar *id = teams_onedrive_string(item, "id");
	gchar *url;

	if (swft->fp != NULL) {
		fclose(swft->fp);
		swft->fp = NULL;
	}
	if (id == NULL) {
		json_object_unref(item);
		teams_onedrive_fail(swft, _("Failed to upload the file"), NULL);
		return;
	}
	purple_xfer_set_bytes_sent(swft->xfer, purple_xfer_get_size(swft->xfer));
	purple_xfer_update_progress(swft->xfer);
	url = g_strdup_printf(TEAMS_GRAPH_URL "/me/drive/items/%s?$select=id,name,webUrl,sharepointIds", purple_url_encode(id));
	json_object_unref(item);
	teams_onedrive_request(swft, "GET", url, NULL, teams_onedrive_got_item);
	g_free(url);
}

/* Gives the HTTP request the bytes of the part being uploaded, read from where they are in the
 * file (so a request the HTTP code retries reads them again). */
static void
teams_onedrive_read(PurpleHttpConnection *con, gchar *buf, size_t offset, size_t len, gpointer user_data, PurpleHttpContentReaderCb cb)
{
	TeamsFileTransfer *swft = user_data;
	goffset left = (goffset) swft->chunk_len - (goffset) offset;
	size_t want = left < (goffset) len ? (size_t) MAX(left, 0) : len;
	size_t got = 0;

	if (want > 0 && teams_fseek(swft->fp, swft->chunk_start + (goffset) offset) == 0) {
		got = fread(buf, 1, want, swft->fp);
	}
	purple_xfer_set_bytes_sent(swft->xfer, swft->chunk_start + offset + got);
	purple_xfer_update_progress(swft->xfer);
	cb(con, got == want, offset + got >= swft->chunk_len, got);
}

/* Sends file[start .. start+len) to url with method; callback gets the answer. */
static void
teams_onedrive_put(TeamsFileTransfer *swft, const gchar *url, goffset start, gsize len, gboolean authorize, PurpleHttpCallback callback)
{
	TeamsAccount *sa = swft->sa;
	PurpleHttpRequest *request;
	goffset total = purple_xfer_get_size(swft->xfer);

	if (authorize ? !teams_onedrive_is_graph_url(url) : !teams_onedrive_is_https_url(url)) {
		teams_onedrive_fail(swft, _("Failed to upload the file"), NULL);
		return;
	}
	request = purple_http_request_new(url);
	swft->chunk_start = start;
	swft->chunk_len = len;
	purple_http_request_set_method(request, "PUT");
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	purple_http_request_set_timeout(request, 600);
	purple_http_request_set_max_redirects(request, 0);
	if (authorize) {
		purple_http_request_header_set_printf(request, "Authorization", "Bearer %s", sa->graph_access_token);
	} else {
		// an upload session's address carries its own authorization
		purple_http_request_header_set_printf(request, "Content-Range", "bytes %" G_GINT64_FORMAT "-%" G_GINT64_FORMAT "/%" G_GINT64_FORMAT,
			(gint64) start, (gint64) (start + len - 1), (gint64) total);
	}
	purple_http_request_header_set(request, "Content-Type", "application/octet-stream");
	purple_http_request_header_set_printf(request, "Content-Length", "%" G_GSIZE_FORMAT, len);
	purple_http_request_set_contents_reader(request, teams_onedrive_read, len, swft);
	purple_http_request_set_http11(request, TRUE);
	teams_onedrive_start(swft, request, callback);
}

static void
teams_onedrive_put_done(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	JsonObject *item = teams_onedrive_answer(swft, response, _("Failed to upload the file"));

	if (item != NULL) {
		teams_onedrive_uploaded(swft, item);
	}
}

/* The upload session says which bytes it still wants: go on from the first. */
static void
teams_onedrive_got_status(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	JsonObject *status = teams_onedrive_answer(swft, response, _("Failed to upload the file"));
	JsonArray *ranges;
	const gchar *range = NULL;
	gchar *end = NULL;
	gint64 next;

	if (status == NULL) {
		return;
	}
	ranges = json_object_has_member(status, "nextExpectedRanges") ? json_object_get_array_member(status, "nextExpectedRanges") : NULL;
	if (ranges != NULL && json_array_get_length(ranges) > 0) {
		range = json_array_get_string_element(ranges, 0);
	}
	next = range ? g_ascii_strtoll(range, &end, 10) : -1;
	json_object_unref(status);
	if (end == range || next < 0 || next >= (gint64) purple_xfer_get_size(swft->xfer)) {
		teams_onedrive_fail(swft, _("Failed to upload the file"), NULL);
		return;
	}
	purple_debug_info("teams", "Upload session wants bytes from %" G_GINT64_FORMAT " on\n", next);
	swft->chunk_start = (goffset) next;
	teams_onedrive_send_chunk(swft);
}

static void
teams_onedrive_chunk_done(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	JsonObject *answer;
	goffset next;

	if (!swft->cancelled && purple_http_response_get_code(response) == 416 && swft->resumes < 3) {
		/* the part was stored already (a request the HTTP code sent again after a lost
		 * answer): the session says where to go on */
		PurpleHttpRequest *request = purple_http_request_new(swft->upload_url);
		swft->conn = NULL;
		swft->resumes++;
		purple_http_request_set_keepalive_pool(request, swft->sa->keepalive_pool);
		purple_http_request_set_max_redirects(request, 0);
		purple_http_request_header_set(request, "Accept", "application/json");
		teams_onedrive_start(swft, request, teams_onedrive_got_status);
		return;
	}
	answer = teams_onedrive_answer(swft, response, _("Failed to upload the file"));
	if (answer == NULL) {
		return;
	}
	next = swft->chunk_start + swft->chunk_len;
	if (next >= (goffset) purple_xfer_get_size(swft->xfer)) {
		// the last part's answer is the driveItem
		teams_onedrive_uploaded(swft, answer);
		return;
	}
	json_object_unref(answer);
	swft->chunk_start = next;
	teams_onedrive_send_chunk(swft);
}

static void
teams_onedrive_send_chunk(TeamsFileTransfer *swft)
{
	goffset total = purple_xfer_get_size(swft->xfer);
	gsize len = (gsize) MIN((goffset) TEAMS_ONEDRIVE_CHUNK, total - swft->chunk_start);

	teams_onedrive_put(swft, swft->upload_url, swft->chunk_start, len, FALSE, teams_onedrive_chunk_done);
}

static void
teams_onedrive_got_session(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	JsonObject *session = teams_onedrive_answer(swft, response, _("Failed to upload the file"));
	const gchar *upload_url;

	if (session == NULL) {
		return;
	}
	upload_url = teams_onedrive_string(session, "uploadUrl");
	if (!teams_onedrive_is_https_url(upload_url)) {
		json_object_unref(session);
		teams_onedrive_fail(swft, _("Failed to upload the file"), response);
		return;
	}
	swft->upload_url = g_strdup(upload_url);
	json_object_unref(session);
	swft->chunk_start = 0;
	teams_onedrive_send_chunk(swft);
}

static void
teams_onedrive_upload(TeamsFileTransfer *swft)
{
	PurpleXfer *xfer = swft->xfer;
	goffset size = purple_xfer_get_size(xfer);
	gchar *folder = g_strdup(purple_url_encode(swft->folder));
	gchar *name = g_strdup(purple_url_encode(purple_xfer_get_filename(xfer)));
	gchar *path = g_strdup_printf(TEAMS_GRAPH_URL "/me/drive/items/%s:/%s:", folder, name);

	swft->fp = g_fopen(purple_xfer_get_local_filename(xfer), "rb");
	if (swft->fp == NULL) {
		teams_onedrive_fail(swft, _("Failed to read the file"), NULL);
	} else {
		purple_xfer_start(xfer, -1, NULL, 0);
		if (size <= TEAMS_ONEDRIVE_SIMPLE_MAX) {
			// a name in use gets a number, as when Teams sends it
			gchar *url = g_strconcat(path, "/content?%40microsoft.graph.conflictBehavior=rename", NULL);
			teams_onedrive_put(swft, url, 0, (gsize) size, TRUE, teams_onedrive_put_done);
			g_free(url);
		} else {
			JsonObject *body = json_object_new();
			JsonObject *item = json_object_new();
			gchar *url = g_strconcat(path, "/createUploadSession", NULL);
			json_object_set_string_member(item, "@microsoft.graph.conflictBehavior", "rename");
			json_object_set_object_member(body, "item", item);
			teams_onedrive_request(swft, "POST", url, body, teams_onedrive_got_session);
			json_object_unref(body);
			g_free(url);
		}
	}
	g_free(path);
	g_free(name);
	g_free(folder);
}

static void
teams_onedrive_made_folder(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	JsonObject *folder;

	if (!swft->cancelled && purple_http_response_get_code(response) == 409 && !swft->folder_retried) {
		// another transfer made it first: find it, as the first time
		swft->conn = NULL;
		swft->folder_retried = TRUE;
		teams_onedrive_send(swft);
		return;
	}
	folder = teams_onedrive_answer(swft, response, _("Failed to make the chat files folder"));
	if (folder == NULL) {
		return;
	}
	swft->folder = g_strdup(teams_onedrive_string(folder, "id"));
	json_object_unref(folder);
	if (swft->folder == NULL) {
		teams_onedrive_fail(swft, _("Failed to make the chat files folder"), response);
		return;
	}
	teams_onedrive_upload(swft);
}

static void
teams_onedrive_got_children(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsFileTransfer *swft = user_data;
	JsonObject *page = teams_onedrive_answer(swft, response, _("Failed to read your OneDrive"));
	JsonArray *children;
	guint i, len;
	const gchar *next;

	if (page == NULL) {
		return;
	}
	children = json_object_has_member(page, "value") ? json_object_get_array_member(page, "value") : NULL;
	len = children ? json_array_get_length(children) : 0;
	for (i = 0; i < len; i++) {
		JsonObject *child = json_array_get_object_element(children, i);
		if (child != NULL && json_object_has_member(child, "folder") &&
		    teams_onedrive_is_chat_folder(teams_onedrive_string(child, "name"))) {
			swft->folder = g_strdup(teams_onedrive_string(child, "id"));
			break;
		}
	}

	next = teams_onedrive_string(page, "@odata.nextLink");
	if (swft->folder != NULL) {
		teams_onedrive_upload(swft);
	} else if (next != NULL) {
		teams_onedrive_request(swft, "GET", next, NULL, teams_onedrive_got_children);
	} else {
		// Teams makes it on the first file sent: so do we
		JsonObject *body = json_object_new();
		json_object_set_string_member(body, "name", TEAMS_ONEDRIVE_CHAT_FOLDER);
		json_object_set_object_member(body, "folder", json_object_new());
		json_object_set_string_member(body, "@microsoft.graph.conflictBehavior", "fail");
		teams_onedrive_request(swft, "POST", TEAMS_GRAPH_URL "/me/drive/root/children", body, teams_onedrive_made_folder);
		json_object_unref(body);
	}
	json_object_unref(page);
}

static void
teams_onedrive_send(TeamsFileTransfer *swft)
{
	teams_onedrive_request(swft, "GET", TEAMS_GRAPH_URL "/me/drive/root/children?$select=id,name,folder&$top=200", NULL, teams_onedrive_got_children);
}
#endif // !ENABLE_TEAMS_PERSONAL

static void
teams_xfer_send_init(PurpleXfer *xfer)
{
	PurpleConnection *pc = purple_account_get_connection(purple_xfer_get_account(xfer));
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	gchar *basename = g_path_get_basename(purple_xfer_get_local_filename(xfer));
	gchar *id, *post;
	TeamsFileTransfer *swft = purple_xfer_get_protocol_data(xfer);
	JsonObject *obj = json_object_new();
	JsonObject *permissions = json_object_new();
	JsonArray *userpermissions = json_array_new();
	PurpleHttpRequest *request;
	
	purple_xfer_set_filename(xfer, basename);
	purple_xfer_ref(xfer);

	// an image must be created as a "pish/image" (Inline) object so it gets the /views/imgo image
	// view and can be sent as an inline AMSImage <img> (which the recipient renders). A generic
	// "sharing/file" object goes as a File.1 URIObject that modern Teams shows as "Unsupported Content".
	{
		const gchar *dot = strrchr(basename, '.');
		swft->is_image = dot != NULL && (
			g_ascii_strcasecmp(dot, ".png")  == 0 || g_ascii_strcasecmp(dot, ".jpg") == 0 ||
			g_ascii_strcasecmp(dot, ".jpeg") == 0 || g_ascii_strcasecmp(dot, ".gif") == 0 ||
			g_ascii_strcasecmp(dot, ".webp") == 0 || g_ascii_strcasecmp(dot, ".bmp") == 0);
	}

#ifndef ENABLE_TEAMS_PERSONAL
	// other files go to OneDrive and into the message's properties.files, as Teams sends them
	// (a File.1 URIObject shows as "Unsupported Content", issue #80). Without a Graph token,
	// to someone there is no chat with yet (the old way starts one), or to someone without a work
	// account id to share with, the old way below.
	if (!swft->is_image && sa->graph_access_token != NULL && teams_im_conversation(sa, swft->from) != NULL &&
	    teams_onedrive_object_id(teams_onedrive_member(sa, swft->from)) != NULL) {
		json_array_unref(userpermissions);
		json_object_unref(permissions);
		json_object_unref(obj);
		g_free(basename);
		teams_onedrive_send(swft);
		return;
	}
#endif

	json_object_set_string_member(obj, "type", swft->is_image ? "pish/image" : "sharing/file");
	json_object_set_string_member(obj, "filename", basename);
	if (swft->is_image) {
		json_object_set_string_member(obj, "sharingMode", "Inline");
	}
	
	id = g_strconcat(teams_user_url_prefix(swft->from), swft->from, NULL);
	json_array_add_string_element(userpermissions, "read");
	json_object_set_array_member(permissions, id, userpermissions);
	json_object_set_object_member(obj, "permissions", permissions);
	
	post = teams_jsonobj_to_string(obj);
	//POST to api.asm.skype.com  /v1/objects
	//{"type":"sharing/file","permissions":{"8:eionrobb":["read"]},"filename":"GiantLobsterMoose.txt"}
	
	request = purple_http_request_new("https://" TEAMS_XFER_HOST "/v1/objects");
	purple_http_request_set_method(request, "POST");
	purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	purple_http_request_header_set_printf(request, "Authorization", "skype_token %s", sa->skype_token); //slightly different to normal!
	purple_http_request_header_set(request, "Content-Type", "application/json");
	purple_http_request_header_set(request, "X-Client-Version", TEAMS_CLIENTINFO_VERSION);
	purple_http_request_set_contents(request, post, -1);
	purple_http_request(sa->pc, request, teams_got_object_for_file, swft);
	purple_http_request_unref(request);
	
	g_free(post);
	json_object_unref(obj);
	g_free(id);
	g_free(basename);
}

PurpleXfer *
teams_new_xfer(
#if PURPLE_VERSION_CHECK(3, 0, 0)
PurpleProtocolXfer *prplxfer, 
#endif
PurpleConnection *pc, const char *who)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	PurpleXfer *xfer;
	TeamsFileTransfer *swft;
	
	xfer = purple_xfer_new(sa->account, PURPLE_XFER_TYPE_SEND, who);
	
	swft = g_new0(TeamsFileTransfer, 1);
	swft->sa = sa;
	swft->from = g_strdup(who);
	swft->xfer = xfer;
	purple_xfer_set_protocol_data(xfer, swft);
	
	purple_xfer_set_init_fnc(xfer, teams_xfer_send_init);
	//purple_xfer_set_write_fnc(xfer, teams_xfer_send_write);
	//purple_xfer_set_end_fnc(xfer, teams_xfer_send_end);
	purple_xfer_set_request_denied_fnc(xfer, teams_free_xfer);
	purple_xfer_set_cancel_send_fnc(xfer, teams_free_xfer);
	
	return xfer;
}

void
teams_send_file(
#if PURPLE_VERSION_CHECK(3, 0, 0)
PurpleProtocolXfer *prplxfer, 
#endif
PurpleConnection *pc, const gchar *who, const gchar *filename)
{
	PurpleXfer *xfer = teams_new_xfer(
#if PURPLE_VERSION_CHECK(3, 0, 0)
		prplxfer, 
#endif
		pc, who);
	
	if (filename && *filename)
		purple_xfer_request_accepted(xfer, filename);
	else
		purple_xfer_request(xfer);
}


void
teams_chat_send_file(PurpleConnection *pc, int id, const char *filename)
{
	//TODO
// 	PurpleConversation *conv = purple_find_chat(pc, id);
// 	PurpleXfer *xfer = teams_new_xfer(
// #if PURPLE_VERSION_CHECK(3, 0, 0)
// 		prplxfer, 
// #endif
// 		pc, who);
	
// 	if (filename && *filename)
// 		purple_xfer_request_accepted(xfer, filename);
// 	else
// 		purple_xfer_request(xfer);
}

gboolean
teams_can_receive_file(
#if PURPLE_VERSION_CHECK(3, 0, 0)
PurpleProtocolXfer *prplxfer, 
#endif
PurpleConnection *pc, const gchar *who)
{
	if (!who || g_str_equal(who, purple_account_get_username(purple_connection_get_account(pc))))
		return FALSE;
	
	return TRUE;
}

gboolean
teams_chat_can_receive_file(PurpleConnection *pc, int id)
{
	// Probably?
	//return TRUE;
	// But not until we implement it!
	return FALSE;
}


#ifdef ENABLE_TEAMS_PERSONAL
static void teams_get_skype_contacts_before_login(TeamsAccount *sa);
#endif

static void
teams_got_self_details(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	JsonObject *userobj;
	const gchar *old_alias;
	const gchar *displayname = NULL;
	const gchar *username;
	
	if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT)
		return;
	userobj = json_node_get_object(node);
	
	/* Personal/TFL: only accounts migrated from a classic Skype account carry a
	 * skypeName; personal accounts created later (MSN/Microsoft, post-merger) have
	 * none and expose only primaryMemberName (the MSA MRI, e.g. "live:.cid.<hex>").
	 * The stock code bailed when skypeName was absent, so teams_do_all_the_things()
	 * never ran and login never completed (stayed offline). Fall back to
	 * primaryMemberName when skypeName is absent so those accounts can finish login
	 * and fetch the buddy list. */
	if (json_object_has_member(userobj, "skypeName")) {
		username = json_object_get_string_member(userobj, "skypeName");
	} else if (json_object_has_member(userobj, "primaryMemberName")) {
		username = json_object_get_string_member(userobj, "primaryMemberName");
		purple_debug_info("teams", "No skypeName in self details; using primaryMemberName '%s' as identity\n", username ? username : "(null)");
	} else {
		purple_debug_error("teams", "No skypeName or primaryMemberName in self details\n");
		return;
	}
	g_free(sa->username); sa->username = g_strdup(username);
	purple_connection_set_display_name(sa->pc, sa->username);

	old_alias = purple_account_get_private_alias(sa->account);
	/* Consumer self-details omit userDetails entirely — guard the parse (the stock
	 * json_decode_object(NULL) / has_member(NULL) path would misbehave). */
	if ((!old_alias || !*old_alias) && json_object_has_member(userobj, "userDetails")) {
		JsonObject *userDetails = json_decode_object(json_object_get_string_member(userobj, "userDetails"), -1);

		if (userDetails) {
			if (json_object_has_member(userDetails, "name"))
				displayname = json_object_get_string_member(userDetails, "name");
			if ((!displayname || purple_strequal(displayname, username)) && json_object_has_member(userDetails, "upn"))
				displayname = json_object_get_string_member(userDetails, "upn");

			if (displayname)
				purple_account_set_private_alias(sa->account, displayname);

			json_object_unref(userDetails);
		}
	}
	
	if (json_object_has_member(userobj, "primaryMemberName")) {
		g_free(sa->primary_member_name);
		sa->primary_member_name = g_strdup(json_object_get_string_member(userobj, "primaryMemberName"));
	}
	
	/* Personal/TFL: gate on our own logged_in flag, NOT IS_CONNECTED. The
	 * early-CONNECTED watchdog fix sets the connection CONNECTED during the device-
	 * code wait, so an IS_CONNECTED check here would be true on the first pass and
	 * skip teams_do_all_the_things() -> no friend list. logged_in is only set once
	 * the full setup has actually run (else-branch of teams_do_all_the_things). */
	if (!sa->logged_in) {
#ifdef ENABLE_TEAMS_PERSONAL
		/* Personal/TFL: load the Skype buddy roster into libpurple's blist BEFORE
		 * we report the connection CONNECTED. A headless transport UI may run a
		 * ONE-SHOT buddy-list consolidation the instant the login-state reaches
		 * "retrieving-buddies" (i.e. at CONNECTED), reading the in-memory blist at
		 * that exact moment — with no way to re-query. If our async contacts fetch lands after
		 * that, the UI keeps an EMPTY buddy list forever. So fetch the contacts,
		 * populate the blist, THEN connect. Falls through to teams_do_all_the_things()
		 * even if the fetch fails, so login never hangs. */
		teams_get_skype_contacts_before_login(sa);
#else
		teams_do_all_the_things(sa);
#endif
	}
}


void
teams_get_self_details(TeamsAccount *sa)
{
	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_CONTACTS_HOST, TEAMS_CONTACTS_PATH_PREFIX "/v1/users/ME/properties", NULL, teams_got_self_details, NULL, TRUE);
}









void
teams_search_results_add_buddy(PurpleConnection *pc, GList *row, void *user_data)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	PurpleAccount *account = purple_connection_get_account(pc);
	PurpleGroup *group = teams_get_blist_group(sa);
	const gchar *mri = g_list_nth_data(row, 0);
	const gchar *displayName = g_list_nth_data(row, 1);
	
	mri = teams_strip_user_prefix(mri);

	if (!purple_blist_find_buddy(account, mri)) {
		purple_blist_request_add_buddy(account, mri, purple_group_get_name(group), displayName);
	}
}

void
teams_received_contacts(TeamsAccount *sa, PurpleXmlNode *contacts)
{
	PurpleNotifySearchResults *results;
	PurpleNotifySearchColumn *column;

	PurpleXmlNode *contact;
	
	results = purple_notify_searchresults_new();
	if (results == NULL) {
		return;
	}
		
	/* columns: Friend ID, Name */
	column = purple_notify_searchresults_column_new(_("Skype Name"));
	purple_notify_searchresults_column_add(results, column);
	column = purple_notify_searchresults_column_new(_("Display Name"));
	purple_notify_searchresults_column_add(results, column);

	
	purple_notify_searchresults_button_add(results,
			PURPLE_NOTIFY_BUTTON_ADD,
			teams_search_results_add_buddy);
	
	for(contact = purple_xmlnode_get_child(contacts, "c"); contact;
		contact = purple_xmlnode_get_next_twin(contact))
	{
		GList *row = NULL;

		gchar *contact_id = g_strdup(purple_xmlnode_get_attrib(contact, "s"));
		gchar *contact_name = g_strdup(purple_xmlnode_get_attrib(contact, "f"));

		row = g_list_append(row, contact_id);
		row = g_list_append(row, contact_name);

		purple_notify_searchresults_row_add(results, row);
	}
	
	purple_notify_searchresults(sa->pc, _("Received contacts"), NULL, NULL, results, NULL, NULL);
}

static PurpleNotifySearchResults*
create_search_results(JsonNode *node, gint *olength)
{
	PurpleNotifySearchColumn *column;
	gint index, length;
	JsonObject *response = NULL;
	JsonArray *resultsarray = NULL;
	
	response = json_node_get_object(node);
	resultsarray = json_object_get_array_member(response, "results");
	if (resultsarray == NULL) {
		resultsarray = json_object_get_array_member(response, "value");
	}
	if (resultsarray == NULL) {
		resultsarray = json_object_get_array_member(response, "values");
	}
	length = json_array_get_length(resultsarray);
	
	PurpleNotifySearchResults *results = purple_notify_searchresults_new();
	if (results == NULL || length == 0)
	{
		if (olength)
		{
			*olength = 0;
		}
		return NULL;
	}
	
	column = purple_notify_searchresults_column_new(_("ID"));
	purple_notify_searchresults_column_add(results, column);
	column = purple_notify_searchresults_column_new(_("Display Name"));
	purple_notify_searchresults_column_add(results, column);
	column = purple_notify_searchresults_column_new(_("Email"));
	purple_notify_searchresults_column_add(results, column);
	column = purple_notify_searchresults_column_new(_("Given Name"));
	purple_notify_searchresults_column_add(results, column);
	column = purple_notify_searchresults_column_new(_("Surname"));
	purple_notify_searchresults_column_add(results, column);
	
	purple_notify_searchresults_button_add(results,
			PURPLE_NOTIFY_BUTTON_ADD,
			teams_search_results_add_buddy);
	
	for(index = 0; index < length; index++)
	{
		JsonObject *result = json_array_get_object_element(resultsarray, index);
		JsonObject *contact = json_object_get_object_member(result, "nodeProfileData");
		if (contact == NULL) {
			contact = result;
		}
		
		/* the row in the search results table */
		/* prepend to it backwards then reverse to speed up adds */
		GList *row = NULL;

#define add_skypecontact_row(value) (\
		row = g_list_prepend(row, \
			!json_object_has_member(contact, (value)) ? NULL : \
			g_strdup(json_object_get_string_member(contact, (value)))\
		) \
)		
		add_skypecontact_row("mri");
		add_skypecontact_row("email");
		add_skypecontact_row("displayName");
		add_skypecontact_row("givenName");
		add_skypecontact_row("surname");
		
		row = g_list_reverse(row);
		
		purple_notify_searchresults_row_add(results, row);
	}
	
	if (olength)
	{
		*olength = length;
	}
	return results;
}

static void
teams_search_users_text_cb(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	gint length;
	gchar *search_term = user_data;
	PurpleNotifySearchResults *results = create_search_results(node, &length);
	
	if (results == NULL || length == 0)
	{
		gchar *primary_text = g_strdup_printf(_("Your search for the user \"%s\" returned no results"), search_term);
		purple_notify_warning(sa->pc, _("No users found"), primary_text, "", purple_request_cpar_from_connection(sa->pc));
		g_free(primary_text);
		g_free(search_term);
		return;
	}
	
	purple_notify_searchresults(sa->pc, NULL, search_term, NULL, results, NULL, NULL);
}

void
teams_search_users_text(gpointer user_data, const gchar *text)
{
	TeamsAccount *sa = user_data;
	const gchar *url = TEAMS_PROFILES_PREFIX "users/searchV2?includeDLs=true&includeBots=true&searchExternalContacts=true&searchImplicitContacts=false&enableGuest=true&source=newChat&skypeTeamsInfo=true";
	//https://teams.microsoft.com/api/mt/part/au-01/beta/users/emailaddressgoeshere@example.com/externalsearchv3?includeTFLUsers=true
	//https://substrate.office.com/search/api/v1/suggestions?scenario=peoplepicker.addToChat&setflight=ServeEdContactsFromEdShards

	//https://teams.live.com/api/mt/beta/users/searchUsers
	// {"emails":["emailaddressgoeshere@example.com"],"phones":[]}
	
	teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, url, text, teams_search_users_text_cb, g_strdup(text), TRUE);
	
}

void
teams_search_users(PurpleProtocolAction *action)
{
	PurpleConnection *pc = purple_protocol_action_get_connection(action);
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	
	purple_request_input(pc, _("Search for Teams Contacts"),
					   _("Search for Teams Contacts"),
					   NULL,
					   NULL, FALSE, FALSE, NULL,
					   _("_Search"), G_CALLBACK(teams_search_users_text),
					   _("_Cancel"), NULL,
					   purple_request_cpar_from_connection(pc),
					   sa);

}

static void
teams_cancel_work_location_response_cb(gpointer user_data, PurpleRequestFields *fields)
{
	GHashTable *buildings = user_data;
	g_dataset_destroy(buildings);
	g_hash_table_destroy(buildings);
}

static void
teams_set_work_location_response_cb(gpointer user_data, PurpleRequestFields *fields)
{
	GHashTable *buildings = user_data;
	TeamsAccount *sa = g_dataset_get_data(buildings, "account");
	JsonObject *obj;
	const gchar *selected_location = NULL;
	gchar *post_data = NULL;

	g_dataset_destroy(buildings);
	
	PurpleRequestField *field = purple_request_fields_get_field(fields, "set_work_location");
	if (field != NULL) {
		gint choice_value = purple_request_field_choice_get_value(field);
		GList *labels = purple_request_field_choice_get_labels(field);
		selected_location = g_list_nth_data(labels, choice_value);
	}
	
	if (selected_location != NULL) {
		const gchar *buildingId = g_hash_table_lookup(buildings, selected_location);
		obj = json_object_new();
		// Create a time string for the end of today
		gchar *end_of_day = NULL;
		time_t now = time(NULL);
		struct tm *tm_info = localtime(&now);
		tm_info->tm_hour = 23;
		tm_info->tm_min = 59;
		tm_info->tm_sec = 59;
		end_of_day = g_strdup(purple_utf8_strftime("%Y-%m-%dT%H:%M:%S.999Z", tm_info));

		if (buildingId != NULL || purple_strequal(selected_location, _("Office"))) {
			obj = json_object_new();
			json_object_set_int_member(obj, "location", 1);
			json_object_set_string_member(obj, "expirationTime", end_of_day);
			json_object_set_string_member(obj, "locationId", buildingId);
			json_object_set_int_member(obj, "locationIdType", 1);
		
		} else if (purple_strequal(selected_location, _("Remote"))) {
			json_object_set_int_member(obj, "location", 2);
			json_object_set_string_member(obj, "expirationTime", end_of_day);
		
		} else {
			json_object_set_int_member(obj, "location", 0);
		}

		post_data = teams_jsonobj_to_string(obj);
		g_free(end_of_day);
		json_object_unref(obj);
		
		// PUT to https://teams.microsoft.com/ups/apac/v1/me/workLocation/
		const gchar *url = "/ups/apac/v1/me/workLocation/";
		teams_post_or_get(sa, TEAMS_METHOD_PUT | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, url, post_data, NULL, NULL, TRUE);
		g_free(post_data);
	}
	
	g_hash_table_destroy(buildings);
}

static void
teams_swl_got_building_info(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	JsonObject *obj, *data;
	JsonArray *places;
	gint index, length;
	PurpleRequestFields *fields = purple_request_fields_new();
	PurpleRequestFieldGroup *field_group = purple_request_field_group_new(NULL);
	PurpleRequestField *field = purple_request_field_choice_new("set_work_location", _("Work Location"), 0);
	GHashTable *buildings = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	g_dataset_set_data(buildings, "account", sa);

	purple_request_field_choice_add(field, _("(Unset)"));
	purple_request_field_choice_add(field, _("Office"));
	purple_request_field_choice_add(field, _("Remote"));

	if (node != NULL) {
		obj = json_node_get_object(node);
		data = json_object_get_object_member(obj, "data");
		if (data != NULL) {
				
			places = json_object_get_array_member(data, "places");
			if (places != NULL) {
				length = json_array_get_length(places);
				
				for(index = 0; index < length; index++)
				{
					JsonObject *place = json_array_get_object_element(places, index);
					const gchar *buildingName = json_object_get_string_member(place, "name");
					const gchar *buildingId = json_object_get_string_member(place, "id");
					purple_request_field_choice_add(field, buildingName);
					g_hash_table_insert(buildings, g_strdup(buildingName), g_strdup(buildingId));
				}
			}
		}
	}
	purple_request_field_group_add_field(field_group, field);
	purple_request_fields_add_group(fields, field_group);

	purple_request_fields(sa->pc,
		_("Set Work Location"),
		_("Select your work location from the options below:"),
		NULL,
		fields,
		_("_Set"), G_CALLBACK(teams_set_work_location_response_cb),
		_("_Cancel"), G_CALLBACK(teams_cancel_work_location_response_cb),
		purple_request_cpar_from_connection(sa->pc),
		buildings);
}

void
teams_set_work_location_action(PurpleProtocolAction *action)
{
	PurpleConnection *pc = purple_protocol_action_get_connection(action);
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	
	// Grab building info from https://teams.microsoft.com/api/mt/part/au-01/v2.0/places/findPlaces?filterQuery=Type%20%3D%20%22Building%22
	const gchar *url = "/api/mt/part/au-01/v2.0/places/findPlaces?filterQuery=Type%20%3D%20%22Building%22";
	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, url, NULL, teams_swl_got_building_info, NULL, TRUE);
}

// Number of friend profile entries to process per idle tick before yielding to
// the GTK main loop. Keeps the UI responsive during large profile fetches.
#define TEAMS_PROFILE_BATCH_SIZE 20

typedef struct {
	PurpleConnection *pc;
	JsonArray *contacts;
	gint next_index;
	gint length;
} TeamsBatchProfileData;

/* Group chats without a title are named after their members' first names, as Teams' own client
 * names them: "Ana, Bob, Carol +2". Until a chat has a title, its buddy list node keeps the member
 * list, and the name is redone as the members' profiles arrive. */
#define TEAMS_UNTITLED_CHAT_MEMBERS "teams-untitled-members"
#define TEAMS_UNTITLED_CHAT_NAMES 3

static void
teams_name_untitled_chat(TeamsAccount *sa, PurpleChat *chat)
{
	const gchar *members = purple_blist_node_get_string(PURPLE_BLIST_NODE(chat), TEAMS_UNTITLED_CHAT_MEMBERS);
	gchar **ids;
	GString *name;
	guint i, named = 0, others = 0;

	if (members == NULL) {
		return;
	}

	ids = g_strsplit(members, ",", -1);
	name = g_string_new(NULL);
	for (i = 0; ids[i] != NULL; i++) {
		PurpleBuddy *buddy = *ids[i] ? purple_blist_find_buddy(sa->account, ids[i]) : NULL;
		TeamsBuddy *sbuddy = buddy ? purple_buddy_get_protocol_data(buddy) : NULL;
		const gchar *fullname = (sbuddy && sbuddy->fullname && *sbuddy->fullname) ? sbuddy->fullname :
			(sbuddy && sbuddy->display_name && *sbuddy->display_name) ? sbuddy->display_name : NULL;

		if (fullname == NULL || named == TEAMS_UNTITLED_CHAT_NAMES) {
			// Not looked up yet, or one name too many
			others++;
			continue;
		}

		if (named++ > 0) {
			g_string_append(name, ", ");
		}
		// The first name: profiles give "<given name> <surname>"
		g_string_append_len(name, fullname, strcspn(fullname, " "));
	}
	g_strfreev(ids);

	if (named > 0) {
		if (others > 0) {
			g_string_append_printf(name, " +%u", others);
		}
		if (!purple_strequal(purple_chat_get_name(chat), name->str)) {
			purple_chat_set_alias(chat, name->str);
		}
	}
	g_string_free(name, TRUE);
}

static void
teams_name_untitled_chats(TeamsAccount *sa)
{
	PurpleBlistNode *node;

	for (node = purple_blist_get_root(); node != NULL; node = purple_blist_node_next(node, TRUE)) {
		if (PURPLE_IS_CHAT(node) && purple_chat_get_account(PURPLE_CHAT(node)) == sa->account) {
			teams_name_untitled_chat(sa, PURPLE_CHAT(node));
		}
	}
}

static gboolean
teams_process_profile_batch(gpointer user_data)
{
	TeamsBatchProfileData *data = user_data;

	if (!PURPLE_IS_CONNECTION(data->pc) || !purple_connection_get_protocol_data(data->pc)) {
		// Connection was dropped while we were idle, clean up and stop
		json_array_unref(data->contacts);
		g_free(data);
		return G_SOURCE_REMOVE;
	}

	TeamsAccount *sa = purple_connection_get_protocol_data(data->pc);
	PurpleGroup *group = teams_get_blist_group(sa);
	gint end_index = MIN(data->next_index + TEAMS_PROFILE_BATCH_SIZE, data->length);
	gint index;

	for (index = data->next_index; index < end_index; index++) {
		JsonObject *contact = json_array_get_object_element(data->contacts, index);

		const gchar *mri = json_object_get_string_member(contact, "mri");
		const gchar *username = teams_strip_user_prefix(mri);
		const gchar *new_avatar;
		const gchar *displayName = json_object_get_string_member(contact, "displayName");
		const gchar *givenName = json_object_get_string_member(contact, "givenName");
		const gchar *tenantName = json_object_get_string_member(contact, "tenantName");
		const gchar *userType = json_object_get_string_member(contact, "type");
		PurpleBuddy *buddy;
		TeamsBuddy *sbuddy;

		if (!username || !*username) {
			continue;
		}

		buddy = purple_blist_find_buddy(sa->account, username);
		if (!buddy) {
			buddy = purple_buddy_new(sa->account, username, NULL);
			purple_blist_add_buddy(buddy, NULL, group, NULL);
		}

		sbuddy = purple_buddy_get_protocol_data(buddy);
		if (sbuddy == NULL) {
			sbuddy = g_new0(TeamsBuddy, 1);
			purple_buddy_set_protocol_data(buddy, sbuddy);
			sbuddy->skypename = g_strdup(username);
			sbuddy->sa = sa;
		}

		if (displayName && *displayName) {
			g_free(sbuddy->display_name);
			sbuddy->display_name = g_strdup(displayName);
			if (!purple_strequal(purple_buddy_get_local_alias(buddy), sbuddy->display_name)) {
				purple_serv_got_alias(sa->pc, username, sbuddy->display_name);
			}
		}

		if (givenName && *givenName && !purple_strequal(json_object_get_string_member(contact, "email"), givenName)) {
			g_free(sbuddy->fullname);
			if (json_object_has_member(contact, "surname")) {
				gchar *fullname = g_strconcat(givenName, " ", json_object_get_string_member(contact, "surname"), NULL);

				if (fullname && *fullname) {
					purple_buddy_set_server_alias(buddy, fullname);
				}

				sbuddy->fullname = fullname;
			} else {
				purple_buddy_set_server_alias(buddy, givenName);
				sbuddy->fullname = g_strdup(givenName);
			}
		}

		if (tenantName && *tenantName) {
			// Better than nine ants
			g_free(sbuddy->tenant);
			sbuddy->tenant = g_strdup(tenantName);
		}

		if (userType && *userType) {
			// Kind of like blood type but not as tasty
			g_free(sbuddy->user_type);
			sbuddy->user_type = g_strdup(userType);
		}

		// Only bots have images
		new_avatar = json_object_get_string_member(contact, "imageUri");
		if (new_avatar && *new_avatar && (!sbuddy->avatar_url || !g_str_equal(sbuddy->avatar_url, new_avatar))) {
			g_free(sbuddy->avatar_url);
			sbuddy->avatar_url = g_strdup(new_avatar);
		}
		teams_get_icon(buddy);
	}

	data->next_index = end_index;
	teams_name_untitled_chats(sa);

	if (data->next_index >= data->length) {
		// All entries processed
		json_array_unref(data->contacts);
		g_free(data);
		return G_SOURCE_REMOVE;
	}

	// More entries remain. Yield to the main loop and continue next tick.
	return G_SOURCE_CONTINUE;
}

static void
teams_got_friend_profiles(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	JsonObject *obj;
	JsonArray *contacts;

	if (node == NULL)
		return;
	obj = json_node_get_object(node);
	contacts = json_object_get_array_member(obj, "value");
	if (contacts == NULL) {
		contacts = json_object_get_array_member(obj, "resolvedUsers");
	}
	if (contacts == NULL || json_array_get_length(contacts) == 0) {
		return;
	}

	TeamsBatchProfileData *data = g_new0(TeamsBatchProfileData, 1);
	data->pc = sa->pc;
	data->contacts = json_array_ref(contacts);
	data->next_index = 0;
	data->length = (gint)json_array_get_length(contacts);

	g_idle_add(teams_process_profile_batch, data);
}

void
teams_get_friend_profiles(TeamsAccount *sa, GSList *contacts)
{
	//TODO users/fetch?isMailAddress=false&skypeTeamsInfo=true&includeIBBarredUsers=true
	const gchar *profiles_url = TEAMS_PROFILES_PREFIX "users/fetchShortProfile?isMailAddress=false&canBeSmtpAddress=false&enableGuest=true&includeIBBarredUsers=true&skypeTeamsInfo=true&includeBots=true";
	const gchar *federated_profiles_url = TEAMS_PROFILES_PREFIX "users/fetchFederated";
	const gchar *skype_profiles_url = TEAMS_PROFILES_PREFIX "users/fetchTflConsumers?edEnabled=false&includeDisabledAccounts=true";
	GString *postdata;
	GSList *cur = contacts;
	const gchar *user_prefix;
	const gint max_contacts = 900;
	gint count = 0;

	if (contacts == NULL)
		return;

	postdata = g_string_new("[\"\"");

	do {
		if (TEAMS_BUDDY_IS_VISITOR(cur->data)) continue;
		user_prefix = teams_user_url_prefix(cur->data);
		if (g_str_equal(user_prefix, "8:") && strncmp(cur->data, "orgid:", 6) != 0) continue;
		// Skip contacts whose profiles have already been fetched to avoid duplicate
		// HTTP requests and the server-side throttling they cause.
		if (g_hash_table_lookup(sa->fetched_profiles, (gconstpointer) cur->data) != NULL) continue;
		g_hash_table_insert(sa->fetched_profiles, g_strdup(cur->data), GUINT_TO_POINTER(TRUE));
		g_string_append_printf(postdata, ",\"%s%s\"", user_prefix, (gchar *) cur->data);
		count++;

		if (count >= max_contacts) {
			g_string_append(postdata, "]");
			teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, profiles_url, postdata->str, teams_got_friend_profiles, NULL, TRUE);
			teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, federated_profiles_url, postdata->str, teams_got_friend_profiles, NULL, TRUE);
			teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, skype_profiles_url, postdata->str, teams_got_friend_profiles, NULL, TRUE);
			g_string_free(postdata, TRUE);

			postdata = g_string_new("[\"\"");
			count = 0;
		}
	} while((cur = g_slist_next(cur)));

	if (count > 0) {	
		g_string_append(postdata, "]");
	
		teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, profiles_url, postdata->str, teams_got_friend_profiles, NULL, TRUE);
		teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, federated_profiles_url, postdata->str, teams_got_friend_profiles, NULL, TRUE);
		teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, skype_profiles_url, postdata->str, teams_got_friend_profiles, NULL, TRUE);
	}

	g_string_free(postdata, TRUE);
}


static void
teams_got_info(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	gchar *username = user_data;
	PurpleNotifyUserInfo *user_info;
	JsonObject *userobj;
	PurpleBuddy *buddy;
	
	if (node == NULL)
		return;
	if (json_node_get_node_type(node) == JSON_NODE_ARRAY)
		node = json_array_get_element(json_node_get_array(node), 0);
	if (json_node_get_node_type(node) != JSON_NODE_OBJECT)
		return;
	userobj = json_node_get_object(node);
	if (json_object_has_member(userobj, "value")) {
		node = json_object_get_member(userobj, "value");
		
		if (json_node_get_node_type(node) == JSON_NODE_ARRAY)
			node = json_array_get_element(json_node_get_array(node), 0);
		userobj = json_node_get_object(node);
	} else if (json_object_has_member(userobj, "resolvedUsers")) {
		node = json_object_get_member(userobj, "resolvedUsers");
		
		if (json_node_get_node_type(node) == JSON_NODE_ARRAY)
			node = json_array_get_element(json_node_get_array(node), 0);
		userobj = json_node_get_object(node);
	}
	
	if (!json_object_has_member(userobj, "mri")) {
		return;
	}
	
	if (!username || !*username) {
		const gchar *mri = json_object_get_string_member(userobj, "mri");
		g_free(username);
		username = g_strdup(teams_strip_user_prefix(mri));
	}
	if (!username || !*username) {
		g_free(username);
		return;
	}
	
	user_info = purple_notify_user_info_new();
	
#define _SKYPE_USER_INFO(prop, key) if (prop && json_object_has_member(userobj, (prop)) && !json_object_get_null_member(userobj, (prop))) \
	purple_notify_user_info_add_pair_html(user_info, _(key), json_object_get_string_member(userobj, (prop)));
	
	_SKYPE_USER_INFO("givenName", "First Name");
	_SKYPE_USER_INFO("surname", "Last Name");
	_SKYPE_USER_INFO("email", "Email");
	_SKYPE_USER_INFO("tenantName", "Tenant");
	_SKYPE_USER_INFO("displayName", "Display Name");
	_SKYPE_USER_INFO("type", "User Type");
	_SKYPE_USER_INFO("jobTitle", "Job Title");
	_SKYPE_USER_INFO("department", "Department");
	_SKYPE_USER_INFO("userLocation", "Location");

	buddy = purple_blist_find_buddy(sa->account, username);
	if (buddy) {
		const gchar *firstname = json_object_get_string_member(userobj, "givenName");
		const gchar *surname = json_object_get_string_member(userobj, "surname");
		const gchar *display_name = json_object_get_string_member(userobj, "displayName");
		const gchar *tenantName = json_object_get_string_member(userobj, "tenantName");
		const gchar *userType = json_object_get_string_member(userobj, "type");
		TeamsBuddy *sbuddy = purple_buddy_get_protocol_data(buddy);
		
		if (sbuddy == NULL) {
			
			sbuddy = g_new0(TeamsBuddy, 1);
			sbuddy->skypename = g_strdup(username);
			sbuddy->sa = sa;
			
			sbuddy->buddy = buddy;
			purple_buddy_set_protocol_data(buddy, sbuddy);
			
		}
		
		if (tenantName && *tenantName) {
			g_free(sbuddy->tenant);
			sbuddy->tenant = g_strdup(tenantName);
		}
		if (userType && *userType) {
			g_free(sbuddy->user_type);
			sbuddy->user_type = g_strdup(userType);
		}
		
		if (display_name && *display_name) {
			g_free(sbuddy->display_name);
			sbuddy->display_name = g_strdup(display_name);
			if (sbuddy->display_name && *sbuddy->display_name && !purple_strequal(purple_buddy_get_local_alias(buddy), sbuddy->display_name)) {
				purple_serv_got_alias(sa->pc, username, sbuddy->display_name);
			}
		}
		if (firstname && *firstname && !purple_strequal(json_object_get_string_member(userobj, "email"), firstname)) {
			g_free(sbuddy->fullname);
			sbuddy->fullname = g_strconcat(firstname, (surname ? " " : NULL), surname, NULL);
			if (sbuddy->fullname && *sbuddy->fullname && !purple_strequal(purple_buddy_get_server_alias(buddy), sbuddy->fullname)) {
				purple_buddy_set_server_alias(buddy, sbuddy->fullname);
			}
		}

		// Force download their avatar again
		teams_get_icon_now(buddy);
		// Force update their online status
		teams_subscribe_to_single_contact_status(sa, username);
	}
	
	purple_notify_userinfo(sa->pc, username, user_info, NULL, NULL);
	
	g_free(username);
}

void
teams_get_info(PurpleConnection *pc, const gchar *username)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	gchar *url = NULL;
	gchar *postdata;

	if (TEAMS_BUDDY_IS_VISITOR(username)) {
		PurpleNotifyUserInfo *user_info = purple_notify_user_info_new();
		const gchar *alias = NULL;
		if (sa->visitor_display_names) {
			alias = g_hash_table_lookup(sa->visitor_display_names, username);
		}
		if (alias == NULL || !*alias) {
			PurpleBuddy *buddy = purple_blist_find_buddy(sa->account, username);
			if (buddy) {
				alias = purple_buddy_get_alias(buddy);
			}
		}

		if (alias && *alias && !purple_strequal(alias, username)) {
			purple_notify_user_info_add_pair_html(user_info, _("Display Name"), alias);
		}
		purple_notify_user_info_add_pair_html(user_info, _("User Type"), _("Visitor"));

		purple_notify_userinfo(pc, username, user_info, NULL, NULL);
		return;
	}
	
	url = g_strconcat(TEAMS_PROFILES_PREFIX, "users/", teams_user_url_prefix(username), purple_url_encode(username), "/?throwIfNotFound=false&isMailAddress=false&enableGuest=true&includeIBBarredUsers=true&skypeTeamsInfo=true&includeBots=true", NULL);
	
	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, url, NULL, teams_got_info, g_strdup(username), TRUE);
	
	g_free(url);
	
	// Check if the user is a Skype user
	if (!g_str_has_prefix(username, "orgid:")) {
		url = TEAMS_PROFILES_PREFIX "users/fetchTflConsumers?edEnabled=false&includeDisabledAccounts=true";
		postdata = g_strconcat("[\"", teams_user_url_prefix(username), username, "\"]", NULL);
		teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, url, postdata, teams_got_info, g_strdup(username), TRUE);
		g_free(postdata);
		return;
	}
	
	// just in case they're a user on a different tenant:

	url = TEAMS_PROFILES_PREFIX "users/fetchFederated";
	
	postdata = g_strconcat("[\"", teams_user_url_prefix(username), username, "\"]", NULL);
	
	teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, url, postdata, teams_got_info, g_strdup(username), TRUE);
	
	//TODO users/fetch?isMailAddress=false&skypeTeamsInfo=true&includeIBBarredUsers=true

	g_free(postdata);

	//TODO deleted users
	//https://aus.loki.delve.office.com/api/v3/personacards?viewType=Card&personaType=User&ConvertGetPost=true&teamsMri=8%3Aorgid%3A...
	// {
	// 	"Card": {
	// 		"headerInfo": {
	// 		"attributedUserHeaderInfo": {
	// 			"displayName": {
	// 				"value": "... Deleted User Name ...",
	// 				"source": "Directory"
	// 			},
	// 		}
	// 	}
	// }
}

void
teams_get_friend_profile(TeamsAccount *sa, const gchar *who)
{
	GSList *contacts = NULL;
	gchar *whodup;
	
	g_return_if_fail(sa && who && *who);
	
	whodup = g_strdup(who);
	contacts = g_slist_prepend(contacts, whodup);
	
	teams_get_friend_profiles(sa, contacts);
	
	g_free(contacts);
	g_free(whodup);
}

PurpleChat *
teams_find_chat_from_node(const PurpleAccount *account, const char *id, PurpleBlistNode *root)
{
	PurpleBlistNode *node;

	for (
		node = root;
		node != NULL;
		node = purple_blist_node_next(node, TRUE)
	) {
		if (PURPLE_IS_CHAT(node)) {
			PurpleChat *chat = PURPLE_CHAT(node);

			if (purple_chat_get_account(chat) != account) {
				continue;
			}

			GHashTable *components = purple_chat_get_components(chat);
			const gchar *chat_id = g_hash_table_lookup(components, "chatname");

			if (purple_strequal(chat_id, id)) {
				return chat;
			}
		}
	}

	return NULL;
}

PurpleChat *
teams_find_chat(PurpleAccount *account, const char *id)
{
	return teams_find_chat_from_node(account, id, purple_blist_get_root());
}

static void
teams_purge_meeting_chats_from_blist(TeamsAccount *sa)
{
	if (!purple_account_get_bool(sa->account, "hide_meeting_chats", FALSE)) {
		return;
	}

	PurpleBlistNode *node = purple_blist_get_root();
	while (node != NULL) {
		PurpleBlistNode *next = purple_blist_node_next(node, TRUE);
		if (PURPLE_IS_CHAT(node)) {
			PurpleChat *chat = PURPLE_CHAT(node);
			if (purple_chat_get_account(chat) == sa->account) {
				GHashTable *components = purple_chat_get_components(chat);
				const gchar *chat_id = g_hash_table_lookup(components, "chatname");
				if (TEAMS_CHAT_IS_MEETING(chat_id)) {
					purple_blist_remove_chat(chat);
				}
			}
		}
		node = next;
	}
}


PurpleChat *
teams_find_chat_in_group(PurpleAccount *account, const char *id, PurpleGroup *group)
{
	g_return_val_if_fail(group != NULL, NULL);

	return teams_find_chat_from_node(account, id, PURPLE_BLIST_NODE(group));
}

static void
teams_get_friend_list_teams_cb(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	JsonObject *obj;
	JsonArray *teams, *chats, *users;
	guint index, length;
	PurpleGroup *group = teams_get_blist_group(sa);
	GSList *users_to_fetch = NULL;
	GSList *users_to_subscribe = NULL;
	PurpleBuddy *buddy;

	if (node == NULL)
		return;

	obj = json_node_get_object(node);

	// Group chats
	chats = json_object_get_array_member(obj, "chats");
	length = json_array_get_length(chats);
	for(index = 0; index < length; index++)
	{
		JsonObject *chat = json_array_get_object_element(chats, index);
		const gchar *id = json_object_get_string_member(chat, "id");
		if (TEAMS_BUDDY_IS_NOTIFICATIONS(id) && !purple_strequal(id, "48:notes")) {
			continue;
		}
		gboolean is_one_on_one = json_object_get_boolean_member(chat, "isOneOnOne");
		JsonObject *relationshipState = json_object_get_object_member(chat, "relationshipState");

		if (relationshipState) {
			gboolean inQuarantine = json_object_get_boolean_member(relationshipState, "inQuarantine");
			const gchar *blockTime = json_object_get_string_member(relationshipState, "blockTime");

			if (inQuarantine || blockTime != NULL) {
				// Probably spam, or pending spam
				continue;
			}
		}
		
		if (is_one_on_one) {
			JsonArray *members = json_object_get_array_member(chat, "members");
			guint members_len = json_array_get_length(members);
			if (members_len < 1) continue;
			JsonObject *member = json_array_get_object_element(members, 0);
			const gchar *mri = json_object_get_string_member(member, "mri");
			if (mri == NULL) continue;
			const gchar *buddyid = teams_strip_user_prefix(mri);
			
			if (teams_is_user_self(sa, buddyid)) {
				// There were two in the bed and the little one said....
				if (members_len < 2) {
					// ... goodnight!
					continue;
				}
				member = json_array_get_object_element(members, 1);
				if (member == NULL) {
					continue;
				}
				mri = json_object_get_string_member(member, "mri");
				if (mri == NULL) continue;
				buddyid = teams_strip_user_prefix(mri);
			}

			if (!buddyid || !*buddyid) continue;

			users_to_fetch = g_slist_prepend(users_to_fetch, g_strdup(buddyid));
			users_to_subscribe = g_slist_prepend(users_to_subscribe, g_strdup(buddyid));
			
			//Create an array of one to one mappings for IMs
			if (!g_hash_table_contains(sa->buddy_to_chat_lookup, buddyid)) {
				// If we already have a buddy -> chat mapping, then it's probably more valid than the new one we're trying to add
				g_hash_table_insert(sa->buddy_to_chat_lookup, g_strdup(buddyid), g_strdup(id));
			}
			g_hash_table_insert(sa->chat_to_buddy_lookup, g_strdup(id), g_strdup(buddyid));
			
			buddy = purple_blist_find_buddy(sa->account, buddyid);
			if (!buddy)
			{
				buddy = purple_buddy_new(sa->account, buddyid, NULL);
				purple_blist_add_buddy(buddy, NULL, group, NULL);
			}
			
		} else {
			const gchar *title = json_object_get_string_member(chat, "title");
			PurpleChat *purple_chat = teams_find_chat(sa->account, id);
			
			if (TEAMS_CHAT_IS_MEETING(id) && purple_account_get_bool(sa->account, "hide_meeting_chats", FALSE)) {
				continue;
			}
			
			if (purple_chat == NULL) {
				GHashTable *components = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
				g_hash_table_replace(components, g_strdup("chatname"), g_strdup(id));
				
				purple_chat = purple_chat_new(sa->account, title, components);
				purple_blist_add_chat(purple_chat, group, NULL);
				
			} else if (title != NULL && *title != '\0') {
				purple_chat_set_alias(purple_chat, title);
				
			}
			
			if (title != NULL && *title != '\0') {
				purple_blist_node_remove_setting(PURPLE_BLIST_NODE(purple_chat), TEAMS_UNTITLED_CHAT_MEMBERS);
				
			} else if (!TEAMS_CHAT_IS_MEETING(id)) {
				const gchar *chat_alias = purple_chat_get_alias(purple_chat);
				gboolean is_untitled = (purple_blist_node_get_string(PURPLE_BLIST_NODE(purple_chat), TEAMS_UNTITLED_CHAT_MEMBERS) != NULL) ||
					(chat_alias == NULL || *chat_alias == '\0');

				if (is_untitled) {
					JsonArray *members = json_object_get_array_member(chat, "members");
					guint members_index, members_length = members ? json_array_get_length(members) : 0;
					GString *member_ids = g_string_new(NULL);
					
					for (members_index = 0; members_index < members_length; members_index++) {
						JsonObject *member = json_array_get_object_element(members, members_index);
						const gchar *mri = json_object_get_string_member(member, "mri");
						const gchar *buddyid = mri ? teams_strip_user_prefix(mri) : NULL;
						
						if (buddyid && *buddyid && !teams_is_user_self(sa, buddyid)) {
							if (member_ids->len > 0) {
								g_string_append_c(member_ids, ',');
							}
							g_string_append(member_ids, buddyid);
						}
					}
					purple_blist_node_set_string(PURPLE_BLIST_NODE(purple_chat), TEAMS_UNTITLED_CHAT_MEMBERS, member_ids->str);
					g_string_free(member_ids, TRUE);
					teams_name_untitled_chat(sa, purple_chat);
				}
			}
			
			if (title != NULL && *title != '\0') {
				PurpleChatConversation *chatconv = purple_conversations_find_chat_with_account(id, sa->account);
				if (chatconv != NULL) {
					purple_conversation_set_title(PURPLE_CONVERSATION(chatconv), title);
				}
			}
			
			if (!TEAMS_CHAT_IS_MEETING(id)) {
				JsonArray *members = json_object_get_array_member(chat, "members");
				guint members_index, members_length = json_array_get_length(members);

				for(members_index = 0; members_index < members_length; members_index++)
				{
					JsonObject *member = json_array_get_object_element(members, members_index);
					const gchar *mri = json_object_get_string_member(member, "mri");
					const gchar *buddyid = teams_strip_user_prefix(mri);

					users_to_fetch = g_slist_prepend(users_to_fetch, g_strdup(buddyid));
				}
			}
		}
	}
	
	// Teams
	teams = json_object_get_array_member(obj, "teams");
	// TODO treat as a group with channels within?
	(void) teams;
	
	// Users
	users = json_object_get_array_member(obj, "users");
	(void) users;

	if (users_to_fetch)
	{
		teams_get_friend_profiles(sa, users_to_fetch);
		g_slist_free_full(users_to_fetch, g_free);
	}
	if (users_to_subscribe)
	{
		teams_subscribe_to_contact_status(sa, users_to_subscribe);
		g_slist_free_full(users_to_subscribe, g_free);
	}
}

static void
teams_lookup_buddy_list_contacts(TeamsAccount *sa)
{
	GSList *users_to_fetch = NULL;
	// Find everyone on the buddy list to lookup
	PurpleBlistNode *bnode;
	for (bnode = purple_blist_get_root();
	     bnode != NULL;
		 bnode = purple_blist_node_next(bnode, TRUE)) {
		if (PURPLE_IS_BUDDY(bnode)) {
			PurpleBuddy *buddy = PURPLE_BUDDY(bnode);
			const gchar *name;
			if (purple_buddy_get_account(buddy) != sa->account) {
				continue;
			}
			
			name = purple_buddy_get_name(buddy);
			// a blocked contact gets no profile or presence subscription, as in the roster parse
			if (!purple_account_privacy_check(sa->account, name)) {
				continue;
			}
			users_to_fetch = g_slist_prepend(users_to_fetch, g_strdup(name));
		}
	}

	if (users_to_fetch)
	{
		teams_get_friend_profiles(sa, users_to_fetch);
		teams_subscribe_to_contact_status(sa, users_to_fetch);
		g_slist_free_full(users_to_fetch, g_free);
	}
}

static void
teams_get_friend_suggestions_cb(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	JsonObject *obj, *firstgroup;
	JsonArray *groups, *suggestions;
	PurpleGroup *group = teams_get_blist_group(sa);
	GSList *users_to_fetch = NULL;
	guint index, length;

	if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT)
		return;

	obj = json_node_get_object(node);
	groups = json_object_get_array_member(obj, "Groups");
	/* "Groups" may be absent or empty: then there is nothing to suggest */
	firstgroup = (json_array_get_length(groups) >= 1) ? json_array_get_object_element(groups, 0) : NULL;
	if (firstgroup == NULL)
		return;
	suggestions = json_object_get_array_member(firstgroup, "Suggestions");
	length = json_array_get_length(suggestions);
	
	for(index = 0; index < length; index++)
	{
		JsonObject *contact = json_array_get_object_element(suggestions, index);
		const gchar *mri = json_object_get_string_member(contact, "MRI");
		const gchar *display_name = json_object_get_string_member(contact, "DisplayName");
		const gchar *firstname = json_object_get_string_member(contact, "GivenName");
		const gchar *surname = json_object_get_string_member(contact, "Surname");
		
		PurpleBuddy *buddy;
		const gchar *id;
		
		id = teams_strip_user_prefix(mri);
		if (!id || !*id) continue;
		
		buddy = purple_blist_find_buddy(sa->account, id);
		if (!buddy)
		{
			buddy = purple_buddy_new(sa->account, id, display_name);
			purple_blist_add_buddy(buddy, NULL, group, NULL);
		}

		TeamsBuddy *sbuddy = purple_buddy_get_protocol_data(buddy);
		if (sbuddy == NULL) {
			sbuddy = g_new0(TeamsBuddy, 1);
			sbuddy->skypename = g_strdup(id);
			sbuddy->sa = sa;
			
			sbuddy->buddy = buddy;
			purple_buddy_set_protocol_data(buddy, sbuddy);
		}

		if (firstname && *firstname) {
			g_free(sbuddy->fullname);
			sbuddy->fullname = g_strconcat(firstname, (surname ? " " : NULL), surname, NULL);
		}
		if (display_name && *display_name) {
			g_free(sbuddy->display_name);
			sbuddy->display_name = g_strdup(display_name);
		}
		
		if (sbuddy->display_name && *sbuddy->display_name && !purple_strequal(purple_buddy_get_local_alias(buddy), sbuddy->display_name)) {
			purple_serv_got_alias(sa->pc, id, sbuddy->display_name);
		}
		if (sbuddy->fullname && *sbuddy->fullname && !purple_strequal(purple_buddy_get_server_alias(buddy), sbuddy->fullname)) {
			purple_buddy_set_server_alias(buddy, sbuddy->fullname);
		}
		
		teams_get_icon(buddy);
		users_to_fetch = g_slist_prepend(users_to_fetch, sbuddy->skypename);
		
		if (purple_strequal(id, sa->primary_member_name)) {
			g_free(sa->self_display_name);
			sa->self_display_name = g_strdup(display_name);
		}
	}
	
	if (users_to_fetch)
	{
		teams_get_friend_profiles(sa, users_to_fetch);
		teams_subscribe_to_contact_status(sa, users_to_fetch);
		g_slist_free(users_to_fetch);
	}
}

static void
teams_get_workingwith_cb(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	JsonObject *obj;
	JsonArray *contacts;
	PurpleGroup *group = teams_get_blist_group(sa);
	GSList *users_to_fetch = NULL;
	guint index, length;

	if (node == NULL)
		return;

	obj = json_node_get_object(node);
	contacts = json_object_get_array_member(obj, "value");
	length = json_array_get_length(contacts);
	
	for(index = 0; index < length; index++)
	{
		JsonObject *contact = json_array_get_object_element(contacts, index);
		const gchar *aadObjectId = json_object_get_string_member(contact, "aadObjectId");
		const gchar *full_name = json_object_get_string_member(contact, "fullName");
		
		if (!aadObjectId || !*aadObjectId) continue;

		PurpleBuddy *buddy;
		gchar *id;
		
		id = g_strconcat("orgid:", aadObjectId, NULL);
		
		buddy = purple_blist_find_buddy(sa->account, id);
		if (!buddy)
		{
			buddy = purple_buddy_new(sa->account, id, full_name);
			purple_blist_add_buddy(buddy, NULL, group, NULL);
		}
		
		TeamsBuddy *sbuddy = purple_buddy_get_protocol_data(buddy);
		if (sbuddy == NULL) {
			sbuddy = g_new0(TeamsBuddy, 1);
			sbuddy->skypename = g_strdup(id);
			sbuddy->sa = sa;
			
			sbuddy->buddy = buddy;
			purple_buddy_set_protocol_data(buddy, sbuddy);
		}
		
		if(full_name && *full_name && !purple_strequal(sbuddy->fullname, full_name)) {
			g_free(sbuddy->fullname);
			sbuddy->fullname = g_strdup(full_name);
			if (!purple_strequal(purple_buddy_get_server_alias(buddy), sbuddy->fullname)) {
				purple_buddy_set_server_alias(buddy, sbuddy->fullname);
			}
		}

		g_free(id);
		
		teams_get_icon(buddy);
		users_to_fetch = g_slist_prepend(users_to_fetch, sbuddy->skypename);
	}
	
	if (users_to_fetch)
	{
		teams_get_friend_profiles(sa, users_to_fetch);
		teams_subscribe_to_contact_status(sa, users_to_fetch);
		g_slist_free(users_to_fetch);
	}

}

static void
teams_get_friend_list_cb(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	JsonObject *obj;
	JsonArray *contacts;
	PurpleGroup *group = teams_get_blist_group(sa);
	GSList *users_to_fetch = NULL;
	guint index, length;

	if (node == NULL)
		return;

	obj = json_node_get_object(node);
	contacts = json_object_get_array_member(obj, "value");
	length = json_array_get_length(contacts);
	
	for(index = 0; index < length; index++)
	{
		JsonObject *contact = json_array_get_object_element(contacts, index);
		const gchar *type = json_object_get_string_member(contact, "type");
		
		if (purple_strequal(type, "Group")) {
			continue;
		}
		
		const gchar *mri = json_object_get_string_member(contact, "mri");
		const gchar *display_name = json_object_get_string_member(contact, "displayName");
		// const gchar *avatar_url = NULL;
		// gboolean authorized = json_object_get_boolean_member(contact, "authorized");
		// gboolean blocked = json_object_get_boolean_member(contact, "blocked");
		
		// const gchar *mood = json_object_get_string_member(profile, "mood");
		// JsonObject *name = json_object_get_object_member(profile, "name");
		const gchar *firstname = json_object_get_string_member(contact, "givenName");
		const gchar *surname = json_object_get_string_member(contact, "surname");
		
		PurpleBuddy *buddy;
		const gchar *id;
		
		id = teams_strip_user_prefix(mri);
		if (!id || !*id) continue;

		if (!display_name && !firstname && !surname && json_object_has_member(contact, "name")) {
			JsonObject *name = json_object_get_object_member(contact, "name");
			display_name = json_object_get_string_member(name, "displayName");
			firstname = json_object_get_string_member(name, "givenName");
			surname = json_object_get_string_member(name, "surname");
		}
		
		buddy = purple_blist_find_buddy(sa->account, id);
		if (!buddy)
		{
			buddy = purple_buddy_new(sa->account, id, display_name);
			purple_blist_add_buddy(buddy, NULL, group, NULL);
		}

		TeamsBuddy *sbuddy = purple_buddy_get_protocol_data(buddy);
		if (sbuddy == NULL) {
			sbuddy = g_new0(TeamsBuddy, 1);
			sbuddy->skypename = g_strdup(id);
			sbuddy->sa = sa;
			
			sbuddy->buddy = buddy;
			purple_buddy_set_protocol_data(buddy, sbuddy);
		}
		
		if (firstname && *firstname) {
			g_free(sbuddy->fullname);
			sbuddy->fullname = g_strconcat(firstname, (surname ? " " : NULL), surname, NULL);
		}
		if (display_name && *display_name) {
			g_free(sbuddy->display_name);
			sbuddy->display_name = g_strdup(display_name);
		}
		
		if (sbuddy->display_name && *sbuddy->display_name && !purple_strequal(purple_buddy_get_local_alias(buddy), sbuddy->display_name)) {
			purple_serv_got_alias(sa->pc, id, sbuddy->display_name);
		}
		if (sbuddy->fullname && *sbuddy->fullname && !purple_strequal(purple_buddy_get_server_alias(buddy), sbuddy->fullname)) {
			purple_buddy_set_server_alias(buddy, sbuddy->fullname);
		}
		
		// if (json_object_has_member(profile, "avatar_url")) {
			// avatar_url = json_object_get_string_member(profile, "avatar_url");
			// if (avatar_url && *avatar_url && (!sbuddy->avatar_url || !g_str_equal(sbuddy->avatar_url, avatar_url))) {
				// g_free(sbuddy->avatar_url);
				// sbuddy->avatar_url = g_strdup(avatar_url);			
				// teams_get_icon(buddy);
			// }
		// }
		teams_get_icon(buddy);
		
		// if (blocked == TRUE) {
			// purple_account_privacy_deny_add(sa->account, id, TRUE);
		// } else {
			users_to_fetch = g_slist_prepend(users_to_fetch, sbuddy->skypename);
		// }
		
		if (purple_strequal(id, sa->primary_member_name)) {
			g_free(sa->self_display_name);
			sa->self_display_name = g_strdup(display_name);
		}
	}
	
	if (users_to_fetch)
	{
		teams_get_friend_profiles(sa, users_to_fetch);
		teams_subscribe_to_contact_status(sa, users_to_fetch);
		g_slist_free(users_to_fetch);
	}
}

static void
teams_get_buddylist_cb(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	JsonObject *obj;
	JsonArray *values;
	PurpleGroup *group = teams_get_blist_group(sa);
	GSList *users_to_fetch = NULL;
	guint index, length;

	if (node == NULL)
		return;

	obj = json_node_get_object(node);
	values = json_object_get_array_member(obj, "value");
	length = json_array_get_length(values);
	
	for(index = 0; index < length; index++)
	{
		JsonObject *buddygroup = json_array_get_object_element(values, index);
		//TODO  groupType, displayName
		JsonArray *buddies = json_object_get_array_member(buddygroup, "buddies");
		guint buddy_index, buddy_length = json_array_get_length(buddies);

		for(buddy_index = 0; buddy_index < buddy_length; buddy_index++)
		{
			JsonObject *contact = json_array_get_object_element(buddies, buddy_index);
			const gchar *mri = json_object_get_string_member(contact, "mri");
			const gchar *display_name = json_object_get_string_member(contact, "displayName");
		
			PurpleBuddy *buddy;
			const gchar *id;
		
			id = teams_strip_user_prefix(mri);
			if (!id || !*id) continue;
			
			buddy = purple_blist_find_buddy(sa->account, id);
			if (!buddy)
			{
				buddy = purple_buddy_new(sa->account, id, display_name);
				purple_blist_add_buddy(buddy, NULL, group, NULL);
			}

			TeamsBuddy *sbuddy = purple_buddy_get_protocol_data(buddy);
			if (sbuddy == NULL) {
				sbuddy = g_new0(TeamsBuddy, 1);
				sbuddy->skypename = g_strdup(id);
				sbuddy->sa = sa;
				
				sbuddy->buddy = buddy;
				purple_buddy_set_protocol_data(buddy, sbuddy);
			}
		
			if (display_name && *display_name) {
				g_free(sbuddy->display_name);
				sbuddy->display_name = g_strdup(display_name);
				
				if (!purple_strequal(purple_buddy_get_local_alias(buddy), sbuddy->display_name)) {
					purple_serv_got_alias(sa->pc, id, sbuddy->display_name);
				}
			}

			teams_get_icon(buddy);
			
			// if (blocked == TRUE) {
				// purple_account_privacy_deny_add(sa->account, id, TRUE);
			// } else {
				users_to_fetch = g_slist_prepend(users_to_fetch, sbuddy->skypename);
			// }
			
			if (purple_strequal(id, sa->primary_member_name)) {
				g_free(sa->self_display_name);
				sa->self_display_name = g_strdup(display_name);
			}
		}
	}
		
	if (users_to_fetch)
	{
		teams_get_friend_profiles(sa, users_to_fetch);
		teams_subscribe_to_contact_status(sa, users_to_fetch);
		g_slist_free(users_to_fetch);
	}
}



#ifdef ENABLE_TEAMS_PERSONAL
/* Personal/TFL: parse the classic Skype contacts service response
 * (contacts.skype.com/contacts/v2/users/SELF). For consumer/Teams-for-Life
 * accounts this — NOT the mt/beta buddylist (which is empty) — is where the real
 * contacts live. Schema (verified live):
 *   {"contacts":[{"mri":"8:live:.cid.xxxxxxxx","display_name":"…","authorized":true,
 *                 "blocked":false,"profile":{…}}, …],"blocklist":[],"groups":[]}  */
static void
teams_got_skype_contacts_cb(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	JsonObject *obj;
	JsonArray *contacts;
	PurpleGroup *group = teams_get_blist_group(sa);
	GSList *users_to_fetch = NULL;
	guint index, length;

	if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT) {
		purple_debug_warning("teams", "skype_contacts: response is not a JSON object - 0 buddies\n");
		return;
	}
	obj = json_node_get_object(node);
	if (!json_object_has_member(obj, "contacts")) {
		GList *mk = json_object_get_members(obj), *it;
		GString *keys = g_string_new("");
		for (it = mk; it; it = it->next) g_string_append_printf(keys, "%s ", (const gchar *) it->data);
		purple_debug_warning("teams", "skype_contacts: no 'contacts' member - 0 buddies; top-level keys: [%s]\n", keys->str);
		g_string_free(keys, TRUE);
		g_list_free(mk);
		return;
	}
	contacts = json_object_get_array_member(obj, "contacts");
	length = json_array_get_length(contacts);
	purple_debug_info("teams", "skype_contacts: %u contact(s) in response\n", length);

	for (index = 0; index < length; index++) {
		JsonObject *contact = json_array_get_object_element(contacts, index);
		const gchar *mri = json_object_has_member(contact, "mri") ?
			json_object_get_string_member(contact, "mri") : NULL;
		const gchar *display_name = json_object_has_member(contact, "display_name") ?
			json_object_get_string_member(contact, "display_name") : NULL;
		gboolean blocked = json_object_has_member(contact, "blocked") &&
			json_object_get_boolean_member(contact, "blocked");
		PurpleBuddy *buddy;
		TeamsBuddy *sbuddy;
		const gchar *id;

		if (!mri || !*mri)
			continue;
		id = teams_strip_user_prefix(mri);
		if (!id || !*id)
			continue;
		/* never add ourselves */
		if (purple_strequal(id, sa->primary_member_name))
			continue;

		buddy = purple_blist_find_buddy(sa->account, id);
		if (!buddy) {
			buddy = purple_buddy_new(sa->account, id, display_name);
			purple_blist_add_buddy(buddy, NULL, group, NULL);
		}

		sbuddy = purple_buddy_get_protocol_data(buddy);
		if (sbuddy == NULL) {
			sbuddy = g_new0(TeamsBuddy, 1);
			sbuddy->skypename = g_strdup(id);
			sbuddy->sa = sa;
			sbuddy->buddy = buddy;
			purple_buddy_set_protocol_data(buddy, sbuddy);
		}

		if (display_name && *display_name) {
			g_free(sbuddy->display_name);
			sbuddy->display_name = g_strdup(display_name);
			if (!purple_strequal(purple_buddy_get_local_alias(buddy), sbuddy->display_name))
				purple_serv_got_alias(sa->pc, id, sbuddy->display_name);
		}

		teams_get_icon(buddy);

		/* The roster is the server's block list: a contact unblocked elsewhere must
		 * not stay on our deny list. local_only: this mirrors the server, nothing to send. */
		if (blocked) {
			purple_account_privacy_deny_add(sa->account, id, TRUE);
		} else {
			purple_account_privacy_deny_remove(sa->account, id, TRUE);
			users_to_fetch = g_slist_prepend(users_to_fetch, sbuddy->skypename);
		}
	}

	if (users_to_fetch) {
		teams_get_friend_profiles(sa, users_to_fetch);
		teams_subscribe_to_contact_status(sa, users_to_fetch);
		g_slist_free(users_to_fetch);
	}
}

void
teams_get_skype_contacts(TeamsAccount *sa)
{
	if (!PURPLE_IS_CONNECTION(sa->pc))
		return;
	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_NEW_CONTACTS_HOST,
		"/contacts/v2/users/SELF?delta=&reason=default", NULL,
		teams_got_skype_contacts_cb, NULL, TRUE);
}

/* Pre-login variant: add the buddies to the blist, THEN report CONNECTED (via
 * teams_do_all_the_things) so the transport's login-time buddy-list consolidation
 * sees a populated roster. Runs teams_do_all_the_things even on fetch failure (node
 * NULL) so a network hiccup can't wedge the login. */
static void
teams_skype_contacts_before_login_cb(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	teams_got_skype_contacts_cb(sa, node, user_data);
	teams_do_all_the_things(sa);
}

/* teams_post_or_get invokes NEITHER callback when it receives a non-empty but
 * unparseable body (e.g. an HTML proxy/auth error page). Without an error callback
 * that would stall login forever, so advance login regardless. */
static void
teams_skype_contacts_before_login_err_cb(TeamsAccount *sa, const gchar *data, gssize len, gpointer user_data)
{
	teams_do_all_the_things(sa);
}

static void
teams_get_skype_contacts_before_login(TeamsAccount *sa)
{
	if (!PURPLE_IS_CONNECTION(sa->pc)) {
		teams_do_all_the_things(sa);
		return;
	}
	teams_post_or_get_with_error(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_NEW_CONTACTS_HOST,
		"/contacts/v2/users/SELF?delta=&reason=default", NULL,
		teams_skype_contacts_before_login_cb, teams_skype_contacts_before_login_err_cb, NULL, TRUE);
}
#endif /* ENABLE_TEAMS_PERSONAL */

gboolean
teams_get_friend_list(TeamsAccount *sa)
{
	PurpleConnection *pc = sa->pc;
	if (!PURPLE_IS_CONNECTION(pc)) {
		return FALSE;
	}

#ifdef ENABLE_TEAMS_PERSONAL
	/* Personal/TFL: consumer/TFL contacts come from the classic Skype contacts
	 * service, not the (empty) mt/beta buddylist. Fetch them. */
	teams_get_skype_contacts(sa);
#endif

	// Remove any meeting chats that were persisted from previous sessions
	teams_purge_meeting_chats_from_blist(sa);

	const gchar *url = TEAMS_PROFILES_PREFIX "users/searchV2?includeDLs=true&includeBots=true&enableGuest=true&source=newChat&skypeTeamsInfo=true";
	
	//TODO
	// get tenants: https://teams.microsoft.com/api/mt/apac/beta/users/tenants or https://teams.microsoft.com/api/mt/part/au-01/beta/users/tenantsv2
	// https://teams.microsoft.com/api/mt/part/au-01/beta/contactsv3/?pageSize=500
	
	// Do a search for all users with . in their email addresses - doesn't work for Guests
	teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, url, ".", teams_get_friend_list_cb, NULL, TRUE);
	
	// Fetch a list of teams and chats we're part of - doesn't include users for Guests
	url = "/api/csa/api/v1/teams/users/me?isPrefetch=false&enableMembershipSummary=true";
	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, url, NULL, teams_get_friend_list_teams_cb, NULL, TRUE);
	
	// Search all of office for suggestions
	// needs auth with scope of https://substrate.office.com
	url = "/search/api/v1/suggestions?scenario=";
	const gchar *postdata = "{\"EntityRequests\":[{\"EntityType\":\"People\",\"Fields\":[\"DisplayName\",\"MRI\",\"GivenName\",\"Surname\"],\"Query\":{\"QueryString\":\"\",\"DisplayQueryString\":\"\"},\"Provenances\":[\"Mailbox\",\"Directory\"],\"Filter\":{\"And\":[{\"Or\":[{\"Term\":{\"PeopleType\":\"Person\"}},{\"Term\":{\"PeopleType\":\"Other\"}}]},{\"Or\":[{\"Term\":{\"PeopleSubtype\":\"OrganizationUser\"}},{\"Term\":{\"PeopleSubtype\":\"Guest\"}}]}]},\"Size\":500,\"From\":0}],\"Cvid\":\"12345678-1234-4321-1234-123412341234\",\"AppName\":\"Microsoft Teams\",\"Scenario\":{\"Name\":\"peoplecache\"}}";
	teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, "substrate.office.com", url, postdata, teams_get_friend_suggestions_cb, NULL, TRUE);

	// Search org chart for people you work with
	gchar *search_url = g_strconcat("/api/v1/workingwith?teamsMri=", purple_url_encode(sa->primary_member_name), "&personaType=User&limit=50", NULL);
	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, "aus.loki.delve.office.com", search_url, NULL, teams_get_workingwith_cb, NULL, TRUE);
	g_free(search_url);

	// The mt/beta endpoints need the MT bearer token, which may not have arrived yet
	// on the first pass; teams_mt_oauth_cb() re-runs just these once it has.
	teams_get_mt_beta_contacts(sa);

	// Look up all the contacts in the buddy list
	teams_lookup_buddy_list_contacts(sa);

	return FALSE;
}

/* The two mt/beta contact endpoints (People app contactsv3 + the personal buddy
 * list) are the only friend-list calls that depend on sa->mt_access_token. Split
 * them out so teams_mt_oauth_cb() can retry ONLY these when the MT token arrives,
 * instead of re-running the whole ~7-call teams_get_friend_list() pipeline. */
void
teams_get_mt_beta_contacts(TeamsAccount *sa)
{
	const gchar *url;

	if (!PURPLE_IS_CONNECTION(sa->pc))
		return;

	// Search the People app
	url = "/api/mt/beta/contactsv3/";
	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, url, NULL, teams_get_friend_list_cb, NULL, TRUE);

	// Teams personal has a buddy list?!@
	url = "/api/mt/beta/contacts/buddylist?migrationRequested=true&federatedContactsSupported=true";
	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, url, NULL, teams_get_buddylist_cb, NULL, TRUE);
}

typedef struct {
	TeamsAccount *sa;
	gchar *chatname;
	gchar *teams_join_link;
	gchar *subject;
} TeamsCalendarNotificationData;

gboolean
teams_calendar_timer_cb(gpointer user_data)
{
	TeamsCalendarNotificationData *data = user_data;
	TeamsAccount *sa = data->sa;
	PurpleConnection *pc = sa->pc;

	if (PURPLE_IS_CONNECTION(pc)) {
		gchar *chatname = data->chatname;
		PurpleChatConversation *chatconv = purple_conversations_find_chat_with_account(chatname, sa->account);
		if (!chatconv) {
			chatconv = purple_serv_got_joined_chat(pc, g_str_hash(chatname), chatname);
			purple_conversation_set_data(PURPLE_CONVERSATION(chatconv), "chatname", g_strdup(chatname));

			if (data->subject && *data->subject) {
				purple_chat_conversation_set_topic(chatconv, NULL, data->subject);
				purple_conversation_set_title(PURPLE_CONVERSATION(chatconv), data->subject);
			}
			
			teams_get_conversation_history(sa, chatname);
			teams_get_thread_users(sa, chatname);
		}

		gchar *html = g_strdup_printf("%s <a href=\"%s\">%s</a>", _("Reminder: You have a Teams meeting starting soon"), data->teams_join_link, _("Join Teams Meeting"));
		purple_conversation_write_system_message(PURPLE_CONVERSATION(chatconv), html, PURPLE_MESSAGE_NO_LOG | PURPLE_MESSAGE_NOTIFY | PURPLE_MESSAGE_RECV);
		g_free(html);
	}
	
	g_free(data->subject);
	g_free(data->chatname);
	g_free(data->teams_join_link);
	g_free(data);
	return FALSE;
}

static void
teams_got_calendar(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	JsonObject *obj;
	JsonArray *events;
	guint index, length;
	
	if (node == NULL)
		return;
	obj = json_node_get_object(node);
	events = json_object_get_array_member(obj, "value");
	length = json_array_get_length(events);
	
	gint calendar_notify_minutes = purple_account_get_int(sa->account, "calendar_notify_minutes", 0);
	gint calendar_notify_seconds = calendar_notify_minutes * 60;
	
	for(index = 0; index < length; index++)
	{
		JsonObject *event = json_array_get_object_element(events, index);
		gboolean isOnlineMeeting = json_object_get_boolean_member(event, "isOnlineMeeting");

		if (!isOnlineMeeting) {
			continue;
		}

		const gchar *iCalUID = json_object_get_string_member(event, "iCalUID");
		if (g_hash_table_contains(sa->calendar_reminder_timeouts, iCalUID)) {
			continue;
		}
		
		const gchar *skypeTeamsMeetingUrl = json_object_get_string_member(event, "skypeTeamsMeetingUrl");
		JsonObject *skypeTeamsDataObject = json_object_get_object_member(event, "skypeTeamsDataObject");
		const gchar *chatname = json_object_get_string_member(skypeTeamsDataObject, "cid");
		const gchar *subject = json_object_get_string_member(event, "subject");
		const gchar *startTime = json_object_get_string_member(event, "startTime");
		time_t event_timestamp = purple_str_to_time(startTime, TRUE, NULL, NULL, NULL);
		gint seconds_until_event = event_timestamp - time(NULL);

		purple_debug_info("teams", "Teams meeting %s for chat %s starting at %s\n", subject && *subject ? subject : "", chatname, startTime);

		if (seconds_until_event <= calendar_notify_seconds) {
			continue;
		}

		TeamsCalendarNotificationData *data = g_new0(TeamsCalendarNotificationData, 1);
		data->sa = sa;
		data->chatname = g_strdup(chatname);
		data->subject = g_strdup(subject);
		data->teams_join_link = g_strdup(skypeTeamsMeetingUrl);
		
		// Set a timer to go off at X minutes before the start time to write a message to the conversation
		guint timer = purple_timeout_add_seconds(seconds_until_event - calendar_notify_seconds, teams_calendar_timer_cb, data);
		g_hash_table_insert(sa->calendar_reminder_timeouts, g_strdup(iCalUID), GUINT_TO_POINTER(timer));
	}
}


gboolean
teams_check_calendar(TeamsAccount *sa)
{
	PurpleConnection *pc = sa->pc;
	if (!PURPLE_IS_CONNECTION(pc)) {
		return FALSE;
	}

	gint calendar_notify_minutes = purple_account_get_int(sa->account, "calendar_notify_minutes", 0);
	if (calendar_notify_minutes > 0) {
		struct tm *tm;
		time_t start_time = time(NULL);
		tm = localtime(&start_time);
		gchar *start_date = g_strdup(purple_url_encode(purple_utf8_strftime("%Y-%m-%dT%H:%M:%S%z", tm)));

		time_t end_time = time(NULL) + TEAMS_CALENDAR_REFRESH_MINUTES * 60;
		tm = localtime(&end_time);
		gchar *end_date = g_strdup(purple_url_encode(purple_utf8_strftime("%Y-%m-%dT%H:%M:%S%z", tm)));
		
		gchar *url = g_strconcat("/api/mt/part/au-01/v2.0/me/calendars/default/calendarView?StartDate=", start_date, "&EndDate=", end_date, "&shouldDecryptData=true", NULL);

		teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, url, NULL, teams_got_calendar, NULL, TRUE);

		g_free(start_date);
		g_free(end_date);
		g_free(url);
	}
	return TRUE;
}



void
teams_auth_accept_cb(
#if PURPLE_VERSION_CHECK(3, 0, 0)
	const gchar *who,
#endif
	gpointer sender)
{
	PurpleBuddy *buddy = sender;
	TeamsAccount *sa;
	gchar *url = NULL;
	gchar *buddy_name;
	
	sa = purple_connection_get_protocol_data(purple_account_get_connection(purple_buddy_get_account(buddy)));
	buddy_name = g_strdup(purple_buddy_get_name(buddy));
	
	url = g_strdup_printf("/contacts/v2/users/SELF/invites/%s%s/accept", teams_user_url_prefix(buddy_name), purple_url_encode(buddy_name));
	teams_post_or_get(sa, TEAMS_METHOD_PUT | TEAMS_METHOD_SSL, TEAMS_NEW_CONTACTS_HOST, url, NULL, NULL, NULL, TRUE);
	g_free(url);
	
	// Subscribe to status/message updates
	teams_subscribe_to_single_contact_status(sa, buddy_name);
	g_free(buddy_name);
	teams_get_icon_now(buddy);
}

void
teams_auth_reject_cb(
#if PURPLE_VERSION_CHECK(3, 0, 0)
	const gchar *who,
#endif
	gpointer sender)
{
	PurpleBuddy *buddy = sender;
	TeamsAccount *sa;
	gchar *url = NULL;
	gchar *buddy_name;
	
	sa = purple_connection_get_protocol_data(purple_account_get_connection(purple_buddy_get_account(buddy)));
	buddy_name = g_strdup(purple_buddy_get_name(buddy));
	
	url = g_strdup_printf("/contacts/v2/users/SELF/invites/%s%s/decline", teams_user_url_prefix(buddy_name), purple_url_encode(buddy_name));
	
	teams_post_or_get(sa, TEAMS_METHOD_PUT | TEAMS_METHOD_SSL, TEAMS_NEW_CONTACTS_HOST, url, NULL, NULL, NULL, TRUE);
	
	g_free(url);
	g_free(buddy_name);
}

static void
teams_got_authrequests(TeamsAccount *sa, JsonNode *node, gpointer user_data)
{
	JsonObject *requests;
	JsonArray *invite_list;
	guint index, length;
	time_t latest_timestamp = 0;

	if (node == NULL)
		return;

	requests = json_node_get_object(node);
	invite_list = json_object_get_array_member(requests, "invite_list");
	length = json_array_get_length(invite_list);
	for(index = 0; index < length; index++)
	{
		JsonObject *invite = json_array_get_object_element(invite_list, index);
		JsonArray *invites = json_object_get_array_member(invite, "invites");
		const gchar *event_time_iso = json_object_get_string_member(json_array_get_object_element(invites, 0), "time");
		time_t event_timestamp = purple_str_to_time(event_time_iso, TRUE, NULL, NULL, NULL);
		const gchar *sender = json_object_get_string_member(invite, "mri");
		const gchar *greeting = json_object_get_string_member(invite, "greeting");
		if (!greeting)
			greeting = json_object_get_string_member(json_array_get_object_element(invites, 0), "message");
		const gchar *displayname = json_object_get_string_member(invite, "displayname");
		
		latest_timestamp = MAX(latest_timestamp, event_timestamp);
		if (sa->last_authrequest && latest_timestamp <= sa->last_authrequest)
			continue;
		
		if (sender == NULL)
			continue;
		sender = teams_strip_user_prefix(sender);
		
		purple_account_request_authorization(
				sa->account, sender, NULL,
				displayname, greeting, FALSE,
				teams_auth_accept_cb, teams_auth_reject_cb, purple_buddy_new(sa->account, sender, displayname));
		
	}
	
	sa->last_authrequest = latest_timestamp;
}

gboolean
teams_check_authrequests(TeamsAccount *sa)
{
	//TODO
	return FALSE;
	
	teams_post_or_get(sa, TEAMS_METHOD_GET | TEAMS_METHOD_SSL, TEAMS_NEW_CONTACTS_HOST, "/contacts/v2/users/SELF/invites", NULL, teams_got_authrequests, NULL, TRUE);
	return TRUE;
}


void
teams_add_buddy_with_invite(PurpleConnection *pc, PurpleBuddy *buddy, PurpleGroup *group, const char *message)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	gchar *postdata;
	const gchar *url = "/contacts/v2/users/SELF/contacts";
	JsonObject *obj;
	gchar *buddy_name, *mri;
	
	//https://contacts.skype.com/contacts/v2/users/SELF/contacts
	// POST {"mri":"2:eionrobb@dequis.onmicrosoft.com","greeting":"Hi, eionrobb@dequis.onmicrosoft.com, I'd like to add you as a contact."}
	
	buddy_name = g_strdup(purple_buddy_get_name(buddy));
	mri = g_strconcat(teams_user_url_prefix(buddy_name), buddy_name, NULL);
	
	obj = json_object_new();
	
	json_object_set_string_member(obj, "mri", mri);
	json_object_set_string_member(obj, "greeting", message ? message : _("Please authorize me so I can add you to my buddy list."));
	postdata = teams_jsonobj_to_string(obj);
	
	teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_NEW_CONTACTS_HOST, url, postdata, NULL, NULL, TRUE);
	
	g_free(mri);
	g_free(postdata);
	json_object_unref(obj);
	
	// Subscribe to status/message updates
	teams_subscribe_to_single_contact_status(sa, buddy_name);
	g_free(buddy_name);
	teams_get_icon_now(buddy);
}

void 
teams_add_buddy(PurpleConnection *pc, PurpleBuddy *buddy, PurpleGroup *group)
{
	teams_add_buddy_with_invite(pc, buddy, group, NULL);
}

void
teams_buddy_remove(PurpleConnection *pc, PurpleBuddy *buddy, PurpleGroup *group)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	gchar *url;
	const gchar *buddy_name = purple_buddy_get_name(buddy);
	
	url = g_strdup_printf("/contacts/v2/users/SELF/contacts/%s%s", teams_user_url_prefix(buddy_name), purple_url_encode(buddy_name));
	
	teams_post_or_get(sa, TEAMS_METHOD_DELETE | TEAMS_METHOD_SSL, TEAMS_NEW_CONTACTS_HOST, url, NULL, NULL, NULL, TRUE);
	
	g_free(url);
	
	teams_unsubscribe_from_contact_status(sa, buddy_name);
}

void
teams_buddy_block(PurpleConnection *pc, const char *name)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	gchar *url;
	gchar *postdata;
	
	// Old skype (teams personal?)
	url = g_strdup_printf("/contacts/v2/users/SELF/contacts/blocklist/%s%s", teams_user_url_prefix(name), purple_url_encode(name));
	postdata = g_strdup("{\"report_abuse\":\"false\",\"ui_version\":\"skype.com\"}");
	
	teams_post_or_get(sa, TEAMS_METHOD_PUT | TEAMS_METHOD_SSL, TEAMS_NEW_CONTACTS_HOST, url, postdata, NULL, NULL, TRUE);

	g_free(url);
	g_free(postdata);
	
	// New teams
	url = g_strdup(TEAMS_PROFILES_PREFIX "userSettings/blocklist/manage");
	postdata = g_strdup_printf("{\"add\":[\"%s%s\"]}", teams_user_url_prefix(name), name);
	
	teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, url, postdata, NULL, NULL, TRUE);

	g_free(url);
	g_free(postdata);
}

void
teams_buddy_unblock(PurpleConnection *pc, const char *name)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(pc);
	gchar *url;
	gchar *postdata;
	
	// Old skype (teams personal?)
	url = g_strdup_printf("/contacts/v2/users/SELF/contacts/blocklist/%s%s", teams_user_url_prefix(name), purple_url_encode(name));
	
	teams_post_or_get(sa, TEAMS_METHOD_DELETE | TEAMS_METHOD_SSL, TEAMS_NEW_CONTACTS_HOST, url, NULL, NULL, NULL, TRUE);

	g_free(url);
	
	// New teams
	url = g_strdup(TEAMS_PROFILES_PREFIX "userSettings/blocklist/manage");
	postdata = g_strdup_printf("{\"remove\":[\"%s%s\"]}", teams_user_url_prefix(name), name);
	
	teams_post_or_get(sa, TEAMS_METHOD_POST | TEAMS_METHOD_SSL, TEAMS_BASE_ORIGIN_HOST, url, postdata, NULL, NULL, TRUE);

	g_free(url);
	g_free(postdata);
}

// TODO
// add_allow
// POST https://teams.microsoft.com/api/mt/beta/userSettings/acceptlist/manage
// {
//	"add": ["8:orgid:...."]
//}
// or is it
// POST https://teams.live.com/api/mt/beta/contacts/buddylist/TflContacts/managebuddies?migrationRequested=true&federatedContactsSupported=true&ggEnabled=true&skipBuddylistFetch=true
// {"add":[{"mri":"8:live:....","displayName":"...."}]}


void
teams_set_mood_message(TeamsAccount *sa, const gchar *mood)
{
	JsonObject *obj;
	gchar *post;
	
	obj = json_object_new();
	
	// mood should be HTML
	json_object_set_string_member(obj, "message", mood ? mood : "");
	json_object_set_string_member(obj, "expiry", "9999-12-31T00:00:00.000Z");
	
	post = teams_jsonobj_to_string(obj);
	
	// TODO maybe url changed? https://teams.microsoft.com/ups/apac/v1/me/publishnote
	teams_post_or_get(sa, TEAMS_METHOD_PUT | TEAMS_METHOD_SSL, TEAMS_PRESENCE_HOST, "/v1/me/publishnote", post, NULL, NULL, TRUE);
	
	g_free(post);
	json_object_unref(obj);
}

gchar *
teams_chat_get_cb_alias(PurpleConnection *gc, int id, const char *who)
{
	TeamsAccount *sa = purple_connection_get_protocol_data(gc);
	PurpleBuddy *buddy = purple_blist_find_buddy(sa->account, who);
	if (buddy)
	{
		TeamsBuddy *sbuddy = purple_buddy_get_protocol_data(buddy);
		if (sbuddy && sbuddy->display_name) {
			return g_strdup(sbuddy->display_name);
		}
	}

	PurpleChatConversation *chat = purple_conversations_find_chat(gc, id);
	if (chat == NULL) {
		return NULL;
	}
	PurpleChatUser *cb = purple_chat_conversation_find_user(chat, who);
	if (cb == NULL) {
		return NULL;
	}
	
	return g_strdup(cb->alias);
}
