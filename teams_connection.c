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
 
#include "teams_connection.h"

#include "glib.h"
#include "http.h"

static void
teams_destroy_connection(TeamsConnection *conn)
{
	g_free(conn->url);
	g_free(conn);
}

static void
teams_post_or_get_cb(PurpleHttpConnection *http_conn, PurpleHttpResponse *response, gpointer user_data)
{
	TeamsConnection *conn = user_data;
	const gchar *data;
	gsize len;
	
	data = purple_http_response_get_data(response, &len);

	/* Opt-in diagnostic: response bodies can carry names, MRIs and tokens, so only
	 * emit them when the user has explicitly enabled verbose + unsafe debugging
	 * (purple_debug -U / -V), never at the default level. */
	if (purple_debug_is_verbose() && purple_debug_is_unsafe()) {
		int code = purple_http_response_get_code(response);
		const gchar *errmsg = purple_http_response_get_error(response);
		purple_debug_info("teams", "HTTP-DIAG url=%s code=%d len=%u err=%s body=%.240s\n",
			conn->url ? conn->url : "(null)", code, (unsigned)len,
			errmsg ? errmsg : "-", (len && data) ? data : "");
	}

	if (conn->callback != NULL) {
		if (!len)
		{
			purple_debug_info("teams", "No data in response\n");
			conn->callback(conn->sa, NULL, conn->user_data);
		} else {
			JsonParser *parser = json_parser_new();
			GError *error = NULL;
			if (!json_parser_load_from_data(parser, data, len, &error))
			{
				if (conn->error_callback != NULL) {
					conn->error_callback(conn->sa, data, len, conn->user_data);
				} else {
					purple_debug_error("teams", "Error parsing response: %s (%s)\n", error ? error->message : "", data);
				}
			} else {
				JsonNode *root = json_parser_get_root(parser);
				
				purple_debug_info("teams", "executing callback for %s\n", conn->url);
				conn->callback(conn->sa, root, conn->user_data);
			}
			g_object_unref(parser);
		}
	}
	
	teams_destroy_connection(conn);
}

/* The host and paths that are compiled in belong to one region: the messaging host is
 * "apac.ng.msg.teams.microsoft.com", and the paths on teams.microsoft.com name "apac" or the
 * partition "au-01". A tenant elsewhere is answered through them too, but its requests then
 * go by way of that region. The authz response says where the tenant's own services are. */
#ifndef ENABLE_TEAMS_PERSONAL
#define TEAMS_REGION_MSG_SUFFIX ".ng.msg.teams.microsoft.com"

static gchar *
teams_region_gtm(JsonObject *region_gtms, const gchar *name, const gchar *prefix)
{
	const gchar *value;

	if (region_gtms == NULL || !json_object_has_member(region_gtms, name)) {
		return NULL;
	}
	value = json_node_get_value_type(json_object_get_member(region_gtms, name)) == G_TYPE_STRING ?
		json_object_get_string_member(region_gtms, name) : NULL;
	if (value == NULL || !g_str_has_prefix(value, prefix)) {
		return NULL;
	}
	return g_strdup(value + strlen(prefix));
}

/* A host name or path taken from the response goes into our requests: letters, digits, '-' and
 * separator only, and something between the separators. */
static gboolean
teams_region_value_ok(const gchar *value, gchar separator)
{
	const gchar *p;

	if (value == NULL || *value == '\0' || *value == separator) {
		return FALSE;
	}
	for (p = value; *p != '\0'; p++) {
		if (!g_ascii_isalnum(*p) && *p != '-' && *p != separator) {
			return FALSE;
		}
		if (*p == separator && (p[1] == separator || p[1] == '\0')) {
			return FALSE;
		}
	}
	return TRUE;
}
#endif /* !ENABLE_TEAMS_PERSONAL */

void
teams_region_services_set(TeamsAccount *sa, JsonObject *region_gtms)
{
#ifndef ENABLE_TEAMS_PERSONAL
	gchar *value;
#endif

	g_free(sa->chat_service_host);
	g_free(sa->middle_tier_path);
	g_free(sa->presence_ups_path);
	sa->chat_service_host = NULL;
	sa->middle_tier_path = NULL;
	sa->presence_ups_path = NULL;

#ifndef ENABLE_TEAMS_PERSONAL
	/* "https://de.ng.msg.teams.microsoft.com" */
	value = teams_region_gtm(region_gtms, "chatService", "https://");
	if (teams_region_value_ok(value, '.') && g_str_has_suffix(value, TEAMS_REGION_MSG_SUFFIX) &&
			strlen(value) > strlen(TEAMS_REGION_MSG_SUFFIX)) {
		sa->chat_service_host = value;
	} else {
		g_free(value);
	}

	/* "https://teams.microsoft.com/api/mt/emea" */
	value = teams_region_gtm(region_gtms, "middleTier", "https://" TEAMS_BASE_ORIGIN_HOST "/api/mt/");
	if (teams_region_value_ok(value, '/')) {
		sa->middle_tier_path = g_strconcat("/api/mt/", value, NULL);
	}
	g_free(value);

	/* "https://teams.microsoft.com/ups/emea" */
	value = teams_region_gtm(region_gtms, "presenceUPS", "https://" TEAMS_BASE_ORIGIN_HOST "/ups/");
	if (teams_region_value_ok(value, '/')) {
		sa->presence_ups_path = g_strconcat("/ups/", value, NULL);
	}
	g_free(value);
#else
	(void) region_gtms;
#endif
}

gchar *
teams_region_url_path(TeamsAccount *sa, const gchar *path)
{
#ifndef ENABLE_TEAMS_PERSONAL
	static const struct { const gchar *compiled; gboolean middle_tier; } regional[] = {
		{"/api/mt/part/au-01/", TRUE},
		{"/api/mt/apac/", TRUE},
		{"/ups/apac/", FALSE},
	};
	guint i;

	for (i = 0; i < G_N_ELEMENTS(regional); i++) {
		const gchar *own = regional[i].middle_tier ? sa->middle_tier_path : sa->presence_ups_path;

		if (own != NULL && g_str_has_prefix(path, regional[i].compiled)) {
			/* keep the '/' that ends the compiled-in part */
			return g_strconcat(own, path + strlen(regional[i].compiled) - 1, NULL);
		}
	}
#else
	(void) sa;
#endif
	return g_strdup(path);
}

TeamsConnection *teams_post_or_get_with_error(TeamsAccount *sa, TeamsMethod method,
		const gchar *host, const gchar *url, const gchar *postdata,
		TeamsProxyCallbackFunc callback_func, TeamsProxyCallbackErrorFunc error_callback_func,
		gpointer user_data, gboolean keepalive)
{
	TeamsConnection *conn;
	PurpleHttpRequest *request;
	const gchar* const *languages;
	gchar *language_names;
	gchar *real_url;
	
	g_return_val_if_fail(host != NULL, NULL);
	g_return_val_if_fail(url != NULL, NULL);
	g_return_val_if_fail(sa && sa->conns != NULL, NULL);
	
	{
		/* host and url themselves stay as they are: the headers below are chosen by them */
		const gchar *real_host = host;
		gchar *real_path = NULL;

		if (g_str_equal(host, TEAMS_CONTACTS_HOST) && sa->chat_service_host != NULL) {
			real_host = sa->chat_service_host;
		} else if (g_str_equal(host, TEAMS_BASE_ORIGIN_HOST)) {
			real_path = teams_region_url_path(sa, url);
		}
		real_url = g_strdup_printf("%s://%s%s", method & TEAMS_METHOD_SSL ? "https" : "http", real_host, real_path ? real_path : url);
		g_free(real_path);
	}
	
	purple_debug_info("teams", "Fetching url %s\n", real_url);
	
	request = purple_http_request_new(real_url);
	if (method & TEAMS_METHOD_POST) {
		purple_http_request_set_method(request, "POST");
	} else if (method & TEAMS_METHOD_PUT) {
		purple_http_request_set_method(request, "PUT");
	} else if (method & TEAMS_METHOD_DELETE) {
		purple_http_request_set_method(request, "DELETE");
	}
	if (keepalive) {
		purple_http_request_set_keepalive_pool(request, sa->keepalive_pool);
	}
	
	purple_http_request_set_max_redirects(request, 0);
	purple_http_request_set_timeout(request, 120);
	purple_http_request_set_max_len(request, -1);
	
	if (method & (TEAMS_METHOD_POST | TEAMS_METHOD_PUT)) {
		if (postdata && (postdata[0] == '[' || postdata[0] == '{')) {
			purple_http_request_header_set(request, "Content-Type", "application/json"); // hax
		} else {
			purple_http_request_header_set(request, "Content-Type", "application/x-www-form-urlencoded");
		}
		if (postdata && *postdata) {
			purple_http_request_set_contents(request, postdata, strlen(postdata));
		}
		
		//Zero-length PUT's dont get the content-length header set
		if ((method & TEAMS_METHOD_PUT) && (!postdata || !*postdata)) {
			purple_http_request_header_set(request, "Content-Length", "0");
		}
	}
	
	purple_http_request_header_set(request, "BehaviorOverride", "redirectAs404");
#ifdef ENABLE_TEAMS_PERSONAL
	purple_http_request_header_set(request, "X-MS-Client-Consumer-Type", "teams4life");
#endif
	purple_http_request_header_set(request, "User-Agent", TEAMS_USER_AGENT);
	
	if ((g_str_equal(host, TEAMS_CONTACTS_HOST) || g_str_equal(host, TEAMS_VIDEOMAIL_HOST) || g_str_equal(host, TEAMS_NEW_CONTACTS_HOST)) &&
		(!g_str_equal(host, TEAMS_BASE_ORIGIN_HOST) || g_str_has_prefix(url, "/api/chatsvc"))) {
#ifdef ENABLE_TEAMS_PERSONAL
		/* Personal/TFL: consumer auth splits by host (both verified live against MS):
		 *  - contacts.skype.com (TEAMS_NEW_CONTACTS_HOST, the classic Skype contacts svc)
		 *    wants "X-Skypetoken" ONLY — "Authentication: skypetoken=" gets 401 there.
		 *  - teams.live.com chatsvc/consumer wants "Authentication: skypetoken=" + ms-ic3
		 *    product tfl — and rejects X-Skypetoken.
		 * (The mt/beta endpoints are NOT here — they need Bearer<mtsvc>+X-Skypetoken and
		 * fall through to the TEAMS_BASE_ORIGIN_HOST branch below.) */
		if (g_str_equal(host, TEAMS_NEW_CONTACTS_HOST)) {
			purple_http_request_header_set(request, "X-Skypetoken", sa->skype_token);
		} else {
			purple_http_request_header_set_printf(request, "Authentication", "skypetoken=%s", sa->skype_token);
			purple_http_request_header_set(request, "ms-ic3-product", "tfl");
			purple_http_request_header_set(request, "ms-ic3-additional-product", "Sfl");
		}
#else
		purple_http_request_header_set(request, "X-Skypetoken", sa->skype_token);
#endif
		purple_http_request_header_set(request, "X-Stratus-Caller", TEAMS_CLIENTINFO_NAME);
		purple_http_request_header_set(request, "X-Stratus-Request", "abcd1234");
		purple_http_request_header_set(request, "Origin", "https://" TEAMS_BASE_ORIGIN_HOST);
		purple_http_request_header_set(request, "Referer", "https://" TEAMS_BASE_ORIGIN_HOST "/");
		purple_http_request_header_set(request, "Accept", "application/json; ver=1.0;");
		
	} else if (g_str_equal(host, TEAMS_GRAPH_HOST)) {
		purple_http_request_header_set(request, "X-Skypetoken", sa->skype_token);
		purple_http_request_header_set(request, "Accept", "application/json");
		
	} else if (g_str_equal(host, TEAMS_DEFAULT_CONTACT_SUGGESTIONS_HOST)) {
		purple_http_request_header_set(request, "X-RecommenderServiceSettings", "{\"experiment\":\"default\",\"recommend\":\"true\"}");
		purple_http_request_header_set(request, "X-ECS-ETag", TEAMS_CLIENTINFO_NAME);
		purple_http_request_header_set(request, "X-Skypetoken", sa->skype_token);
		purple_http_request_header_set(request, "Accept", "application/json");
		purple_http_request_header_set(request, "X-Skype-Client", TEAMS_CLIENTINFO_VERSION);
		
	} else if (g_str_equal(host, TEAMS_PRESENCE_HOST)) {
		if (sa->presence_access_token != NULL) {
			purple_http_request_header_set_printf(request, "Authorization", "Bearer %s", sa->presence_access_token);
		} else {
			purple_http_request_header_set(request, "X-Skypetoken", sa->skype_token);
		}
		purple_http_request_header_set(request, "Accept", "application/json");
		purple_http_request_header_set(request, "x-ms-client-user-agent", "Teams-V2-Desktop");
		purple_http_request_header_set(request, "x-ms-correlation-id", "1");
		purple_http_request_header_set(request, "x-ms-client-version", TEAMS_CLIENTINFO_VERSION); 
		purple_http_request_header_set(request, "x-ms-endpoint-id", sa->endpoint);
		
	} else if (g_str_equal(host, "substrate.office.com")) {
		purple_http_request_header_set_printf(request, "Authorization", "Bearer %s", sa->substrate_access_token);
		purple_http_request_header_set(request, "Accept", "application/json");
#ifdef ENABLE_TEAMS_PERSONAL
		purple_http_request_header_set(request, "X-AnchorMailbox", sa->username);
#endif
		
	} else if (g_str_equal(host, TEAMS_BASE_ORIGIN_HOST)) { // maybe chatsvcagg.teams.microsoft.com too?
#ifdef ENABLE_TEAMS_PERSONAL
		if (g_str_has_prefix(url, "/api/csa/")) {
			purple_http_request_header_set(request, "ms-ic3-product", "tfl");
			purple_http_request_header_set(request, "ms-ic3-additional-product", "Sfl");
#else
		if (g_str_has_prefix(url, "/api/csa/") && sa->csa_access_token != NULL) {
			purple_http_request_header_set_printf(request, "Authorization", "Bearer %s", sa->csa_access_token);
#endif
		} else {
			/* mt/beta endpoints (contacts/buddylist, contactsv3, users/searchV2, …).
			 * Personal/TFL — VERIFIED live against MS: the CONSUMER mt/beta needs
			 * BOTH an AAD Bearer for the mtsvc audience AND X-Skypetoken; either alone
			 * 401s (Bearer-alone → "UnauthorizedAccess/Workload Unknown"). The right
			 * Bearer is the mt_access_token minted for the
			 * https://mtsvc.fl.teams.microsoft.com/teams.mt.readwrite scope
			 * (teams_login.c). Falls back to id_token until that token arrives (first
			 * fetch may 401; teams_mt_oauth_cb re-fetches once it's in). Work/corporate
			 * uses the same shape with its own mtsvc-audience token. */
			const gchar *mt_bearer = sa->mt_access_token ? sa->mt_access_token : sa->id_token;
			purple_http_request_header_set_printf(request, "Authorization", "Bearer %s", mt_bearer);
		}
		purple_http_request_header_set(request, "X-Skypetoken", sa->skype_token);
		purple_http_request_header_set(request, "Accept", "application/json");
		
	} else {
		purple_http_request_header_set(request, "Accept", "*/*");
		purple_http_request_set_cookie_jar(request, sa->cookie_jar);
	}
	
	/* Tell the server what language we accept, so that we get error messages in our language (rather than our IP's) */
	languages = g_get_language_names();
	language_names = g_strjoinv(", ", (gchar **)languages);
	purple_util_chrreplace(language_names, '_', '-');
	purple_http_request_header_set(request, "Accept-Language", language_names);
	g_free(language_names);
	
	conn = g_new0(TeamsConnection, 1);
	conn->sa = sa;
	conn->user_data = user_data;
	conn->url = real_url;
	conn->callback = callback_func;
	conn->error_callback = error_callback_func;

	conn->http_conn = purple_http_request(sa->pc, request, teams_post_or_get_cb, conn);
	if (conn->http_conn != NULL) {
		purple_http_connection_set_add(sa->conns, conn->http_conn);
	}
	
	purple_http_request_unref(request);

	return conn;
}

/* Back-compat wrapper: most callers don't need a distinct error callback (the parse
 * failure is just logged). Those that must advance state even on an unparseable body
 * call teams_post_or_get_with_error() directly. */
TeamsConnection *teams_post_or_get(TeamsAccount *sa, TeamsMethod method,
		const gchar *host, const gchar *url, const gchar *postdata,
		TeamsProxyCallbackFunc callback_func, gpointer user_data,
		gboolean keepalive)
{
	return teams_post_or_get_with_error(sa, method, host, url, postdata,
			callback_func, NULL, user_data, keepalive);
}
