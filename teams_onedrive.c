/* Files sent through OneDrive, the pieces without network: see teams_onedrive.h. */
#include "teams_onedrive.h"
#include <string.h>

gboolean
teams_onedrive_is_chat_folder(const gchar *name)
{
	gchar *lower;
	gboolean chat;

	if (name == NULL || strstr(name, "Microsoft Teams") == NULL) {
		return FALSE;
	}
	lower = g_utf8_strdown(name, -1);
	chat = strstr(lower, "chat") != NULL;
	g_free(lower);
	return chat;
}

gchar *
teams_onedrive_site_url(const gchar *drive_web_url)
{
	gchar *trimmed, *slash, *site;

	if (drive_web_url == NULL) {
		return g_strdup("");
	}
	trimmed = g_strdup(drive_web_url);
	while (*trimmed && g_str_has_suffix(trimmed, "/")) {
		trimmed[strlen(trimmed) - 1] = '\0';
	}
	slash = strrchr(trimmed, '/');
	if (slash == NULL) {
		site = g_strdup(drive_web_url);
	} else {
		site = g_strndup(trimmed, slash - trimmed + 1);
	}
	g_free(trimmed);
	return site;
}

static const gchar *
member_string(JsonObject *obj, const gchar *name)
{
	JsonNode *node;

	if (obj == NULL || !json_object_has_member(obj, name)) {
		return NULL;
	}
	node = json_object_get_member(obj, name);
	if (!JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_STRING) {
		return NULL;
	}
	return json_node_get_string(node);
}

static JsonObject *
member_object(JsonObject *obj, const gchar *name)
{
	JsonNode *node;

	if (obj == NULL || !json_object_has_member(obj, name)) {
		return NULL;
	}
	node = json_object_get_member(obj, name);
	return JSON_NODE_HOLDS_OBJECT(node) ? json_node_get_object(node) : NULL;
}

const gchar *
teams_onedrive_object_id(const gchar *mri)
{
	if (mri == NULL) {
		return NULL;
	}
	if (g_str_has_prefix(mri, "8:")) {
		mri += 2;
	}
	if (!g_str_has_prefix(mri, "orgid:") || mri[6] == '\0') {
		return NULL;
	}
	return mri + 6;
}

JsonObject *
teams_onedrive_invite_body(const gchar *object_id)
{
	JsonObject *body = json_object_new();
	JsonObject *recipient = json_object_new();
	JsonArray *recipients = json_array_new();
	JsonArray *roles = json_array_new();

	json_object_set_string_member(recipient, "objectId", object_id);
	json_array_add_object_element(recipients, recipient);
	json_array_add_string_element(roles, "read");
	json_object_set_array_member(body, "recipients", recipients);
	json_object_set_array_member(body, "roles", roles);
	json_object_set_boolean_member(body, "requireSignIn", TRUE);
	json_object_set_boolean_member(body, "sendInvitation", FALSE);
	return body;
}

JsonObject *
teams_onedrive_invite_permission(JsonObject *answer)
{
	JsonArray *value;
	JsonNode *first;

	if (answer == NULL || !json_object_has_member(answer, "value")) {
		return NULL;
	}
	value = json_object_get_array_member(answer, "value");
	if (value == NULL || json_array_get_length(value) == 0) {
		return NULL;
	}
	first = json_array_get_element(value, 0);
	if (first == NULL || !JSON_NODE_HOLDS_OBJECT(first)) {
		return NULL;
	}
	return json_object_ref(json_node_get_object(first));
}

JsonObject *
teams_onedrive_file_entry(JsonObject *item, JsonObject *link, const gchar *site)
{
	JsonObject *entry = json_object_new();
	JsonObject *file_info = json_object_new();
	JsonObject *chiclet = json_object_new();
	JsonObject *preview = json_object_new();
	JsonObject *sharepoint_ids = json_object_new();
	JsonObject *ids = member_object(item, "sharepointIds");
	JsonObject *link_link = member_object(link, "link");
	const gchar *name = member_string(item, "name");
	const gchar *url = member_string(item, "webUrl");
	const gchar *unique = member_string(ids, "listItemUniqueId");
	const gchar *site_id = member_string(ids, "siteId");
	const gchar *share_url = member_string(link_link, "webUrl");
	const gchar *share_id = member_string(link, "id");
	const gchar *scope = member_string(link_link, "scope");
	const gchar *dot;
	gchar *ext;

	if (name == NULL || *name == '\0') {
		name = "file";
	}
	dot = strrchr(name, '.');
	ext = (dot != NULL && dot != name) ? g_utf8_strdown(dot + 1, -1) : g_strdup("");
	if (url == NULL) {
		url = "";
	}
	if (unique == NULL) {
		unique = "";
	}
	if (site == NULL) {
		site = "";
	}

	json_object_set_string_member(entry, "@type", "http://schema.skype.com/File");
	json_object_set_int_member(entry, "version", 2);
	json_object_set_string_member(entry, "id", unique);
	json_object_set_string_member(entry, "itemid", unique);
	json_object_set_string_member(entry, "baseUrl", site);
	json_object_set_string_member(entry, "type", ext);
	json_object_set_string_member(entry, "fileType", ext);
	json_object_set_string_member(entry, "title", name);
	json_object_set_string_member(entry, "fileName", name);
	json_object_set_string_member(entry, "state", "active");
	json_object_set_string_member(entry, "objectUrl", url);
	json_object_set_string_member(entry, "providerData", "");
	json_object_set_string_member(entry, "permissionScope", scope && *scope ? scope : "users");
	json_object_set_object_member(entry, "botFileProperties", json_object_new());
	json_object_set_null_member(entry, "chicletBreadcrumbs");

	json_object_set_string_member(preview, "previewUrl", "");
	json_object_set_int_member(preview, "previewWidth", 0);
	json_object_set_int_member(preview, "previewHeight", 0);
	json_object_set_object_member(entry, "filePreview", preview);

	json_object_set_string_member(chiclet, "serviceName", "p2p");
	json_object_set_string_member(chiclet, "state", "active");
	json_object_set_object_member(entry, "fileChicletState", chiclet);

	json_object_set_null_member(file_info, "itemId");
	json_object_set_string_member(file_info, "fileUrl", url);
	json_object_set_string_member(file_info, "siteUrl", site);
	json_object_set_string_member(file_info, "serverRelativeUrl", "");
	if (share_url != NULL) {
		json_object_set_string_member(file_info, "shareUrl", share_url);
	} else {
		json_object_set_null_member(file_info, "shareUrl");
	}
	if (share_id != NULL) {
		json_object_set_string_member(file_info, "shareId", share_id);
	} else {
		json_object_set_null_member(file_info, "shareId");
	}
	json_object_set_object_member(entry, "fileInfo", file_info);

	json_object_set_string_member(sharepoint_ids, "listItemUniqueId", unique);
	if (site_id != NULL) {
		json_object_set_string_member(sharepoint_ids, "siteId", site_id);
	} else {
		json_object_set_null_member(sharepoint_ids, "siteId");
	}
	json_object_set_object_member(entry, "sharepointIds", sharepoint_ids);

	g_free(ext);
	return entry;
}
