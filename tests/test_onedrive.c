/* Unit test for teams_onedrive.c (GLib and json-glib only): make check */
#include "teams_onedrive.h"
#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(c) do { if (!(c)) { failures++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
#define CHECK_STR(got, want) do { const gchar *g_ = (got); if (g_strcmp0(g_, (want)) != 0) { failures++; \
	fprintf(stderr, "FAIL %s:%d:\n  got  %s\n  want %s\n", __FILE__, __LINE__, g_ ? g_ : "(null)", (want)); } } while (0)

static JsonObject *
parse(const gchar *json)
{
	JsonParser *parser = json_parser_new();
	JsonObject *obj;

	if (!json_parser_load_from_data(parser, json, -1, NULL)) {
		g_object_unref(parser);
		return NULL;
	}
	obj = json_object_ref(json_node_get_object(json_parser_get_root(parser)));
	g_object_unref(parser);
	return obj;
}

static void test_chat_folder(void)
{
	CHECK(teams_onedrive_is_chat_folder("Microsoft Teams Chat Files"));
	CHECK(teams_onedrive_is_chat_folder("Arquivos de Chat do Microsoft Teams"));
	CHECK(teams_onedrive_is_chat_folder("Microsoft Teams-Chatdateien"));
	CHECK(!teams_onedrive_is_chat_folder("Microsoft Teams Data"));
	CHECK(!teams_onedrive_is_chat_folder("Chat Files"));
	CHECK(!teams_onedrive_is_chat_folder(NULL));
}

static void test_site_url(void)
{
	gchar *site = teams_onedrive_site_url("https://c-my.sharepoint.com/personal/a_c_com/Documents");
	CHECK_STR(site, "https://c-my.sharepoint.com/personal/a_c_com/");
	g_free(site);
	site = teams_onedrive_site_url("https://c-my.sharepoint.com/personal/a_c_com/Documents/");
	CHECK_STR(site, "https://c-my.sharepoint.com/personal/a_c_com/");
	g_free(site);
	site = teams_onedrive_site_url(NULL);
	CHECK_STR(site, "");
	g_free(site);
}

/* the shapes Graph returns, with made-up ids */
static void test_entry(void)
{
	JsonObject *item = parse(
		"{\"id\":\"01X\",\"name\":\"Report Q3.XLSX\","
		"\"webUrl\":\"https://c-my.sharepoint.com/personal/a_c_com/Documents/Microsoft%20Teams%20Chat%20Files/Report%20Q3.XLSX\","
		"\"sharepointIds\":{\"listItemUniqueId\":\"u-1\",\"siteId\":\"s-1\"}}");
	JsonObject *answer = parse("{\"value\":[{\"id\":\"p-1\",\"roles\":[\"read\"],"
		"\"link\":{\"scope\":\"users\",\"type\":\"view\",\"webUrl\":\"https://c-my.sharepoint.com/:x:/g/personal/a_c_com/E1\"}}]}");
	JsonObject *link = teams_onedrive_invite_permission(answer);
	JsonObject *entry = teams_onedrive_file_entry(item, link, "https://c-my.sharepoint.com/personal/a_c_com/");
	JsonObject *file_info = json_object_get_object_member(entry, "fileInfo");

	CHECK_STR(json_object_get_string_member(entry, "@type"), "http://schema.skype.com/File");
	CHECK(json_object_get_int_member(entry, "version") == 2);
	CHECK_STR(json_object_get_string_member(entry, "fileName"), "Report Q3.XLSX");
	CHECK_STR(json_object_get_string_member(entry, "title"), "Report Q3.XLSX");
	CHECK_STR(json_object_get_string_member(entry, "fileType"), "xlsx");
	CHECK_STR(json_object_get_string_member(entry, "type"), "xlsx");
	CHECK_STR(json_object_get_string_member(entry, "id"), "u-1");
	CHECK_STR(json_object_get_string_member(entry, "itemid"), "u-1");
	CHECK_STR(json_object_get_string_member(entry, "permissionScope"), "users");
	CHECK_STR(json_object_get_string_member(entry, "baseUrl"), "https://c-my.sharepoint.com/personal/a_c_com/");
	CHECK_STR(json_object_get_string_member(entry, "objectUrl"),
		"https://c-my.sharepoint.com/personal/a_c_com/Documents/Microsoft%20Teams%20Chat%20Files/Report%20Q3.XLSX");
	CHECK_STR(json_object_get_string_member(file_info, "fileUrl"), json_object_get_string_member(entry, "objectUrl"));
	CHECK_STR(json_object_get_string_member(file_info, "siteUrl"), json_object_get_string_member(entry, "baseUrl"));
	CHECK_STR(json_object_get_string_member(file_info, "shareId"), "p-1");
	CHECK_STR(json_object_get_string_member(file_info, "shareUrl"), "https://c-my.sharepoint.com/:x:/g/personal/a_c_com/E1");
	CHECK(json_object_get_null_member(file_info, "itemId"));
	CHECK_STR(json_object_get_string_member(json_object_get_object_member(entry, "sharepointIds"), "siteId"), "s-1");
	CHECK_STR(json_object_get_string_member(json_object_get_object_member(entry, "fileChicletState"), "serviceName"), "p2p");
	json_object_unref(entry);

	/* no extension, no link: still a whole entry */
	json_object_set_string_member(item, "name", "README");
	entry = teams_onedrive_file_entry(item, NULL, NULL);
	CHECK_STR(json_object_get_string_member(entry, "fileType"), "");
	CHECK_STR(json_object_get_string_member(entry, "baseUrl"), "");
	CHECK(json_object_get_null_member(json_object_get_object_member(entry, "fileInfo"), "shareId"));
	CHECK_STR(json_object_get_string_member(entry, "permissionScope"), "users");
	json_object_unref(entry);

	json_object_unref(link);
	json_object_unref(answer);
	json_object_unref(item);
}

static void test_invite(void)
{
	JsonObject *body = teams_onedrive_invite_body("oid-1");
	JsonArray *recipients = json_object_get_array_member(body, "recipients");
	JsonObject *empty = parse("{\"value\":[]}");

	CHECK_STR(teams_onedrive_object_id("8:orgid:oid-1"), "oid-1");
	CHECK_STR(teams_onedrive_object_id("orgid:oid-1"), "oid-1");
	CHECK(teams_onedrive_object_id("8:live:ana") == NULL);
	CHECK(teams_onedrive_object_id("28:bot") == NULL);
	CHECK(teams_onedrive_object_id("orgid:") == NULL);
	CHECK(teams_onedrive_object_id(NULL) == NULL);

	CHECK(json_array_get_length(recipients) == 1);
	CHECK_STR(json_object_get_string_member(json_array_get_object_element(recipients, 0), "objectId"), "oid-1");
	CHECK_STR(json_array_get_string_element(json_object_get_array_member(body, "roles"), 0), "read");
	CHECK(json_object_get_boolean_member(body, "requireSignIn"));
	CHECK(!json_object_get_boolean_member(body, "sendInvitation"));
	CHECK(teams_onedrive_invite_permission(empty) == NULL);
	CHECK(teams_onedrive_invite_permission(NULL) == NULL);

	json_object_unref(empty);
	json_object_unref(body);
}

int main(void)
{
	test_chat_folder();
	test_invite();
	test_site_url();
	test_entry();
	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	printf("test_onedrive: all passed\n");
	return 0;
}
