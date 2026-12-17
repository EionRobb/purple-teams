/* Files sent the way Teams sends them: the file goes to the sender's OneDrive, in the chat files
 * folder ("Microsoft Teams Chat Files", named in the user's language), shared read-only with the
 * people in the chat (a "specific people" link), and the message carries it in properties.files. The
 * recipients' Teams shows it as a file card; a File.1 <URIObject> on the old Skype media service
 * shows as "Unsupported Content", or as its XML (issue #80).
 *
 * These are the pieces that need no network: GLib and json-glib only. */
#ifndef TEAMS_ONEDRIVE_H
#define TEAMS_ONEDRIVE_H

#include <glib.h>
#include <json-glib/json-glib.h>

#define TEAMS_GRAPH_RESOURCE "https://graph.microsoft.com"
#define TEAMS_GRAPH_URL "https://graph.microsoft.com/v1.0"

/* The folder's name when it has to be made (Teams makes it in the user's language). */
#define TEAMS_ONEDRIVE_CHAT_FOLDER "Microsoft Teams Chat Files"

/* Up to this size one request uploads the file; past it, an upload session in chunks. */
#define TEAMS_ONEDRIVE_SIMPLE_MAX (4 * 1024 * 1024)
/* The chunk size: a multiple of 320 KiB, as Graph asks. */
#define TEAMS_ONEDRIVE_CHUNK (32 * 320 * 1024)

/* Whether a folder at the top of the OneDrive is the chat files folder: its name has
 * "Microsoft Teams" and "chat" (any case), as in "Arquivos de Chat do Microsoft Teams". */
gboolean teams_onedrive_is_chat_folder(const gchar *name);

/* The OneDrive site from the drive's web address: ".../personal/you/Documents" gives
 * ".../personal/you/". */
gchar *teams_onedrive_site_url(const gchar *drive_web_url);

/* The AAD object id in a user's MRI ("8:orgid:<id>" or "orgid:<id>"), or NULL for anyone else
 * (a personal account, a bot...). */
const gchar *teams_onedrive_object_id(const gchar *mri);

/* The body of POST .../items/{item}/invite that lets object_id read the file, as Teams does for
 * the people in the chat: no mail, sign-in needed. Sent with "Prefer: getDefaultLink", it answers
 * {"value": [permission]}, the permission with a "specific people" link. */
JsonObject *teams_onedrive_invite_body(const gchar *object_id);

/* The permission in an invite's answer (a new reference), or NULL. */
JsonObject *teams_onedrive_invite_permission(JsonObject *answer);

/* The entry Teams puts in properties.files for a shared file, from the uploaded driveItem (with
 * id, name, webUrl and sharepointIds), the permission the invite made (id, link.webUrl and
 * link.scope) and the site from teams_onedrive_site_url(). */
JsonObject *teams_onedrive_file_entry(JsonObject *item, JsonObject *link, const gchar *site);

#endif
