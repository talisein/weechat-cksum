/* Copyright (C) 2013 talisein <agpotter@gmail.com>                        *
 *                                                                         *
 * This program is free software: you can redistribute it and/or modify    *
 * it under the terms of the GNU General Public License as published by    *
 * the Free Software Foundation, either version 3 of the License, or       *
 * (at your option) any later version.                                     *
 *                                                                         *
 * This program is distributed in the hope that it will be useful,         *
 * but WITHOUT ANY WARRANTY; without even the implied warranty of          *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the           *
 * GNU General Public License for more details.                            *
 *                                                                         *
 * You should have received a copy of the GNU General Public License       *
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.   */

#include <stdlib.h>
#include <weechat-plugin.h>
#include <regex.h>
#include <string.h>
#include <stdio.h>

WEECHAT_PLUGIN_NAME("xfer-md5")
WEECHAT_PLUGIN_AUTHOR("talisein")
WEECHAT_PLUGIN_VERSION("0.6")
WEECHAT_PLUGIN_LICENSE("GPL3")
WEECHAT_PLUGIN_DESCRIPTION("Performs md5 when XDCC bots private message a checksum")

#define MD5_PREFIX "xfer-md5: "

typedef struct {
	struct t_weechat_plugin *plugin;
	regex_t *re_tcomp;
	regex_t *re_md5;
	regex_t *re_rn;
} md5_data_t;

typedef struct {
	md5_data_t *data;
	char *md5;
	const char *filename;
	unsigned int ref_cnt;
} md5_pair_t;

static md5_pair_t*
md5_pair_new(md5_data_t *data, char* md5, const char* filename)
{
	md5_pair_t *pair = malloc(sizeof(md5_pair_t));

	if (pair) {
		pair->md5 = md5;
		pair->data = data;
		pair->filename = filename;
		pair->ref_cnt = 1;
		return pair;
	} else {
		return NULL;
	}
}

static void
md5_pair_ref(md5_pair_t *pair)
{
	++pair->ref_cnt;
}

static void
md5_pair_unref(md5_pair_t *pair)
{
	--pair->ref_cnt;
	if (pair->ref_cnt == 0)
		free(pair);
}


static void
print_regcomp_error(int code, const regex_t* preg, struct t_weechat_plugin *weechat_plugin)
{
	char* buf = NULL;
	size_t len = 0;

	len = regerror(code, preg, buf, len);
	buf = malloc(len);
	if (buf) {
		regerror(code, preg, buf, len);
		weechat_printf(NULL, "%s%s", weechat_prefix("error"), buf);
		free(buf);
	}
}

static int 
md5_cb_checksum(void *cbdata,
                const char *command,
                int return_code,
                const char *out,
                const char *err)
{
	if (!cbdata) return WEECHAT_RC_ERROR;
	md5_pair_t *pair = (md5_pair_t*) cbdata;
	char *md5 = pair->md5;
	md5_data_t *data = pair->data;
	struct t_weechat_plugin *weechat_plugin = data->plugin;
	regmatch_t match;

	if (out) {
		if ( regexec(data->re_md5, out, 1, &match, 0) != REG_NOMATCH ) {
			if (weechat_strncasecmp(md5, out + match.rm_so, 32) == 0) {
				weechat_printf(NULL, "%s%smd5sum verified%s: %s",
				               MD5_PREFIX, weechat_color("green"),
				               weechat_color("chat"), out);
			} else {
				weechat_printf(NULL, "%s%smd5sum checksum mismatch! %s != %s", 
				               weechat_prefix("error"), MD5_PREFIX, md5, out);
			}
		} else {
			weechat_printf(NULL, "%s%sCould not parse md5sum: %s",
			               weechat_prefix("error"), MD5_PREFIX, out);
		}
	}

	if (err) {
		if (strlen(err) > 0) {
			weechat_printf(NULL, "%s%sUnexpected stderr msg from md5sum: %s",
			               weechat_prefix("error"), MD5_PREFIX, err);
		}
	}

	md5_pair_unref(pair);
	if (md5) free (md5);
	return WEECHAT_RC_OK;
}

static void
setup_self_hash(md5_pair_t *pair)
{
	if (!pair) return;
	md5_pair_ref(pair);
	int fd;
}

static void
on_md5_recv(const char* nick, char* md5, void *cbdata)
{
	md5_data_t *data = (md5_data_t*) cbdata;
	struct t_weechat_plugin *weechat_plugin = data->plugin;
	struct t_infolist *infolist;
	struct t_hook *hook = NULL;

	infolist = weechat_infolist_get("xfer", NULL, NULL);
	if (!infolist) {
		weechat_printf(NULL, "%s%sUnable to get xfer infolist for md5sum",
		               weechat_prefix("error"), MD5_PREFIX);
		return;
	}

	while ( weechat_infolist_next(infolist) ) {
		const char* rn = weechat_infolist_string(infolist, "remote_nick");
		if (strcmp(rn, nick) == 0) {
			const char* fn = weechat_infolist_string(infolist, "local_filename");
			const ssize_t len = strlen(fn) + strlen("/usr/bin/md5sum ") + 1;
			char* cmd = malloc(len);
			int trunc = snprintf(cmd, len, "/usr/bin/md5sum %s", fn);
			if (trunc < len && cmd) {
				md5_pair_t *pair = md5_pair_new(data, md5, fn);
				if (pair) {
					hook = weechat_hook_process(cmd, 0, &md5_cb_checksum, pair);
					setup_self_hash(pair);
				} else {
					weechat_printf(NULL, "%s%sUnable to create command to hook md5sum",
					               weechat_prefix("error"), MD5_PREFIX);
				}
			} else {
				weechat_printf(NULL, "%s%sUnable to create command to hook md5sum",
				               weechat_prefix("error"), MD5_PREFIX);
			}
			free (cmd);
			break;
		}
	}

	if (hook == NULL) {
		weechat_printf(NULL, "%s%sUnable to hook process for md5sum",
		               weechat_prefix("error"), MD5_PREFIX);
	}

	weechat_infolist_free(infolist);
}

static int
md5_cb_process_message(void *cbdata, struct t_gui_buffer *buffer,
                       time_t date, int tags_count, const char **tags,
                       int displayed, int highlight, const char *prefix,
                       const char *message) {
	md5_data_t *data = (md5_data_t*) cbdata;
	struct t_weechat_plugin *weechat_plugin = data->plugin;
	regmatch_t match;

	if (regexec(data->re_tcomp, message, 1, &match, 0) != REG_NOMATCH) {
		regmatch_t md5_match;
		regmatch_t rn_match;
		int md5_found = regexec(data->re_md5, message, 1, &md5_match, 0);
		int rn_found = regexec(data->re_rn, message, 1, &rn_match, 0);
		if (md5_found != REG_NOMATCH && rn_found != REG_NOMATCH) {
			char* rn = NULL;
			char* md5 = NULL;
			rn = weechat_strndup(message + rn_match.rm_so,
			                     rn_match.rm_eo - rn_match.rm_so);
			md5 = weechat_strndup(message + md5_match.rm_so, 32);
			on_md5_recv(rn, md5, data);
			free(rn);
		}
	}

	return WEECHAT_RC_OK;
}

int weechat_plugin_init (struct t_weechat_plugin *plugin,
                         int argc __attribute__((unused)),
                         char *argv[] __attribute__((unused)))
{
	struct t_weechat_plugin *weechat_plugin = plugin;
	md5_data_t *data = NULL;

	data = malloc(sizeof(md5_data_t));
	if (!data) goto err_ret;
	data->re_tcomp = malloc(sizeof(regex_t));
	if (!data->re_tcomp) goto data_err;
	data->re_md5 = malloc(sizeof(regex_t));
	if (!data->re_md5) goto tcomp_err;
	data->re_rn = malloc(sizeof(regex_t));
	if (!data->re_rn) goto md5_err;

	data->plugin = weechat_plugin;
	weechat_plugin_set_userdata(weechat_plugin, data);

	int code = regcomp(data->re_tcomp, "Transfer Completed", REG_ICASE | REG_EXTENDED);
	if (code != 0) {
		print_regcomp_error(code, data->re_tcomp, weechat_plugin);
		goto rn_err;
	}
	code = regcomp(data->re_md5, "[0-9A-F]{32}", REG_ICASE | REG_EXTENDED);
	if (code != 0) {
		print_regcomp_error(code, data->re_md5, weechat_plugin);
		goto comp1_err;
	}
	code = regcomp(data->re_rn, "^[^ ]+", REG_EXTENDED);
	if (code != 0) {
		print_regcomp_error(code, data->re_rn, weechat_plugin);
		goto comp2_err;
	}

	struct t_hook *hook = weechat_hook_print(NULL, NULL, NULL,
	                                         1, &md5_cb_process_message, data);
	if (hook == NULL)
		goto err;

	return WEECHAT_RC_OK;

 err:
	regfree(data->re_rn);
 comp2_err:
	regfree(data->re_md5);
 comp1_err:
	regfree(data->re_tcomp);
 rn_err:
	free (data->re_rn);
 md5_err:
	free (data->re_md5);
 tcomp_err:
	free (data->re_tcomp);
 data_err:
	free (data);
	data = NULL;
 err_ret:
	return WEECHAT_RC_ERROR;
}

int weechat_plugin_end (struct t_weechat_plugin *weechat_plugin)
{
	md5_data_t *data = (md5_data_t*) weechat_plugin_get_userdata(weechat_plugin);

	if (data) {
		regfree(data->re_rn);
		regfree(data->re_md5);
		regfree(data->re_tcomp);
		free (data->re_rn);
		free (data->re_md5);
		free (data->re_tcomp);
		free (data);
	}

	return WEECHAT_RC_OK;
}
