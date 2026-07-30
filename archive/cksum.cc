/* Copyright (C) 2016 Andrew Potter <agpotter@gmail.com>                   *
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

#include <weechat-plugin.h>
#include <cstdlib>
#include <regex.h>
#include <cstring>
#include <cstdio>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/param.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <gcrypt.h>
#include <climits>
#include <cstdint>
#include <experimental/functional>
#include <experimental/algorithm>
#include <experimental/optional>
#include <memory>
#include <utility>
#include <map>
#include <ext/stdio_filebuf.h>
#include <iostream>
#include <fstream>
#include <sstream>
#include <sys/types.h>
#include <sys/wait.h>

#define XFER_STATUS_DONE 3
#define CKSUM_PREFIX "cksumpp: "

extern "C"
{
    extern const char weechat_plugin_name[]        = "cksumpp";
    extern const char weechat_plugin_api_version[] = WEECHAT_PLUGIN_API_VERSION;
    extern const char weechat_plugin_author[]      = "talisein";
    extern const char weechat_plugin_description[] = "Performs checksum validation after DCC file xfer";
    extern const char weechat_plugin_version[]     = "0.12.0";
    extern const char weechat_plugin_license[]     = "GPL3";
}

namespace {
    constexpr std::array<char, 18> tcompleted_str {'T', 'r', 'a', 'n', 's', 'f', 'e', 'r', ' ', 'C', 'o', 'm', 'p', 'l', 'e', 't', 'e', 'd'};
    std::experimental::boyer_moore_searcher<std::array<char, 18>::const_iterator> searcher { std::experimental::make_boyer_moore_searcher<std::array<char, 18>::const_iterator>(tcompleted_str.begin(), tcompleted_str.end()) };
    struct t_weechat_plugin *weechat_plugin;
}

struct hook_deleter
{
    void operator()(struct t_hook* hook) const {
        if (hook)
            weechat_unhook(hook);
    }
};
using hook_ptr = std::unique_ptr<struct t_hook, hook_deleter>;

struct regex_deleter
{
    void operator()(regex_t *regex) const {
        if (regex) {
            regfree(regex);
        }
    }
};
using regex_ptr = std::unique_ptr<regex_t, regex_deleter>;

static int cksum_cb_process_message(void *cbdata, struct t_gui_buffer *buffer, time_t date, int tags_count, const char **tags, int displayed, int highlight, const char *prefix, const char *message);
static int cksum_cb_xfer_ended(void* cbdata, const char *signal, const char *type_data, void *signal_data);

class cksum_globals_t {
public:
    cksum_globals_t() :
        elen(128),
        ebuf(std::make_unique<char[]>(elen)),
        len(1024*1024),
        buf(std::make_unique<unsigned char[]>(len)),
        hook_print(weechat_hook_print(NULL, NULL, NULL, 1, &cksum_cb_process_message, this)),
        hook_xfer_ended(weechat_hook_signal("xfer_ended", &cksum_cb_xfer_ended, this)),
        re_crc32(new regex_t()),
        re_nick(new regex_t()),
        re_md5(new regex_t())
        {
            regcomp(re_md5.get(),   "[0-9A-F]{32}", REG_ICASE | REG_EXTENDED);
            regcomp(re_nick.get(),  "^[^ ]+", REG_EXTENDED);
            regcomp(re_crc32.get(), "([^0-9A-F]|^)[0-9A-F]{8}([^0-9A-F]|$)", REG_ICASE | REG_EXTENDED);
        }

    std::experimental::optional<std::string> match_nick(const char *message) const
        {
            return match(re_nick, message);
        }
    std::experimental::optional<std::string> match_md5(const char *message) const
        {
            return match(re_md5, message);
        }

    std::experimental::optional<std::string> match_crc32(const char *message) const
        {
            regmatch_t   crc32_match;
            int          crc32_found = regexec(re_crc32.get(), message, 1, &crc32_match, 0);
            unsigned int nbytes      = gcry_md_get_algo_dlen(GCRY_MD_CRC32);
            if (crc32_found == REG_NOMATCH) {
                return {};
            }

            int hoffset = !isxdigit(message[crc32_match.rm_so]);
            return std::experimental::optional<std::string>(std::experimental::in_place, message + crc32_match.rm_so + hoffset, nbytes*2);
        }
    
    size_t                           elen;
    std::unique_ptr<char[]>          ebuf;
    size_t                           len;
    std::unique_ptr<unsigned char[]> buf;

private:
    std::experimental::optional<std::string> match(const regex_ptr& reg, const char *message) const
        {
            regmatch_t match;
            int found = regexec(reg.get(), message, 1, &match,  0);
            if (REG_NOMATCH == found)
                return {};

            return std::experimental::optional<std::string>(std::experimental::in_place,
                                                            message + match.rm_so, match.rm_eo - match.rm_so);
        }

    hook_ptr                         hook_print;
    hook_ptr                         hook_xfer_ended;
    regex_ptr                        re_crc32;
    regex_ptr                        re_nick;
    regex_ptr                        re_md5;
};

struct gcry_deleter
{
    void operator()(gcry_md_hd_t *gcry) const
        {
            gcry_md_close(*gcry);
            delete gcry;
        }
};

namespace {
    std::unique_ptr<cksum_globals_t> cksum_global_data;
    extern "C" {
        static int cksum_cb_timer(void* cbdata, int remaining_calls __attribute__((unused)));
    }
}

class xfer_t
{
public:
    template <typename T, typename U>
    xfer_t(T&& local_filename, U&& crc32) :
        m_local_filename(std::forward<T>(local_filename)),
        m_crc32(std::forward<U>(crc32))
        {
        }

    template <typename T, typename U>
    xfer_t(T&& local_filename, U&& crc32, bool do_hook) :
        m_local_filename(std::forward<T>(local_filename)),
        m_crc32(std::forward<U>(crc32))
        {
            if (do_hook)
                hook_timer();
        }
        

    void hook_timer() {
        m_timer = hook_ptr(weechat_hook_timer(5000, 0, 1, &cksum_cb_timer, this));
    }

    std::string m_local_filename;
    std::string m_crc32;
    hook_ptr    m_timer;
};

namespace {
    using xfers_t = std::map<std::string, xfer_t>;
    std::unique_ptr<xfers_t> xfers;

}

class pipe_t
{
public:
    pipe_t() :
        pipefd(),
        piperes(pipe(pipefd)),
        inbuf(pipefd[0], std::ios::in),
        outbuf(pipefd[1], std::ios::out),
        is(&inbuf),
        os(&outbuf)
        {
        }

    template <typename T>
    std::ostream& operator<<(T&& t) {
        return os << std::forward<T>(t);
    }

    template <typename T>
    std::istream& operator>>(T&& t) {
        return is >> std::forward<T>(t);
    }

    void close_write() {
        os.flush();
        outbuf.close();
    }

    void close_read() {
        inbuf.close();
    }

    void getline(std::string& s) {
        std::getline(is, s);
    }

    int get_read_fd() const {
        return pipefd[0];
    }
    
private:
    int pipefd[2];
    int piperes;
    __gnu_cxx::stdio_filebuf<char> inbuf;
    __gnu_cxx::stdio_filebuf<char> outbuf;
    std::istream is;
    std::ostream os;
};

namespace {
    extern "C" {
        int hasher_complete_cb(void *data, int fd);
    }
}

static void
gcry_get_checksum(const std::unique_ptr<gcry_md_hd_t, gcry_deleter> &gcry, int algo, pipe_t &is)
{
    unsigned int   nbytes   = gcry_md_get_algo_dlen(algo);
    unsigned char *bin_hash = gcry_md_read(*gcry, algo);

    auto it = bin_hash;
    auto end = bin_hash + nbytes;
    std::for_each(it, end, [&is](char c) {
            char buf[3];
            sprintf(buf, "%02x", c);
            is << buf;
        });
}

class hasher_t
{
public:
    hasher_t(const std::string& local_filename,
             const std::experimental::optional<std::string>& md5,
             const std::experimental::optional<std::string>& crc32) :
        crc_pipe(),
        md5_pipe(),
        err_pipe(),
        complete_pipe(),
        child_pid(-1),
        m_local_filename(local_filename),
        m_md5(md5),
        m_crc32(crc32)
        {
            weechat_hook_fd (complete_pipe.get_read_fd(),
                             1, 0, 0, &hasher_complete_cb, &m_local_filename);
        }

    void complete()
        {
            int status;
            waitpid(child_pid, &status, 0);
            std::ostringstream ss;
            std::string crc32, md5, err;
            crc_pipe >> crc32;
            md5_pipe >> md5;
            err_pipe.getline(err);

            if (err.size() > 0) {
                ss << weechat_color("red") << "cksum error"
                   << weechat_color("chat") << ": "
                   << err;
                auto s = ss.str();
                weechat_printf(NULL, 0, "%s%s%s",
                               weechat_prefix("error"),
                               CKSUM_PREFIX,
                               s.c_str());
                return;
            }
            
            if (m_md5) {
                if (strcasecmp(m_md5->c_str(), md5.c_str()) == 0) {
                    ss << weechat_color("green") << "md5 verified"
                       << weechat_color("chat") << ": "
                       << md5;
                } else {
                    ss << weechat_color("red") << "md5 mismatch!"
                       << weechat_color("chat") << ": "
                       << *m_md5 << " != " << md5;
                }
            }

            if (m_crc32) {
                if (m_md5)
                    ss << ", ";
                if (strcasecmp(m_crc32->c_str(), crc32.c_str()) == 0) {
                    ss << weechat_color("green") << "crc32 verified"
                       << weechat_color("chat") << ": "
                       << crc32;
                } else {
                    ss << weechat_color("red") << "crc32 mismatch!"
                       << weechat_color("chat") << ": "
                       << *m_crc32 << " != " << crc32;
                }
            }

            auto s = ss.str();
            weechat_printf(NULL, 0, "%s%s",
                           CKSUM_PREFIX,
                           s.c_str());
        }

    void do_hash()
        {
            FILE *f = fopen(m_local_filename.c_str(), "r");
            if (!f) {
                err_pipe << "Failed to open \'" << m_local_filename << "': " << strerror(errno) << std::endl;
                return;
            }

            constexpr size_t buflen = 1024 * 1024;
            auto buf = std::make_unique<char[]>(buflen);
            auto gcry = std::unique_ptr<gcry_md_hd_t, gcry_deleter>{new gcry_md_hd_t()};
            gcry_md_open(gcry.get(), GCRY_MD_MD5, 0);
            gcry_md_enable(*gcry, GCRY_MD_CRC32);

            auto sread = fread(buf.get(), 1, buflen, f);
            while (sread > 0 && !ferror(f)) {
                gcry_md_write(*gcry, buf.get(), sread);
                if (feof(f))
                    break;
                sread = fread(buf.get(), 1, buflen, f);
            }

            if (ferror(f)) {
                err_pipe << "Failed to read \'" << m_local_filename << "': " << strerror(errno) << std::endl;
                return;
            }

            gcry_get_checksum(gcry, GCRY_MD_CRC32, crc_pipe);
            gcry_get_checksum(gcry, GCRY_MD_MD5, md5_pipe);
        }

    void do_fork()
        {
            switch ( (child_pid = fork()) ) {
                case -1:
                    weechat_printf (NULL,
                                    "%s%s: unable to fork",
                                    weechat_prefix ("error"), CKSUM_PREFIX);
                    return;
                case 0: /* child */
                    crc_pipe.close_read();
                    md5_pipe.close_read();
                    err_pipe.close_read();
                    complete_pipe.close_read();

                    do_hash();
                    complete_pipe << 1 << std::flush;
                    crc_pipe.close_write();
                    md5_pipe.close_write();
                    err_pipe.close_write();
                    complete_pipe.close_write();
                    _exit (EXIT_SUCCESS);
            }
            
            /* parent */
            crc_pipe.close_write();
            md5_pipe.close_write();
            err_pipe.close_write();
            complete_pipe.close_write();
        }

    pipe_t crc_pipe;
    pipe_t md5_pipe;
    pipe_t err_pipe;
    pipe_t complete_pipe;
    pid_t child_pid;

    std::string m_local_filename;
    std::experimental::optional<std::string> m_md5;
    std::experimental::optional<std::string> m_crc32;
};


namespace {
    using hashers_t = std::map<std::string, std::unique_ptr<hasher_t>>;
    std::unique_ptr<hashers_t> hashers;

    extern "C" {
        int hasher_complete_cb(void *data, int fd __attribute__((unused)))
        {
            auto s = static_cast<std::string*>(data);
            auto iter = hashers->find(*s);
            if (iter != std::end(*hashers)) {
                iter->second->complete();
                hashers->erase(iter);
            }
            return WEECHAT_RC_OK;
        }
    }
}

static bool
cksum_on_md5_recv(const std::string& nick, const std::string& md5, cksum_globals_t *globals)
{
    /* Get list of xfers */
    struct t_infolist *infolist;
    bool ret = false;
    infolist = weechat_infolist_get("xfer", NULL, NULL);
    if (!infolist) {
        weechat_printf(NULL, "%s%sUnable to get xfer infolist for md5sum",
                       weechat_prefix("error"), CKSUM_PREFIX);
        return ret;
    }

    while ( weechat_infolist_next(infolist) ) {
        /* Match xfer to remote_nick */
        const char* remote_nick = weechat_infolist_string(infolist, "remote_nick");
        const int status = weechat_infolist_integer(infolist, "status");
        if ( status == XFER_STATUS_DONE && strcmp(remote_nick, nick.c_str()) == 0) {
            /* Create cksum_ctx and start hashing */
            const char* lfn  = weechat_infolist_string(infolist, "local_filename");
            auto crc32 = globals->match_crc32(lfn);
            auto opt = std::experimental::optional<std::string>(md5);
            auto u = std::make_unique<hasher_t>(lfn, crc32, opt);
            auto s = std::string(lfn);
            auto pair = std::make_pair<const std::string, std::unique_ptr<hasher_t>>(std::move(s), std::move(u));
            auto p = hashers->insert(std::move(pair));
            p.first->second->do_fork();
            
            /* Prevent CRC32 timer from starting second hash */
            auto lfn_s = std::string(lfn);
            auto iter = xfers->find(lfn_s);
            if (iter != std::end(*xfers)) {
                xfers->erase(iter);
            } else {
                if (crc32) {
                    /* If theres no xfer in the table, xfer_ended
                     * event not yet received.  Let's add the xfer
                     * now, and remove it on xfer_ended.
                     */
                    xfers->insert(std::pair<std::add_const_t<xfers_t::key_type>, xfers_t::mapped_type>(std::piecewise_construct, std::forward_as_tuple(lfn_s), std::forward_as_tuple(lfn_s, *crc32)));
                }
            }
            break;
        }
    }

    weechat_infolist_free(infolist);
    return ret;
}

static int
cksum_cb_process_message(void                 *cbdata,
                         struct t_gui_buffer  *buffer     __attribute__((unused)),
                         time_t                date       __attribute__((unused)),
                         int                   tags_count __attribute__((unused)),
                         const char          **tags       __attribute__((unused)),
                         int                   displayed  __attribute__((unused)),
                         int                   highlight  __attribute__((unused)),
                         const char           *prefix     __attribute__((unused)),
                         const char           *message) {
    cksum_globals_t *globals = (cksum_globals_t*) cbdata;
    if (!globals) return WEECHAT_RC_ERROR;
    if (!message) return WEECHAT_RC_OK;

    /* Determine if this message is interesting (contains Transfer Completed) */
    const char *message_end = message + strlen(message);
    if (message_end != std::experimental::search(message, message_end, searcher)) {
        /* Copy remote_nick and md5sum out of message */
        auto nick = globals->match_nick(message);
        auto md5  = globals->match_md5(message);

        if (md5 && nick) {
            /* There is an md5. Let's hash! */
            bool ret = cksum_on_md5_recv(*nick, *md5, globals);
            if (!ret) return WEECHAT_RC_ERROR;
        }
    }

    return WEECHAT_RC_OK;
}

static int
cksum_cb_xfer_ended(void* cbdata,
                    const char *signal    __attribute__((unused)),
                    const char *type_data __attribute__((unused)),
                    void *signal_data)
{
    /* Weechat as of 4.0 does not give a complete infolist in this    *
     * signal. So we have to get the whole list of xfers and find the *
     * right one that has the information we need (local_filename).   *
     * The most recent xfers seem to be the first returned from       *
     * weechat_infolist_next.                                         */

    cksum_globals_t   *globals      = (cksum_globals_t*) cbdata;
    struct t_infolist *sig_infolist = (struct t_infolist*) signal_data;
    struct t_infolist *infolist     = weechat_infolist_get("xfer", NULL, NULL);

    if (!infolist)                            return WEECHAT_RC_ERROR;
    if (!sig_infolist)                        return WEECHAT_RC_ERROR;
    if (!weechat_infolist_next(sig_infolist)) return WEECHAT_RC_ERROR;

    const char *fn = weechat_infolist_string(sig_infolist, "filename");
    auto crc32 = globals->match_crc32(fn);
    if (crc32) {
        while (weechat_infolist_next(infolist)) {
            const char *filename = weechat_infolist_string(infolist, "filename");
            int status = weechat_infolist_integer(infolist, "status");
            if (status == XFER_STATUS_DONE && strcmp(filename, fn) == 0) {
                /* Match found, create new cksum_xfer and hash in 5 seconds */
                const char *lfn = weechat_infolist_string(infolist, "local_filename");
                if (lfn) {
                    auto lfn_s = std::string(lfn);
                    auto iter = xfers->find(lfn_s);
                    if (iter != std::end(*xfers)) {
                        /* The md5 was received already, so lets not do anything. */
                        xfers->erase(iter);
                        break;
                    }

                    /* Ok, md5 not received yet. Let's wait for one */
                    xfers->insert(std::pair<std::add_const_t<xfers_t::key_type>, xfers_t::mapped_type>(std::piecewise_construct, std::forward_as_tuple(std::move(lfn_s)), std::forward_as_tuple(lfn, *crc32, true)));
                }
                break;
            }
        }
    }

    weechat_infolist_free (infolist);

    return WEECHAT_RC_OK;
}

extern "C"
{
    int
    weechat_plugin_init (struct t_weechat_plugin *plugin,
                         int                      argc   __attribute__((unused)),
                         char                    *argv[] __attribute__((unused)))
    {
        weechat_plugin    = plugin;
        xfers             = std::make_unique<xfers_t>();
        cksum_global_data = std::make_unique<cksum_globals_t>();
    
        return WEECHAT_RC_OK;
    }

    int
    weechat_plugin_end (struct t_weechat_plugin *weechat_plugin __attribute__((unused)))
    {
        xfers.reset();
        cksum_global_data.reset();
        return WEECHAT_RC_OK;
    }
}

namespace {
    extern "C" {
        static int
        cksum_cb_timer(void* cbdata, int remaining_calls __attribute__((unused)) )
        {
            xfer_t          *xfer    = static_cast<xfer_t*>(cbdata);
            auto optmd5 = std::experimental::optional<std::string>();
            auto optcrc32 = std::experimental::optional<std::string>(xfer->m_crc32);
            auto u = std::make_unique<hasher_t>(xfer->m_local_filename,
                                                optcrc32,
                                                optmd5);
            auto s = xfer->m_local_filename;
            auto pair = std::make_pair<const std::string, std::unique_ptr<hasher_t>>(std::move(s), std::move(u));
            auto p = hashers->insert(std::move(pair));
            p.first->second->do_fork();

            auto iter = xfers->find(xfer->m_local_filename);
            if (iter != std::end(*xfers))
                xfers->erase(iter);

            return WEECHAT_RC_OK;
        }
    }
}

