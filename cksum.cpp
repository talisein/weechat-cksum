/* Copyright (C) 2013-2026 Andrew Potter <agpotter@gmail.com>              *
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

/* C++26 port of cksum.c onto the wee:: binding. */

#include <wee/weechat.hpp>

#include <gcrypt.h>
#include <regex.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <functional>
#include <list>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

WEE_PLUGIN("cksumpp", "talisein", "Performs checksum validation after DCC file xfer",
           "0.12.0", "GPL3")

namespace {

using namespace std::literals;
using wee::result;

constexpr int  xfer_status_done = 3;
constexpr auto md5_wait         = 5s;
constexpr auto read_chunk_size  = std::size_t{1024 * 1024};

std::error_code last_errno() noexcept { return {errno, std::system_category()}; }

/* For transform_error: log "Error <what> '<subject>': <reason>", keep the error. */
auto logged(std::string_view what, std::string_view subject)
{
    return [=](std::error_code ec) {
        wee::log_error("Error {} '{}': {}", what, subject, ec.message());
        return ec;
    };
}

/* ------------------------------------------------------------------ */
/* Error categories for C libraries                                    */
/* ------------------------------------------------------------------ */

class gcrypt_category_t final : public std::error_category {
public:
    const char *name() const noexcept override { return "gcrypt"; }
    std::string message(int ev) const override
    {
        auto e = static_cast<gcry_error_t>(ev);
        return std::format("{}/{}", gcry_strsource(e), gcry_strerror(e));
    }
};
const std::error_category &gcrypt_category() noexcept
{
    static const gcrypt_category_t c;
    return c;
}
std::error_code gcry_ec(gcry_error_t e) noexcept { return {static_cast<int>(e), gcrypt_category()}; }

class regex_category_t final : public std::error_category {
public:
    const char *name() const noexcept override { return "regex"; }
    std::string message(int ev) const override
    {
        std::string s(regerror(ev, nullptr, nullptr, 0), '\0');
        regerror(ev, nullptr, s.data(), s.size());
        if (!s.empty() && s.back() == '\0') s.pop_back();
        return s;
    }
};
const std::error_category &regex_category() noexcept
{
    static const regex_category_t c;
    return c;
}

/* ------------------------------------------------------------------ */
/* RAII wrappers                                                       */
/* ------------------------------------------------------------------ */

class regex {
public:
    static result<regex> compile(const char *pattern, int flags) noexcept
    {
        return wee::try_invoke([&]() -> result<regex> {
            auto re = std::make_unique<regex_t>();
            if (int code = regcomp(re.get(), pattern, flags); code != 0)
                return wee::fail(std::error_code(code, regex_category()));
            return regex(std::move(re));
        });
    }

    /* First match in a NUL-terminated string. */
    std::optional<std::string_view> search(wee::zstring s) const noexcept
    {
        if (!s.c_str()) return std::nullopt;
        regmatch_t m;
        if (regexec(re_.get(), s.c_str(), 1, &m, 0) != 0) return std::nullopt;
        return std::string_view(s.c_str() + m.rm_so, static_cast<std::size_t>(m.rm_eo - m.rm_so));
    }

private:
    struct regfree_deleter {
        void operator()(regex_t *r) const noexcept
        {
            regfree(r);
            delete r;
        }
    };
    explicit regex(std::unique_ptr<regex_t> re) noexcept : re_(re.release()) {}
    std::unique_ptr<regex_t, regfree_deleter> re_;
};

class unique_fd {
public:
    unique_fd() noexcept = default;
    explicit unique_fd(int fd) noexcept : fd_(fd) {}
    unique_fd(unique_fd &&o) noexcept : fd_(std::exchange(o.fd_, -1)) {}
    unique_fd &operator=(unique_fd &&o) noexcept
    {
        if (this != &o) {
            reset();
            fd_ = std::exchange(o.fd_, -1);
        }
        return *this;
    }
    ~unique_fd() { reset(); }
    int  get() const noexcept { return fd_; }
    void reset() noexcept
    {
        if (fd_ >= 0) ::close(std::exchange(fd_, -1));
    }

private:
    int fd_ = -1;
};

struct md_close {
    void operator()(gcry_md_hd_t h) const noexcept { gcry_md_close(h); }
};
using md_handle = std::unique_ptr<gcry_md_handle, md_close>;

/* ------------------------------------------------------------------ */
/* Small syscall/gcrypt helpers returning result<>                     */
/* ------------------------------------------------------------------ */

result<unique_fd> open_readonly(const std::string &path) noexcept
{
    int fd = TEMP_FAILURE_RETRY(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (fd < 0) return wee::fail(last_errno());
    return unique_fd(fd);
}

result<off_t> file_size(int fd) noexcept
{
    struct stat st;
    if (::fstat(fd, &st) != 0) return wee::fail(last_errno());
    return st.st_size;
}

result<std::size_t> read_some(int fd, std::span<unsigned char> buf) noexcept
{
    ssize_t n = TEMP_FAILURE_RETRY(::read(fd, buf.data(), buf.size()));
    if (n < 0) return wee::fail(last_errno());
    return static_cast<std::size_t>(n);
}

result<md_handle> md_open(int algo) noexcept
{
    md_handle h;
    if (gcry_error_t e = gcry_md_open(std::out_ptr(h), algo, 0)) return wee::fail(gcry_ec(e));
    return h;
}

std::optional<std::string> digest_hex(gcry_md_hd_t h, int algo)
{
    const unsigned char *raw = gcry_md_read(h, algo);
    if (!raw) return std::nullopt;
    std::string out;
    for (unsigned char b : std::span(raw, gcry_md_get_algo_dlen(algo)))
        std::format_to(std::back_inserter(out), "{:02x}", b);
    return out;
}

constexpr char ascii_lower(char c) noexcept { return (c >= 'A' && c <= 'Z') ? char(c - 'A' + 'a') : c; }

constexpr bool iequals(std::string_view a, std::string_view b) noexcept
{
    return std::ranges::equal(a, b, {}, ascii_lower, ascii_lower);
}

constexpr bool is_alnum(char c) noexcept
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

std::string compare_checksums(std::string_view what, std::string_view computed,
                              std::string_view expected, bool &mismatch)
{
    if (iequals(computed, expected))
        return std::format("{}{} verified{}: {}", wee::color("green"), what, wee::color("chat"),
                           computed);
    mismatch = true;
    return std::format("{}{} checksum mismatch!{} {} != {}", wee::color("red"), what,
                       wee::color("chat"), computed, expected);
}

/* Transparent hashing so the pending table can be probed with string_view. */
struct string_hash {
    using is_transparent = void;
    std::size_t operator()(std::string_view s) const noexcept
    {
        return std::hash<std::string_view>{}(s);
    }
};

/* ------------------------------------------------------------------ */
/* Plugin state                                                        */
/* ------------------------------------------------------------------ */

/* A file being hashed, read chunk-by-chunk from the weechat main loop. */
struct hash_job {
    std::string                filename; /* local_filename */
    std::string                fn;       /* original filename */
    std::optional<std::string> md5;
    std::optional<std::string> crc32;
    unique_fd                  fd;
    md_handle                  md;
    off_t                      size       = 0;
    off_t                      total_read = 0;
    wee::hook                  hook; /* last: unhooked before fd closes */
};

/* An xfer waiting for its md5 (or for xfer_ended, if the md5 came first). */
struct pending_xfer {
    std::string crc32;
    std::string filename;
    wee::hook   timer;
};

class state;
std::unique_ptr<state> g_state;

class state {
public:
    static result<std::unique_ptr<state>> create() noexcept;
    result<void> start() noexcept;

    result<void> on_print(const wee::print_event &ev);
    result<void> on_xfer_ended(const wee::signal_event &ev);

private:
    state(regex md5, regex nick, regex crc32)
        : re_md5_(std::move(md5)), re_nick_(std::move(nick)), re_crc32_(std::move(crc32))
    {
    }

    std::optional<std::string> extract_crc32(wee::zstring s) const;
    result<void> on_md5_recv(std::string_view nick, std::string_view md5);
    result<void> on_timeout(std::string lfn);
    result<void> start_hash(std::optional<std::string> md5, std::string lfn, std::string fn);
    result<hash_job> open_job(std::optional<std::string> md5, std::string lfn, std::string fn) const;
    wee::rc      pump(std::list<hash_job>::iterator job);
    void         report(const hash_job &job) const;

    static constexpr std::string_view transfer_completed = "Transfer Completed";

    regex re_md5_;
    regex re_nick_;
    regex re_crc32_;
    std::boyer_moore_searcher<std::string_view::const_iterator> searcher_{
        transfer_completed.begin(), transfer_completed.end()};
    std::vector<unsigned char> buf_ = std::vector<unsigned char>(read_chunk_size);

    /* Destroyed bottom-up: hooks go first, then timers, then jobs. */
    std::list<hash_job>                                                  jobs_;
    std::unordered_map<std::string, pending_xfer, string_hash, std::equal_to<>> pending_;
    wee::hook print_hook_;
    wee::hook xfer_ended_hook_;
};

result<std::unique_ptr<state>> state::create() noexcept
{
    auto md5   = regex::compile("[0-9A-F]{32}", REG_ICASE | REG_EXTENDED);
    auto nick  = regex::compile("^[^ ]+", REG_EXTENDED);
    auto crc32 = regex::compile("([^0-9A-Z]|^)[0-9A-F]{8}([^0-9A-Z]|$)", REG_ICASE | REG_EXTENDED);
    for (auto *r : {&md5, &nick, &crc32})
        if (!*r) {
            wee::log_error("Error compiling regex: {}", r->error().message());
            return wee::fail(r->error());
        }
    return wee::try_invoke([&] {
        return std::unique_ptr<state>(new state(std::move(*md5), std::move(*nick), std::move(*crc32)));
    });
}

/*
 * Stateless lambdas (they reach the state through g_state), so these hooks
 * cost no allocation: the trampoline default-constructs the lambda per call.
 */
result<void> state::start() noexcept
{
    return wee::hook_print([](const wee::print_event &ev) { return g_state->on_print(ev); },
                           {.strip_colors = true})
        .and_then([this](wee::hook h) {
            print_hook_ = std::move(h);
            return wee::hook_signal("xfer_ended", [](const wee::signal_event &ev) {
                return g_state->on_xfer_ended(ev);
            });
        })
        .transform([this](wee::hook h) { xfer_ended_hook_ = std::move(h); });
}

std::optional<std::string> state::extract_crc32(wee::zstring s) const
{
    return re_crc32_.search(s).transform([](std::string_view m) {
        if (!m.empty() && !is_alnum(m.front())) m.remove_prefix(1);
        return std::string(m.substr(0, 2 * gcry_md_get_algo_dlen(GCRY_MD_CRC32)));
    });
}

result<void> state::on_print(const wee::print_event &ev)
{
    const auto msg = ev.message;
    if (msg.empty() || std::search(msg.begin(), msg.end(), searcher_) == msg.end()) return {};

    /* ev.message came from a C string, so it is NUL-terminated. */
    auto nick = re_nick_.search(msg.data());
    auto md5  = re_md5_.search(msg.data());
    if (!nick || !md5) return {};
    return on_md5_recv(*nick, md5->substr(0, 32));
}

result<void> state::on_md5_recv(std::string_view nick, std::string_view md5)
{
    auto xfers = wee::infolist_get("xfer");
    if (!xfers) {
        wee::log_error("Unable to get xfer infolist for md5sum");
        return wee::fail(xfers.error());
    }

    auto it = std::ranges::find_if(*xfers, [&](const wee::infolist_view &x) {
        return x.integer("status") == xfer_status_done && x.string("remote_nick") == nick;
    });
    if (it == xfers->end()) return {};

    auto lfn = it->string("local_filename");
    auto fn  = it->string("filename");
    if (!lfn) return wee::fail(lfn.error());
    if (!fn) return wee::fail(fn.error());

    std::string lfn_s(*lfn), fn_s(*fn);
    auto        started = start_hash(std::string(md5), lfn_s, fn_s);

    /* Prevent the CRC32 timer from starting a second hash. */
    if (auto p = pending_.find(lfn_s); p != pending_.end()) {
        pending_.erase(p);
    } else if (auto crc = extract_crc32(fn_s)) {
        /* No xfer_ended yet: record it, and drop it when xfer_ended arrives. */
        pending_.insert_or_assign(lfn_s, pending_xfer{std::move(*crc), fn_s, {}});
    }
    return started;
}

result<void> state::on_xfer_ended(const wee::signal_event &ev)
{
    /* The signal's infolist only has the one xfer that ended. Other handlers
     * of this signal share its cursor, so begin() (which rewinds) is used
     * rather than a bare next(). */
    auto list = ev.infolist();
    auto x    = list.begin();
    if (x == list.end()) return wee::fail(wee::errc::end_of_list);

    auto fn  = x->string("filename").value_or(""sv);
    auto lfn = x->string("local_filename").value_or(""sv);
    if (lfn.empty() || fn.empty()) {
        wee::log_error("xfer ended but local filename is empty (lfn: {}, fn: {})", lfn, fn);
        return wee::fail(wee::errc::field_missing);
    }

    auto crc = extract_crc32(fn.data());
    if (!crc) return {};

    if (auto p = pending_.find(lfn); p != pending_.end()) {
        wee::log("xfer finished, md5 already reported.");
        pending_.erase(p);
        return {};
    }

    wee::log("xfer ({}) finished, waiting for md5...", lfn);
    std::string key(lfn);
    auto timer = wee::hook_timer(
        md5_wait, [this, key] { return on_timeout(key); }, {.max_calls = 1});
    if (!timer) {
        wee::log_error("Unable to setup timer to check crc32");
        return {};
    }
    pending_.insert_or_assign(std::move(key),
                              pending_xfer{std::move(*crc), std::string(fn), std::move(*timer)});
    return {};
}

/* `lfn` by value: erasing the entry destroys the timer lambda that owns the key. */
result<void> state::on_timeout(std::string lfn)
{
    auto p = pending_.find(lfn);
    if (p == pending_.end()) return {};
    wee::log("No md5 received for {}. Reporting CRC32...", lfn);
    std::string fn = std::move(p->second.filename);
    pending_.erase(p);
    return start_hash(std::nullopt, std::move(lfn), std::move(fn));
}

result<hash_job> state::open_job(std::optional<std::string> md5, std::string lfn,
                                 std::string fn) const
{
    auto fd = open_readonly(lfn).transform_error(logged("opening file", lfn));
    if (!fd) return wee::fail(fd.error());

    /* Nonblocking does little for regular files; failure isn't fatal. */
    if (::fcntl(fd->get(), F_SETFL, O_NONBLOCK) == -1)
        wee::log_error("Error setting nonblocking mode on {}: {}", lfn, last_errno().message());

    auto size = file_size(fd->get()).transform_error(logged("stating file", lfn));
    if (!size) return wee::fail(size.error());

    auto md = md_open(GCRY_MD_MD5).transform_error([](std::error_code ec) {
        wee::log_error("Error using gcrypt: {}", ec.message());
        return ec;
    });
    if (!md) return wee::fail(md.error());
    if (gcry_error_t e = gcry_md_enable(md->get(), GCRY_MD_CRC32))
        wee::log_error("Error using gcrypt: {}", gcry_ec(e).message());

    hash_job job;
    job.crc32    = extract_crc32(lfn);
    job.md5      = std::move(md5);
    job.filename = std::move(lfn);
    job.fn       = std::move(fn);
    job.fd       = std::move(*fd);
    job.md       = std::move(*md);
    job.size     = *size;
    return job;
}

result<void> state::start_hash(std::optional<std::string> md5, std::string lfn, std::string fn)
{
    return open_job(std::move(md5), std::move(lfn), std::move(fn))
        .and_then([this](hash_job &&j) -> result<void> {
            return wee::try_invoke([&] { jobs_.push_back(std::move(j)); }).and_then([this] {
                auto job = std::prev(jobs_.end());
                /*
                 * Reading through hook_fd returns to the main loop after each
                 * chunk, so hashing a big file never perceivably blocks the UI.
                 */
                return wee::hook_fd(job->fd.get(), [this, job] { return pump(job); })
                    .transform([job](wee::hook h) { job->hook = std::move(h); })
                    .or_else([this, job](std::error_code ec) -> result<void> {
                        wee::log_error("Error hooking fd");
                        jobs_.erase(job);
                        return wee::fail(ec);
                    });
            });
        });
}

/* Called when the job's fd is readable. Erasing the job destroys this hook's
 * callable, so that happens last, with nothing touched afterwards. */
wee::rc state::pump(std::list<hash_job>::iterator job)
{
    const auto to_read = static_cast<std::size_t>(job->size - job->total_read);
    const auto want    = std::min(buf_.size(), to_read);
    auto       n       = read_some(job->fd.get(), std::span(buf_).first(want));

    if (!n) {
        if (n.error() == std::errc::resource_unavailable_try_again) return wee::rc::ok;
        wee::log_error("Error reading file: {}", n.error().message());
        jobs_.erase(job);
        return wee::rc::error;
    }

    gcry_md_write(job->md.get(), buf_.data(), *n);
    job->total_read += static_cast<off_t>(*n);
    if (*n != want)
        wee::log_error("Actually had a short read. Read {} wanted {}", *n, want);

    /* Done (or the file shrank under us: EOF early). */
    if (job->total_read >= job->size || *n == 0) {
        report(*job);
        jobs_.erase(job);
    }
    return wee::rc::ok;
}

void state::report(const hash_job &job) const
{
    (void)wee::try_invoke([&] {
        bool                     mismatch = false;
        std::vector<std::string> parts;
        if (auto h = digest_hex(job.md.get(), GCRY_MD_MD5); h && job.md5)
            parts.push_back(compare_checksums("md5sum", *h, *job.md5, mismatch));
        if (auto h = digest_hex(job.md.get(), GCRY_MD_CRC32); h && job.crc32)
            parts.push_back(compare_checksums("CRC32", *h, *job.crc32, mismatch));
        if (parts.empty()) return;

        auto joined = parts | std::views::join_with(", "sv) | std::ranges::to<std::string>();
        if (mismatch)
            wee::log_error("File {}: {}", job.fn, joined);
        else
            wee::log("File {}: {}", job.fn, joined);
    });
}

} // namespace

WEE_EXPORT int weechat_plugin_init(t_weechat_plugin *plugin, int, char *[])
{
    wee::init(plugin, "cksumpp: ");
    auto r = state::create().and_then([](std::unique_ptr<state> s) {
        g_state = std::move(s);
        return g_state->start();
    });
    if (!r) {
        wee::log_error("initialization failed: {}", r.error().message());
        g_state.reset();
        return WEECHAT_RC_ERROR;
    }
    return WEECHAT_RC_OK;
}

WEE_EXPORT int weechat_plugin_end(t_weechat_plugin *)
{
    g_state.reset();
    return WEECHAT_RC_OK;
}
