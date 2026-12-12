/* Copyright (C) 2026 Andrew Potter <agpotter@gmail.com>                   *
 *                                                                         *
 * This program is free software: you can redistribute it and/or modify    *
 * it under the terms of the GNU General Public License as published by    *
 * the Free Software Foundation, either version 3 of the License, or       *
 * (at your option) any later version.                                     */

/*
 * wee:: -- a C++26 binding for the weechat C plugin API, built on static
 * reflection (P2996) over `struct t_weechat_plugin`.
 *
 * What reflection does here:
 *   - Every API entry point is found by *name* in t_weechat_plugin at compile
 *     time (wee::raw<"hook_timer">); a typo is a compile error, and the C
 *     signature (parameter types, whether it wants the plugin pointer) is
 *     read off the member's reflected type.
 *   - hook_* functions are recognised by shape: (plugin*, ..., callback,
 *     const void *pointer, void *data). The callback type is pulled out by
 *     reflection and a trampoline is generated for any C++ callable.
 *   - Callback arguments are converted by a compile-time plan built from the
 *     reflected C parameter types: const char* -> string_view,
 *     (time_t, int usec) -> chrono::sys_time<microseconds>,
 *     (int count, const char **v) -> span<const char* const>.
 *   - Event structs (print_event, signal_event) are filled member-by-member
 *     from that converted argument list; their member types are checked
 *     against the C callback by reflection.
 *   - Deleters for opaque handles (t_hook, t_infolist, ...) are discovered by
 *     searching for the unique member of type void(*)(T*) named `unhook` or
 *     `*_free`.
 *
 * What it can't do: C++26 reflection cannot inject new *named* functions, so
 * the friendly wrappers (wee::hook_print, ...) are written by hand -- but each
 * is a few lines delegating to the reflective machinery.
 *
 * Errors: nothing here throws. Fallible operations return
 * wee::result<T> = std::expected<T, std::error_code>. Exceptions escaping user
 * callbacks are caught at the C boundary and turned into error codes.
 */
#pragma once

#include <weechat-plugin.h>

#include <array>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <ctime>
#include <expected>
#include <functional>
#include <format>
#include <iterator>
#include <memory>
#include <meta>
#include <new>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

/* Define the symbols weechat looks up when loading a plugin. */
#define WEE_EXPORT extern "C" [[gnu::visibility("default")]]
#define WEE_PLUGIN(NAME, AUTHOR, DESCRIPTION, VERSION, LICENSE)                       \
    extern "C" {                                                                       \
    [[gnu::visibility("default")]] extern const char weechat_plugin_name[]  = NAME;     \
    [[gnu::visibility("default")]] extern const char weechat_plugin_api_version[] =     \
        WEECHAT_PLUGIN_API_VERSION;                                                    \
    [[gnu::visibility("default")]] extern const char weechat_plugin_author[] = AUTHOR;  \
    [[gnu::visibility("default")]] extern const char weechat_plugin_description[] =     \
        DESCRIPTION;                                                                   \
    [[gnu::visibility("default")]] extern const char weechat_plugin_version[] = VERSION;\
    [[gnu::visibility("default")]] extern const char weechat_plugin_license[] = LICENSE;\
    }

namespace wee {

/* ------------------------------------------------------------------ */
/* Plugin context                                                      */
/* ------------------------------------------------------------------ */

inline t_weechat_plugin *plugin = nullptr;
/* Prepended by log()/log_error() and by errors reported from callbacks. */
inline std::string_view tag;

inline void init(t_weechat_plugin *p, std::string_view log_tag = {}) noexcept
{
    plugin = p;
    tag    = log_tag;
}

/* ------------------------------------------------------------------ */
/* Errors                                                              */
/* ------------------------------------------------------------------ */

template <class T>
using result = std::expected<T, std::error_code>;

enum class errc {
    not_initialized = 1,
    hook_failed,
    infolist_unavailable,
    field_missing,
    end_of_list,
    callback_threw,
};

} // namespace wee

template <>
struct std::is_error_code_enum<wee::errc> : std::true_type {};

namespace wee {

namespace detail {
class category_impl final : public std::error_category {
public:
    const char *name() const noexcept override { return "weechat"; }
    std::string message(int ev) const override
    {
        switch (static_cast<errc>(ev)) {
        case errc::not_initialized:      return "wee::init() was not called";
        case errc::hook_failed:          return "weechat refused to create the hook";
        case errc::infolist_unavailable: return "infolist not available";
        case errc::field_missing:        return "infolist field missing or null";
        case errc::end_of_list:          return "infolist has no (more) items";
        case errc::callback_threw:       return "callback threw an exception";
        }
        return "unknown weechat binding error";
    }
};
} // namespace detail

inline const std::error_category &category() noexcept
{
    static const detail::category_impl c;
    return c;
}

inline std::error_code make_error_code(errc e) noexcept
{
    return {static_cast<int>(e), category()};
}

inline std::unexpected<std::error_code> fail(std::error_code ec) noexcept
{
    return std::unexpected(ec);
}
inline std::unexpected<std::error_code> fail(errc e) noexcept
{
    return std::unexpected(make_error_code(e));
}
inline std::unexpected<std::error_code> fail(std::errc e) noexcept
{
    return std::unexpected(std::make_error_code(e));
}

template <class T> inline constexpr bool is_result_v = false;
template <class T> inline constexpr bool is_result_v<result<T>> = true;

namespace detail {
template <class R>
using try_result_t = std::conditional_t<is_result_v<R>, R, result<R>>;
}

/*
 * Run f, turning any exception into an error code: std::system_error keeps
 * its code, bad_alloc becomes errc::not_enough_memory, anything else
 * errc::callback_threw. A result<T> returned by f is passed through
 * (not nested).
 */
template <class F>
auto try_invoke(F &&f) noexcept
    -> detail::try_result_t<std::remove_cvref_t<std::invoke_result_t<F>>>
{
    using R   = std::remove_cvref_t<std::invoke_result_t<F>>;
    using Out = detail::try_result_t<R>;
    try {
        if constexpr (std::is_void_v<R>) {
            std::invoke(std::forward<F>(f));
            return Out{};
        } else {
            return Out(std::invoke(std::forward<F>(f)));
        }
    } catch (const std::system_error &e) {
        return Out(std::unexpect, e.code());
    } catch (const std::bad_alloc &) {
        return Out(std::unexpect, std::make_error_code(std::errc::not_enough_memory));
    } catch (...) {
        return Out(std::unexpect, make_error_code(errc::callback_threw));
    }
}

/* Callback return codes. */
enum class rc : int {
    ok     = WEECHAT_RC_OK,
    ok_eat = WEECHAT_RC_OK_EAT,
    error  = WEECHAT_RC_ERROR,
};

/* ------------------------------------------------------------------ */
/* Small vocabulary types                                              */
/* ------------------------------------------------------------------ */

/* A guaranteed-NUL-terminated string argument (or null). */
class zstring {
public:
    constexpr zstring() noexcept = default;
    constexpr zstring(std::nullptr_t) noexcept {}
    constexpr zstring(const char *s) noexcept : p_(s) {}
    zstring(const std::string &s) noexcept : p_(s.c_str()) {}
    constexpr const char *c_str() const noexcept { return p_; }

private:
    const char *p_ = nullptr;
};

/* Non-owning buffer handle; default is the core buffer. */
struct buffer {
    t_gui_buffer *ptr = nullptr;
    constexpr t_gui_buffer *get() const noexcept { return ptr; }
};

using time_point = std::chrono::sys_time<std::chrono::microseconds>;

/* ------------------------------------------------------------------ */
/* Reflection core                                                     */
/* ------------------------------------------------------------------ */

template <std::size_t N>
struct fixed_string {
    char s[N]{};
    consteval fixed_string(const char (&a)[N])
    {
        for (std::size_t i = 0; i < N; ++i) s[i] = a[i];
    }
    constexpr std::string_view view() const { return {s, N - 1}; }
};

namespace detail {

using std::meta::info;

/* Type reflections used in comparisons (named, since `^^T* &&` parses as a type). */
inline constexpr info r_plugin_ptr     = ^^t_weechat_plugin *;
inline constexpr info r_const_void_ptr = ^^const void *;
inline constexpr info r_void_ptr       = ^^void *;
inline constexpr info r_int            = ^^int;
inline constexpr info r_const_char_pp  = ^^const char **;
inline constexpr info r_time_t         = std::meta::dealias(^^::time_t);

consteval auto api_members()
{
    return std::meta::nonstatic_data_members_of(
        ^^t_weechat_plugin, std::meta::access_context::unchecked());
}

/* The t_weechat_plugin member with this name, or a null reflection. */
consteval info api_member(std::string_view name)
{
    for (info m : api_members())
        if (std::meta::has_identifier(m) && std::meta::identifier_of(m) == name)
            return m;
    return info{};
}

/* Parameter types of a function-pointer typed reflection. */
consteval std::vector<info> fn_params(info fnptr_type)
{
    std::vector<info> out;
    for (info p : std::meta::parameters_of(std::meta::remove_pointer(fnptr_type)))
        out.push_back(std::meta::is_type(p) ? std::meta::dealias(p)
                                            : std::meta::dealias(std::meta::type_of(p)));
    return out;
}

template <info M>
inline constexpr auto params_of = std::define_static_array(fn_params(std::meta::type_of(M)));

template <fixed_string N>
consteval info checked_member()
{
    constexpr info m = api_member(N.view());
    static_assert(m != info{}, "no such member in struct t_weechat_plugin");
    static_assert(std::meta::is_pointer_type(std::meta::type_of(m))
                      && std::meta::is_function_type(
                          std::meta::remove_pointer(std::meta::type_of(m))),
                  "t_weechat_plugin member is not a function pointer");
    return m;
}

/*
 * Deleter discovery: the unique member of type void(*)(T*) whose name is
 * `unhook` or ends in `_free`.
 */
template <class T>
consteval info find_deleter()
{
    info found{};
    int  n = 0;
    for (info m : api_members()) {
        if (std::meta::type_of(m) != ^^void (*)(T *)) continue;
        std::string_view id = std::meta::identifier_of(m);
        if (id == "unhook" || id.ends_with("_free")) {
            found = m;
            ++n;
        }
    }
    return n == 1 ? found : info{};
}

/* C++ -> C argument adaptation. */
constexpr const char *to_c(zstring s) noexcept { return s.c_str(); }
constexpr const char *to_c(const char *s) noexcept { return s; }
inline const char *to_c(const std::string &s) noexcept { return s.c_str(); }
constexpr t_gui_buffer *to_c(buffer b) noexcept { return b.get(); }
constexpr int to_c(bool b) noexcept { return b ? 1 : 0; }
template <class Rep, class Period>
constexpr long to_c(std::chrono::duration<Rep, Period> d) noexcept
{
    return static_cast<long>(std::chrono::duration_cast<std::chrono::milliseconds>(d).count());
}
template <class T>
    requires(!std::same_as<std::remove_cvref_t<T>, bool>)
constexpr T &&to_c(T &&t) noexcept
{
    return std::forward<T>(t);
}

} // namespace detail

/*
 * Call any t_weechat_plugin function by name. If its first parameter is the
 * plugin pointer, it's supplied. Arguments go through detail::to_c, so
 * zstring/std::string, wee::buffer, bool and chrono durations are accepted.
 */
template <fixed_string N, class... A>
decltype(auto) raw(A &&...a)
{
    constexpr auto M = detail::checked_member<N>();
    constexpr auto P = detail::params_of<M>;
    if constexpr (P.size() > 0 && P[0] == detail::r_plugin_ptr)
        return (plugin->[:M:])(plugin, detail::to_c(std::forward<A>(a))...);
    else
        return (plugin->[:M:])(detail::to_c(std::forward<A>(a))...);
}

/* RAII for opaque weechat handles, deleter found by reflection. */
template <class T>
struct deleter {
    static constexpr auto M = detail::find_deleter<T>();
    static_assert(M != std::meta::info{},
                  "no unique `unhook`/`*_free` member of type void(*)(T*) found");
    void operator()(T *p) const noexcept
    {
        if (p && plugin) (plugin->[:M:])(p);
    }
};
template <class T>
using unique = std::unique_ptr<T, deleter<T>>;

/* ------------------------------------------------------------------ */
/* Output                                                              */
/* ------------------------------------------------------------------ */

inline std::string_view prefix(zstring name) noexcept
{
    if (!plugin) return {};
    const char *s = raw<"prefix">(name);
    return s ? std::string_view(s) : std::string_view{};
}

inline std::string_view color(zstring name) noexcept
{
    if (!plugin) return {};
    const char *s = raw<"color">(name);
    return s ? std::string_view(s) : std::string_view{};
}

namespace detail {
inline void emit(buffer buf, const std::string &s) noexcept
{
    raw<"printf_datetime_tags">(buf, std::time_t{0}, 0, nullptr, "%s", s.c_str());
}

template <class... A>
result<void> emit_formatted(buffer buf, std::string_view lead1, std::string_view lead2,
                            std::format_string<A...> fmt, A &&...a) noexcept
{
    if (!plugin) return fail(errc::not_initialized);
    return try_invoke([&] {
        std::string s;
        s.reserve(lead1.size() + lead2.size() + fmt.get().size());
        s.append(lead1).append(lead2);
        std::format_to(std::back_inserter(s), fmt, std::forward<A>(a)...);
        emit(buf, s);
    });
}
} // namespace detail

template <class... A>
result<void> print(buffer buf, std::format_string<A...> fmt, A &&...a) noexcept
{
    return detail::emit_formatted(buf, {}, {}, fmt, std::forward<A>(a)...);
}

template <class... A>
result<void> print(std::format_string<A...> fmt, A &&...a) noexcept
{
    return detail::emit_formatted(buffer{}, {}, {}, fmt, std::forward<A>(a)...);
}

/* Fire-and-forget logging to the core buffer, prefixed with wee::tag. */
template <class... A>
void log(std::format_string<A...> fmt, A &&...a) noexcept
{
    (void)detail::emit_formatted(buffer{}, tag, {}, fmt, std::forward<A>(a)...);
}

template <class... A>
void log_error(std::format_string<A...> fmt, A &&...a) noexcept
{
    (void)detail::emit_formatted(buffer{}, prefix("error"), tag, fmt, std::forward<A>(a)...);
}

/* ------------------------------------------------------------------ */
/* Infolists                                                           */
/* ------------------------------------------------------------------ */

/*
 * Non-owning cursor over an infolist. Also an input range: iterating
 * advances the cursor, and each element is the cursor at that item.
 */
class infolist_view {
public:
    infolist_view() noexcept = default;
    explicit infolist_view(t_infolist *p) noexcept : p_(p) {}

    t_infolist *get() const noexcept { return p_; }
    explicit operator bool() const noexcept { return p_ != nullptr; }

    bool next() const noexcept { return p_ && raw<"infolist_next">(p_) != 0; }

    /* Move the cursor before the first item. The cursor lives in the
     * infolist itself, so e.g. other handlers of the same signal share it. */
    void rewind() const noexcept
    {
        if (p_) raw<"infolist_reset_item_cursor">(p_);
    }

    result<std::string_view> string(zstring var) const noexcept
    {
        if (!p_) return fail(errc::infolist_unavailable);
        const char *s = raw<"infolist_string">(p_, var);
        if (!s) return fail(errc::field_missing);
        return std::string_view(s);
    }
    int integer(zstring var) const noexcept
    {
        return p_ ? raw<"infolist_integer">(p_, var) : 0;
    }
    void *pointer(zstring var) const noexcept
    {
        return p_ ? raw<"infolist_pointer">(p_, var) : nullptr;
    }
    std::chrono::sys_seconds time(zstring var) const noexcept
    {
        return std::chrono::sys_seconds{
            std::chrono::seconds{p_ ? raw<"infolist_time">(p_, var) : 0}};
    }

    class iterator {
    public:
        using value_type      = infolist_view;
        using difference_type = std::ptrdiff_t;

        iterator() noexcept = default;
        explicit iterator(const infolist_view *l) noexcept : l_(l) {}

        const infolist_view &operator*() const noexcept { return *l_; }
        const infolist_view *operator->() const noexcept { return l_; }
        iterator &operator++() noexcept
        {
            if (!l_->next()) l_ = nullptr;
            return *this;
        }
        void operator++(int) noexcept { ++*this; }
        friend bool operator==(const iterator &i, std::default_sentinel_t) noexcept
        {
            return i.l_ == nullptr;
        }

    private:
        const infolist_view *l_ = nullptr;
    };

    /* Rewinds first, so iteration always starts at the first item. */
    iterator begin() const noexcept
    {
        rewind();
        return next() ? iterator(this) : iterator();
    }
    std::default_sentinel_t end() const noexcept { return {}; }

protected:
    t_infolist *p_ = nullptr;
};

/* Owning infolist; freed with the reflected `infolist_free`. */
class infolist : public infolist_view {
public:
    explicit infolist(t_infolist *p) noexcept : infolist_view(p) {}
    infolist(infolist &&o) noexcept : infolist_view(std::exchange(o.p_, nullptr)) {}
    infolist &operator=(infolist &&o) noexcept
    {
        if (this != &o) {
            reset();
            p_ = std::exchange(o.p_, nullptr);
        }
        return *this;
    }
    ~infolist() { reset(); }
    void reset() noexcept { deleter<t_infolist>{}(std::exchange(p_, nullptr)); }
};

static_assert(std::ranges::input_range<infolist_view>);
static_assert(std::ranges::input_range<infolist>);

[[nodiscard]] inline result<infolist> infolist_get(zstring name, void *pointer = nullptr,
                                                   zstring arguments = nullptr) noexcept
{
    if (!plugin) return fail(errc::not_initialized);
    t_infolist *p = raw<"infolist_get">(name, pointer, arguments);
    if (!p) return fail(errc::infolist_unavailable);
    return infolist(p);
}

/* ------------------------------------------------------------------ */
/* Callback argument conversion (C -> C++)                             */
/* ------------------------------------------------------------------ */

/* Event structs: member types must line up with the converted C args. */
struct print_event {
    wee::buffer                   buffer;
    time_point                    date;
    std::span<const char *const>  tags;
    bool                          displayed;
    bool                          highlight;
    std::string_view              prefix;
    std::string_view              message;
};

struct signal_event {
    std::string_view signal;
    std::string_view type_data;
    void            *data;

    /* For signals whose type_data is "pointer" to an infolist (xfer_*). */
    infolist_view infolist() const noexcept
    {
        return infolist_view(static_cast<t_infolist *>(data));
    }
};

namespace detail {

constexpr std::string_view from_c(const char *s) noexcept
{
    return s ? std::string_view(s) : std::string_view{};
}
constexpr wee::buffer from_c(t_gui_buffer *b) noexcept { return wee::buffer{b}; }
inline infolist_view from_c(t_infolist *l) noexcept { return infolist_view(l); }
template <class T>
constexpr T from_c(T t) noexcept
{
    return t;
}

/* A compile-time plan grouping C parameters into C++ arguments. */
enum class conv : int { plain, time_usec, counted_strings };
struct step {
    conv        kind;
    std::size_t idx;
};

template <class... A>
consteval std::vector<step> make_plan()
{
    std::array<info, sizeof...(A)> t{std::meta::dealias(^^A)...};
    std::vector<step> out;
    for (std::size_t i = 0; i < t.size();) {
        if (i + 1 < t.size() && t[i] == r_time_t && t[i + 1] == r_int) {
            out.push_back({conv::time_usec, i});
            i += 2;
        } else if (i + 1 < t.size() && t[i] == r_int && t[i + 1] == r_const_char_pp) {
            out.push_back({conv::counted_strings, i});
            i += 2;
        } else {
            out.push_back({conv::plain, i});
            i += 1;
        }
    }
    return out;
}

template <class... A>
inline constexpr auto plan = std::define_static_array(make_plan<A...>());

template <step S, class Tup>
constexpr auto convert_step(const Tup &t) noexcept
{
    if constexpr (S.kind == conv::time_usec) {
        return time_point{std::chrono::seconds{std::get<S.idx>(t)}
                          + std::chrono::microseconds{std::get<S.idx + 1>(t)}};
    } else if constexpr (S.kind == conv::counted_strings) {
        const int    n = std::get<S.idx>(t);
        const char **v = std::get<S.idx + 1>(t);
        return std::span<const char *const>(v, (v && n > 0) ? static_cast<std::size_t>(n) : 0);
    } else {
        return from_c(std::get<S.idx>(t));
    }
}

template <class... A>
constexpr auto to_cpp(A... a) noexcept
{
    constexpr auto steps = plan<A...>;
    const std::tuple<A...> args{a...};
    return [&]<std::size_t... I>(std::index_sequence<I...>) {
        return std::tuple{convert_step<steps[I]>(args)...};
    }(std::make_index_sequence<steps.size()>{});
}

/* The converted C++ argument tuple for a C callback type. */
template <class CB> struct cpp_args;
template <class R, class... A>
struct cpp_args<R (*)(const void *, void *, A...)> {
    using type = decltype(to_cpp(std::declval<A>()...));
};
template <class CB>
using cpp_args_t = typename cpp_args<CB>::type;

/* Event struct members, by reflection. */
template <class E>
inline constexpr auto event_members = std::define_static_array(
    std::meta::nonstatic_data_members_of(^^E, std::meta::access_context::unchecked()));

template <class E, class Tup>
consteval bool event_matches()
{
    if constexpr (event_members<E>.size() != std::tuple_size_v<Tup>) {
        return false;
    } else {
        return []<std::size_t... I>(std::index_sequence<I...>) {
            return (std::is_convertible_v<std::tuple_element_t<I, Tup>,
                                          typename[:std::meta::type_of(event_members<E>[I]):]>
                    && ...);
        }(std::make_index_sequence<std::tuple_size_v<Tup>>{});
    }
}

template <class E, class Tup>
constexpr E make_event(Tup &&t) noexcept
{
    static_assert(event_matches<E, std::remove_cvref_t<Tup>>(),
                  "event struct members don't line up with the C callback parameters");
    return [&]<std::size_t... I>(std::index_sequence<I...>) {
        return E{static_cast<typename[:std::meta::type_of(event_members<E>[I]):]>(
            std::get<I>(t))...};
    }(std::make_index_sequence<std::tuple_size_v<std::remove_cvref_t<Tup>>>{});
}

/* The callback type a hook_* member takes, by reflection. */
template <fixed_string N>
consteval info hook_callback_type()
{
    constexpr auto M = checked_member<N>();
    constexpr auto P = params_of<M>;
    static_assert(P.size() >= 4 && P[0] == r_plugin_ptr && P[P.size() - 2] == r_const_void_ptr
                      && P[P.size() - 1] == r_void_ptr,
                  "not a hook: expected (plugin*, ..., callback, const void*, void*)");
    return P[P.size() - 3];
}
template <fixed_string N>
using hook_callback_t = [:hook_callback_type<N>():];

template <class CB> struct event_for { using type = void; };
template <> struct event_for<hook_callback_t<"hook_print">> { using type = print_event; };
template <> struct event_for<hook_callback_t<"hook_signal">> { using type = signal_event; };

template <class F, class Tup> inline constexpr bool applicable_v = false;
template <class F, class... T>
inline constexpr bool applicable_v<F, std::tuple<T...>> = std::is_invocable_v<F &, T &...>;

/* Which way a user callable will be invoked for callback type CB. */
enum class call_style { positional, event, nullary, none };

template <class CB, class F>
consteval call_style style_for()
{
    using Tup = cpp_args_t<CB>;
    using E   = typename event_for<CB>::type;
    if constexpr (applicable_v<F, Tup>) return call_style::positional;
    else if constexpr (!std::is_void_v<E>) {
        if constexpr (std::is_invocable_v<F &, const E &>) return call_style::event;
        else if constexpr (std::is_invocable_v<F &>) return call_style::nullary;
        else return call_style::none;
    } else if constexpr (std::is_invocable_v<F &>) return call_style::nullary;
    else return call_style::none;
}

template <class CB, class F, class... A>
decltype(auto) invoke_adapted(F &f, A... a)
{
    constexpr auto style = style_for<CB, F>();
    if constexpr (style == call_style::positional)
        return std::apply(f, to_cpp(a...));
    else if constexpr (style == call_style::event)
        return f(make_event<typename event_for<CB>::type>(to_cpp(a...)));
    else
        return f();
}

/* Reported from callbacks returning an error. */
inline void report(std::error_code ec) noexcept
{
    (void)try_invoke([&] { log_error("{}", ec.message()); });
}

template <class T>
int to_rc(result<T> &&r) noexcept
{
    if (!r) {
        report(r.error());
        return WEECHAT_RC_ERROR;
    }
    if constexpr (std::is_void_v<T>) return WEECHAT_RC_OK;
    else if constexpr (std::same_as<T, rc>) return static_cast<int>(*r);
    else if constexpr (std::same_as<T, bool>) return *r ? WEECHAT_RC_OK : WEECHAT_RC_ERROR;
    else if constexpr (std::same_as<T, int>) return *r;
    else static_assert(false, "callback must return void, bool, int, wee::rc or wee::result<...> of those");
}

/* Owned hook state: the weechat handle plus the user callable. */
struct hook_state_base {
    t_hook *handle = nullptr;
    void unhook() noexcept { deleter<t_hook>{}(std::exchange(handle, nullptr)); }
    virtual ~hook_state_base() = default;
};

template <class F>
struct hook_state final : hook_state_base {
    F f;
    template <class G>
    explicit hook_state(G &&g) : f(std::forward<G>(g))
    {
    }
    ~hook_state() override { unhook(); }
};

template <class F>
inline constexpr bool stateless_v =
    std::is_empty_v<F> && std::is_default_constructible_v<F>;

/*
 * The generated C callback. Owned: `pointer` is the hook_state<F>.
 * Stateless: F is default-constructed on the spot, no allocation.
 * AutoUnhooks (timers): on the last call (remaining_calls == 0) weechat will
 * unhook by itself after we return, so drop our handle first.
 */
template <class CB, class F, bool Owned, bool AutoUnhooks> struct trampoline;

template <class R, class... A, class F, bool Owned, bool AutoUnhooks>
struct trampoline<R (*)(const void *, void *, A...), F, Owned, AutoUnhooks> {
    using CB = R (*)(const void *, void *, A...);

    static R call(const void *pointer, void * /*data*/, A... a) noexcept
    {
        if constexpr (Owned) {
            auto *st = static_cast<hook_state<F> *>(const_cast<void *>(pointer));
            if constexpr (AutoUnhooks) {
                static_assert(sizeof...(A) == 1, "AutoUnhooks expects (remaining_calls)");
                if (((a == 0) && ...)) st->handle = nullptr;
            }
            /* NB: the callable may destroy its own hook; don't touch st after. */
            return to_rc(try_invoke([&]() -> decltype(auto) {
                return invoke_adapted<CB>(st->f, a...);
            }));
        } else {
            F f{};
            return to_rc(try_invoke([&]() -> decltype(auto) {
                return invoke_adapted<CB>(f, a...);
            }));
        }
    }
};

} // namespace detail

/* ------------------------------------------------------------------ */
/* Hooks                                                               */
/* ------------------------------------------------------------------ */

/* Move-only owner of a hook (and of its callable, if it has state). */
class [[nodiscard]] hook {
public:
    hook() noexcept = default;
    explicit hook(unique<t_hook> h) noexcept : direct_(std::move(h)) {}
    explicit hook(std::unique_ptr<detail::hook_state_base> s) noexcept : owned_(std::move(s)) {}

    t_hook *get() const noexcept { return owned_ ? owned_->handle : direct_.get(); }
    explicit operator bool() const noexcept { return get() != nullptr; }
    void reset() noexcept
    {
        direct_.reset();
        owned_.reset();
    }

private:
    unique<t_hook>                           direct_;
    std::unique_ptr<detail::hook_state_base> owned_;
};

namespace detail {

/*
 * Generic hook creation for any t_weechat_plugin member of shape
 * (plugin*, middle..., callback, const void *pointer, void *data).
 * `data` is always null so weechat never free()s a C++ object.
 */
template <fixed_string N, bool AutoUnhooks = false, class F, class... A>
result<hook> make_hook(F &&cb, A... middle) noexcept
{
    constexpr auto M = checked_member<N>();
    constexpr auto P = params_of<M>;
    static_assert(P.size() == sizeof...(A) + 4, "wrong number of hook arguments");
    using CB = hook_callback_t<N>;
    using Fn = std::remove_cvref_t<F>;
    static_assert(style_for<CB, Fn>() != call_style::none,
                  "callback isn't invocable with this hook's arguments, its event "
                  "struct, or no arguments");

    if (!plugin) return fail(errc::not_initialized);

    constexpr bool owned = AutoUnhooks || !stateless_v<Fn>;
    return try_invoke([&]() -> result<hook> {
        if constexpr (owned) {
            auto st    = std::make_unique<hook_state<Fn>>(std::forward<F>(cb));
            st->handle = (plugin->[:M:])(plugin, middle...,
                                          &trampoline<CB, Fn, true, AutoUnhooks>::call,
                                          st.get(), nullptr);
            if (!st->handle) return fail(errc::hook_failed);
            return hook(std::unique_ptr<hook_state_base>(std::move(st)));
        } else {
            t_hook *h = (plugin->[:M:])(plugin, middle...,
                                         &trampoline<CB, Fn, false, false>::call,
                                         nullptr, nullptr);
            if (!h) return fail(errc::hook_failed);
            return hook(unique<t_hook>(h));
        }
    });
}

} // namespace detail

struct print_options {
    buffer  buf{};
    zstring tags         = nullptr;
    zstring message      = nullptr;
    bool    strip_colors = true;
};

/* cb: (print_event const&), the positional C++ args, or (). */
template <class F>
[[nodiscard]] result<hook> hook_print(F &&cb, print_options o = {}) noexcept
{
    return detail::make_hook<"hook_print">(std::forward<F>(cb), o.buf.get(), o.tags.c_str(),
                                           o.message.c_str(), detail::to_c(o.strip_colors));
}

/* cb: (signal_event const&), (string_view, string_view, void*), or (). */
template <class F>
[[nodiscard]] result<hook> hook_signal(zstring signal, F &&cb) noexcept
{
    return detail::make_hook<"hook_signal">(std::forward<F>(cb), signal.c_str());
}

struct timer_options {
    bool align_second = false;
    int  max_calls    = 0; /* 0 = forever */
};

/* cb: (int remaining_calls) or (). */
template <class F>
[[nodiscard]] result<hook> hook_timer(std::chrono::milliseconds interval, F &&cb,
                                      timer_options o = {}) noexcept
{
    return detail::make_hook<"hook_timer", true>(std::forward<F>(cb), detail::to_c(interval),
                                                 detail::to_c(o.align_second), o.max_calls);
}

struct fd_options {
    bool read      = true;
    bool write     = false;
    bool exception = false;
};

/* cb: (int fd) or (). */
template <class F>
[[nodiscard]] result<hook> hook_fd(int fd, F &&cb, fd_options o = {}) noexcept
{
    return detail::make_hook<"hook_fd">(std::forward<F>(cb), fd, detail::to_c(o.read),
                                        detail::to_c(o.write), detail::to_c(o.exception));
}

/* ------------------------------------------------------------------ */
/* Compile-time self checks                                            */
/* ------------------------------------------------------------------ */
namespace detail::selftest {
static_assert(deleter<t_hook>::M == api_member("unhook"));
static_assert(deleter<t_infolist>::M == api_member("infolist_free"));
static_assert(std::same_as<cpp_args_t<hook_callback_t<"hook_timer">>, std::tuple<int>>);
static_assert(std::same_as<cpp_args_t<hook_callback_t<"hook_print">>,
                           std::tuple<wee::buffer, time_point, std::span<const char *const>,
                                      int, int, std::string_view, std::string_view>>);
static_assert(event_matches<print_event, cpp_args_t<hook_callback_t<"hook_print">>>());
static_assert(event_matches<signal_event, cpp_args_t<hook_callback_t<"hook_signal">>>());
} // namespace detail::selftest

} // namespace wee
