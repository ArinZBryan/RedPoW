#pragma once
#include <string>
#include <exception>
#include <string_view>
#include <chrono>
#include <cstdint>
#include <iostream>

#include <cpr/cpr.h>
#include <lexbor/html/html.h>
#include <lexbor/dom/dom.h>
#include <lexbor/core/str.h>
#include <vendor/simdjson/simdjson.h>

namespace mcaptcha {

    struct ChallengeSpecification {
        std::u8string string;
        std::u8string salt;
        uint32_t difficulty_factor;
        uint64_t max_recorded_nonce;
    };

    struct PassResult {
        std::string token;
    };

    // Where the widget lives: the mCaptcha instance's origin and the sitekey, both taken
    // from the label's data-mcaptcha_url ("https://<instance>/widget/?sitekey=<key>")
    struct WidgetInfo {
        std::string instance_url;   // e.g. "https://mcaptcha.example.org", no trailing slash
        std::string sitekey;
    };

    simdjson::error_code tag_invoke(simdjson::deserialize_tag, auto &val, ChallengeSpecification &out) noexcept;

    simdjson::error_code tag_invoke(simdjson::deserialize_tag, auto &val, PassResult &out) noexcept;

    class mCaptchaSolver {
        std::string page_url;
        cpr::Header browser_header;
        cpr::Session session;
        simdjson::ondemand::parser parser;
        std::vector<char> parsebuf;
        struct ChallengeSpecification cs;

    public:
    
        class JSONException  : public std::runtime_error { using std::runtime_error::runtime_error; };
        class HTTPException  : public std::runtime_error { using std::runtime_error::runtime_error; };
        class ParseException : public std::runtime_error { using std::runtime_error::runtime_error; };

        mCaptchaSolver(std::string page_url);
        cpr::Response get(const std::string &url);

        cpr::Response post(const std::string_view& url, const std::string_view& body, const std::string& content_type);
        std::string uint128_to_string(__uint128_t n);

        std::string resolveURL(const std::string& base, const std::string& ref);
        WidgetInfo parseWidgetURL(const std::string& widget_url);
        std::string form_urlencode(const std::string &str);

        std::string passmCaptcha(bool gpu, const WidgetInfo& widget);

        cpr::Response submitProtectedForm(bool gpu);
    };
}