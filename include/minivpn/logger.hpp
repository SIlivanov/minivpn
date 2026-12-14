#pragma once

#include <mutex>
#include <string_view>

namespace minivpn {

enum class LogLevel {
    Debug = 0,
    Info,
    Warn,
    Error
};

class Logger {
public:
    static Logger& instance();

    void set_level(LogLevel level) noexcept;
    void log(LogLevel level, std::string_view message);

private:
    Logger() = default;

    LogLevel min_level_{LogLevel::Info};
    std::mutex mutex_;
};

void log_debug(std::string_view msg);
void log_info(std::string_view msg);
void log_warn(std::string_view msg);
void log_error(std::string_view msg);

}  // namespace minivpn