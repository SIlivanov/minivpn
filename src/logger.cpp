#include "minivpn/logger.hpp"

#include <chrono>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace minivpn {

namespace {

std::string_view level_to_string(LogLevel level) noexcept {
    switch (level) {
        case LogLevel::Debug:
            return "DEBUG";
        case LogLevel::Info:
            return "INFO ";
        case LogLevel::Warn:
            return "WARN ";
        case LogLevel::Error:
            return "ERROR";
    }
    return "UNKNOWN";
}

std::string current_timestamp() {
    const auto now = std::chrono::system_clock::now();
    const auto time_t_now = std::chrono::system_clock::to_time_t(now);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        now.time_since_epoch()) %
                    1000;

    std::tm tm_buf{};
    localtime_r(&time_t_now, &tm_buf);

    std::ostringstream oss;
    oss << std::put_time(&tm_buf, "%Y-%m-%d %H:%M:%S") << '.'
        << std::setfill('0') << std::setw(3) << ms.count();
    return oss.str();
}

}  // namespace

Logger& Logger::instance() {
    static Logger inst;
    return inst;
}

void Logger::set_level(LogLevel level) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    min_level_ = level;
}

void Logger::log(LogLevel level, std::string_view message) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (level < min_level_) {
        return;
    }

    auto& out = (level >= LogLevel::Warn) ? std::cerr : std::cout;
    out << '[' << current_timestamp() << "] [" << level_to_string(level)
        << "] " << message << '\n';
}

void log_debug(std::string_view msg) {
    Logger::instance().log(LogLevel::Debug, msg);
}

void log_info(std::string_view msg) {
    Logger::instance().log(LogLevel::Info, msg);
}

void log_warn(std::string_view msg) {
    Logger::instance().log(LogLevel::Warn, msg);
}

void log_error(std::string_view msg) {
    Logger::instance().log(LogLevel::Error, msg);
}

}  // namespace minivpn