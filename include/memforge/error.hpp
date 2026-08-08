#pragma once

// Minimal C++20 Result<T> — value-or-error container used across the
// library boundary. Exceptions are avoided on hot paths (memory probing);
// failures are rich: message + optional errno.
//
// Result<void> is a dedicated specialization: std::variant cannot hold
// void, and a void result is a first-class citizen of every ptrace path.

#include <cstring>
#include <string>
#include <utility>
#include <variant>

namespace memforge {

struct Error {
    std::string message;
    int errno_value = 0;   // 0 when the failure is not syscall-derived

    [[nodiscard]] std::string what() const {
        if (errno_value != 0) {
            return message + " (errno " + std::to_string(errno_value) + ": " +
                   std::strerror(errno_value) + ")";
        }
        return message;
    }
};

inline Error makeError(std::string message, int err = 0) {
    return Error{std::move(message), err};
}

inline Error syscallError(std::string operation, int err) {
    return Error{std::move(operation), err};
}

template <typename T>
class Result {
public:
    static Result ok(T value) { return Result(std::move(value)); }
    static Result fail(Error err) { return Result(std::move(err)); }

    [[nodiscard]] bool hasValue() const noexcept {
        return std::holds_alternative<T>(m_payload);
    }
    explicit operator bool() const noexcept { return hasValue(); }

    [[nodiscard]] T& value() & { return std::get<T>(m_payload); }
    [[nodiscard]] T&& value() && { return std::get<T>(m_payload); }
    [[nodiscard]] const T& value() const& { return std::get<T>(m_payload); }

    // Convenience dereferences (expect-style: callers check hasValue()).
    [[nodiscard]] T& operator*() & noexcept { return value(); }
    [[nodiscard]] T&& operator*() && noexcept { return value(); }
    [[nodiscard]] const T& operator*() const& noexcept { return value(); }

    [[nodiscard]] const Error& error() const& { return std::get<Error>(m_payload); }
    [[nodiscard]] Error&& error() && { return std::get<Error>(m_payload); }

private:
    explicit Result(T value) : m_payload(std::move(value)) {}
    explicit Result(Error err) : m_payload(std::move(err)) {}

    std::variant<Error, T> m_payload;
};

template <>
class Result<void> {
public:
    static Result ok() { return Result(State::Ok); }
    static Result fail(Error err) { return Result(State::Fail, std::move(err)); }

    [[nodiscard]] bool hasValue() const noexcept { return m_state == State::Ok; }
    explicit operator bool() const noexcept { return hasValue(); }
    void value() const { /* assert via hasValue() by callers */ }

    [[nodiscard]] const Error& error() const { return m_error; }
    [[nodiscard]] Error&& error() { return std::move(m_error); }

private:
    enum class State { Ok, Fail };
    explicit Result(State state, Error err = Error{})
        : m_state(state), m_error(std::move(err)) {}

    State m_state = State::Fail;
    Error m_error;
};

using BoolResult = Result<bool>;

}  // namespace memforge