#include <cstddef>
#include <cstdint>
#include <cstring>

#if defined(_WIN32)
#define GK_EXPORT __declspec(dllexport)
#else
#define GK_EXPORT
#endif

// Keep the same symbols and calling convention as the C example.
extern "C" {
GK_EXPORT std::int32_t gk_add(std::int32_t a, std::int32_t b) {
    return a + b;
}

GK_EXPORT std::size_t gk_str_len(const char* s) {
    return s == nullptr ? 0 : std::strlen(s);
}
}
