#pragma once

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iterator>
#include <ranges>
#include <string>
#include <vector>

namespace sha3::detail {
template<typename T>
concept ByteRange =
    std::ranges::forward_range<const T> &&
    std::same_as<std::ranges::range_value_t<const T>, std::uint8_t>;
}

class Sha3
{
public:
    enum class BitLength : int
    {
        sha224 = 224,
        sha256 = 256,
        sha384 = 384,
        sha512 = 512
    };

    explicit Sha3(BitLength bitLength = BitLength::sha256);
    void reset();

    template<sha3::detail::ByteRange T>
    void update(const T & bytes);

    std::string finalize();
    std::string calculate(const std::string & string);
    std::string calculate(const std::filesystem::path & path);

private:
    const std::size_t resultSize;
    const std::size_t blockSize;

    std::array<std::uint64_t, 25> state{};
    std::vector<std::uint8_t>     buffer;

    static std::size_t getFlatIndex(std::size_t x, std::size_t y);
    static void keccakF1600(std::array<std::uint64_t, 25> & A);

    template<sha3::detail::ByteRange T>
    void absorb(const T & block);
};
