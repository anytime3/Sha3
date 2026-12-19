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
    std::string calculateFileHash(const std::filesystem::path & path);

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

template<sha3::detail::ByteRange T>
void Sha3::update(const T & bytes)
{
    auto index = std::ranges::begin(bytes);
    const auto limit = std::ranges::end(bytes);
    using Difference = std::iter_difference_t<decltype(index)>;

    if (!buffer.empty())
    {
        const auto needed = static_cast<Difference>(blockSize - buffer.size());
        const auto end = std::ranges::next(index, needed, limit);
        buffer.insert(buffer.end(), index, end);
        index = end;

        if (buffer.size() == blockSize)
        {
            absorb(buffer);
            buffer.clear();
        } else
        {
            return;
        }
    }

    while (true)
    {
        auto end = index;
        if (std::ranges::advance(end, static_cast<Difference>(blockSize), limit) != 0)
        {
            break;
        }
        absorb(std::ranges::subrange(index, end));
        index = end;
    }

    buffer.insert(buffer.end(), index, std::ranges::next(index, limit));
}

template<sha3::detail::ByteRange T>
void Sha3::absorb(const T & block)
{
    auto index = std::ranges::begin(block);

    for (std::size_t i = 0; i < blockSize / sizeof(std::uint64_t); ++i)
    {
        std::uint64_t word = 0;
        for (std::size_t j = 0; j < 8; ++j)
        {
            const auto byte = *index;
            word |= std::uint64_t(byte) << (8 * j);
            ++index;
        }
        state[i] ^= word;
    }
    keccakF1600(state);
}
