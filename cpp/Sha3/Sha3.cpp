#include "Sha3.h"

#include <bit>
#include <fstream>
#include <iomanip>
#include <ranges>
#include <sstream>
#include <iomanip>

namespace {
constexpr std::size_t stateSize = 200;
constexpr std::size_t numberOfRounds = 24;
constexpr std::size_t wordSize = 8;

constexpr std::array<int, 25> rotationOffsets = {
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14
};

constexpr std::array<std::uint64_t, 24> roundConstants = {
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008
};
}

Sha3::Sha3(BitLength bitLength) :
    resultSize(static_cast<std::size_t>(bitLength) / 8),
    blockSize(stateSize - resultSize * 2)
{}

void Sha3::reset()
{
    for (std::size_t i = 0; i < state.size(); ++i)
    {
        state[i] = 0;
    }
    buffer.clear();
}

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

std::size_t Sha3::getFlatIndex(std::size_t x, std::size_t y)
{
    return x + 5 * y;
}

void Sha3::keccakF1600(std::array<std::uint64_t, 25> & A)
{
    std::array<std::uint64_t, 5>  C{};
    std::array<std::uint64_t, 5>  D{};
    std::array<std::uint64_t, 25> B{};

    for (std::size_t numOfRound = 0; numOfRound < numberOfRounds; ++numOfRound)
    {
        for (std::size_t i = 0; i < C.size(); ++i)
        {
            C[i] = A[getFlatIndex(i, 0)] ^ A[getFlatIndex(i, 1)]
                 ^ A[getFlatIndex(i, 2)] ^ A[getFlatIndex(i, 3)]
                 ^ A[getFlatIndex(i, 4)];
        }

        for (std::size_t i = 0; i < D.size(); ++i)
        {
            D[i] = C[(i + 4) % 5] ^ std::rotl(C[(i + 1) % 5], 1);
        }

        for (std::size_t y = 0; y < 5; ++y)
        {
            for (std::size_t x = 0; x < 5; ++x)
            {
                const auto index = getFlatIndex(x, y);
                A[index] ^= D[x];
                A[index] = std::rotl(A[index], rotationOffsets[index]);
            }
        }

        for (std::size_t y = 0; y < 5; ++y)
        {
            for (std::size_t x = 0; x < 5; ++x)
            {
                const auto newX = y;
                const auto newY = (2 * x + 3 * y) % 5;
                B[getFlatIndex(newX, newY)] = A[getFlatIndex(x, y)];
            }
        }

        for (std::size_t y = 0; y < 5; ++y)
        {
            for (std::size_t x = 0; x < 5; ++x)
            {
                const auto index = getFlatIndex(x, y);
                A[index] = B[index] ^ (~B[getFlatIndex((x + 1) % 5, y)]
                                     & B[getFlatIndex((x + 2) % 5, y)]);
            }
        }

        A[0] ^= roundConstants[numOfRound];
    }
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

std::string Sha3::finalize()
{
    const auto paddingSize = blockSize - buffer.size();
    if (paddingSize == 1)
    {
        buffer.push_back(0x86);
    } else
    {
        buffer.push_back(0x06);
        for (std::size_t i = 0; i < paddingSize - 2; ++i)
        {
            buffer.push_back(0x00);
        }
        buffer.push_back(0x80);
    }

    absorb(buffer);

    // squeezing
    std::vector<std::uint8_t> hash;
    for (std::size_t i = 0; i < resultSize; ++i)
    {
        const auto word = state[i / wordSize];
        const auto shift = (i % wordSize) * 8;
        hash.push_back(static_cast<std::uint8_t>((word >> shift) & 0xFF));
    }

    reset();
    std::string result;
    result.reserve(hash.size() * 2);

    for (const auto byte : hash)
    {
        result += std::format("{:02x}", byte);
    }
    return result;
}

std::string Sha3::calculate(const std::string & string)
{
    const auto bytes = std::views::transform(string, [](char c)
    {
        return static_cast<std::uint8_t>(c);
    });

   update(bytes);
   return finalize();
}

std::string Sha3::calculate(const std::filesystem::path & path)
{
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::ios_base::failure("Cannot open file");
    file.exceptions(std::ios::badbit);

    constexpr std::size_t chunkSize = 1024 * 1024;
    std::vector<char> chunk(chunkSize);
    while (true)
    {
        file.read(chunk.data(), chunkSize);

        if (file.fail() && !file.eof())
            throw std::ios_base::failure("Cannot read file");

        if (file.gcount() == 0)
            break;

        const auto bytes = std::span(chunk)
            .first(static_cast<std::size_t>(file.gcount()))
            | std::views::transform([](char c) {
                return static_cast<std::uint8_t>(c);
            });
        update(bytes);
    }
    return finalize();
}
