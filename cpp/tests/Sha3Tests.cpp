#include "Sha3.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <random>
#include <span>
#include <string>
#include <vector>
#include <system_error>

namespace {

using Bits = Sha3::BitLength;
constexpr Bits variants[] = {Bits::sha224, Bits::sha256, Bits::sha384, Bits::sha512};

TEST(Sha3Test, EmptyString)
{
    const std::string message = "";

    EXPECT_EQ(Sha3(Bits::sha224).calculate(message),
              "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7");
    EXPECT_EQ(Sha3(Bits::sha256).calculate(message),
              "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    EXPECT_EQ(Sha3(Bits::sha384).calculate(message),
              "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a"
              "c3713831264adb47fb6bd1e058d5f004");
    EXPECT_EQ(Sha3(Bits::sha512).calculate(message),
              "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
              "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26");
}

TEST(Sha3Test, AsciiString)
{
    const std::string message = "abc";

    EXPECT_EQ(Sha3(Bits::sha224).calculate(message),
              "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf");
    EXPECT_EQ(Sha3(Bits::sha256).calculate(message),
              "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    EXPECT_EQ(Sha3(Bits::sha384).calculate(message),
              "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2"
              "98d88cea927ac7f539f1edf228376d25");
    EXPECT_EQ(Sha3(Bits::sha512).calculate(message),
              "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
              "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0");
}

TEST(Sha3Test, Utf8String)
{
    const std::string message = "Привет, мир! 🌸";

    EXPECT_EQ(Sha3(Bits::sha224).calculate(message),
              "413a3460feacc5ee89a97183b634123f83a2bb40d9d04b36f290d18c");
    EXPECT_EQ(Sha3(Bits::sha256).calculate(message),
              "41c50143730799cc8492eb5bddd80cd47c31239f519d9f685fab0b440b4c6f35");
    EXPECT_EQ(Sha3(Bits::sha384).calculate(message),
              "16aba9de691887b900c77b69da302c741e4d2181867d5c6d771009c272f6064c"
              "c65cf7f56ebd8eb39d23cbce95ba78fc");
    EXPECT_EQ(Sha3(Bits::sha512).calculate(message),
              "c96efcacc0a295b4021efb19ef20a997ab4f3eabeb38bc5ed4b2bd7813c1c009"
              "c01cf99e213ba515eff141bcaf9603fb5bbd64b00c7cc3182a23e193c190b823");
}

// One byte before, exactly at, and one byte after each block boundary.
TEST(Sha3Test, PaddingAtBlockBoundaries)
{
    EXPECT_EQ(Sha3(Bits::sha224).calculate(std::string(143, 'a')),
              "73b1b22b54f515f626a6abdde6af25cd4801dc6e9dc7fa3f77e1c122");
    EXPECT_EQ(Sha3(Bits::sha224).calculate(std::string(144, 'a')),
              "f9019111996dcf160e284e320fd6d8825cabcd41a5ffdc4c5e9d64b6");
    EXPECT_EQ(Sha3(Bits::sha224).calculate(std::string(145, 'a')),
              "7f0521c84aeacc8a46aba17171acbdd22522509a71c663257fbdee0e");

    EXPECT_EQ(Sha3(Bits::sha256).calculate(std::string(135, 'a')),
              "8094bb53c44cfb1e67b7c30447f9a1c33696d2463ecc1d9c92538913392843c9");
    EXPECT_EQ(Sha3(Bits::sha256).calculate(std::string(136, 'a')),
              "3fc5559f14db8e453a0a3091edbd2bc25e11528d81c66fa570a4efdcc2695ee1");
    EXPECT_EQ(Sha3(Bits::sha256).calculate(std::string(137, 'a')),
              "f8d6846cedd2ccfadf15c5879ef95af724d799eed7391fb1c91f95344e738614");

    EXPECT_EQ(Sha3(Bits::sha384).calculate(std::string(103, 'a')),
              "af61fb4fd1c6afe80857fcba888318a0a1426635b4509f09707e3787630bdb62"
              "1655ffa54f5884088ccc000f81436414");
    EXPECT_EQ(Sha3(Bits::sha384).calculate(std::string(104, 'a')),
              "3a4f3b6284e571238884e95655e8c8a60e068e4059a9734abc08823a900d1615"
              "92860243f00619ae699a29092ed91a16");
    EXPECT_EQ(Sha3(Bits::sha384).calculate(std::string(105, 'a')),
              "cb73ab2f8f5fbb13f0e115a7062ba1644aa16534aa80d076ef27f8550deb900d"
              "89bdfa169b45073223acadb6001204d3");

    EXPECT_EQ(Sha3(Bits::sha512).calculate(std::string(71, 'a')),
              "070faf98d2a8fddf8ed886408744dc06456096c2e045f26f3c7b010530e6bbb3"
              "db535a54d636856f4e0e1e982461cb9a7e8e57ff8895cff1619af9f0e486e28c");
    EXPECT_EQ(Sha3(Bits::sha512).calculate(std::string(72, 'a')),
              "a8ae722a78e10cbbc413886c02eb5b369a03f6560084aff566bd597bb7ad8c1c"
              "cd86e81296852359bf2faddb5153c0a7445722987875e74287adac21adebe952");
    EXPECT_EQ(Sha3(Bits::sha512).calculate(std::string(73, 'a')),
              "23e6a8815f8201dbbf6a5463be8dcadb1acea9df5f8998954e59ac9565cf6d29"
              "b17aa27a5e8b0fc06343db6122d6e544d27583ddc78504d08203217e7e65b6bd");
}

TEST(Sha3Test, HexDigestLength)
{
    for (auto bits : variants)
    {
        Sha3 sha(bits);
        EXPECT_EQ(sha.calculate("abc").size(), static_cast<std::size_t>(bits) / 4);
    }
}

TEST(Sha3Test, ReuseAfterFinalize)
{
    for (auto bits : variants)
    {
        Sha3 sha(bits);
        const auto first = sha.calculate("abc");
        sha.calculate(std::string(500, 'x'));
        EXPECT_EQ(sha.calculate("abc"), first) << "SHA3-" << static_cast<int>(bits);
    }
}

TEST(Sha3Test, ResetDiscardsPartialMessage)
{
    for (auto bits : variants) {
        Sha3 sha(bits);
        sha.update(std::vector<std::uint8_t>(500, 'a'));
        sha.reset();

        Sha3 fresh(bits);
        EXPECT_EQ(sha.calculate("abc"), fresh.calculate("abc")) << "SHA3-" << static_cast<int>(bits);
    }
}

// Repeating bytes 0, 1, ..., 255.
std::vector<std::uint8_t> pattern(std::size_t size)
{
    std::vector<std::uint8_t> bytes(size);
    for (std::size_t i = 0; i < size; ++i)
    {
        bytes[i] = static_cast<std::uint8_t>(i);
    }
    return bytes;
}

void checkStreaming(Bits bits, const std::string & expected)
{
    const auto data = pattern(4096);
    const std::span bytes(data);
    const std::size_t chunkSizes[] = {1, 7, 8, 64, 71, 72, 104, 135, 136, 137, 144, 1024};

    for (auto size : chunkSizes)
    {
        Sha3 sha(bits);
        for (std::size_t start = 0; start < bytes.size(); start += size)
        {
            const auto count = std::min(size, bytes.size() - start);
            sha.update(bytes.subspan(start, count));
            sha.update(std::span<const std::uint8_t>{});
        }
        EXPECT_EQ(sha.finalize(), expected)
            << "SHA3-" << static_cast<int>(bits) << ", chunk size " << size;
    }
}

TEST(Sha3Test, Streaming)
{
    checkStreaming(Bits::sha224,
                   "416667797cb71571ab771eb767138d989c5db75a7276833387bfa548");
    checkStreaming(Bits::sha256,
                   "eeb3b4cee65cffa2a31365e3e7c38701109cbbf44ec146e098431e87ca70ec83");
    checkStreaming(Bits::sha384,
                   "12fe2585e7ea54aaa053e8d59acd3d3fbdc39ec1ad1c0c06c6d2fb362c620e64"
                   "4e964196430deafba1b97010def08751");
    checkStreaming(Bits::sha512,
                   "29d131eb6fae7e2a457ba8e36852c3e763b282edbd93e6767715b7f0fca916e8"
                   "97cb691c2393708efde7f9e4f357c5de291552c386d5848e63e39c8ac657c9cf");
}

// Creating a private directory keeps simultaneous test runs independent.
struct TempDirectory
{
    std::filesystem::path path;
    ~TempDirectory()
    {
        std::error_code error;
        std::filesystem::remove_all(path, error);
    }
};

TEST(Sha3Test, FileLargerThanReadBuffer)
{
    const auto dir = std::filesystem::temp_directory_path() /
                     ("sha3_" + std::to_string(std::random_device{}()));
    ASSERT_TRUE(std::filesystem::create_directory(dir));
    TempDirectory cleanup{dir};

    const auto file = dir / "data.bin";
    const auto data = pattern(1024 * 1024 + 37);
    std::ofstream out(file, std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()),
              static_cast<std::streamsize>(data.size()));
    out.close();
    ASSERT_TRUE(out.good());

    EXPECT_EQ(Sha3(Bits::sha224).calculateFileHash(file),
              "89c2cb8633e1e0ca2822a09672d010ed97d4840b1ca98d037a33f8cc");
    EXPECT_EQ(Sha3(Bits::sha256).calculateFileHash(file),
              "2fd6c08f39a414f36ae8782bbb56c61e5fae683ee33740e205620bcf949fdfe9");
    EXPECT_EQ(Sha3(Bits::sha384).calculateFileHash(file),
              "5b7f0da3d2c71ad4c1126c89900a3cf830773bc18097aebfced2ed47cfbfab9d"
              "d5129e5e42469905a402873e3107d408");
    EXPECT_EQ(Sha3(Bits::sha512).calculateFileHash(file),
              "7e3b8e2f5a2df8f2733f0f47ce44fbd0df5d7cda5a249a7a831a6c3fcadf5841"
              "2f2748d23ac0ee097a413bfd4d428b640bb149aa2d940f43c6fd007d1abfb28a");
}
}
