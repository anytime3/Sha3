import Foundation
import Testing

struct Sha3Tests {
    private static let variants: [Sha3.BitLength] = [.sha224, .sha256, .sha384, .sha512]

    @Test("Known SHA-3 hashes for UTF-8 strings", arguments: [
        (Sha3.BitLength.sha224, "",
         "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7"),
        (Sha3.BitLength.sha224, "abc",
         "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"),
        (Sha3.BitLength.sha224, "Привет, мир! 🌸",
         "413a3460feacc5ee89a97183b634123f83a2bb40d9d04b36f290d18c"),
        (Sha3.BitLength.sha256, "",
         "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
        (Sha3.BitLength.sha256, "abc",
         "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
        (Sha3.BitLength.sha256, "Привет, мир! 🌸",
         "41c50143730799cc8492eb5bddd80cd47c31239f519d9f685fab0b440b4c6f35"),
        (Sha3.BitLength.sha384, "",
         "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004"),
        (Sha3.BitLength.sha384, "abc",
         "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"),
        (Sha3.BitLength.sha384, "Привет, мир! 🌸",
         "16aba9de691887b900c77b69da302c741e4d2181867d5c6d771009c272f6064cc65cf7f56ebd8eb39d23cbce95ba78fc"),
        (Sha3.BitLength.sha512, "",
         "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"),
        (Sha3.BitLength.sha512, "abc",
         "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"),
        (Sha3.BitLength.sha512, "Привет, мир! 🌸",
         "c96efcacc0a295b4021efb19ef20a997ab4f3eabeb38bc5ed4b2bd7813c1c009c01cf99e213ba515eff141bcaf9603fb5bbd64b00c7cc3182a23e193c190b823")
    ])
    func knownHashes(bits: Sha3.BitLength, input: String, expected: String) {
        var sha = Sha3(bits)
        let actual = sha.calculate(input)
        #expect(actual == expected)
    }

    @Test("Padding at block boundaries", arguments: [
        (Sha3.BitLength.sha224, 143,
         "73b1b22b54f515f626a6abdde6af25cd4801dc6e9dc7fa3f77e1c122"),
        (Sha3.BitLength.sha224, 144,
         "f9019111996dcf160e284e320fd6d8825cabcd41a5ffdc4c5e9d64b6"),
        (Sha3.BitLength.sha224, 145,
         "7f0521c84aeacc8a46aba17171acbdd22522509a71c663257fbdee0e"),
        (Sha3.BitLength.sha256, 135,
         "8094bb53c44cfb1e67b7c30447f9a1c33696d2463ecc1d9c92538913392843c9"),
        (Sha3.BitLength.sha256, 136,
         "3fc5559f14db8e453a0a3091edbd2bc25e11528d81c66fa570a4efdcc2695ee1"),
        (Sha3.BitLength.sha256, 137,
         "f8d6846cedd2ccfadf15c5879ef95af724d799eed7391fb1c91f95344e738614"),
        (Sha3.BitLength.sha384, 103,
         "af61fb4fd1c6afe80857fcba888318a0a1426635b4509f09707e3787630bdb621655ffa54f5884088ccc000f81436414"),
        (Sha3.BitLength.sha384, 104,
         "3a4f3b6284e571238884e95655e8c8a60e068e4059a9734abc08823a900d161592860243f00619ae699a29092ed91a16"),
        (Sha3.BitLength.sha384, 105,
         "cb73ab2f8f5fbb13f0e115a7062ba1644aa16534aa80d076ef27f8550deb900d89bdfa169b45073223acadb6001204d3"),
        (Sha3.BitLength.sha512, 71,
         "070faf98d2a8fddf8ed886408744dc06456096c2e045f26f3c7b010530e6bbb3db535a54d636856f4e0e1e982461cb9a7e8e57ff8895cff1619af9f0e486e28c"),
        (Sha3.BitLength.sha512, 72,
         "a8ae722a78e10cbbc413886c02eb5b369a03f6560084aff566bd597bb7ad8c1ccd86e81296852359bf2faddb5153c0a7445722987875e74287adac21adebe952"),
        (Sha3.BitLength.sha512, 73,
         "23e6a8815f8201dbbf6a5463be8dcadb1acea9df5f8998954e59ac9565cf6d29b17aa27a5e8b0fc06343db6122d6e544d27583ddc78504d08203217e7e65b6bd")
    ])
    func padding(bits: Sha3.BitLength, count: Int, expected: String) {
        var sha = Sha3(bits)
        let actual = sha.calculate(String(repeating: "a", count: count))
        #expect(actual == expected)
    }

    @Test("Hex digest length", arguments: Sha3Tests.variants)
    func hashLength(bits: Sha3.BitLength) {
        var sha = Sha3(bits)
        let result = sha.calculate("abc")
        #expect(result.count == bits.rawValue / 4)
    }

    @Test("Hasher reuse after finalization", arguments: Sha3Tests.variants)
    func reuseHasher(bits: Sha3.BitLength) {
        var sha = Sha3(bits)
        let first = sha.calculate("abc")
        _ = sha.calculate(String(repeating: "x", count: 500))
        let second = sha.calculate("abc")
        #expect(second == first)
    }

    @Test("Reset clears the state and partial block", arguments: Sha3Tests.variants)
    func reset(bits: Sha3.BitLength) {
        var sha = Sha3(bits)
        sha.update(String(repeating: "a", count: 500).utf8)
        sha.reset()
        var fresh = Sha3(bits)
        let expected = fresh.calculate("abc")
        let actual = sha.calculate("abc")
        #expect(actual == expected)
    }

    @Test("Streaming with different chunk sizes", arguments: Sha3Tests.variants,
          [1, 7, 8, 64, 71, 72, 104, 135, 136, 137, 144, 1024])
    func streaming(bits: Sha3.BitLength, chunkSize: Int) {
        let bytes = (0..<4096).map { UInt8(truncatingIfNeeded: $0) }
        var sha = Sha3(bits)
        for start in stride(from: 0, to: bytes.count, by: chunkSize) {
            let end = min(start + chunkSize, bytes.count)
            sha.update(bytes[start..<end])
            sha.update([UInt8]())
        }
        let actual = sha.finalize()
        #expect(actual == expectedBinaryHash(bits))
    }

    @Test("Hashing a binary file across read boundaries", arguments: Sha3Tests.variants)
    func fileHash(bits: Sha3.BitLength) throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        let pattern = Data((0..<256).map { UInt8($0) })
        var data = Data()
        for _ in 0..<4096 { data.append(pattern) }
        data.append(contentsOf: pattern.prefix(37))
        try data.write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }

        var sha = Sha3(bits)
        let actual = try sha.calculate(file: url)
        #expect(actual == expectedFileHash(bits))
    }

    private func expectedBinaryHash(_ bits: Sha3.BitLength) -> String {
        switch bits {
        case .sha224: return "416667797cb71571ab771eb767138d989c5db75a7276833387bfa548"
        case .sha256: return "eeb3b4cee65cffa2a31365e3e7c38701109cbbf44ec146e098431e87ca70ec83"
        case .sha384: return "12fe2585e7ea54aaa053e8d59acd3d3fbdc39ec1ad1c0c06c6d2fb362c620e644e964196430deafba1b97010def08751"
        case .sha512: return "29d131eb6fae7e2a457ba8e36852c3e763b282edbd93e6767715b7f0fca916e897cb691c2393708efde7f9e4f357c5de291552c386d5848e63e39c8ac657c9cf"
        }
    }

    private func expectedFileHash(_ bits: Sha3.BitLength) -> String {
        switch bits {
        case .sha224: return "89c2cb8633e1e0ca2822a09672d010ed97d4840b1ca98d037a33f8cc"
        case .sha256: return "2fd6c08f39a414f36ae8782bbb56c61e5fae683ee33740e205620bcf949fdfe9"
        case .sha384: return "5b7f0da3d2c71ad4c1126c89900a3cf830773bc18097aebfced2ed47cfbfab9dd5129e5e42469905a402873e3107d408"
        case .sha512: return "7e3b8e2f5a2df8f2733f0f47ce44fbd0df5d7cda5a249a7a831a6c3fcadf58412f2748d23ac0ee097a413bfd4d428b640bb149aa2d940f43c6fd007d1abfb28a"
        }
    }
}
