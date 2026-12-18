import Foundation

struct Sha3 {
    enum BitLength: Int {
        case sha224 = 224
        case sha256 = 256
        case sha384 = 384
        case sha512 = 512
    }
    
    private let stateSize = 200
    private let numberOfRounds = 24
    private let wordSize = 8
    private let blockSize: Int
    private let resultSize: Int
    
    private let rotationOffsets: [UInt64] = [
        0, 1, 62, 28, 27,
        36, 44, 6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21, 8,
        18, 2, 61, 56, 14
    ]
    
    private let roundConstants: [UInt64] = [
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
    ]
    
    private var state = [UInt64](repeating: 0, count: 25)
    private var buffer = [UInt8]()
    
    private func getFlatIndex(_ x: Int, _ y: Int) -> Int {
            return x + 5 * y
    }
    
    private func rotateLeft(_ num: UInt64, _ shift: UInt64) -> UInt64 {
        return (num << shift) | (num >> (64 - shift))
    }
    
    private func keccakF1600(_ A: inout [UInt64]) -> Void {
        var C = [UInt64](repeating: 0, count: 5)
        var D = [UInt64](repeating: 0, count: 5)
        var B = [UInt64](repeating: 0, count: 25)

        for numOfRound in 0..<numberOfRounds {
            for i in C.indices {
                C[i] = A[getFlatIndex(i, 0)] ^ A[getFlatIndex(i, 1)] ^ A[getFlatIndex(i, 2)] ^ A[getFlatIndex(i, 3)] ^ A[getFlatIndex(i, 4)]
            }
            
            for i in D.indices {
                D[i] = C[(i + 4) % 5] ^ rotateLeft(C[(i + 1) % 5], 1)
            }
            
            for y in 0..<5 {
                for x in 0..<5 {
                    let index = getFlatIndex(x, y)
                    A[index] ^= D[x]
                    A[index] = rotateLeft(A[index], rotationOffsets[index])
                }
            }
            
            for y in 0..<5 {
                for x in 0..<5 {
                    let newX = y
                    let newY = (2 * x + 3 * y) % 5
                    B[getFlatIndex(newX, newY)] = A[getFlatIndex(x, y)]
                }
            }
            
            for y in 0..<5 {
                for x in 0..<5 {
                    let index = getFlatIndex(x, y)
                    A[index] = B[index] ^ (~B[getFlatIndex(((x + 1) % 5), y)] & B[getFlatIndex(((x + 2) % 5), y)])
                }
            }
            
            A[0] ^= roundConstants[numOfRound]
        }
    }
    
    private mutating func absorb<T: Collection>(_ block: T)
    where T.Element == UInt8 {
        var index = block.startIndex
        
        for i in 0..<(blockSize / wordSize) {
            var word: UInt64 = 0
            for j in 0..<8 {
                let byte = block[index]
                word |= UInt64(byte) << (8 * j)
                block.formIndex(after: &index)
            }
            state[i] ^= word
        }
        keccakF1600(&state)
    }
    
    init(_ bitLength: BitLength = .sha256) {
        resultSize = bitLength.rawValue / 8
        let capacity = resultSize * 2
        blockSize = stateSize - capacity
    }
    
    mutating func reset() -> Void {
        for i in state.indices {
            state[i] = 0
        }
        buffer.removeAll(keepingCapacity: true)
    }
    
    mutating func update<T: Collection>(_ bytes: T)
    where T.Element == UInt8 {
        var index = bytes.startIndex
        if !buffer.isEmpty {
            let needed = blockSize - buffer.count
            let part = bytes.prefix(needed)

            buffer.append(contentsOf: part)
            index = part.endIndex

            if buffer.count == blockSize {
                absorb(buffer)
                buffer.removeAll(keepingCapacity: true)
            } else {
                return
            }
        }
        
        while let end = bytes.index(
            index,
            offsetBy: blockSize,
            limitedBy: bytes.endIndex
        ) {
            absorb(bytes[index..<end])
            index = end
        }

        buffer.append(contentsOf: bytes[index...])
    }
    
    mutating func finalize() -> String {
        let paddingSize = blockSize - buffer.count
        if paddingSize == 1 {
            buffer.append(0x86)
        } else {
            buffer.append(0x06)
            for _ in 0..<(paddingSize - 2) {
                buffer.append(0x00)
            }
            buffer.append(0x80)
        }

        absorb(buffer)

        // squeezing
        var hash = [UInt8]()
        for i in 0..<resultSize {
            let word = state[i / wordSize]
            let shift = (i % wordSize) * 8

            hash.append(UInt8((word >> shift) & 0xFF))
        }
        reset()
        return hash.map { String(format: "%02x", $0) }.joined()
    }
    
    
    mutating func calculate(_ string: String) -> String {
        update(string.utf8)
        return finalize()
    }
    
    mutating func calculate(file url: URL) throws -> String {
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        
        let chunkSize = 1024 * 1024
        while let chunk = try file.read(upToCount: chunkSize) {
            update(chunk)
        }

        return finalize()
    }
}

var sha3 = Sha3()

print(sha3.calculate(""))
print(sha3.calculate(String(repeating: "a", count: 135)))
print(sha3.calculate(String(repeating: "a", count: 136)))
print(sha3.calculate(String(repeating: "a", count: 137)))
print(sha3.calculate("Привет, мир! 🌸"))
let clock = ContinuousClock()

let duration = try clock.measure {
    print(try sha3.calculate(file: URL(fileURLWithPath: "/Users/illenuww/Documents/dev++/synchronized-data-storage/books/Shnayer_-_Prikladnaya_kriptografia_Protokoly_algoritmy_i_iskhodnye_texty_na_yazyke_S_2-e_izdanie_2003.pdf")))
}
print(duration)
