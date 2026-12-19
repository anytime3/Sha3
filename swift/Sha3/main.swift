import Foundation

let clock = ContinuousClock()
let duration = clock.measure {
    let message = "Hello, World!"
    var sha3_224 = Sha3(.sha224)
    print("224 bits: \(sha3_224.calculate(message))")
    var sha3_256 = Sha3(.sha256)
    print("256 bits: \(sha3_256.calculate(message))")
    var sha3_384 = Sha3(.sha384)
    print("384 bits: \(sha3_384.calculate(message))")
    var sha3_512 = Sha3(.sha512)
    print("512 bits: \(sha3_512.calculate(message))")
}
print(duration)
