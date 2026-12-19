#include "Sha3.h"

#include <chrono>
#include <iostream>
#include <string>
#include <iomanip>

int main()
{
    const auto start = std::chrono::steady_clock::now();
    const std::string message = "Hello, World!";
    Sha3 sha3_224(Sha3::BitLength::sha224);
    std::cout << "224 bits: " << sha3_224.calculate(message) << '\n';
    
    Sha3 sha3_256(Sha3::BitLength::sha256);
    std::cout << "256 bits: " << sha3_256.calculate(message) << '\n';

    Sha3 sha3_384(Sha3::BitLength::sha384);
    std::cout << "384 bits: " << sha3_384.calculate(message) << '\n';

    Sha3 sha3_512(Sha3::BitLength::sha512);
    std::cout << "512 bits: " << sha3_512.calculate(message) << '\n';

    const std::chrono::duration<double> duration =
        std::chrono::steady_clock::now() - start;
    std::cout << std::fixed << std::setprecision(9)
              << duration.count() << " seconds\n";
}
