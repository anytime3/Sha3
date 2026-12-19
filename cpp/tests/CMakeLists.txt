find_package(GTest 1.12 CONFIG REQUIRED)

add_executable(sha3_tests Sha3Tests.cpp)

target_link_libraries(sha3_tests PRIVATE sha3 GTest::gtest_main)

if(MSVC)
    target_compile_options(sha3_tests PRIVATE /utf-8)
endif()

if(CMAKE_GENERATOR STREQUAL "Xcode")
    set_target_properties(sha3_tests PROPERTIES
        XCODE_GENERATE_SCHEME YES
    )
endif()
