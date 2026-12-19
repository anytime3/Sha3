cmake_minimum_required(VERSION 3.17)
project(Sha3 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(sha3 STATIC Sha3/Sha3.h Sha3/Sha3.cpp)
target_include_directories(sha3 PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/sha3")

add_executable(sha3_cpp main.cpp)
target_link_libraries(sha3_cpp PRIVATE sha3)

if(CMAKE_GENERATOR STREQUAL "Xcode")
    set_target_properties(sha3_cpp PROPERTIES
        XCODE_GENERATE_SCHEME YES
        XCODE_SCHEME_WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    )
endif()

option(BUILD_TESTING "Build the GoogleTest executable" ON)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
